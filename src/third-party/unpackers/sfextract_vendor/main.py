import lzma
import zlib

import pefile
from installer_text import decode_installer_text

from . import blast, lua, overlay

_CONTROL_SCRIPT_NAME = "irsetup.dat.lua"
_LZMA2_HEADER_BYTES = 9


def _decompress_lzma(decoder: lzma.LZMADecompressor, stream: bytes, expected_size: int | None, bound: int) -> bytes | None:
    try:
        output = decoder.decompress(stream, max_length=bound + 1)
    except Exception:
        return None
    if len(output) > bound:
        return output
    if not decoder.eof or (expected_size is not None and len(output) != expected_size):
        return None
    return output


def _decompress(compression: str, packed: bytes, expected_size: int | None, bound: int) -> bytes | None:
    """损坏或尺寸不符返回 None；输出超过 bound 时返回已超限的输出，由调用方按限额处理。"""
    if compression == overlay.COMPRESSION_NONE:
        output = packed
    elif compression == overlay.COMPRESSION_PKWARE:
        output = blast.decompress(packed, bound)
    elif compression == overlay.COMPRESSION_LZMA:
        return _decompress_lzma(lzma.LZMADecompressor(lzma.FORMAT_AUTO), packed, expected_size, bound)
    else:
        if len(packed) < _LZMA2_HEADER_BYTES:
            return None
        header_size = int.from_bytes(packed[1:_LZMA2_HEADER_BYTES], "little")
        if expected_size is not None and expected_size != header_size:
            return None
        try:
            decoder = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[lzma._decode_filter_properties(lzma.FILTER_LZMA2, packed[:1])])
        except Exception:
            return None
        return _decompress_lzma(decoder, packed[_LZMA2_HEADER_BYTES:], header_size, bound)
    if output is None or len(output) > bound or expected_size is None or len(output) == expected_size:
        return output
    return None


class _MemberCollector:
    """按限额接纳完整成员；未接纳的成员各留一条失败记录。"""

    def __init__(self, limits: dict):
        self.limits = limits
        self.members = []
        self.observations = []
        self.total_bytes = 0
        self.member_limit_reached = False

    def record_observation(self, location: str, detail: str) -> None:
        self.observations.append(f"{location}: {detail}")


    def describe_byte_room(self) -> tuple[int, str]:
        member_room = self.limits["max_member_bytes"]
        total_room = self.limits["max_total_bytes"] - self.total_bytes
        if member_room <= total_room:
            return member_room, f"max_member_bytes={member_room}"
        return total_room, f"remaining max_total_bytes quota {total_room} (max_total_bytes={self.limits['max_total_bytes']})"

    def accept_member(self, name: str, packed: bytes, compression: str, expected_size: int | None, crc: int) -> bytes | None:
        """返回已接纳成员的字节；未接纳时已写失败记录并返回 None。"""
        if self.member_limit_reached:
            return None
        if len(self.members) >= self.limits["max_members"]:
            self.member_limit_reached = True
            self.record_observation(name, f"max_members={self.limits['max_members']} reached; this member and the following members were not recovered")
            return None
        bound, bound_text = self.describe_byte_room()
        if expected_size is not None and expected_size > bound:
            self.record_observation(name, f"declared expanded size {expected_size} exceeds {bound_text}; this member was not recovered")
            return None
        data = _decompress(compression, packed, expected_size, bound)
        if data is None:
            self.record_observation(name, f"{compression} data is corrupt, truncated, or its expanded size does not match the declaration; this member was not recovered")
            return None
        if len(data) > bound:
            self.record_observation(name, f"expanded bytes exceed {bound_text}; this member was not recovered")
            return None
        if crc and zlib.crc32(data) != crc:
            self.record_observation(name, "CRC32 after expansion does not match the declaration; this member is discarded")
            return None
        self.members.append({"name": name, "data": data})
        self.total_bytes += len(data)
        return data


def extract_setup_factory(data: bytes, limits: dict) -> dict:  # SFExtraction
    collector = _MemberCollector(limits)
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as error:
        collector.record_observation("PE", f"PE structure is corrupt; no members were recovered: {type(error).__name__}: {error}")
        return {"members": collector.members, "observations": collector.observations}
    overlay.parse_setup_factory(pe, collector)
    extraction = {"members": collector.members, "observations": collector.observations}
    _attach_control_script(extraction, collector)
    return extraction


def _attach_control_script(extraction: dict, collector: _MemberCollector) -> None:
    scripts = [member for member in collector.members if member["name"] == overlay.SCRIPT_MEMBER_NAME]
    if not scripts:
        # 一个成员都没有时，format 失败已陈述承载不符或解析中止，不再重复控制缺失。
        if collector.members:
            collector.record_observation(overlay.SCRIPT_MEMBER_NAME, 'irsetup.dat was not recovered; the Lua control source was not obtained')
        return
    blocks = []
    for script in scripts:
        name, data = script["name"], script["data"]
        found = lua.find_lua_units(data)
        units = found["units"]
        for observation in found["observations"]:
            collector.record_observation(name, observation)
        if not units and not found["observations"]:
            collector.record_observation(name, "no Lua-bearing object (CGlobalIncludeLuaFile, CIREvent, CSetupDependency) with a non-empty source was found")
        undetermined = [
            unit["source"]["offset"] for unit in units
            if any(isinstance(decode_installer_text(unit[key], unit[key + "_encoding"]), bytes) for key in ("name", "arguments", "function") if key in unit)
            or isinstance(decode_installer_text(unit["source"]["raw"], unit["source"]["encoding"]), bytes)
        ]
        if undetermined:
            offsets = ", ".join(f"0x{offset:x}" for offset in undetermined)
            collector.record_observation(name, f"the name or source of {len(undetermined)} Lua units could not be reliably decoded (offsets {offsets}); their full byte representation is delivered with the control text, and the original bytes stay in this member")
        blocks.extend(
            lua.render_lua_unit(unit, name, ordinal)
            for ordinal, unit in enumerate(units, start=1)
        )
    if not blocks:
        return
    if len(collector.members) >= collector.limits["max_members"]:
        collector.record_observation(overlay.SCRIPT_MEMBER_NAME, f"max_members={collector.limits['max_members']} reached; {len(blocks)} Lua source units were not delivered as a control script")
        return
    byte_room, room_text = collector.describe_byte_room()
    kept_bytes = 0
    kept = 0
    for block in blocks:
        block_bytes = len(block.encode("utf-8")) + (2 if kept else 0)
        if kept_bytes + block_bytes > byte_room:
            break
        kept_bytes += block_bytes
        kept += 1
    if kept < len(blocks):
        collector.record_observation(overlay.SCRIPT_MEMBER_NAME, f"limited by {room_text}; only the first {kept}/{len(blocks)} Lua source units were delivered")
    if kept:
        extraction["control_script"] = {
            "name": _CONTROL_SCRIPT_NAME,
            "text": "\n\n".join(blocks[:kept]),
            "encoding": "utf-8",
        }
