import mmap
import shutil

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import IDENTIFICATION_KIND_CONTENT, PE_CARRIER_FAMILIES, UNIX_CODE_FAMILIES
from analyst.core.classify.identification import DIEC_PACKER_VALUE_TYPES, FAMILY_ELF, FAMILY_MACH_O, list_subject_detects
from analyst.core.contract import StageId, TaskId
from analyst.core.graph.contract import EDGE_KIND_ADVANCE
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.sandbox.launcher import FENCE_DENY_NETWORK
from analyst.core.store.content import UPX_ELF_RECOVERY_PATH, UPX_PATH, ensure_preparation_workspace_dir

_UPX_OUTPUT_LIMIT = 536_870_912
_UPX_LIMITS = {
    "wall_s": 120.0,
    "cpu_s": 120.0,
    "memory_bytes": 2_147_483_648,
    "file_size_bytes": _UPX_OUTPUT_LIMIT,
    "fence": FENCE_DENY_NETWORK,
}

_UPX_MAGIC = b"UPX!"
# PackHeader format codes whose tampered fields this unit restores: little-endian Linux / BSD ELF, win32 / win64 PE.
_UPX_ELF_FORMATS = frozenset({12, 20, 22, 23, 25, 30, 39, 42})
_UPX_PE_FORMATS = frozenset({9, 36})
_UPX_ELF_RECOVERY_METHODS = frozenset({2, 5, 8, 14})  # NRV2B, NRV2D, NRV2E, LZMA (little-endian)
_UPX_ELF_END_MARKER = b"\0\0\0\0UPX!\0\0\0\0"


def _read_le32(data: bytes | mmap.mmap, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "little")


def _read_le16(data: bytes | mmap.mmap, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 2], "little")


def _is_pack_header(data: bytes, offset: int, formats: frozenset) -> bool:
    # The header checksum (version 10+) leaves out the magic, so it still locates a header whose "UPX!" was replaced.
    header = data[offset:offset + 32]
    return (len(header) == 32 and 10 <= header[4] <= 14 and header[5] in formats
            and sum(header[4:31]) % 251 == header[31] and 0 < _read_le32(header, 20) < _read_le32(header, 16))


def _list_removed_elf_pack_header_restorations(data: bytes | mmap.mmap) -> dict[int, bytes]:
    """Rebuild only the validated little-endian x86 ELF v13/v14, 12-byte b_info layout."""
    file_size = len(data)
    if file_size < 256 or data[:4] != b"\x7fELF" or data[5] != 1 or data[6] != 1:
        return {}
    elf_class = data[4]
    if elf_class == 1 and _read_le16(data, 18) == 3:  # ELF32 i386
        phoff, phentsize, phnum = _read_le32(data, 28), _read_le16(data, 42), _read_le16(data, 44)
        elf_format = 12
        if phoff != 52 or phentsize != 32:
            return {}
        entry = _read_le32(data, 24)
    elif elf_class == 2 and _read_le16(data, 18) == 62:  # ELF64 x86-64
        if _read_le32(data, 36) != 0:
            return {}
        phoff, phentsize, phnum = _read_le32(data, 32), _read_le16(data, 54), _read_le16(data, 56)
        elf_format = 22
        if phoff != 64 or phentsize != 56:
            return {}
        entry = int.from_bytes(data[24:32], "little")
    else:
        return {}
    # UPX 4.2.2 selects an 8-byte b_info for these older ET_EXEC entry layouts.
    if _read_le16(data, 16) not in (2, 3) or (_read_le16(data, 16) == 2 and entry < 0x401180):
        return {}
    if not 0 < phnum <= 64:
        return {}
    l_info = phoff + phnum * phentsize
    if l_info + 36 > file_size:
        return {}
    version, fmt = data[l_info + 10], data[l_info + 11]
    if version not in (13, 14) or fmt != elf_format or not 0 < _read_le16(data, l_info + 8) < file_size:
        return {}
    p_filesize, p_blocksize = _read_le32(data, l_info + 16), _read_le32(data, l_info + 20)
    # A present but damaged PackHeader must stay on the ordinary, checksum-checked path.
    tail_start = max(file_size - 8192, 0)
    tail_end = tail_start + len(data[tail_start:].rstrip(b"\0"))
    for offset in range(max(tail_end - 48, 0), max(tail_end - 32, 0)):
        if (offset + 36 <= file_size and data[offset + 4:offset + 6] == bytes((version, fmt))
                and (_read_le32(data, offset + 32) == l_info + 12
                     or _read_le32(data, offset + 24) == p_filesize)):
            return {}
    sz_unc, sz_cpr = _read_le32(data, l_info + 24), _read_le32(data, l_info + 28)
    method = data[l_info + 32]
    if not (file_size < p_filesize <= _UPX_OUTPUT_LIMIT
            and 0 < p_blocksize <= p_filesize and 2 <= sz_unc <= p_blocksize
            and 2 <= sz_cpr < sz_unc and l_info + 36 + sz_cpr <= file_size
            and method in _UPX_ELF_RECOVERY_METHODS and data[l_info + 35] == 0):
        return {}

    header = bytearray(32)
    header[:4] = _UPX_MAGIC
    header[4:8] = bytes((version, fmt, method, 8))
    header[16:20] = p_filesize.to_bytes(4, "little")  # unpack overwrites u_len from the first b_info
    header[20:24] = sz_cpr.to_bytes(4, "little")
    header[24:28] = p_filesize.to_bytes(4, "little")
    header[31] = sum(header[4:31]) % 251
    marker_present = any(data[file_size - 12 - pad:file_size - pad] == _UPX_ELF_END_MARKER
                         and not data[file_size - pad:file_size].strip(b"\0") for pad in range(4))
    appended = (b"" if marker_present else _UPX_ELF_END_MARKER) + bytes(header) + (l_info + 12).to_bytes(4, "little")
    restorations = {file_size: appended}
    if data[l_info + 4:l_info + 8] != _UPX_MAGIC:
        restorations[l_info + 4] = _UPX_MAGIC
    return restorations


def _list_elf_restorations(data: bytes | mmap.mmap) -> tuple[dict[int, bytes], bool]:
    """Return repairs and whether the missing PackHeader was reconstructed."""
    file_size = len(data)
    tail_start = max(file_size - 8192, 0)
    tail = data[tail_start:]
    end = len(tail.rstrip(b"\0"))
    # PackHeader is followed by the 4-byte overlay_offset, whose high bytes may be zero and were stripped above.
    header_offset = next((tail_start + offset for offset in range(end - 33, max(end - 48, 0) - 1, -1)
                          if _is_pack_header(tail, offset, _UPX_ELF_FORMATS)
                          and 12 <= _read_le32(tail, offset + 32) < file_size), None)
    if header_offset is None:
        restorations = _list_removed_elf_pack_header_restorations(data)
        return restorations, bool(restorations)
    restorations = {}
    if data[header_offset:header_offset + 4] != _UPX_MAGIC:
        restorations[header_offset] = _UPX_MAGIC
    overlay_offset = _read_le32(data, header_offset + 32)
    if data[overlay_offset - 8:overlay_offset - 4] != _UPX_MAGIC:
        restorations[overlay_offset - 8] = _UPX_MAGIC
    u_file_size = data[header_offset + 24:header_offset + 28]
    p_filesize = _read_le32(data, overlay_offset + 4)
    if p_filesize < file_size:
        restorations[overlay_offset + 4] = u_file_size
        p_filesize = int.from_bytes(u_file_size, "little")
    if not 0 < _read_le32(data, overlay_offset + 8) <= p_filesize:
        restorations[overlay_offset + 8] = u_file_size
    # The end-of-stream b_info {sz_unc=0, sz_cpr=magic, 4 zero bytes} ends at most 3 padding bytes before PackHeader.
    marker_offset = next((offset for offset in range(header_offset - 12, header_offset - 16, -1)
                          if data[offset:offset + 4] == b"\0\0\0\0" and data[offset + 4:offset + 8] != b"\0\0\0\0"
                          and not data[offset + 8:header_offset].strip(b"\0")), None)
    if marker_offset is not None and data[marker_offset + 4:marker_offset + 8] != _UPX_MAGIC:
        restorations[marker_offset + 4] = _UPX_MAGIC
    return restorations, False


def _list_pe_restorations(data: bytes | mmap.mmap) -> dict:
    """{offset: original bytes} for the fields upx checks before unpacking: the first section name and the PackHeader magic."""
    pe_offset = _read_le32(data, 0x3c)
    section_table = pe_offset + 24 + int.from_bytes(data[pe_offset + 20:pe_offset + 22], "little")
    if int.from_bytes(data[pe_offset + 6:pe_offset + 8], "little") < 3:
        return {}
    # upx reads the PackHeader from 1024 bytes starting 64 bytes before the second section's raw data.
    window_start = max(_read_le32(data, section_table + 40 + 20) - 64, 0)
    window = data[window_start:window_start + 1024]
    header_offset = next((window_start + offset for offset in range(len(window) - 31)
                          if _is_pack_header(window, offset, _UPX_PE_FORMATS)), None)
    if header_offset is None:
        return {}
    restorations = {}
    if data[section_table:section_table + 3] != b"UPX":
        restorations[section_table] = b"UPX0\0\0\0\0"
    if data[header_offset:header_offset + 4] != _UPX_MAGIC:
        restorations[header_offset] = _UPX_MAGIC
    return restorations


class UnpackUpxUnit(DeterministicUnit):
    unit_id = "unpack.upx"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        stage = state.g_file_graph.get_stage(stage_id)
        if stage["family"] not in PE_CARRIER_FAMILIES | UNIX_CODE_FAMILIES:
            return
        # The subject's own detects only: a UPX identified inside a nested object is not the body's packer.
        packer = next((value["string"] for detect in list_subject_detects(stage["diec_report"]) for value in detect["values"]
                       if value["type"] in DIEC_PACKER_VALUE_TYPES and "UPX" in value["name"].upper()),
                      None) if "diec_report" in stage else None
        if packer is None:
            return
        file_path = stage["relative_path"]
        content_path = state.g_content_dir / file_path
        workspace_dir = ensure_preparation_workspace_dir(
            state.g_analysis_dir, state.g_file_graph.get_node_of_stage(stage_id)["node_id"])
        unpacked_path = workspace_dir / "upx_unpacked.bin"
        unpacked_path.unlink(missing_ok=True)
        restored_path = workspace_dir / "upx_restored.bin"
        restorations: dict[int, bytes] = {}
        rebuilt_elf_header = False
        if stage["family"] != FAMILY_MACH_O:
            with open(content_path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
                if stage["family"] == FAMILY_ELF:
                    restorations, rebuilt_elf_header = _list_elf_restorations(data)
                else:
                    restorations = _list_pe_restorations(data)
        try:
            if restorations:
                # Repairs are confined to the workspace copy; a removed ELF tail is appended at file_size.
                shutil.copyfile(content_path, restored_path)
                with open(restored_path, "r+b") as restored_file:
                    for offset, value in restorations.items():
                        restored_file.seek(offset)
                        restored_file.write(value)
            upx_argv = ([UPX_ELF_RECOVERY_PATH, "-d", "--skip-elf-adler"] if rebuilt_elf_header else [UPX_PATH, "-d"])
            execution = await state.g_process_pool.run_child({
                "argv": [*upx_argv, "-o", str(unpacked_path), str(restored_path if restorations else content_path)],
                "limits": _UPX_LIMITS, "cwd": str(workspace_dir), "env": {}})
        finally:
            restored_path.unlink(missing_ok=True)
        state.add_diagnostic_lines(source_task_id, execution["diagnostics"], file_path)
        restored_text = (" after rebuilding the removed UPX PackHeader" if rebuilt_elf_header else
                         " after restoring tampered UPX header fields" if restorations else "")
        integrity_note = ("Original UPX Adler32 verification was not obtained after PackHeader reconstruction; "
                          "the unpacked content is a candidate and may differ from the original.")
        # The recovery binary skips only the final ELF Adler32 comparison. Its clean exit is not an integrity proof.
        conflict_detail = ""
        if not execution["status"] or execution["exit_code"] != 0 or not unpacked_path.is_file() or unpacked_path.is_symlink():
            observation = f"Identified as {packer}, but UPX did not unpack it{restored_text}; packed code not obtained"
        else:
            materialized = await driver.materialize_outputs(({
                "content_path": unpacked_path, "file_path": f"{file_path}.upx_unpacked", "producer": self.unit_id,
                "source_file_path": file_path, "source_task_id": source_task_id, "edge_kind": EDGE_KIND_ADVANCE,
                "edge_attributes": {"restart_route": True, "action": "upx_unpack", "packer": packer,
                                    "description": (f"Candidate image unpacked by UPX from {packer}-packed bytes{restored_text}; "
                                                    "original Adler32 checksums unavailable, content integrity not verified")
                                    if rebuilt_elf_header else f"Image unpacked by UPX from {packer}-packed bytes{restored_text}"},
                "identification": {"kind": IDENTIFICATION_KIND_CONTENT}},))
            stage_result = materialized["stage_results"][0]
            if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
                observation = f"Identified as {packer}; the unpacked image was not registered due to a path conflict, packed code not obtained"
                conflict_detail = f"; {stage_result['detail']}"
            else:
                await state.g_file_graph.save_stage_file_view(
                    stage_id, {"unpack_observations": [integrity_note] if rebuilt_elf_header else []})
                return
        driver.record_problem(source_task_id, file_path, "UPX unpacking did not obtain the packed image; later steps use the packed bytes",
                              f"{observation}{conflict_detail}; details in the diagnostic log")
        await state.g_file_graph.save_stage_file_view(stage_id, {"unpack_observations": [observation]})
