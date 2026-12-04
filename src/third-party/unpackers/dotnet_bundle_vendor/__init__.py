""".NET 单文件发布（PublishSingleFile）的 bundle：apphost 的占位声明头偏移，头与 manifest 列出附加在映像之后的嵌入文件。
布局按 dotnet/runtime 的 Microsoft.NET.HostModel/Bundle（Manifest.cs、FileEntry.cs、Bundler.cs），版本 1、2、6 用 .NET Core 3.1、5、6、10 的真实发布核对。"""

import json
import struct
import zlib
from pathlib import PurePosixPath

import pefile

# apphost 占位的后 32 字节：SHA-256(".net core bundle")；前面 8 字节是头偏移，没有打包的 apphost 为 0。
_BUNDLE_SIGNATURE = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
_HEADER_OFFSET = struct.Struct("<q")
_HEADER_PREFIX = struct.Struct("<IIi")       # major、minor、嵌入文件数
_HEADER_V2 = struct.Struct("<qqqqQ")         # deps.json 偏移与大小、runtimeconfig.json 偏移与大小、flags
_ENTRY_V1 = struct.Struct("<qq")             # 偏移、大小
_ENTRY_V6 = struct.Struct("<qqq")            # 偏移、大小、压缩后大小（0 表示未压缩）
_MAJOR_VERSIONS = frozenset({1, 2, 6})
_RUNTIME_CONFIG_SUFFIX = ".runtimeconfig.json"
_DEPS_SUFFIX = ".deps.json"
_SATELLITE_SUFFIX = ".resources.dll"
# deps.json 里与 bundle 成员名对应的资产段。
_ASSET_SECTIONS = ("runtime", "native")


def extract_dotnet_bundle(data: bytes, limits: dict) -> dict:  # DotnetBundleExtraction
    members: list[dict] = []
    observations: list[str] = []
    extraction = {"members": members, "observations": observations}
    try:
        image_end = pefile.PE(data=data, fast_load=True).get_overlay_data_start_offset()
    except Exception as error:
        observations.append(f"PE structure is corrupt ({type(error).__name__}: {error}); bundle not located; no members obtained")
        return extraction
    if image_end is None:
        observations.append("no data after the end of the PE image; no bundle members obtained")
        return extraction

    # 签名只在映像里的占位处出现；取头偏移非 0 且指向映像之后的那一处。
    header_offset = None
    position = data.find(_BUNDLE_SIGNATURE, _HEADER_OFFSET.size, image_end)
    while position != -1 and header_offset is None:
        candidate = _HEADER_OFFSET.unpack_from(data, position - _HEADER_OFFSET.size)[0]
        if image_end <= candidate < len(data):
            header_offset = candidate
        position = data.find(_BUNDLE_SIGNATURE, position + 1, image_end)
    if header_offset is None:
        observations.append(f"no bundle signature with a header offset past the image end 0x{image_end:x}; no members obtained")
        return extraction
    if header_offset + _HEADER_PREFIX.size > len(data):
        observations.append(f"bundle header at 0x{header_offset:x} runs past the end of the file; no members obtained")
        return extraction
    major, minor, count = _HEADER_PREFIX.unpack_from(data, header_offset)
    if major not in _MAJOR_VERSIONS or minor != 0 or count < 0:
        observations.append(f"bundle header at 0x{header_offset:x} declares version {major}.{minor} with {count} files, "
                            "not a 1.0, 2.0 or 6.0 bundle; no members obtained")
        return extraction
    bundle_id = _read_string(data, header_offset + _HEADER_PREFIX.size)  # bundle ID 没有读者，只跳过
    if not bundle_id["status"]:
        observations.append(f"bundle header at 0x{header_offset:x}: {bundle_id['detail']}; no members obtained")
        return extraction
    position = bundle_id["position"]
    declared = {}
    if major >= 2:
        if position + _HEADER_V2.size > len(data):
            observations.append(f"bundle header at 0x{header_offset:x} runs past the end of the file; no members obtained")
            return extraction
        deps_offset, deps_size, runtime_config_offset, runtime_config_size, _flags = _HEADER_V2.unpack_from(data, position)
        position += _HEADER_V2.size
        declared = {_DEPS_SUFFIX: (deps_offset, deps_size), _RUNTIME_CONFIG_SUFFIX: (runtime_config_offset, runtime_config_size)}

    # manifest：读到 max_members 就停，不为声明的条目数预先占用内存。
    entry_layout = _ENTRY_V6 if major >= 6 else _ENTRY_V1
    entries = []
    for index in range(count):
        if index == limits["max_members"]:
            observations.append(f"the manifest declares {count} files; entries after the first {index} exceed max_members and were not obtained")
            break
        if position + entry_layout.size + 1 > len(data):
            observations.append(f"manifest entry {index} runs past the end of the file; it and the {count - index - 1} entries after it were not obtained")
            break
        fields = entry_layout.unpack_from(data, position)
        position += entry_layout.size + 1  # 文件类型字节：v1 一律 Unknown，不作依据
        relative_path = _read_string(data, position)
        if not relative_path["status"]:
            observations.append(f"manifest entry {index}: {relative_path['detail']}; it and the {count - index - 1} entries after it were not obtained")
            break
        position = relative_path["position"]
        try:
            name = relative_path["value"].decode("utf-8")
        except UnicodeDecodeError:
            observations.append(f"manifest entry {index}: relative path is not valid UTF-8; member not obtained")
            continue
        offset, size = fields[0], fields[1]
        compressed_size = fields[2] if major >= 6 else 0
        if offset < 0 or size < 0 or compressed_size < 0:
            observations.append(f"{name}: negative offset or size in the manifest; member not obtained")
            continue
        entries.append({"name": name, "offset": offset, "size": size, "compressed_size": compressed_size})

    # deps.json 与 runtimeconfig.json：v2 起头里声明位置，v1 按顶层条目名后缀找唯一的一项。
    special_names = {}
    for suffix in (_DEPS_SUFFIX, _RUNTIME_CONFIG_SUFFIX):
        if suffix in declared:
            matches = [entry["name"] for entry in entries if declared[suffix][1] and (entry["offset"], entry["size"]) == declared[suffix]]
        else:
            matches = [entry["name"] for entry in entries if entry["name"].endswith(suffix) and "/" not in entry["name"]]
        if len(matches) == 1 and matches[0].endswith(suffix):
            special_names[suffix] = matches[0]
        elif len(matches) == 1:
            observations.append(f"the bundle header declares the {suffix} file at an entry named {matches[0]}, which lacks that suffix; not used")
        elif matches:
            observations.append(f"{len(matches)} top-level entries end with {suffix}; none is used")

    total_bytes = 0
    for index, entry in enumerate(entries):
        if entry["size"] > limits["max_member_bytes"]:
            observations.append(f"{entry['name']}: declared size {entry['size']} exceeds max_member_bytes={limits['max_member_bytes']}; member not obtained")
            continue
        if total_bytes + entry["size"] > limits["max_total_bytes"]:
            observations.append(f"reached max_total_bytes={limits['max_total_bytes']}: manifest entry {entry['name']} and the "
                                f"{len(entries) - index - 1} entries after it not obtained")
            break
        stored_size = entry["compressed_size"] or entry["size"]
        if entry["offset"] < image_end or entry["offset"] + stored_size > len(data):
            observations.append(f"{entry['name']}: stored range 0x{entry['offset']:x}+{stored_size} lies outside the bundle data; member not obtained")
            continue
        body = data[entry["offset"]:entry["offset"] + stored_size]
        if entry["compressed_size"]:
            inflater = zlib.decompressobj(-zlib.MAX_WBITS)
            try:
                body = inflater.decompress(body, entry["size"] + 1)
            except Exception as error:
                observations.append(f"{entry['name']}: corrupt Deflate stream ({type(error).__name__}: {error}); member not obtained")
                continue
            if not inflater.eof or len(body) != entry["size"]:
                observations.append(f"{entry['name']}: Deflate stream incomplete or its length differs from the declared size {entry['size']}; member not obtained")
                continue
        total_bytes += len(body)
        members.append({"name": entry["name"], "data": body, "is_entry": False})

    by_name = {member["name"]: member for member in members}
    runtime_config_name = special_names.get(_RUNTIME_CONFIG_SUFFIX)
    if runtime_config_name is None:
        observations.append("the bundle has no runtimeconfig.json entry; entry assembly not determined")
    else:
        # 宿主按应用路径换扩展名找 runtimeconfig，入口程序集因此是同名的 .dll。
        entry_name = runtime_config_name[:-len(_RUNTIME_CONFIG_SUFFIX)] + ".dll"
        if entry_name in by_name:
            by_name[entry_name]["is_entry"] = True
        else:
            observations.append(f"{runtime_config_name} names the entry assembly {entry_name}, which was not obtained from the bundle")

    deps_name = special_names.get(_DEPS_SUFFIX)
    if deps_name is None:
        observations.append("the bundle has no deps.json entry; library ownership of members not determined")
        return extraction
    if deps_name not in by_name:
        observations.append(f"{deps_name} was not obtained; library ownership of members not determined")
        return extraction
    try:
        deps = json.loads(by_name[deps_name]["data"])
    except Exception as error:
        observations.append(f"{deps_name} is not valid JSON ({type(error).__name__}: {error}); library ownership of members not determined")
        return extraction
    runtime_target = deps.get("runtimeTarget") if isinstance(deps, dict) else None
    target_name = runtime_target.get("name") if isinstance(runtime_target, dict) else None
    targets = deps.get("targets") if isinstance(deps, dict) else None
    libraries = deps.get("libraries") if isinstance(deps, dict) else None
    if (not isinstance(target_name, str) or not isinstance(targets, dict) or not isinstance(libraries, dict)
            or not isinstance(targets.get(target_name), dict)):
        observations.append(f"{deps_name} has no runtimeTarget with a matching targets section and libraries object; "
                            "library ownership of members not determined")
        return extraction
    # 资产名 → 声明它的 (库名, type)；同一资产名被多个库声明时不归属。
    owners: dict[str, set] = {}
    unusable_libraries = 0
    for library_name, library in targets[target_name].items():
        declaration = libraries.get(library_name)
        library_type = declaration.get("type") if isinstance(declaration, dict) else None
        if not isinstance(library, dict) or not isinstance(library_type, str) or not _is_encodable(library_name) \
                or not _is_encodable(library_type):
            unusable_libraries += 1
            continue
        for section in _ASSET_SECTIONS:
            assets = library.get(section)
            if isinstance(assets, dict):
                for asset_name in assets:
                    owners.setdefault(asset_name, set()).add((library_name, library_type))
    if unusable_libraries:
        observations.append(f"{deps_name}: {unusable_libraries} libraries have no usable type declaration; their files carry no library ownership")
    ambiguous = sorted(name for name, declared_by in owners.items() if len(declared_by) > 1 and name in by_name)
    if ambiguous:
        observations.append(f"{deps_name}: {len(ambiguous)} members are declared by several libraries and carry no library ownership, "
                            f"for example {ambiguous[0]}")
    # deps.json 与 runtimeconfig.json 不是库资产：它们是核对归属的依据，不受 deps.json 自己的声明影响。
    for member in members:
        declared_by = owners.get(member["name"], set())
        if len(declared_by) == 1 and member["name"] not in special_names.values():
            member["library_name"], member["library_type"] = next(iter(declared_by))
    # 卫星程序集 <culture>/<X>.resources.dll 随 <X>.dll 所在的库发布；runtimepack 不在 deps.json 里声明它们。
    for member in members:
        path = PurePosixPath(member["name"])
        if "library_type" not in member and len(path.parts) == 2 and path.name.endswith(_SATELLITE_SUFFIX):
            owner = by_name.get(path.name[:-len(_SATELLITE_SUFFIX)] + ".dll")
            if owner is not None and "library_type" in owner:
                member["library_name"], member["library_type"] = owner["library_name"], owner["library_type"]
    return extraction


def _read_string(data: bytes, position: int) -> dict:  # {status: True, value: bytes, position} | {status: False, detail}
    """BinaryWriter.Write(string)：7 位变长前缀给出 UTF-8 字节数。"""
    length = 0
    for shift in range(0, 35, 7):
        if position >= len(data):
            return {"status": False, "detail": "string length prefix runs past the end of the file"}
        byte = data[position]
        position += 1
        length |= (byte & 0x7F) << shift
        if byte < 0x80:
            break
    else:
        return {"status": False, "detail": "string length prefix longer than 5 bytes"}
    if position + length > len(data):
        return {"status": False, "detail": f"string of {length} bytes at 0x{position:x} runs past the end of the file"}
    return {"status": True, "value": data[position:position + length], "position": position + length}


def _is_encodable(text: str) -> bool:
    """deps.json 的 JSON 转义可以写出孤立 surrogate；这样的串不能进 JSON 帧。"""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True
