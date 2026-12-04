import gzip
import hashlib
import json
import os
import struct
from pathlib import Path

import pefile

from emulate.environment import read_profile_dll

_DATA_DIRECTORY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_LIBRARY_PATH = os.path.join(_DATA_DIRECTORY, "signatures.json.gz")
_OVERRIDE_PATH = os.path.join(_DATA_DIRECTORY, "overrides.json")
_SYSTEM_DLL_ROOT = Path(__file__).resolve().parents[3] / "runtime-deps/tools/emulate-dlls"


def verify_system_dll_digest(entry, content):
    expected = entry.get("sha256")
    return expected is None or hashlib.sha256(content).hexdigest() == expected


def read_system_dll(architecture, module, environment=None):
    """部署文件与生成导出表使用同一份清单；运行期只读，不下载或在宿主执行 DLL。"""
    selected = read_profile_dll(environment, architecture, module)
    if selected is not None:
        return selected
    manifest = json.loads((Path(__file__).parent / "tools/system_dlls.json").read_text())
    entry = manifest[architecture].get(module)
    if entry is None:
        return {"status": False, "detail": f"persona DLL {architecture}/{module} has no deployment source"}
    path = _SYSTEM_DLL_ROOT / architecture / entry["file"]
    try:
        content = path.read_bytes()
    except FileNotFoundError:
        return {"status": False, "detail": f"persona DLL {architecture}/{entry['file']} is not deployed"}
    if not verify_system_dll_digest(entry, content):
        return {"status": False, "integrity_error": True,
                "detail": f"persona DLL {architecture}/{entry['file']} SHA-256 differs from its deployment manifest"}
    return {"status": True, "content": content, "file": entry["file"]}


def load_api_set_schema(architecture, environment=None):
    """Both guest architectures use the deployed namespace data, not the schema DLL's native code."""
    source = read_system_dll(architecture, "apisetschema", environment)
    if not source["status"]:
        return source
    return parse_api_set_schema(source["content"])


def parse_api_set_schema(content):
    image = pefile.PE(data=content, fast_load=True)
    try:
        data = next(section.get_data() for section in image.sections if section.Name.rstrip(b"\0") == b".apiset")
        version, _, _, count, entries, _, _ = struct.unpack_from("<7I", data)
        if version != 6:
            return {"status": False, "detail": f"API-set schema version {version} is not supported"}
        contracts = {}
        for index in range(count):
            _, name, _, hashed_length, values, value_count = struct.unpack_from("<6I", data, entries + 24 * index)
            # v6 names match their HashedLength prefix, excluding the final contract revision.
            contract = data[name:name + hashed_length].decode("utf-16-le").lower()
            hosts = []
            for value_index in range(value_count):
                _, alias, alias_length, host, host_length = struct.unpack_from("<5I", data, values + 20 * value_index)
                hosts.append({"importer": data[alias:alias + alias_length].decode("utf-16-le").lower(),
                              "host": data[host:host + host_length].decode("utf-16-le").lower()})
            contracts[contract] = hosts
        return {"status": True, "contracts": contracts, "namespace": data}
    finally:
        image.close()


def load_signature_library():
    """紧凑签名库是本模块的源码资产，不是可选部署件：缺失即不完整的项目源码，照常上抛。
    override 只补元数据缺的原型，按模块合并进 prototypes；导出面只认生成产物里的真实导出表。生成产物本身不手改。"""
    with gzip.open(_LIBRARY_PATH, "rt", encoding="utf-8") as handle:
        library = json.load(handle)
    with open(_OVERRIDE_PATH, encoding="utf-8") as handle:
        overrides = json.load(handle)
    for module_name, override in overrides["modules"].items():
        library["prototypes"].setdefault(module_name, {}).update(override["prototypes"])
    return library
