import ntpath
import struct
from pathlib import Path

import pefile
from unicorn import UC_ERR_ARG, UC_ERR_MAP, UC_ERR_MODE, UcError

from emulate.boundaries import SERVICE_MODULES, is_service_export
from emulate.dispatch import build_prototype_declaration, collect_data_exports, collect_declarations
from emulate.guest import (
    MODULE_LOAD_STATE_BINDING,
    MODULE_LOAD_STATE_FAILED,
    MODULE_LOAD_STATE_READY,
    PAGE_SIZE,
    PERSONA_PLATFORM_ID,
    PERSONA_PROCESS_ID,
    PERSONA_WINDOWS_DIRECTORY,
    PROCESS_STATE_RUNNING,
    REGION_KIND_BLOB,
    REGION_KIND_ENVIRONMENT,
    REGION_KIND_HEAP,
    REGION_KIND_IMAGE,
    REGION_KIND_MAPPING,
    REGION_KIND_MODULE,
    REGION_KIND_STACK,
    GuestState,
    normalize_module_name,
)
from emulate.protocol import (
    EMULATION_ARCHITECTURE_X64,
    EMULATION_ARCHITECTURE_X86,
    encode_hex,
)
from emulate.signatures import load_api_set_schema, read_system_dll
from emulate.windows import (
    console_api,
    crt_api,
    csr_api,
    decode_api,
    exception_api,
    file_api,
    lz_api,
    memory_api,
    module_api,
    native_api,
    network_api,
    nls_api,
    process_api,
    resource_api,
    string_api,
    sync_api,
    time_api,
    wmi_api,
)

BASELINE_MODULES = ("ntdll", "kernelbase", "kernel32")
KNOWN_DLL_MODULES = (*BASELINE_MODULES, "advapi32", "gdi32", "msvcrt", "ole32", "oleaut32", "psapi",
                     "setupapi", "shell32", "shlwapi", "user32", "ws2_32")
_MAX_EXPORT_DEPTH = 32
_MAX_EXPORT_NAME = 512
_LOAD_ORDER_RANKS = {"ntdll": 0, "kernel32": 1, "kernelbase": 2}
# 签名缺省处理由 dispatch 拥有；不为它批量生成空 handler。
_BEHAVIOR_MODULES = (memory_api, module_api, file_api, lz_api, console_api, resource_api, time_api, process_api, decode_api, network_api,
                     string_api, crt_api, exception_api, wmi_api, native_api, sync_api, nls_api, csr_api)

_PE_MACHINES = {EMULATION_ARCHITECTURE_X86: 0x014C, EMULATION_ARCHITECTURE_X64: 0x8664}
_PE_OPTIONAL_MAGICS = {EMULATION_ARCHITECTURE_X86: 0x010B, EMULATION_ARCHITECTURE_X64: 0x020B}
_FILE_CHARACTERISTIC_DLL = 0x2000
_DLL_PROCESS_ATTACH = 1
# 回调数组以 NULL 结尾；畸形映像可能没有终止项，读到这个数还没结束就按已读到的为准。
_MAX_TLS_CALLBACKS = 64
_ARGUMENT_REGISTERS_X64 = ("rcx", "rdx", "r8", "r9")
_DLL_CHARACTERISTIC_NX_COMPAT = 0x0100
_RELOCATION_ABSOLUTE = 0
_RELOCATION_HIGHLOW = 3
_RELOCATION_DIR64 = 10
_SECTION_EXECUTE = 0x20000000
_SECTION_READ = 0x40000000
_SECTION_WRITE = 0x80000000

_EXPORT_SLOT_BYTES = 16
_EXPORT_SLOT_GUARD = b"\x0f\x0b"  # UD2 guards synthetic slots without advertising an INT3 breakpoint.
_EXPORT_DIRECTORY_RVA = PAGE_SIZE
_MODULE_ALIGNMENT = 0x10000
_MODULE_SPACING = 0x00100000
_STACK_RESERVE_BYTES = 0x4000

_STRUCTURE_OFFSETS = {
    EMULATION_ARCHITECTURE_X86: {
        "peb_being_debugged": 0x02, "peb_image_base": 0x08, "peb_ldr": 0x0C, "peb_process_parameters": 0x10,
        "peb_process_heap": 0x18, "peb_nt_global_flag": 0x68, "peb_os_version": 0xA4,
        "ldr_in_load_order": 0x0C, "ldr_in_memory_order": 0x14, "ldr_in_initialization_order": 0x1C,
        "entry_in_load_order": 0x00, "entry_in_memory_order": 0x08, "entry_in_initialization_order": 0x10,
        "entry_dll_base": 0x18, "entry_entry_point": 0x1C, "entry_size_of_image": 0x20,
        "entry_full_dll_name": 0x24, "entry_base_dll_name": 0x2C, "entry_flags": 0x34, "entry_bytes": 0x48,
        "teb_stack_base": 0x04, "teb_stack_limit": 0x08, "teb_self": 0x18, "teb_process_id": 0x20,
        "teb_thread_id": 0x24, "teb_tls_pointer": 0x2C, "teb_peb": 0x30,
        "parameters_current_directory": 0x24, "parameters_image_path": 0x38, "parameters_command_line": 0x40,
    },
    EMULATION_ARCHITECTURE_X64: {
        "peb_being_debugged": 0x02, "peb_image_base": 0x10, "peb_ldr": 0x18, "peb_process_parameters": 0x20,
        "peb_process_heap": 0x30, "peb_nt_global_flag": 0xBC, "peb_os_version": 0x118,
        "ldr_in_load_order": 0x10, "ldr_in_memory_order": 0x20, "ldr_in_initialization_order": 0x30,
        "entry_in_load_order": 0x00, "entry_in_memory_order": 0x10, "entry_in_initialization_order": 0x20,
        "entry_dll_base": 0x30, "entry_entry_point": 0x38, "entry_size_of_image": 0x40,
        "entry_full_dll_name": 0x48, "entry_base_dll_name": 0x58, "entry_flags": 0x68, "entry_bytes": 0x80,
        "teb_stack_base": 0x08, "teb_stack_limit": 0x10, "teb_self": 0x30, "teb_process_id": 0x40,
        "teb_thread_id": 0x48, "teb_tls_pointer": 0x58, "teb_peb": 0x60,
        "parameters_current_directory": 0x38, "parameters_image_path": 0x60, "parameters_command_line": 0x70,
    },
}

SHARED_USER_DATA_TICK_LOW = 0x0000
SHARED_USER_DATA_TICK_MULTIPLIER = 0x0004
SHARED_USER_DATA_INTERRUPT_TIME = 0x0008
SHARED_USER_DATA_SYSTEM_TIME = 0x0014
_SHARED_USER_DATA_NT_PRODUCT_TYPE = 0x0264
_SHARED_USER_DATA_BUILD_NUMBER = 0x0260
_SHARED_USER_DATA_MAJOR_VERSION = 0x026C
_SHARED_USER_DATA_MINOR_VERSION = 0x0270
_SHARED_USER_DATA_TICK_QUAD = 0x0320
# TickCountLow 乘以 TickCountMultiplier 再右移 24 位才是 guest 看到的毫秒；取 1<<24 让这条换算成为恒等式。
_TICK_MULTIPLIER = 1 << 24


def _align_up(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


def validate_portable_executable(content, architecture):
    """严格 PE 格式校验：只有磁盘布局的完整 PE 才按 PE 装载，仅出现 MZ 不足以选中这条路。"""
    try:
        image = pefile.PE(data=content, fast_load=True)
    except Exception:
        return None
    if image.FILE_HEADER.Machine != _PE_MACHINES[architecture] \
            or image.OPTIONAL_HEADER.Magic != _PE_OPTIONAL_MAGICS[architecture] \
            or image.OPTIONAL_HEADER.SizeOfImage == 0:
        image.close()
        return None
    try:
        image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_" + name]
                                                 for name in ("EXPORT", "IMPORT", "BASERELOC", "TLS", "RESOURCE")])
    except Exception:
        # 数据目录读不出的 PE 不按 PE 装载；pefile 对畸形目录抛出的异常种类不定。
        image.close()
        return None
    return image


class ModuleInstaller:
    """Own module mapping, dependency binding and live guest export resolution; behavior stays in API handlers."""

    def __init__(self, guest, library, declarations, data_exports):
        self.guest = guest
        self.library = library
        self.declarations = declarations
        self.data_exports = data_exports
        self.export_indexes = {}
        self.loader_cursor = guest.loader_data
        self.module_cursor = guest.layout["module_base"]
        self.loader_entries = []
        self.main_module_name = None
        self._load_depth = 0
        self._load_exports = {}
        self.guest_libraries = {}
        # Every real DLL participates, including images which also supply services.
        # Binding appends dependencies before their importer; completion order owns detach.
        self.initialization_order = []
        self._initialization_error = None
        self.subject_initializers = []
        self.initializing_process = False
        self._native_service_sources = {}
        profile = guest.environment["metadata"]
        versions = profile["dlls"] if profile is not None and "dlls" in profile else library["provenance"]["dlls"]
        if guest.pointer_size == 4 and versions["x86"]["ntdll"]["version"] == versions["x64"]["ntdll"]["version"]:
            source = read_system_dll("x64", "ntdll", guest.environment)
            if source["status"]:
                image = validate_portable_executable(source["content"], "x64")
                if image is not None:
                    try:
                        for symbol in image.DIRECTORY_ENTRY_EXPORT.symbols:
                            stub = image.get_data(symbol.address, 8)
                            if symbol.name and symbol.name.startswith(b"Nt") and stub[:4] == b"\x4c\x8b\xd1\xb8":
                                self._native_service_sources[symbol.name.decode("ascii")] = {
                                    "number": int.from_bytes(stub[4:8], "little"), "export_rva": encode_hex(symbol.address)}
                    finally:
                        image.close()
        schema = load_api_set_schema(guest.architecture, guest.environment)
        self._api_sets = schema["contracts"] if schema["status"] else {}
        self._api_set_namespace = schema.get("namespace")
        if not schema["status"]:
            guest.record_coverage_gap(schema["detail"] + "; API-set module resolution is unavailable")

    def reserve_loader_bytes(self, size):
        address = _align_up(self.loader_cursor, 8)
        self.loader_cursor = address + size
        if self.loader_cursor > self.guest.loader_data + self.guest.layout["loader_data_size"]:
            return None
        return address

    def module_file_path(self, module):
        guest = self.guest
        if module["base"] == guest.main_module_base:
            return guest.filesystem["module_path"]
        region = guest.find_region(module["base"])
        if region is not None and region.get("file_path"):
            return region["file_path"]
        source = self.library["provenance"]["dlls"][guest.architecture].get(module["name"], {})
        return "C:\\Windows\\System32\\" + source.get("file", module["name"] + ".dll")

    def resolve_module_name(self, name, importer=None):
        requested = normalize_module_name(ntpath.basename(name))
        if not requested.startswith(("api-", "ext-")):
            return requested
        hosts = self._api_sets.get(requested.rpartition("-")[0], ())
        parent = normalize_module_name(ntpath.basename(importer)) if importer else ""
        selected = next((entry for entry in hosts if entry["importer"]
                         and normalize_module_name(entry["importer"]) == parent), None)
        if selected is None:
            selected = next((entry for entry in hosts if not entry["importer"]), None)
        if selected is None or not selected["host"]:
            self.guest.record_coverage_gap(f"API-set contract {requested} has no host for importer {parent or '<none>'}")
            return None
        return normalize_module_name(selected["host"])

    def calling_module_name(self):
        guest = self.guest
        address = guest.read_pointer(guest.read_register("rsp" if guest.pointer_size == 8 else "esp"))
        module = next((module for module in guest.modules.values() if address is not None
                       and module["base"] <= address < module["base"] + module["size"]), None)
        return None if module is None else module["name"]

    def resolve_export(self, module, export):
        """Binding consumes host-parsed exports; execution-time queries read the live guest EAT."""
        guest = self.guest
        visited = set()
        declaration = None
        for _ in range(_MAX_EXPORT_DEPTH):
            if module is None or module["load_state"] != MODULE_LOAD_STATE_READY and not (
                    self._load_depth and module["load_state"] == MODULE_LOAD_STATE_BINDING):
                return 0
            identity = (module["base"], export)
            if identity in visited:
                guest.record_coverage_gap(f"export forwarder cycle at {module['name']}.{export}")
                return 0
            visited.add(identity)
            base = module["base"]
            if not module.get("native_execution") and (declaration is None or declaration["handler"] is None):
                key = export
                if isinstance(export, int):
                    target = self._export_index(module["name"]).get(f"#{export}")
                    key = f"#{export}" if target is None else _export_key(target)
                candidate = self._resolve_declaration(module["name"], key, None)
                if candidate is not None and (declaration is None or candidate["handler"] is not None):
                    declaration = candidate
            if self._load_depth:
                if base not in self._load_exports:
                    content = guest.read_memory(base, module["size"])
                    if content is None:
                        guest.record_coverage_gap(f"{module['name']} has no readable image for import binding")
                        return 0
                    try:
                        loaded = pefile.PE(data=content, fast_load=True)
                    except Exception as error:
                        guest.record_coverage_gap(f"{module['name']} export image is unavailable: {type(error).__name__}: {error}")
                        return 0
                    try:
                        for section in loaded.sections:
                            section.PointerToRawData = section.VirtualAddress
                            # pefile may already have resolved the on-disk section offset while reading headers.
                            section.PointerToRawData_adj = section.VirtualAddress
                            section.SizeOfRawData = max(section.Misc_VirtualSize, section.SizeOfRawData)
                        loaded.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
                        self._load_exports[base] = _index_image_exports(loaded)
                    except Exception as error:
                        guest.record_coverage_gap(f"{module['name']} export directory is unavailable: {type(error).__name__}: {error}")
                        return 0
                    finally:
                        loaded.close()
                symbol = self._load_exports[base].get(export)
                if symbol is None:
                    guest.record_coverage_gap(f"{module['name']} does not export {export}; its lookup failed")
                    return 0
                if symbol.forwarder is None:
                    return self._bind_forwarded_declaration(base + symbol.address,
                                                            declaration if len(visited) > 1 else None)
                forwarder = symbol.forwarder.decode("latin-1")
            else:
                header_offset = guest.read_memory(base + 0x3C, 4)
                directory = None
                if header_offset is not None:
                    field = base + int.from_bytes(header_offset, "little") + 24 + (0x60 if guest.pointer_size == 4 else 0x70)
                    directory = guest.read_memory(field, 8)
                if directory is None:
                    guest.record_coverage_gap(f"{module['name']} has no readable export directory")
                    return 0
                rva, size = struct.unpack("<II", directory)
                data = guest.read_memory(base + rva, 40) if rva and size >= 40 else None
                address = 0
                if data is not None:
                    ordinal_base, count, name_count, functions, names, ordinals = struct.unpack_from("<6I", data, 16)
                    index = export - ordinal_base if isinstance(export, int) else -1
                    # Names are sorted in a PE export table. Bounds limit work even after guest directory edits.
                    if isinstance(export, str) and name_count <= module["size"] // 4:
                        low, high = 0, name_count
                        while low < high:
                            middle = (low + high) // 2
                            name_rva = guest.read_memory(base + names + middle * 4, 4)
                            name = None if name_rva is None else guest.read_text(
                                base + int.from_bytes(name_rva, "little"), 1, _MAX_EXPORT_NAME)
                            if name is None:
                                break
                            if name == export:
                                ordinal = guest.read_memory(base + ordinals + middle * 2, 2)
                                index = -1 if ordinal is None else int.from_bytes(ordinal, "little")
                                break
                            if name < export:
                                low = middle + 1
                            else:
                                high = middle
                    if 0 <= index < count <= module["size"] // 4:
                        target = guest.read_memory(base + functions + index * 4, 4)
                        target_rva = 0 if target is None else int.from_bytes(target, "little")
                        if target_rva:
                            address = base + target_rva
                if not address:
                    guest.record_coverage_gap(f"{module['name']} does not export {export}; its lookup failed")
                    return 0
                if not base + rva <= address < base + rva + size:
                    return self._bind_forwarded_declaration(address, declaration if len(visited) > 1 else None)
                forwarder = guest.read_text(address, 1, _MAX_EXPORT_NAME)
            target_name, separator, target_export = (forwarder or "").rpartition(".")
            if not separator or not target_name or not target_export:
                guest.record_coverage_gap(f"invalid export forwarder in {module['name']}.{export}")
                return 0
            export = int(target_export[1:]) if target_export.startswith("#") and target_export[1:].isdigit() else target_export
            module = self.install_module(target_name, module["name"])
        guest.record_coverage_gap(f"export forwarder depth exceeds {_MAX_EXPORT_DEPTH}")
        return 0

    def _bind_forwarded_declaration(self, address, declaration):
        slot = self.guest.export_slots.get(address)
        if declaration is not None and slot is not None and not slot.get("native_execution"):
            self._register_function(address, slot["module"], slot["module_file"], slot["name"],
                                    {**declaration, "module": slot["module"], "name": slot["name"]})
        return address

    def resolve_delay_import(self, parent_base, descriptor, thunk, flags):
        """Bind an RVA delay import using the same module/export resource owner."""
        guest = self.guest
        parent = guest.find_module_by_handle(parent_base)
        raw = guest.read_memory(descriptor, 32)
        if parent is None or raw is None or not parent_base <= descriptor <= parent_base + parent["size"] - 32:
            return {"error": "delay import descriptor is outside its parent image"}
        attributes, dll_rva, handle_rva, iat_rva, names_rva, _, _, _ = struct.unpack("<8I", raw)
        if flags or attributes != 1:
            return {"error": "delay import flags or VA descriptors are not modelled"}
        offset = thunk - parent_base - iat_rva
        if offset < 0 or offset % guest.pointer_size or offset + names_rva + guest.pointer_size > parent["size"] \
                or thunk + guest.pointer_size > parent_base + parent["size"]:
            return {"error": "delay import thunk is outside its parent image"}
        if not dll_rva or not handle_rva or not iat_rva or not names_rva \
                or max(dll_rva, handle_rva + guest.pointer_size) > parent["size"]:
            return {"error": "delay import directory contains an invalid RVA"}
        name = guest.read_text(parent_base + dll_rva, 1, _MAX_EXPORT_NAME)
        symbol = guest.read_pointer(parent_base + names_rva + offset)
        if not name or symbol is None:
            return {"error": "delay import DLL or symbol is unreadable"}
        if symbol & (1 << (8 * guest.pointer_size - 1)):
            export = symbol & 0xFFFF
        else:
            if not symbol or symbol + 2 >= parent["size"]:
                return {"error": "delay import name is outside its parent image"}
            export = guest.read_text(parent_base + symbol + 2, 1, _MAX_EXPORT_NAME)
        if not export or not guest.can_write_memory(thunk, guest.pointer_size) \
                or not guest.can_write_memory(parent_base + handle_rva, guest.pointer_size):
            return {"error": "delay import name or output storage is unavailable"}
        module = self.install_module(name, parent["name"])
        address = self.resolve_export(module, export)
        if not address:
            return {"error": f"delay import {name}.{export} could not be resolved"}
        guest.write_pointer(parent_base + handle_rva, module["base"])
        guest.write_pointer(thunk, address)
        return {"address": address}

    def install_module(self, name, importer=None):
        requested = self.resolve_module_name(name, importer)
        if requested is None:
            return None
        installed = self.guest.find_module(requested)
        if installed is not None:
            # An import cycle reuses the mapping being bound. It is not a second
            # load and must not suppress either DLL's eventual attach notification.
            return installed if installed["load_state"] == MODULE_LOAD_STATE_READY or (
                self._load_depth and installed["load_state"] == MODULE_LOAD_STATE_BINDING) else None
        table = self.library["export_tables"][self.guest.architecture].get(requested)
        source_path = self.guest_libraries.get(requested)
        projected_path = file_api.normalize_guest_path(name, self.guest.filesystem["cwd"])
        projected_source = self.guest.filesystem["entries"].get(projected_path)
        if source_path is None and table is None and requested not in self.declarations and projected_source is not None:
            source_path = projected_source
            self.guest_libraries[requested] = source_path
        # 模块文件名取 persona 那份真实 DLL 的文件名（如 winspool.drv），不由模块名拼出。
        self._load_depth += 1
        try:
            if source_path is not None:
                source = {"content": read_host_file(source_path)}
                file_name = Path(source_path).name
                if projected_source == source_path:
                    source["guest_path"] = file_api._full_guest_path(name, self.guest.filesystem["cwd"])
                    file_name = ntpath.basename(name)
                return self._install_system_image(requested, file_name, source)
            source = read_system_dll(self.guest.architecture, requested, self.guest.environment)
            if source["status"]:
                return self._install_system_image(requested, source["file"], source,
                                                  requested in SERVICE_MODULES)
            if source.get("integrity_error"):
                self.guest.record_coverage_gap(source["detail"])
                return None
            if requested in KNOWN_DLL_MODULES or requested in self.declarations:
                self.guest.record_coverage_gap(source["detail"] + "; system image loading failed")
                return None
            if table is None:
                return None
            file_name = self.library["provenance"]["dlls"][self.guest.architecture][requested]["file"]
            return self._build_module(requested, file_name, table)
        except BaseException:
            installed = self.guest.find_module(requested)
            if installed is not None:
                installed["load_state"] = MODULE_LOAD_STATE_FAILED
            raise
        finally:
            self._load_depth -= 1
            if not self._load_depth:
                self._load_exports.clear()

    def _install_system_image(self, name, file_name, source, service_boundary=False):
        guest = self.guest
        image = validate_portable_executable(source["content"], guest.architecture)
        if image is None:
            guest.record_coverage_gap(f"persona DLL {file_name} is not a loadable {guest.architecture} PE")
            return None
        try:
            if not image.FILE_HEADER.Characteristics & _FILE_CHARACTERISTIC_DLL:
                guest.record_coverage_gap(f"guest library {file_name} is not a DLL")
                return None
            base = _align_up(self.module_cursor, _MODULE_ALIGNMENT)
            region = guest.map_region(base, image.OPTIONAL_HEADER.SizeOfImage, "r", REGION_KIND_MODULE, False)
            if region is None:
                guest.record_coverage_gap(f"persona DLL {file_name} could not be mapped at {encode_hex(base)}")
                return None
            self.module_cursor = _align_up(base + image.OPTIONAL_HEADER.SizeOfImage + _MODULE_SPACING, PAGE_SIZE)
            content = _build_portable_executable(guest, image, base, True)
            exports = getattr(image, "DIRECTORY_ENTRY_EXPORT", None)
            for symbol in exports.symbols if exports is not None else ():
                if symbol.forwarder is not None or not symbol.address:
                    continue
                key = symbol.name.decode("latin-1") if symbol.name else f"#{symbol.ordinal}"
                section = image.get_section_by_rva(symbol.address)
                if section is None:
                    continue
                if not section.Characteristics & _SECTION_EXECUTE:
                    data_export = self.data_exports.get(name, {}).get(key) if service_boundary else None
                    if data_export is not None:
                        value = data_export["initialize"](guest)
                        content[symbol.address:symbol.address + len(value)] = value
                    continue
                declaration = self._resolve_declaration(name, key, None, observation=True)
                service = service_boundary and is_service_export(name, key)
                if service and (declaration is None or declaration["handler"] is None):
                    # A prototype is not a service implementation. Never invent its outputs.
                    declaration = None
                elif service:
                    declaration = {**declaration, "module": name, "name": key}
                stub = image.get_data(symbol.address, 8)
                service_offset = 4 if guest.pointer_size == 8 and stub[:4] == b"\x4c\x8b\xd1\xb8" else \
                    1 if guest.pointer_size == 4 and stub[:1] == b"\xb8" else None
                if name == "ntdll" and key.startswith("Nt") and service_offset is not None:
                    guest.syscall_declarations[int.from_bytes(stub[service_offset:service_offset + 4], "little")] = {
                        "name": key, "declaration": declaration, "source": {
                            "module_file": file_name, "export_rva": encode_hex(symbol.address)}}
                    native = self._native_service_sources.get(key)
                    if native is not None:
                        guest.syscall_declarations[native["number"]] = {
                            "name": key, "declaration": declaration, "source": {
                                "module_file": file_name, "export_rva": encode_hex(symbol.address),
                                "native_architecture": "x64", "native_export_rva": native["export_rva"]}}
                self._register_function(base + symbol.address, name, file_name, key, declaration,
                                        native_execution=True, service_boundary=service)
            guest.register_module(name, base, image.OPTIONAL_HEADER.SizeOfImage)
            module = guest.find_module(name)
            module["load_state"] = MODULE_LOAD_STATE_BINDING
            path = source.get("guest_path", f"C:\\Windows\\System32\\{file_name}")
            region["file_path"] = path
            region["system_image"] = True
            region["native_execution"] = True
            region["service_boundary"] = service_boundary
            module.update(native_execution=True, service_boundary=service_boundary,
                          initialized=False, initializing=False, detached=False,
                          has_static_tls=hasattr(image, "DIRECTORY_ENTRY_TLS"),
                          attach_reserved=0 if guest.execution_kernel is not None else 1,
                          entry_point=base + image.OPTIONAL_HEADER.AddressOfEntryPoint
                          if image.OPTIONAL_HEADER.AddressOfEntryPoint else 0)
            projected = Path(guest.filesystem["host_files_dir"]) / f"persona-{file_name}"
            projected.write_bytes(source["content"])
            file_api.register_projected_file(guest, path, str(projected))
            self._append_loader_entry(name, path, base, image.OPTIONAL_HEADER.SizeOfImage,
                                      module["entry_point"])
            _bind_import_table(guest, self, image, base, content)
            _publish_portable_executable(guest, image, base, region, content, True)
            module["load_state"] = MODULE_LOAD_STATE_READY
            module["tls_callbacks"] = _install_static_thread_local_storage(guest, image, base, False)
            if guest.unsupported_api is not None:
                self._initialization_error = f"DLL {name}: {guest.unsupported_api}"
                module["load_state"] = MODULE_LOAD_STATE_FAILED
            self.initialization_order.append(module)
            self._relink_loader_lists()
            if guest.execution_kernel is not None:
                guest.execution_kernel.module_hooks_dirty = True
            return module
        finally:
            image.close()

    def initialize_libraries(self, modules):
        """All mapped DLLs own TLS/attach, independent of their export service policy."""
        guest = self.guest
        if self._initialization_error is not None or guest.process_object["state"] != PROCESS_STATE_RUNNING:
            guest.unsupported_api = self._initialization_error or "the guest library process has already shut down"
            guest.record_coverage_gap(guest.unsupported_api)
            return {}
        for module in tuple(modules):
            if module["initialized"] or module["initializing"]:
                continue
            if module["load_state"] == MODULE_LOAD_STATE_FAILED or module["detached"]:
                guest.unsupported_api = f"DLL {module['name']} previously failed initialization"
                guest.record_coverage_gap(guest.unsupported_api)
                return {}
            module["initializing"] = True
            arguments = (module["base"], 1, module["attach_reserved"])
            for callback in module["tls_callbacks"]:
                yield {"entry": callback, "arguments": (module["base"], 1, 0)}
            if module["entry_point"]:
                yield {"entry": module["entry_point"], "arguments": arguments}
                if not guest.read_register("eax"):
                    module["load_state"] = MODULE_LOAD_STATE_FAILED
                    guest.unsupported_api = f"DLL {module['name']} DllMain rejected process attach"
                    guest.record_coverage_gap(guest.unsupported_api)
                    return {}
            module.update(initializing=False, initialized=True)
            self.initialization_order.remove(module)
            self.initialization_order.append(module)
            self._relink_loader_lists()
            guest.record_diagnostic(f"DLL {module['name']} process attach completed")
        return {}

    def finalize_libraries(self):
        guest = self.guest
        for module in reversed(tuple(self.initialization_order)):
            if not module["initialized"]:
                continue
            module["initialized"] = False
            module["detached"] = True
            arguments = (module["base"], 0, 1)
            for callback in module["tls_callbacks"]:
                yield {"entry": callback, "arguments": (module["base"], 0, 0)}
            if module["entry_point"]:
                yield {"entry": module["entry_point"], "arguments": arguments}
            guest.record_diagnostic(f"DLL {module['name']} process detach completed")
        return {}

    def initialize_process(self):
        self.initializing_process = True
        try:
            yield from self.initialize_libraries(self.initialization_order)
            if self.guest.unsupported_api is not None:
                return {}
            while self.subject_initializers:
                yield self.subject_initializers.pop(0)
        finally:
            self.initializing_process = False
        return {}

    def interrupt_initialization(self):
        incomplete = self.initializing_process or any(
            module["initializing"] or module["load_state"] == MODULE_LOAD_STATE_FAILED
            for module in self.initialization_order)
        for module in self.initialization_order:
            if module["initializing"]:
                self.guest.record_coverage_gap(f"DLL {module['name']} process attach did not complete")
                module["load_state"] = MODULE_LOAD_STATE_FAILED
                module["initializing"] = False
        self.subject_initializers.clear()
        self.initializing_process = False
        return incomplete

    def initialize_thread_libraries(self):
        guest = self.guest
        for module in tuple(self.initialization_order):
            if not module["initialized"] or self.thread_callouts_disabled(module):
                continue
            arguments = (module["base"], 2, 0)
            for callback in module["tls_callbacks"]:
                yield {"entry": callback, "arguments": arguments}
            if module["entry_point"]:
                yield {"entry": module["entry_point"], "arguments": arguments}
        for callback in guest.thread_attach_callbacks:
            yield {"entry": callback, "arguments": (guest.main_module_base, 2, 0)}
        return {}

    def finalize_thread_libraries(self):
        guest = self.guest
        for module in reversed(tuple(self.initialization_order)):
            if not module["initialized"] or self.thread_callouts_disabled(module):
                continue
            arguments = (module["base"], 3, 0)
            for callback in module["tls_callbacks"]:
                yield {"entry": callback, "arguments": arguments}
            if module["entry_point"]:
                yield {"entry": module["entry_point"], "arguments": arguments}
        for callback in guest.thread_attach_callbacks:
            yield {"entry": callback, "arguments": (guest.main_module_base, 3, 0)}
        return {}

    def thread_callouts_disabled(self, module):
        entry = module.get("loader_entry")
        offset = _STRUCTURE_OFFSETS[self.guest.architecture]["entry_flags"]
        flags = None if entry is None else self.guest.read_memory(entry + offset, 4)
        return flags is not None and bool(int.from_bytes(flags, "little") & 0x40000)

    def disable_thread_callouts(self, module):
        if module is None or "loader_entry" not in module or module["load_state"] != MODULE_LOAD_STATE_READY:
            return 0xC0000135
        # The deployed NT contract returns success for static TLS but keeps its
        # notifications. Both adapters and scheduler consume the same LDR flags.
        if not module.get("has_static_tls", False):
            pointer = module["loader_entry"] + _STRUCTURE_OFFSETS[self.guest.architecture]["entry_flags"]
            raw = self.guest.read_memory(pointer, 4)
            if raw is None or not self.guest.can_write_memory(pointer, 4):
                return 0xC0000005
            self.guest.write_memory(pointer, (int.from_bytes(raw, "little") | 0x40000).to_bytes(4, "little"))
        return 0

    def _register_function(self, address, module, module_file, name, declaration,
                           native_execution=False, service_boundary=False):
        slot = self.guest.export_slots.get(address)
        # A stable name owns the address identity; a modeled behavior wins over an ABI-only declaration.
        if slot is not None:
            current = slot["declaration"]
            rank = (not service_boundary, declaration is None or declaration["handler"] is None, declaration is None, name)
            previous = (not slot.get("service_boundary"), current is None or current["handler"] is None,
                        current is None, slot["name"])
            if previous <= rank:
                return
        self.guest.export_slots[address] = {"module": module, "module_file": module_file, "name": name,
                                           "declaration": declaration, "native_execution": native_execution,
                                           "service_boundary": service_boundary}

    def read_known_dll(self, path, case_insensitive):
        guest = self.guest
        directory = "KnownDlls" if guest.architecture == EMULATION_ARCHITECTURE_X64 else "KnownDlls32"
        for name in KNOWN_DLL_MODULES:
            file_name = self.library["provenance"]["dlls"][guest.architecture][name]["file"]
            object_path = f"\\{directory}\\{file_name}"
            matches = path.casefold() == object_path.casefold() if case_insensitive else path == object_path
            if matches:
                source = read_system_dll(guest.architecture, name, guest.environment)
                if not source["status"]:
                    guest.record_coverage_gap(source["detail"] + "; KnownDlls section is unavailable")
                    return {"status": 0xC0000034}
                system_directory = "System32" if guest.architecture == EMULATION_ARCHITECTURE_X64 else "SysWOW64"
                file_path = f"C:\\Windows\\{system_directory}\\{file_name}"
                return {"status": 0, "file_record": {
                    "kind": file_api.HANDLE_KIND_FILE, "guest_path": file_path,
                    "normalized": file_api.normalize_guest_path(file_path, guest.filesystem["cwd"]),
                    "content": source["content"]}}
        guest.record_coverage_gap(f"no fixed {guest.architecture} KnownDlls section for {path}")
        return {"status": 0xC0000034}

    def map_section_image(self, image, base, execute):
        region = self.guest.allocate_region(base, image.OPTIONAL_HEADER.SizeOfImage, "r", REGION_KIND_MAPPING, False, 0x10000)
        if region is not None:
            try:
                content = _build_portable_executable(self.guest, image, region["base"], False)
                _publish_portable_executable(self.guest, image, region["base"], region, content, execute)
            except BaseException:
                self.guest.unmap_region(region)
                raise
        return region

    def install_host_module(self, name):
        """Shellcode 的宿主 PE 只提供模块身份与资源面：建一份无导出的模块镜像，guest 看不到宿主路径。"""
        installed = self.guest.find_module(name)
        if installed is not None:
            return installed if installed["load_state"] == MODULE_LOAD_STATE_READY else None
        return self._build_module(name, f"{name}.dll", {"ordinal_base": 1, "exports": []})

    def _build_module(self, name, file_name, table):
        exports = table["exports"]
        keys = [_export_key(export) for export in exports]
        data = {export_name: data_export["initialize"](self.guest)
                for export_name, data_export in self.data_exports.get(name, {}).items() if export_name in keys}
        image, slot_rva, data_rvas = self._build_module_image(file_name, table, keys, data)
        base = _align_up(self.module_cursor, _MODULE_ALIGNMENT)
        # 分派发生在块入口，不执行保护字节；UD2 防止槽位绕过分派后静默落入相邻槽。
        if self.guest.map_region(base, len(image), "rx", REGION_KIND_MODULE, False) is None:
            return None
        self.module_cursor = _align_up(base + len(image) + _MODULE_SPACING, PAGE_SIZE)
        self.guest.write_memory(base, image)
        if data_rvas:
            data_start = min(data_rvas.values())
            self.guest.set_permissions(base + data_start, len(image) - data_start, "rw")
        symbols = {}
        for index, (export, key) in enumerate(zip(exports, keys, strict=True)):
            rva = data_rvas[key] if key in data_rvas else slot_rva + index * _EXPORT_SLOT_BYTES
            symbol = pefile.ExportData(ordinal=export["ordinal"], address=rva, forwarder=None,
                                       name=None if export["name"] is None else export["name"].encode("latin-1"))
            symbols[export["ordinal"]] = symbol
            if export["name"] is not None:
                symbols[export["name"]] = symbol
            if key in data_rvas:
                continue
            address = base + rva
            self._register_function(address, name, file_name, key,
                                    self._resolve_declaration(name, key, export["forward"]))
        self.guest.register_module(name, base, len(image))
        self._load_exports[base] = symbols
        self._append_loader_entry(name, f"C:\\Windows\\System32\\{file_name}", base, len(image), 0)
        return self.guest.find_module(name)

    def _resolve_declaration(self, module_name, export_name, forward, visited=(), observation=False):
        """别名只决定分派：先找本模块与别名模块的 handler，再跟转发到本架构表里有的目标模块，最后回退原型。
        声明来自构建期表，不参与 guest 导出地址解析。"""
        if module_name in self.guest_libraries and not observation:
            return None
        identity = (module_name, export_name)
        if identity in visited or len(visited) >= _MAX_EXPORT_DEPTH:
            return None
        visited = (*visited, identity)
        alias = self.library["aliases"].get(module_name)
        sources = (module_name,) if alias is None else (module_name, alias)
        for source in sources:
            handler = self.declarations.get(source, {}).get(export_name)
            if handler is not None:
                return handler
        if module_name == "ntdll" and export_name.startswith("Zw"):
            handler = self.declarations.get("ntdll", {}).get("Nt" + export_name[2:])
            if handler is not None:
                return {**handler, "name": export_name}
        if forward is not None:
            target_name, _, target_export = forward.rpartition(".")
            target_module = self.resolve_module_name(target_name, module_name)
            target = None if target_module is None else self._export_index(target_module).get(target_export)
            if target is not None:
                declaration = self._resolve_declaration(target_module, _export_key(target), target["forward"], visited)
                if declaration is not None:
                    return declaration
        for source in sources:
            prototype = self.library["prototypes"].get(source, {}).get(export_name)
            if prototype is not None:
                return build_prototype_declaration(source, export_name, prototype)
        return None

    def _export_index(self, module_name):
        """本架构表里某模块的导出按名字与 `#序号` 两种键可查；不在表里的模块是空表。"""
        index = self.export_indexes.get(module_name)
        if index is None:
            table = self.library["export_tables"][self.guest.architecture].get(module_name, {"exports": ()})
            index = {f"#{export['ordinal']}": export for export in table["exports"]}
            index.update((export["name"], export) for export in table["exports"] if export["name"] is not None)
            self.export_indexes[module_name] = index
        return index

    def _build_module_image(self, file_name, table, keys, data):
        """最小 PE 头加一份真实导出目录：Base 与序号照抄真实表，函数数组按序号铺开、空洞写 0，
        名字数组按名字字节序升序。数据导出的函数 RVA 指向槽位区之后另起一页的可写数据区，初始字节随映像一起写入。"""
        architecture = self.guest.architecture
        exports = table["exports"]
        ordinal_base = table["ordinal_base"]
        function_count = exports[-1]["ordinal"] - ordinal_base + 1 if exports else 0
        named = sorted((export["name"].encode("latin-1"), export["ordinal"]) for export in exports
                       if export["name"] is not None)
        names = bytearray(file_name.encode("ascii") + b"\0")
        name_offsets = []
        for encoded, _ in named:
            name_offsets.append(len(names))
            names += encoded + b"\0"
        functions_rva = _EXPORT_DIRECTORY_RVA + 40
        names_rva = functions_rva + 4 * function_count
        ordinals_rva = names_rva + 4 * len(named)
        strings_rva = ordinals_rva + 2 * len(named)
        slot_rva = _align_up(strings_rva + len(names), PAGE_SIZE)
        data_cursor = _align_up(slot_rva + max(len(exports), 1) * _EXPORT_SLOT_BYTES, PAGE_SIZE)
        data_rvas = {}
        for export_name, content in data.items():
            data_rvas[export_name] = data_cursor
            data_cursor = _align_up(data_cursor + len(content), self.guest.pointer_size)
        image_size = _align_up(data_cursor, PAGE_SIZE)

        image = bytearray(image_size)
        image[0:2] = b"MZ"
        struct.pack_into("<I", image, 0x3C, 0x80)
        struct.pack_into("<I", image, 0x80, 0x00004550)
        struct.pack_into("<HHIIIHH", image, 0x84, _PE_MACHINES[architecture], 0, 0, 0, 0,
                         0xE0 if architecture == EMULATION_ARCHITECTURE_X86 else 0xF0, 0x2102)
        optional = 0x80 + 24
        struct.pack_into("<H", image, optional, _PE_OPTIONAL_MAGICS[architecture])
        struct.pack_into("<I", image, optional + 0x38, image_size)
        directory = optional + (0x60 if architecture == EMULATION_ARCHITECTURE_X86 else 0x70)
        struct.pack_into("<I", image, directory - 4, 16)
        struct.pack_into("<II", image, directory, _EXPORT_DIRECTORY_RVA, strings_rva + len(names) - _EXPORT_DIRECTORY_RVA)

        struct.pack_into("<IIHHIIIIIII", image, _EXPORT_DIRECTORY_RVA, 0, 0, 0, 0, strings_rva, ordinal_base,
                         function_count, len(named), functions_rva, names_rva, ordinals_rva)
        for index, (export, key) in enumerate(zip(exports, keys, strict=True)):
            struct.pack_into("<I", image, functions_rva + 4 * (export["ordinal"] - ordinal_base),
                             data_rvas.get(key, slot_rva + index * _EXPORT_SLOT_BYTES))
        for index, ((_, ordinal), offset) in enumerate(zip(named, name_offsets, strict=True)):
            struct.pack_into("<I", image, names_rva + 4 * index, strings_rva + offset)
            struct.pack_into("<H", image, ordinals_rva + 2 * index, ordinal - ordinal_base)
        image[strings_rva:strings_rva + len(names)] = names
        image[slot_rva:slot_rva + len(exports) * _EXPORT_SLOT_BYTES] = _EXPORT_SLOT_GUARD * (
            len(exports) * _EXPORT_SLOT_BYTES // len(_EXPORT_SLOT_GUARD))
        for export_name, content in data.items():
            image[data_rvas[export_name]:data_rvas[export_name] + len(content)] = content
        return bytes(image), slot_rva, data_rvas

    def install_import_stubs(self, imports):
        """解析不到的导入各占一个无声明的保护槽位：调到时按 unknown_api_signature 停下并点名「模块.函数」。"""
        base = self.module_cursor
        size = len(imports) * _EXPORT_SLOT_BYTES
        self.guest.map_region(base, size, "rx", REGION_KIND_MODULE, False)
        self.module_cursor = _align_up(base + size + _MODULE_SPACING, PAGE_SIZE)
        self.guest.write_memory(base, _EXPORT_SLOT_GUARD * (size // len(_EXPORT_SLOT_GUARD)))
        stubs = []
        for index, (module_name, module_file, export_name) in enumerate(imports):
            address = base + index * _EXPORT_SLOT_BYTES
            self.guest.export_slots[address] = {"module": module_name, "module_file": module_file, "name": export_name,
                                                "declaration": None}
            stubs.append(address)
        return stubs

    def install_loaded_module(self, guest_path, base, size, entry_point):
        """按文件名登记模块并追加 LDR 项。与已建模块重名时只登记 LDR 项，按名查找仍落到已有模块，并记覆盖缺口。"""
        name = normalize_module_name(ntpath.basename(guest_path))
        if self.guest.find_module(name) is None:
            self.guest.register_module(name, base, size)
        else:
            self.guest.record_coverage_gap(f"the module name {name} matches an installed module; "
                                           f"lookups by that name resolve to the installed module")
        self._append_loader_entry(name, guest_path, base, size, entry_point)

    def adopt_main_module(self, name):
        """Shellcode 的已确认宿主模块充当进程主模块：只调整它在 LDR 链表里的位置。"""
        self.main_module_name = normalize_module_name(name)
        self._relink_loader_lists()

    def _append_loader_entry(self, name, guest_path, base, size, entry_point):
        guest = self.guest
        offsets = _STRUCTURE_OFFSETS[guest.architecture]
        entry = self.reserve_loader_bytes(offsets["entry_bytes"])
        if entry is None:
            guest.record_coverage_gap("loader data region exhausted; module list is incomplete")
            return
        full_name = self.write_unicode_string(guest_path)
        base_name = self.write_unicode_string(ntpath.basename(guest_path))
        guest.write_pointer(entry + offsets["entry_dll_base"], base)
        guest.write_pointer(entry + offsets["entry_entry_point"], entry_point)
        guest.write_memory(entry + offsets["entry_size_of_image"], struct.pack("<I", size))
        for offset, value in ((offsets["entry_full_dll_name"], full_name),
                              (offsets["entry_base_dll_name"], base_name)):
            guest.write_memory(entry + offset, value)
        self.loader_entries.append((name, entry))
        module = guest.find_module_by_handle(base)
        if module is not None:
            module["loader_entry"] = entry
        self._relink_loader_lists()

    def write_unicode_string(self, text):
        """UNICODE_STRING 的 Buffer 指向 loader 数据区里的一份副本；返回打包好的结构字节。"""
        encoded = text.encode("utf-16-le")
        buffer = self.reserve_loader_bytes(len(encoded) + 2)
        if buffer is None:
            return bytes(2 * self.guest.pointer_size)
        self.guest.write_memory(buffer, encoded + b"\0\0")
        header = struct.pack("<HH", len(encoded), len(encoded) + 2)
        padding = bytes(4) if self.guest.pointer_size == 8 else b""
        return header + padding + buffer.to_bytes(self.guest.pointer_size, "little")

    def _relink_loader_lists(self):
        """LDR initialization links share the DLL lifecycle's dependency/completion order."""
        guest = self.guest
        offsets = _STRUCTURE_OFFSETS[guest.architecture]
        completed = [module for module in self.initialization_order if module["initialized"]]
        pending = [module for module in self.initialization_order if not module["initialized"]]
        initialization_ranks = {module["name"]: index for index, module in enumerate((*completed, *pending))}
        for head_offset, link_offset, ranks in (
                ("ldr_in_load_order", "entry_in_load_order", _LOAD_ORDER_RANKS),
                ("ldr_in_memory_order", "entry_in_memory_order", _LOAD_ORDER_RANKS),
                ("ldr_in_initialization_order", "entry_in_initialization_order", initialization_ranks)):
            head = guest.loader_list_heads + offsets[head_offset]
            ordered = sorted(((name, entry) for name, entry in self.loader_entries
                              if ranks is _LOAD_ORDER_RANKS or name != self.main_module_name),
                             key=lambda item: -1 if item[0] == self.main_module_name
                             else ranks.get(item[0], len(ranks)))
            links = [head] + [entry + offsets[link_offset] for _, entry in ordered]
            for index, link in enumerate(links):
                guest.write_pointer(link, links[(index + 1) % len(links)])
                guest.write_pointer(link + guest.pointer_size, links[index - 1])


class WindowsUcError(UcError):
    """errno 与 Unicorn 相同，except UcError 照常接住；文字另带停止原因、故障位置与最后一次 API 调用。
    进程内接口（library）的公开异常；装载期由样本决定的失败（PE 装不起来、主体占住固定或必需的环境地址）也在这里抛出，
    进程入口不接，按未捕获异常非零退出。"""

    def __init__(self, errno, description):
        super().__init__(errno, description)
        self.description = description

    def __str__(self):
        return f"{super().__str__()}: {self.description}"


def prepare_guest(request, library):
    """装载主体与最小 Windows 环境并规划起跑，返回建好的 GuestState。

    主体先占住请求指定的地址，环境与可浮动的池再围着它放：请求给的基址不可协商，Windows 约定固定的
    KUSER_SHARED_DATA 与 fake 模块区若与主体相撞就抛 WindowsUcError，而不是悄悄挪走主体。"""
    architecture = request["architecture"]
    guest = GuestState(architecture, request.get("environment_profile"))
    content = read_host_file(request["content_path"])
    image = validate_portable_executable(content, architecture)
    try:
        if image is None:
            reject_unloadable_pe(content, architecture, request["content_path"])
        base_address = int(request["load"]["base_address"], 16)
        entry_offset = int(request["load"]["entry_offset"], 16)
        map_subject(guest, content, image, base_address)
        install_process(guest, library, image, base_address, request)
        entry = _plan_process_entry(guest, image, base_address, entry_offset)
        start_thread(guest, entry["entry"], entry["arguments"])
        if image is None or not image.FILE_HEADER.Characteristics & _FILE_CHARACTERISTIC_DLL:
            initialize_thread_start_frame(guest)
        guest.begin_observing_writes()
    finally:
        if image is not None:
            image.close()
    return guest


def install_process(guest, library, image, base_address, request):
    """主体地址保留之后建立进程：环境区域、路径投影、宿主装载与发布、PEB / TEB。
    request 只读 content_path、host_files_dir、filesystem 与可选的 resource_module。"""
    _install_environment(guest)
    # 路径投影先于模块建立：数据导出的初始值（_acmdln 的命令行）读 filesystem.module_path。
    file_api.install_projection(guest, request["filesystem"], request["host_files_dir"], request["content_path"])
    guest.module_installer = ModuleInstaller(guest, library, _collect_behavior_declarations(),
                                             _collect_data_exports())
    installer = guest.module_installer
    for path in request.get("guest_libraries", ()):
        source = Path(path).resolve()
        name = normalize_module_name(source.name)
        if name in BASELINE_MODULES or not source.is_file() or not source.is_relative_to(Path(request["host_files_dir"]).resolve()):
            raise WindowsUcError(UC_ERR_ARG, "guest libraries must be isolated user DLLs inside host_files_dir")
        installer.guest_libraries[name] = str(source)
    installer._load_depth += 1
    try:
        for name in BASELINE_MODULES:
            if installer.install_module(name) is None:
                raise WindowsUcError(UC_ERR_MAP, f"baseline module {name} could not be loaded at "
                                                 f"{encode_hex(installer.module_cursor)}; "
                                                 + "; ".join(guest.coverage_gaps))
        main_module_base = _install_subject_environment(guest, image, base_address, request)
        _install_process_environment(guest, main_module_base, request["filesystem"])
        if image is not None:
            _install_static_thread_local_storage(guest, image, base_address)
    finally:
        installer._load_depth -= 1
        installer._load_exports.clear()


def install_loaded_file(guest, image, base_address, size, guest_path, host_path):
    """进程建立之后加入的文件：登记模块和文件路径，PE 在宿主完成装配和绑定后发布。
    资源面只属于主模块，这里不建。"""
    file_api.register_projected_file(guest, guest_path, host_path)
    guest.find_region(base_address)["file_path"] = guest_path
    entry_point = 0 if image is None else base_address + image.OPTIONAL_HEADER.AddressOfEntryPoint
    guest.module_installer.install_loaded_module(guest_path, base_address, size,
                                                 entry_point)
    if image is not None:
        content = _build_portable_executable(guest, image, base_address, True)
        _bind_import_table(guest, guest.module_installer, image, base_address, content)
        _publish_portable_executable(guest, image, base_address, guest.find_region(base_address), content, True)


def reject_unloadable_pe(content, architecture, label):
    """validate_portable_executable 不收的内容按 shellcode 平铺；带 PE 签名的却不能这样跑，抛 WindowsUcError。"""
    if len(content) < 0x40 or content[:2] != b"MZ":
        return
    offset = struct.unpack_from("<I", content, 0x3C)[0]
    if offset + 6 > len(content) or content[offset:offset + 4] != b"PE\0\0":
        return
    machine = struct.unpack_from("<H", content, offset + 4)[0]
    if machine != _PE_MACHINES[architecture]:
        raise WindowsUcError(UC_ERR_MODE, f"{label} is a PE for machine {encode_hex(machine)}, not {architecture}")
    raise WindowsUcError(UC_ERR_ARG, f"{label} carries a {architecture} PE header but is not a loadable PE image")


def _collect_behavior_declarations():
    declarations = {}
    for behavior_module in _BEHAVIOR_MODULES:
        for declaration in collect_declarations(behavior_module):
            exports = declarations.setdefault(declaration["module"], {})
            if declaration["name"] in exports and exports[declaration["name"]] is not declaration:
                raise ValueError(f"conflicting API declaration: {declaration['module']}.{declaration['name']}")
            exports[declaration["name"]] = declaration
    return declarations


def _collect_data_exports():
    data_exports = {}
    for behavior_module in _BEHAVIOR_MODULES:
        for data_export in collect_data_exports(behavior_module):
            data_exports.setdefault(data_export["module"], {})[data_export["name"]] = data_export
    return data_exports


def _install_environment(guest):
    """除了真正固定在 0x7FFE0000 的 KUSER_SHARED_DATA，环境区域都浮动：请求给的基址不可协商，
    主体可以合法地占住任意低地址，环境必须围着它放。"""
    layout = guest.layout
    if guest.map_region(layout["shared_user_data"], PAGE_SIZE, "r", REGION_KIND_ENVIRONMENT, False) is None:
        raise WindowsUcError(UC_ERR_MAP, f"the shared user data page at {encode_hex(layout['shared_user_data'])} is "
                                         f"fixed by convention and collides with the loaded subject")
    floating_regions = (
        ("loader_data", layout["loader_data"], layout["loader_data_size"], "rw", REGION_KIND_ENVIRONMENT),
        ("loader_list_heads", layout["loader_list_heads"], PAGE_SIZE, "rw", REGION_KIND_ENVIRONMENT),
        ("thread_environment_block", layout["thread_environment_block"], layout["thread_environment_block_size"], "rw",
         REGION_KIND_ENVIRONMENT),
        ("process_environment_block", layout["process_environment_block"], PAGE_SIZE, "rw",
         REGION_KIND_ENVIRONMENT),
        ("return_sentinel", layout["return_sentinel"], PAGE_SIZE, "", REGION_KIND_ENVIRONMENT),
        ("stack_base", layout["stack_base"], layout["stack_size"], "rw", REGION_KIND_STACK),
        ("heap_base", layout["heap_base"], layout["heap_size"], "rw", REGION_KIND_HEAP),
    )
    for name, preferred_base, size, letters, region_kind in floating_regions:
        region = guest.reserve_region(preferred_base, size, letters, region_kind)
        if region is None:
            raise WindowsUcError(UC_ERR_MAP, f"no free guest address space left for the {name} region")
        setattr(guest, name, region["base"])
    nls_api.install_nls_inputs(guest)
    csr_api.install_csr_inputs(guest)
    guest.threads[guest.current_thread_id]["teb"] = guest.thread_environment_block
    guest.heap_cursor = guest.heap_base
    guest.heaps[guest.heap_base] = {"maximum": 0}
    if not guest.install_thread_environment_segment():
        raise WindowsUcError(UC_ERR_MAP, "no free guest address space left for the descriptor table")
    refresh_shared_user_data(guest)
    guest.initialize_memory(layout["shared_user_data"] + 0x30, (PERSONA_WINDOWS_DIRECTORY + "\0").encode("utf-16-le"))
    # OS-enabled baseline features; XSAVE/AVX state is not enabled in this persona.
    for feature in (2, 3, 6, 8, 10, 12, 13, *((14,) if guest.pointer_size == 8 else ())):
        guest.initialize_memory(layout["shared_user_data"] + 0x274 + feature, b"\1")
    guest.write_memory(layout["shared_user_data"] + _SHARED_USER_DATA_NT_PRODUCT_TYPE, struct.pack("<I", 1))
    guest.write_memory(layout["shared_user_data"] + _SHARED_USER_DATA_BUILD_NUMBER,
                       struct.pack("<I", guest.windows_version[2]))
    guest.write_memory(layout["shared_user_data"] + _SHARED_USER_DATA_MAJOR_VERSION,
                       struct.pack("<I", guest.windows_version[0]))
    guest.write_memory(layout["shared_user_data"] + _SHARED_USER_DATA_MINOR_VERSION,
                       struct.pack("<I", guest.windows_version[1]))
    guest.write_memory(layout["shared_user_data"] + SHARED_USER_DATA_TICK_MULTIPLIER,
                       struct.pack("<I", _TICK_MULTIPLIER))


def refresh_shared_user_data(guest):
    """KUSER_SHARED_DATA 与时间 API 共用同一个 guest 时钟；内核在每个块边界与建模等待之后刷新这一页。"""
    base = guest.layout["shared_user_data"]
    ticks = guest.tick_count_milliseconds()
    guest.write_memory(base + SHARED_USER_DATA_TICK_LOW, struct.pack("<I", ticks & 0xFFFFFFFF))
    guest.write_memory(base + _SHARED_USER_DATA_TICK_QUAD, struct.pack("<Q", ticks))
    for offset, value in ((SHARED_USER_DATA_SYSTEM_TIME, guest.system_file_time()),
                          (SHARED_USER_DATA_INTERRUPT_TIME, guest.performance_counter())):
        high = (value >> 32) & 0xFFFFFFFF
        guest.write_memory(base + offset, struct.pack("<III", value & 0xFFFFFFFF, high, high))


def map_subject(guest, content, image, base_address):
    """先占住主体地址；裸码立即写入，PE 由宿主完成装载后发布，两者都不是候选块。
    目标地址与已有映射重叠时返回 False。"""
    if image is None:
        if guest.map_region(base_address, len(content), "rwx", REGION_KIND_BLOB, False) is None:
            return False
        guest.write_memory(base_address, content)
        return True
    return guest.map_region(base_address, image.OPTIONAL_HEADER.SizeOfImage, "r", REGION_KIND_IMAGE, False)


def _install_subject_environment(guest, image, base_address, request):
    """返回 GetModuleHandle(NULL) 的 guest 身份：PE 是自己的映像，Shellcode 用已确认的 PE 来源或自身基址。
    同一身份登记为进程主模块。"""
    installer = guest.module_installer
    module_path = request["filesystem"]["module_path"]
    if image is None:
        host_base = _install_resource_host(guest, request)
        if host_base is not None:
            installer.adopt_main_module(request["resource_module"]["module_name"])
            return host_base
    installer.main_module_name = normalize_module_name(ntpath.basename(module_path))
    size = guest.find_region(base_address)["size"] if image is None else image.OPTIONAL_HEADER.SizeOfImage
    entry_point = 0 if image is None else base_address + image.OPTIONAL_HEADER.AddressOfEntryPoint
    installer.install_loaded_module(module_path, base_address, size, entry_point)
    if image is not None:
        guest.find_region(base_address)["file_path"] = module_path
        content = _build_portable_executable(guest, image, base_address, True)
        _bind_import_table(guest, installer, image, base_address, content)
        _publish_portable_executable(guest, image, base_address, guest.find_region(base_address), content, True)
        resource_api.install_resources(guest, ntpath.basename(module_path), image)
    return base_address


def _export_key(export):
    return export["name"] if export["name"] is not None else f"#{export['ordinal']}"


def _install_resource_host(guest, request):
    if "resource_module" not in request:
        return None
    resource_module = request["resource_module"]
    host = validate_portable_executable(read_host_file(resource_module["host_path"]), guest.architecture)
    if host is None:
        guest.record_coverage_gap("resource_module host is not a loadable PE; resource lookups are unavailable")
        return None
    try:
        module = guest.module_installer.install_host_module(resource_module["module_name"])
        resource_api.install_resources(guest, resource_module["module_name"], host)
    finally:
        host.close()
    return None if module is None else module["base"]


def read_host_file(path):
    with open(path, "rb") as handle:
        return handle.read()


def _build_portable_executable(guest, image, base_address, relocate):
    """Prepare one virtual-layout image before publishing any of its bytes to the guest."""
    size_of_image = image.OPTIONAL_HEADER.SizeOfImage
    delta = base_address - image.OPTIONAL_HEADER.ImageBase if relocate else 0
    content = bytearray(size_of_image)
    headers = image.__data__[:min(image.OPTIONAL_HEADER.SizeOfHeaders, len(image.__data__), size_of_image)]
    content[:len(headers)] = headers
    for section in image.sections:
        if section.VirtualAddress >= size_of_image:
            guest.record_coverage_gap(f"section {section.Name.rstrip(bytes(1)).decode('latin-1', 'replace')} "
                                      f"falls outside SizeOfImage and is not mapped")
            continue
        if image.OPTIONAL_HEADER.SectionAlignment >= PAGE_SIZE and section.SizeOfRawData and section.PointerToRawData:
            # SEC_IMAGE reads file-backed sections in 512-byte sectors, including an
            # unaligned raw start and its sector tail (independent of FileAlignment).
            file_start = section.PointerToRawData & ~0x1FF
            file_end = _align_up(section.PointerToRawData + section.SizeOfRawData, 0x200)
            mapped_size = _align_up(section.Misc_VirtualSize or section.SizeOfRawData, PAGE_SIZE)
            raw = image.__data__[file_start:min(file_end, file_start + mapped_size)]
        else:
            raw = section.get_data()
        raw = raw[:size_of_image - section.VirtualAddress]
        content[section.VirtualAddress:section.VirtualAddress + len(raw)] = raw
    if delta:
        unsupported = set()
        for block in getattr(image, "DIRECTORY_ENTRY_BASERELOC", ()):
            for entry in block.entries:
                if entry.type in (_RELOCATION_HIGHLOW, _RELOCATION_DIR64):
                    width = 4 if entry.type == _RELOCATION_HIGHLOW else 8
                    offset = entry.rva
                    if offset + width <= len(content):
                        value = int.from_bytes(content[offset:offset + width], "little")
                        content[offset:offset + width] = ((value + delta) & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
                elif entry.type != _RELOCATION_ABSOLUTE:
                    unsupported.add(entry.type)
        for kind in sorted(unsupported):
            guest.record_coverage_gap(f"base relocation type {kind} is not applied; the image is rebased without it")
    return content


def _publish_portable_executable(guest, image, base_address, region, content, execute):
    guest.initialize_memory(base_address, bytes(content))
    for section in image.sections:
        if section.VirtualAddress >= len(content):
            continue
        letters = ""
        if section.Characteristics & _SECTION_READ:
            letters += "r"
        if section.Characteristics & _SECTION_WRITE:
            letters += "w"
        if execute and section.Characteristics & _SECTION_EXECUTE:
            letters += "x"
        size = max(section.Misc_VirtualSize, section.SizeOfRawData, PAGE_SIZE)
        guest.set_permissions(base_address + section.VirtualAddress, size, letters or "r")
    guest.set_permissions(base_address, image.OPTIONAL_HEADER.SizeOfHeaders or PAGE_SIZE, "r")
    if execute and region["region_kind"] == REGION_KIND_IMAGE and not image.OPTIONAL_HEADER.DllCharacteristics & _DLL_CHARACTERISTIC_NX_COMPAT:
        # DEP is off for the whole process; the stack and heap are mapped later and get the same treatment there.
        guest.set_dep_disabled(True)


def _index_image_exports(image):
    exports = {}
    if hasattr(image, "DIRECTORY_ENTRY_EXPORT"):
        for symbol in image.DIRECTORY_ENTRY_EXPORT.symbols:
            if symbol.address:
                exports[symbol.ordinal] = symbol
                if symbol.name is not None:
                    exports[symbol.name.decode("latin-1")] = symbol
    return exports


def _bind_import_table(guest, installer, image, base_address, content):
    """Bind the host buffer. Parsed export references live only for this recursive load batch."""
    installer._load_depth += 1
    virtual_image = None
    try:
        installer._load_exports[base_address] = _index_image_exports(image)
        import_image = image
        if not hasattr(image, "DIRECTORY_ENTRY_IMPORT"):
            directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            if not directory.VirtualAddress:
                return
            # A valid empty import table consists of its terminating descriptor.
            if content[directory.VirtualAddress:directory.VirtualAddress + 20] == bytes(20):
                return
            # The on-disk parser can truncate a directory at SizeOfRawData. Recover it
            # from the same sector-backed virtual bytes the guest will actually read.
            virtual_image = pefile.PE(data=bytes(content), fast_load=True)
            for section in virtual_image.sections:
                section.PointerToRawData = section.VirtualAddress
                section.PointerToRawData_adj = section.VirtualAddress
                section.SizeOfRawData = max(section.Misc_VirtualSize, section.SizeOfRawData)
            virtual_image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
            import_image = virtual_image
            if not hasattr(import_image, "DIRECTORY_ENTRY_IMPORT"):
                guest.record_coverage_gap("declared import directory could not be parsed from the mapped image")
                return
        file_base = image.OPTIONAL_HEADER.ImageBase
        importer = guest.find_module_by_handle(base_address)
        unresolved = []
        for descriptor in import_image.DIRECTORY_ENTRY_IMPORT:
            lookup = descriptor.struct.OriginalFirstThunk
            # pefile falls back to IAT even for a present, empty lookup table. Windows
            # treats its first NULL as the terminator; rebinding the IAT changes its owner.
            if lookup and import_image.get_data(lookup, guest.pointer_size) == bytes(guest.pointer_size):
                continue
            module_file = descriptor.dll.decode("latin-1")
            module_name = normalize_module_name(module_file)
            # Keep the requested file name for projected user DLLs; module identity
            # normalization must not erase the extension used by the file owner.
            module = installer.install_module(module_file, None if importer is None else importer["name"])
            if module is None:
                guest.record_coverage_gap(f"import module {module_name} could not be loaded in the persona; "
                                          f"calling any of its imports stops with unknown_api_signature")
            for entry in descriptor.imports:
                offset = entry.address - file_base
                if offset < 0 or offset + guest.pointer_size > len(content):
                    guest.record_coverage_gap(f"import slot {hex(offset)} lies outside the image")
                    continue
                name = None if entry.name is None else entry.name.decode("latin-1")
                target = installer.resolve_export(module, name if name is not None else entry.ordinal)
                if not target:
                    if module is not None:
                        guest.record_coverage_gap(f"{module_name} does not export {name or f'ordinal {entry.ordinal}'}; "
                                                  f"calling the import stops with unknown_api_signature")
                    unresolved.append((offset, (module_name, module_file, name or f"#{entry.ordinal}")))
                    continue
                content[offset:offset + guest.pointer_size] = target.to_bytes(guest.pointer_size, "little")
        if unresolved:
            stubs = installer.install_import_stubs([qualified for _, qualified in unresolved])
            for (offset, _), stub in zip(unresolved, stubs, strict=True):
                content[offset:offset + guest.pointer_size] = stub.to_bytes(guest.pointer_size, "little")
    finally:
        if virtual_image is not None:
            virtual_image.close()
        installer._load_depth -= 1
        if not installer._load_depth:
            installer._load_exports.clear()


def _install_process_environment(guest, main_module_base, filesystem):
    offsets = _STRUCTURE_OFFSETS[guest.architecture]
    peb = guest.process_environment_block
    installer = guest.module_installer
    guest.main_module_base = main_module_base
    parameters = installer.reserve_loader_bytes(0x100)
    guest.write_memory(parameters + offsets["parameters_current_directory"],
                       installer.write_unicode_string(filesystem["cwd"]))
    guest.write_memory(parameters + offsets["parameters_image_path"],
                       installer.write_unicode_string(filesystem["module_path"]))
    guest.write_memory(parameters + offsets["parameters_command_line"],
                       installer.write_unicode_string(f'"{filesystem["module_path"]}"'))
    guest.write_memory(peb + offsets["peb_being_debugged"], b"\x00")
    guest.write_pointer(peb + offsets["peb_image_base"], main_module_base)
    guest.write_pointer(peb + offsets["peb_ldr"], guest.loader_list_heads)
    guest.write_pointer(peb + offsets["peb_process_parameters"], parameters)
    process_api.install_process_parameters(guest, parameters)
    if installer._api_set_namespace is not None:
        namespace = memory_api.allocate_heap_bytes(guest, len(installer._api_set_namespace))
        if not namespace:
            raise WindowsUcError(UC_ERR_MAP, "no guest memory remains for the API-set namespace")
        guest.initialize_memory(namespace, installer._api_set_namespace)
        guest.write_pointer(peb + (0x38 if guest.pointer_size == 4 else 0x68), namespace)
    guest.write_pointer(peb + offsets["peb_process_heap"], guest.heap_base)
    guest.write_memory(peb + offsets["peb_nt_global_flag"], struct.pack("<I", 0))
    # OSMajorVersion / OSMinorVersion / OSBuildNumber / OSCSDVersion / OSPlatformId：与 GetVersion 同一套 persona。
    guest.write_memory(peb + offsets["peb_os_version"], struct.pack("<IIHHI", *guest.windows_version, 0, PERSONA_PLATFORM_ID))
    guest.threads[guest.current_thread_id]["teb"] = guest.thread_environment_block
    _initialize_thread_environment(guest)


def _initialize_thread_environment(guest):
    offsets = _STRUCTURE_OFFSETS[guest.architecture]
    teb = guest.thread_environment_block
    if guest.pointer_size == 4:
        guest.write_pointer(teb, 0xFFFFFFFF)
    guest.write_pointer(teb + offsets["teb_stack_base"], guest.stack_base + guest.layout["stack_size"])
    guest.write_pointer(teb + offsets["teb_stack_limit"], guest.stack_base)
    guest.write_pointer(teb + offsets["teb_self"], teb)
    guest.write_pointer(teb + offsets["teb_process_id"], PERSONA_PROCESS_ID)
    guest.write_pointer(teb + offsets["teb_thread_id"], guest.current_thread_id)
    guest.write_pointer(teb + offsets["teb_peb"], guest.process_environment_block)
    guest.last_error = 0


def _plan_process_entry(guest, image, base_address, entry_offset):
    """TLS 回调在同一线程的同步调用链中运行，主体入口现场只建立一次。"""
    entry_address = base_address + entry_offset
    if image is None:
        return {"entry": entry_address, "arguments": (0,)}
    callbacks = guest.thread_attach_callbacks
    is_dll = bool(image.FILE_HEADER.Characteristics & _FILE_CHARACTERISTIC_DLL)
    if entry_offset != image.OPTIONAL_HEADER.AddressOfEntryPoint:
        if callbacks:
            guest.record_coverage_gap("TLS callbacks did not run: the requested entry is not the image entry point")
        if is_dll:
            guest.record_coverage_gap("the subject is a DLL entered away from its entry point: DllMain and its "
                                      "loader-provided arguments did not run")
        return {"entry": entry_address, "arguments": (0,)}
    attach = (base_address, _DLL_PROCESS_ATTACH, 0)
    # EXE 入口经 BaseThreadInitThunk 进入，唯一参数是 PEB 地址。
    process_start = (guest.process_environment_block,)
    guest.module_installer.subject_initializers = [{"entry": callback, "arguments": attach} for callback in callbacks]
    return {"entry": entry_address, "arguments": attach if is_dll else process_start}


def _install_static_thread_local_storage(guest, image, base_address, subject=True):
    """各模块占用独立的 TLS index，模板按文件 ImageBase 重定位；同一线程共用一份指针数组。"""
    # pefile 只在映像真有可解析的 TLS 目录时才挂这个属性。
    if not hasattr(image, "DIRECTORY_ENTRY_TLS"):
        return []
    directory = image.DIRECTORY_ENTRY_TLS.struct
    delta = base_address - image.OPTIONAL_HEADER.ImageBase
    declared = max(directory.EndAddressOfRawData - directory.StartAddressOfRawData, 0) + directory.SizeOfZeroFill
    if declared > image.OPTIONAL_HEADER.SizeOfImage:
        # 比整幅映像还大的 TLS 块只出现在畸形目录里，真机加载器同样建不起来。
        guest.record_coverage_gap(f"the TLS directory declares {declared} bytes, more than the image; "
                                  f"static TLS is not installed")
        if not subject:
            guest.unsupported_api = "the guest library has an invalid static TLS extent"
        return []
    template = b""
    if directory.EndAddressOfRawData > directory.StartAddressOfRawData:
        template = guest.read_memory(directory.StartAddressOfRawData + delta,
                                     directory.EndAddressOfRawData - directory.StartAddressOfRawData)
        if template is None:
            guest.record_coverage_gap("the TLS template lies outside the loaded image; static TLS is not installed")
            if not subject:
                guest.unsupported_api = "the guest library has an inaccessible static TLS template"
            return []
    content = template + bytes(directory.SizeOfZeroFill)
    index = len(guest.static_thread_local_templates)
    if index >= 64:
        guest.unsupported_api = "more than 64 static TLS modules are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return []
    for thread in guest.threads.values():
        if "teb" not in thread or thread["state"] == process_api.THREAD_STATE_TERMINATED:
            continue
        block = memory_api.allocate_heap_bytes(guest, max(len(content), 1))
        pointers = thread.get("static_tls_pointer")
        if pointers is None:
            pointers = memory_api.allocate_heap_bytes(guest, 64 * guest.pointer_size)
            thread["static_tls_pointer"] = pointers
        if not block or not pointers:
            guest.record_coverage_gap("no guest heap left for the static TLS block")
            if not subject:
                guest.unsupported_api = "no guest heap remains for library static TLS"
            return []
        guest.initialize_memory(block, content)
        thread.setdefault("static_tls_blocks", []).append(block)
        guest.initialize_memory(pointers + index * guest.pointer_size, block.to_bytes(guest.pointer_size, "little"))
        guest.write_pointer(thread["teb"] + _STRUCTURE_OFFSETS[guest.architecture]["teb_tls_pointer"], pointers)
    if directory.AddressOfIndex:
        guest.initialize_memory(directory.AddressOfIndex + delta, index.to_bytes(4, "little"))
    guest.static_thread_local_templates.append(content)
    callbacks = []
    cursor = directory.AddressOfCallBacks + delta if directory.AddressOfCallBacks else 0
    while cursor and len(callbacks) < _MAX_TLS_CALLBACKS:
        callback = guest.read_pointer(cursor)
        if not callback:
            break
        callbacks.append(callback)
        cursor += guest.pointer_size
    if subject:
        guest.thread_attach_callbacks = callbacks
    return callbacks


# 回调返回桩：哨兵页不可执行，落到这个地址的取指故障表示一次 guest 内调用已返回，与入口返回的哨兵本身分开。
GUEST_CALL_RETURN_OFFSET = 0x10
_X64_SHADOW_SPACE_BYTES = 0x20


def call_guest_function(guest, entry_address, resume_stack_pointer, arguments=()):
    """在恢复点下方传递参数，不碰调用方的栈；x64 留出 shadow space 并保持入口对齐。"""
    shadow = _X64_SHADOW_SPACE_BYTES if guest.pointer_size == 8 else 0
    stack_arguments = arguments if guest.pointer_size == 4 else arguments[4:]
    stack_pointer = ((resume_stack_pointer - shadow - len(stack_arguments) * guest.pointer_size) & ~0xF) - guest.pointer_size
    if guest.pointer_size == 8:
        for register, argument in zip(_ARGUMENT_REGISTERS_X64, arguments, strict=False):
            guest.write_register(register, argument)
    for index, argument in enumerate(stack_arguments):
        guest.write_pointer(stack_pointer + guest.pointer_size + shadow + index * guest.pointer_size, argument)
    guest.write_pointer(stack_pointer, guest.return_sentinel + GUEST_CALL_RETURN_OFFSET)
    guest.write_register("rsp" if guest.pointer_size == 8 else "esp", stack_pointer)
    guest.write_register("rip" if guest.pointer_size == 8 else "eip", entry_address)


def initialize_thread_start_frame(guest):
    if guest.pointer_size != 4:
        return
    stack = guest.read_register("esp")
    parameter = guest.read_pointer(stack + 4)
    frame = (stack - 0x20) & ~15
    # BaseThreadInitThunk: saved EBP, return, parameter, saved ESI,
    # then the start routine's parameter and return. The kernel owns return handling.
    guest.write_memory(frame - 12, struct.pack("<6I", guest.return_sentinel, parameter or 0,
                                             guest.read_register("esi"), guest.read_register("ebp"),
                                             guest.return_sentinel, parameter or 0))
    guest.write_register("ebp", frame)
    guest.write_register("esp", frame - 12)
    guest.write_register("esi", guest.read_register("eip"))


def start_thread(guest, entry_address, arguments):
    """把返回哨兵压成入口的返回地址：执行走到那一页就是 normal_exit。
    参数按 ABI 交给入口：x86 依次压在返回地址之上的栈槽，x64 进 rcx / rdx / r8 / r9。"""
    layout = guest.layout
    thread = guest.threads[guest.current_thread_id]
    if "teb" not in thread:
        region = guest.allocate_region(0, layout["thread_environment_block_size"], "rw", REGION_KIND_ENVIRONMENT, False)
        if region is None:
            guest.unsupported_api = "no guest address space remains for a new thread TEB"
            guest.record_coverage_gap(guest.unsupported_api)
            return
        thread["teb"] = region["base"]
        guest.thread_environment_block = thread["teb"]
        _initialize_thread_environment(guest)
        guest.install_thread_environment_segment()
        if guest.static_thread_local_templates:
            pointers = memory_api.allocate_heap_bytes(guest, 64 * guest.pointer_size)
            if not pointers:
                guest.unsupported_api = "no guest heap remains for a new thread static TLS block"
                guest.record_coverage_gap(guest.unsupported_api)
                return
            thread["static_tls_pointer"] = pointers
            for index, content in enumerate(guest.static_thread_local_templates):
                block = memory_api.allocate_heap_bytes(guest, max(len(content), 1))
                if not block:
                    guest.unsupported_api = "no guest heap remains for a new thread static TLS block"
                    guest.record_coverage_gap(guest.unsupported_api)
                    return
                guest.initialize_memory(block, content)
                thread.setdefault("static_tls_blocks", []).append(block)
                guest.initialize_memory(pointers + index * guest.pointer_size, block.to_bytes(guest.pointer_size, "little"))
            guest.write_pointer(thread["teb"] + _STRUCTURE_OFFSETS[guest.architecture]["teb_tls_pointer"], pointers)
    stack_pointer = guest.stack_base + layout["stack_size"] - _STACK_RESERVE_BYTES
    stack_pointer -= stack_pointer % 0x10
    if guest.pointer_size == 4:
        for argument in reversed(arguments):
            stack_pointer -= 4
            guest.write_pointer(stack_pointer, argument)
    else:
        for register, argument in zip(_ARGUMENT_REGISTERS_X64, arguments, strict=False):
            guest.write_register(register, argument)
    stack_pointer -= guest.pointer_size
    guest.write_pointer(stack_pointer, guest.return_sentinel)
    guest.write_register("rsp" if guest.pointer_size == 8 else "esp", stack_pointer)
    guest.write_register("rip" if guest.pointer_size == 8 else "eip", entry_address)
