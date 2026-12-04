# 函数 worker 入口：只依赖库与 IDA 的 PE 格式入口，不导入 runtime 或本领域 unit / tools。
import dnfile
import pefile

from analyst.core.contract import TOOL_STATUS_FAILED
from analyst.units.native.formats.pe import parse_pe_infos
from analyst.units.native.formats.result import build_parse_result

DOTNET_ENTRY_POINT_KIND_MANAGED = "managed"
DOTNET_ENTRY_POINT_KIND_NATIVE = "native"

# 元数据表号（ECMA-335 §II.22）：规范化 token 的高 8 位。
METADATA_TABLE_TYPEREF = 0x01
METADATA_TABLE_TYPEDEF = 0x02
METADATA_TABLE_FIELD = 0x04
METADATA_TABLE_METHODDEF = 0x06
METADATA_TABLE_MEMBERREF = 0x0A
METADATA_TABLE_STANDALONESIG = 0x11
METADATA_TABLE_TYPESPEC = 0x1B
METADATA_TABLE_FILE = 0x26
METADATA_TABLE_METHODSPEC = 0x2B
RESOURCE_HEAD_BYTES = 64

_COMIMAGE_FLAGS_NATIVE_ENTRYPOINT = 0x10
_ENTRY_TOKEN_TABLES = {METADATA_TABLE_METHODDEF: "MethodDef", METADATA_TABLE_FILE: "File"}


def open_assembly(content_path: str) -> dnfile.dnPE:
    """惰性装载在表大小超出 #~ 流时留下未装载的行，之后整表读取会撞上它们；只有这种越界才改用立即装载，
    后者对越界表逐张跳过。立即装载会展开 .resources 的 ResourceSet，所以不默认使用。"""
    assembly = dnfile.dnPE(content_path, clr_lazy_load=True)
    if assembly.net is None or assembly.net.mdtables is None or all(
            row is not None for table in assembly.net.mdtables.tables_list for row in table.rows):
        return assembly
    assembly.close()
    return dnfile.dnPE(content_path)


def read_heap_text(item: object) -> str | None:
    # dnfile 按严格 UTF-8 解 #Strings，解不出时 value 为 None；堆下标越界时整项为 None。
    return None if item is None else item.value


def read_blob(item: object) -> bytes:
    return b"" if item is None or item.value is None else bytes(item.value)


def compute_row_offset(table: object, row_index: int) -> int:
    return table.file_offset + (row_index - 1) * table.row_size


def locate_embedded_resource(assembly: dnfile.dnPE, resource_offset: int) -> dict[str, object]:  # Result
    """ManifestResource 的嵌入正文：ResourcesRva + Offset 处 4 字节长度头，正文紧随其后。
    True {file_offset, byte_size}：长度头与正文都落在文件内；False {}。"""
    if not assembly.net.struct.ResourcesRva:
        return {"status": False}
    try:
        header_offset = assembly.get_offset_from_rva(assembly.net.struct.ResourcesRva + resource_offset)
    except pefile.PEFormatError:
        return {"status": False}
    data = assembly.__data__
    header = data[header_offset:header_offset + 4]
    byte_size = int.from_bytes(header, "little")
    if len(header) < 4 or header_offset + 4 + byte_size > len(data):
        return {"status": False}
    return {"status": True, "file_offset": header_offset + 4, "byte_size": byte_size}


def parse_dotnet_infos(content_path: str) -> dict[str, object]:  # Result
    pe_result = parse_pe_infos(content_path)
    problems = [pe_result["detail"]] if "detail" in pe_result else []
    infos = dict(pe_result["infos"]) if pe_result["status"] != TOOL_STATUS_FAILED else {}
    try:
        assembly = open_assembly(content_path)
    except Exception as error:
        # dnfile / pefile 对畸形头与元数据抛出的异常种类不定，都是该库的已知失败面。
        problems.append(f"dnfile 不能把字节解析为程序集，CLI 元数据未取得：{type(error).__name__}: {error}")
    else:
        try:
            if assembly.net is None or assembly.net.mdtables is None:
                problems.append("CLI 头或元数据表未能解析，程序集身份与入口未取得")
            else:
                tables = assembly.net.mdtables
                assembly_table = getattr(tables, "Assembly", None)
                if assembly_table is not None and assembly_table.num_rows:
                    assembly_row = assembly_table.rows[0]
                    assembly_name = read_heap_text(assembly_row.Name)
                    if assembly_name is None:
                        problems.append("Assembly 表的名称不是合法 UTF-8 或未取得，程序集身份未交付")
                    else:
                        infos["assembly"] = {"name": assembly_name, "version": f"{assembly_row.MajorVersion}.{assembly_row.MinorVersion}."
                                                                              f"{assembly_row.BuildNumber}.{assembly_row.RevisionNumber}"}
                token = assembly.net.struct.EntryPointTokenOrRva
                if token:
                    if assembly.net.struct.Flags & _COMIMAGE_FLAGS_NATIVE_ENTRYPOINT:
                        infos["managed_entry_point"] = {"kind": DOTNET_ENTRY_POINT_KIND_NATIVE, "relative_virtual_address": token}
                    else:
                        entry_table = getattr(tables, _ENTRY_TOKEN_TABLES.get(token >> 24, ""), None)
                        if entry_table is None or not 1 <= token & 0xFFFFFF <= entry_table.num_rows:
                            problems.append(f"CLI 入口 token {token:#010x} 不指向当前元数据中的 MethodDef 或 File 行，入口声明未交付")
                        else:
                            infos["managed_entry_point"] = {"kind": DOTNET_ENTRY_POINT_KIND_MANAGED, "token": token}
                resource_table = getattr(tables, "ManifestResource", None)
                data = assembly.__data__
                resources = []
                skipped = 0
                for resource_row in resource_table.rows if resource_table is not None else []:
                    # Implementation 非空是链接资源，正文不在本文件内。
                    if resource_row.Implementation is not None:
                        continue
                    resource_name = read_heap_text(resource_row.Name)
                    location = locate_embedded_resource(assembly, resource_row.Offset)
                    if resource_name is None or not location["status"]:
                        skipped += 1
                        continue
                    record = {"name": resource_name, "size": location["byte_size"]}
                    if location["byte_size"]:
                        record["file_offset"] = location["file_offset"]
                    record["head_hex"] = data[location["file_offset"]:location["file_offset"]
                                              + min(location["byte_size"], RESOURCE_HEAD_BYTES)].hex()
                    resources.append(record)
                if skipped:
                    problems.append(f"{skipped} 份嵌入资源的名称无法取得，或长度头与正文落在文件之外，未交付")
                infos["managed_resources"] = resources
        finally:
            assembly.close()
    return build_parse_result(infos, None, problems)
