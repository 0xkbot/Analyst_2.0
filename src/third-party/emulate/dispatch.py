from emulate.protocol import (
    EMULATION_API_DISPATCH_GUEST_CODE,
    EMULATION_API_DISPATCH_HANDLER,
    EMULATION_API_DISPATCH_SIGNATURE_FALLBACK,
    EMULATION_ARCHITECTURE_X86,
    encode_hex,
)

TYPE_VOID = "void"
TYPE_INT8 = "int8"
TYPE_UINT8 = "uint8"
TYPE_INT16 = "int16"
TYPE_UINT16 = "uint16"
TYPE_INT32 = "int32"
TYPE_UINT32 = "uint32"
TYPE_INT64 = "int64"
TYPE_UINT64 = "uint64"
TYPE_INTPTR = "intptr"
TYPE_UINTPTR = "uintptr"
TYPE_POINTER = "pointer"
TYPE_ANSI_TEXT = "ansi_text"
TYPE_WIDE_TEXT = "wide_text"
TYPE_SOCKADDR = "sockaddr"
# 语义类型：宽度同底层整数，用于 ABI 与参数观测，不能据此推导成功或分配对象。
TYPE_BOOL32 = "bool32"
TYPE_BOOL8 = "bool8"
TYPE_HANDLE = "handle"

# x86 上只有 64 位标量占两个栈槽；其余类型都按一个指针宽度的槽传递。x64 一律一槽。
_WIDE_TYPES = frozenset({TYPE_INT64, TYPE_UINT64})

DIRECTION_IN = "in"
DIRECTION_OUT = "out"
DIRECTION_INOUT = "inout"

CONVENTION_STDCALL = "stdcall"
CONVENTION_CDECL = "cdecl"

_ARGUMENT_REGISTERS_X64 = ("rcx", "rdx", "r8", "r9")
_X64_STACK_ARGUMENT_OFFSET = 0x28
_MAX_TEXT_CHARACTERS = 4096
UNREADABLE_VALUE = "<unreadable>"


def declare_api(module, convention, return_type, parameters):
    """把一个 API 的声明挂到它自己的 handler 上：参数名取 handler 签名、API 名取 handler 名，
    类型、调用约定、返回类型与取值格式由这里给出。声明是分派边界唯一消费的记录，一个 API 一份。"""
    def bind(handler):
        names = handler.__code__.co_varnames[1:handler.__code__.co_argcount]
        declaration = {
            "module": module, "name": handler.__name__, "convention": convention, "return_type": return_type,
            "handler": handler,
            "parameters": [{"name": name, "type": parameter[0], "direction": DIRECTION_IN, "format": parameter[1]}
                           for name, parameter in zip(names, parameters, strict=True)],
        }
        if not hasattr(handler, "declarations"):
            handler.declarations = []
        handler.declarations.append(declaration)
        return handler
    return bind


def export_name(name):
    """导出名不是合法 Python 标识符（C++ 修饰名）时，先以它覆盖 handler 名，再由外层 declare_api 读取。"""
    def bind(handler):
        handler.__name__ = name
        return handler
    return bind


def collect_declarations(module_object):
    return [declaration for value in vars(module_object).values() if hasattr(value, "declarations")
            for declaration in value.declarations]


def declare_data_export(module):
    """导出的是变量而不是函数：导出名取被装饰函数名，函数以 (guest) 返回变量的初始字节，长度就是变量大小。
    初始值在模块建立时取一次，此后变量只由 guest 自己读写。"""
    def bind(initializer):
        initializer.data_export = {"module": module, "name": initializer.__name__, "initialize": initializer}
        return initializer
    return bind


def collect_data_exports(module_object):
    return [value.data_export for value in vars(module_object).values() if hasattr(value, "data_export")]


def read_call_argument(guest, index):
    """handler 执行期间读当前调用的第 index 个参数槽（零基），供可变参数 API 取声明之外的参数：
    x86 是返回地址之上的第 index 个四字节栈槽，x64 前四个在 rcx / rdx / r8 / r9，其后从 rsp+0x28 起每槽八字节。
    分派边界在 handler 返回后才收栈，所以这里的栈指针仍指向返回地址。"""
    if guest.architecture == EMULATION_ARCHITECTURE_X86:
        raw = guest.read_memory(guest.read_register("esp") + 4 + 4 * index, 4)
        return None if raw is None else int.from_bytes(raw, "little")
    if index < len(_ARGUMENT_REGISTERS_X64):
        return guest.read_register(_ARGUMENT_REGISTERS_X64[index])
    offset = _X64_STACK_ARGUMENT_OFFSET + (index - len(_ARGUMENT_REGISTERS_X64)) * 8
    return guest.read_pointer(guest.read_register("rsp") + offset)


def build_prototype_declaration(module, name, prototype):
    return {"module": module, "name": name, "convention": prototype["convention"],
            "return_type": prototype["return_type"], "handler": None,
            "parameters": [{**parameter, "format": None} for parameter in prototype["parameters"]]}


def hex_text(guest, value):
    return encode_hex(value)


def decimal_text(guest, value):
    return str(value)


def pointer_target_text(guest, value):
    """指向指针宽度标量的参数：显示指针本身与它指向的值（记录在调用之后，所以 out 参数显示写回后的值）。"""
    target = guest.read_pointer(value) if value else None
    return encode_hex(value) if target is None else f"{encode_hex(value)}->{encode_hex(target)}"


def dword_target_text(guest, value):
    raw = guest.read_memory(value, 4) if value else None
    return encode_hex(value) if raw is None else f"{encode_hex(value)}->{encode_hex(int.from_bytes(raw, 'little'))}"


def ansi_text(guest, value):
    text = guest.read_text(value, 1, _MAX_TEXT_CHARACTERS)
    return UNREADABLE_VALUE if text is None else f'"{text}"'


def wide_text(guest, value):
    text = guest.read_text(value, 2, _MAX_TEXT_CHARACTERS)
    return UNREADABLE_VALUE if text is None else f'"{text}"'


_ADDRESS_FAMILY_INET = 2
_ADDRESS_FAMILY_INET6 = 23


def sockaddr_text(guest, value):
    """指向 sockaddr 的参数：AF_INET / AF_INET6 解出地址与端口，其它族只给族号；指针本身保留在前。"""
    header = guest.read_memory(value, 4) if value else None
    if header is None:
        return encode_hex(value)
    family = int.from_bytes(header[:2], "little")
    port = int.from_bytes(header[2:4], "big")
    if family == _ADDRESS_FAMILY_INET:
        raw = guest.read_memory(value + 4, 4)
        if raw is not None:
            return f"{encode_hex(value)}->AF_INET {'.'.join(str(byte) for byte in raw)}:{port}"
    if family == _ADDRESS_FAMILY_INET6:
        raw = guest.read_memory(value + 8, 16)
        if raw is not None:
            groups = ":".join(f"{int.from_bytes(raw[index:index + 2], 'big'):x}" for index in range(0, 16, 2))
            return f"{encode_hex(value)}->AF_INET6 [{groups}]:{port}"
    return f"{encode_hex(value)}->AF_{family}"


def flags_text(symbols):
    """位标志的符号名优先；没有符号覆盖的剩余位按小写十六进制附在后面。"""
    def format_value(guest, value):
        names, remainder = [], value
        for bit, name in symbols.items():
            if bit and value & bit == bit:
                names.append(name)
                remainder &= ~bit
        if not names:
            return encode_hex(value)
        return "|".join(names if not remainder else [*names, encode_hex(remainder)])
    return format_value


def enumeration_text(symbols):
    def format_value(guest, value):
        return symbols.get(value, encode_hex(value))
    return format_value


_DEFAULT_FORMATTERS = {TYPE_ANSI_TEXT: ansi_text, TYPE_WIDE_TEXT: wide_text, TYPE_SOCKADDR: sockaddr_text}


def _slot_count(guest, parameter_type):
    return 2 if guest.architecture == EMULATION_ARCHITECTURE_X86 and parameter_type in _WIDE_TYPES else 1


def _truncate(value, parameter_type, pointer_size):
    return value & ((1 << (_type_width(parameter_type, pointer_size) * 8)) - 1)


def _type_width(parameter_type, pointer_size):
    widths = {TYPE_INT8: 1, TYPE_UINT8: 1, TYPE_BOOL8: 1, TYPE_INT16: 2, TYPE_UINT16: 2, TYPE_INT32: 4,
              TYPE_UINT32: 4, TYPE_BOOL32: 4, TYPE_INT64: 8, TYPE_UINT64: 8}
    return widths.get(parameter_type, pointer_size)


class ApiDispatcher:
    """公共服务与合成槽位的分派边界：取参、实现或缺口、服务 ABI 收尾、调用记录。
    各 API 的业务分支全在它自己的 handler 里，这里不认识任何 API 名。"""

    def __init__(self, guest):
        self.guest = guest
        self.distinct_calls = set()

    def find_slot(self, address):
        """槽位存在而 declaration 缺席，表示这是个已知导出但没有安全分派所需的原型。"""
        return self.guest.export_slots.get(address)

    def dispatch(self, declaration, call_site, unwind=True):
        """返回返回地址；调用方把 PC 设到它继续执行。call_site 是栈顶返回地址之前那条 call，认不出时为 None。"""
        values = self._read_arguments(declaration, self.guest.read_register("rsp" if self.guest.pointer_size == 8 else "esp"))
        return self._dispatch_values(declaration, call_site, values, unwind)

    def dispatch_system_service(self, declaration, call_site):
        guest = self.guest
        if guest.pointer_size == 8:
            values = self._read_arguments(declaration, guest.read_register("rsp"))
        else:
            base = guest.read_register("edx")
            values = []
            for parameter in declaration["parameters"]:
                size = 4 * _slot_count(guest, parameter["type"])
                raw = guest.read_memory(base, size)
                if raw is None:
                    values.extend([None] * (len(declaration["parameters"]) - len(values)))
                    self._record_call(declaration, values, EMULATION_API_DISPATCH_HANDLER, 0xC0000005, call_site)
                    guest.write_register("eax", 0xC0000005)
                    return
                values.append(int.from_bytes(raw, "little"))
                base += size
        self._dispatch_values(declaration, call_site, values, False)

    def _dispatch_values(self, declaration, call_site, values, unwind):
        guest = self.guest
        values = [None if value is None else _truncate(value, parameter["type"], guest.pointer_size)
                  for parameter, value in zip(declaration["parameters"], values, strict=True)]
        stack_pointer = guest.read_register("rsp" if guest.pointer_size == 8 else "esp")
        return_address = guest.read_pointer(stack_pointer)
        # handler 期间把当前 API 名挂在 guest 上：建模 API 写进新增内存块的字节由写账本归因到它名下。
        guest.active_api = f"{declaration['module']}.{declaration['name']}"
        try:
            if declaration["handler"] is None:
                result = self._apply_prototype_fallback(declaration, values)
                kind = EMULATION_API_DISPATCH_SIGNATURE_FALLBACK
            else:
                result = declaration["handler"](guest, *values)
                kind = EMULATION_API_DISPATCH_HANDLER
        finally:
            guest.active_api = None
        self._record_call(declaration, values, kind, result, call_site)
        if guest.unsupported_api is not None:
            return guest.read_register(guest.program_counter_name)
        if guest.exception_dispatcher.pending_unwind is not None:
            return guest.exception_dispatcher.complete_unwind()
        # 交回的是导出槽位地址（GetProcAddress 一类）：在下一个检查点之前看它被存到哪里。
        if result is not None and guest.find_api_export(result) is not None:
            guest.watch_api_value(result)
        self._write_result(declaration, result)
        if unwind:
            self._unwind_stack(declaration, stack_pointer)
        self.distinct_calls.add(f"{declaration['module']}.{declaration['name']}")
        return return_address

    def _read_arguments(self, declaration, stack_pointer):
        guest = self.guest
        values = []
        if guest.architecture == EMULATION_ARCHITECTURE_X86:
            offset = guest.pointer_size
            for parameter in declaration["parameters"]:
                raw = guest.read_memory(stack_pointer + offset, 4 * _slot_count(guest, parameter["type"]))
                values.append(None if raw is None else int.from_bytes(raw, "little"))
                offset += 4 * _slot_count(guest, parameter["type"])
            return values
        for index in range(len(declaration["parameters"])):
            if index < len(_ARGUMENT_REGISTERS_X64):
                values.append(guest.read_register(_ARGUMENT_REGISTERS_X64[index]))
            else:
                offset = _X64_STACK_ARGUMENT_OFFSET + (index - len(_ARGUMENT_REGISTERS_X64)) * 8
                values.append(guest.read_pointer(stack_pointer + offset))
        return values

    def _apply_prototype_fallback(self, declaration, values):
        """Only synthetic imports reach this path; an ABI cannot supply semantics."""
        self.guest.unsupported_api = f"{declaration['module']}.{declaration['name']} has no service implementation or executable image"
        self.guest.record_coverage_gap(self.guest.unsupported_api)
        return 0

    def observe_guest_call(self, slot, call_site):
        declaration = slot["declaration"]
        if declaration is not None:
            declaration = {**declaration, "module": slot["module"], "name": slot["name"]}
            stack = self.guest.read_register("rsp" if self.guest.pointer_size == 8 else "esp")
            values = [None if value is None else _truncate(value, parameter["type"], self.guest.pointer_size)
                      for parameter, value in zip(declaration["parameters"], self._read_arguments(declaration, stack), strict=True)]
            self._record_call(declaration, values, EMULATION_API_DISPATCH_GUEST_CODE, None, call_site)
        else:
            record = {"name": f"{slot['module']}.{slot['name']}", "dispatch": EMULATION_API_DISPATCH_GUEST_CODE,
                      "arguments": "<ABI unavailable>"}
            if call_site is not None:
                record["call_site"] = encode_hex(call_site)
            self.guest.api_calls.append(record)

    def _record_call(self, declaration, values, kind, result, call_site):
        parts = []
        for parameter, value in zip(declaration["parameters"], values, strict=True):
            if value is None:
                parts.append(f"{parameter['name']}={UNREADABLE_VALUE}")
                continue
            formatter = parameter["format"] or _DEFAULT_FORMATTERS.get(parameter["type"], hex_text)
            parts.append(f"{parameter['name']}={formatter(self.guest, value)}")
        record = {"name": f"{declaration['module']}.{declaration['name']}", "dispatch": kind,
                  "arguments": ", ".join(parts)}
        if call_site is not None:
            record["call_site"] = encode_hex(call_site)
        if kind != EMULATION_API_DISPATCH_GUEST_CODE and declaration["return_type"] != TYPE_VOID and self.guest.unsupported_api is None:
            record["result"] = encode_hex(_truncate(result or 0, declaration["return_type"], self.guest.pointer_size))
        if self.guest.api_output is not None:
            record["output"] = self.guest.api_output
            self.guest.api_output = None
        self.guest.api_calls.append(record)

    def _write_result(self, declaration, result):
        if declaration["return_type"] == TYPE_VOID:
            return
        guest = self.guest
        value = _truncate(result or 0, declaration["return_type"], guest.pointer_size)
        if guest.architecture == EMULATION_ARCHITECTURE_X86:
            guest.write_register("eax", value & 0xFFFFFFFF)
            if declaration["return_type"] in _WIDE_TYPES:
                guest.write_register("edx", (value >> 32) & 0xFFFFFFFF)
            return
        guest.write_register("rax", value)

    def _unwind_stack(self, declaration, stack_pointer):
        guest = self.guest
        if guest.architecture != EMULATION_ARCHITECTURE_X86:
            guest.write_register("rsp", stack_pointer + 8)
            return
        cleaned = 0
        if declaration["convention"] == CONVENTION_STDCALL:
            cleaned = sum(4 * _slot_count(guest, parameter["type"]) for parameter in declaration["parameters"])
        guest.write_register("esp", stack_pointer + 4 + cleaned)
