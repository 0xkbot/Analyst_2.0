import re

from emulate.dispatch import (
    CONVENTION_CDECL,
    TYPE_ANSI_TEXT,
    TYPE_INT32,
    TYPE_POINTER,
    TYPE_UINT16,
    TYPE_UINT32,
    TYPE_UINT64,
    TYPE_UINTPTR,
    TYPE_VOID,
    TYPE_WIDE_TEXT,
    ansi_text,
    decimal_text,
    declare_api,
    declare_data_export,
    export_name,
    hex_text,
    read_call_argument,
    wide_text,
)
from emulate.guest import PERSONA_CODE_PAGE
from emulate.protocol import encode_hex
from emulate.windows import memory_api, module_api, process_api

# msvcrt 的 FILE 结构：x86 八个四字节字段，x64 指针字段各扩到八字节。
_FILE_BYTES = {4: 0x20, 8: 0x30}
_STANDARD_STREAMS = 3
_EXCEPTION_CONTINUE_SEARCH = 0
_EXCEPTION_DISPOSITION_CONTINUE_SEARCH = 1
_SIGNAL_DEFAULT = 0


def _static_bytes(guest, key, content):
    cached = guest.crt_buffers.get(key)
    if cached is not None:
        return cached
    address = memory_api.allocate_heap_bytes(guest, len(content))
    if not address or not guest.initialize_memory(address, content):
        return 0
    guest.crt_buffers[key] = address
    return address


def _string_vector(guest, key, texts, character_width):
    """argv / envp 形状：NULL 结尾的指针表后紧跟各字符串，整份一次分配。"""
    cached = guest.crt_buffers.get(key)
    if cached is not None:
        return cached
    encoded = [text.encode("utf-16-le" if character_width == 2 else "latin-1", "replace") + bytes(character_width)
               for text in texts]
    table_bytes = (len(texts) + 1) * guest.pointer_size
    address = memory_api.allocate_heap_bytes(guest, table_bytes + sum(len(item) for item in encoded))
    if not address:
        return 0
    pointers, cursor = [], address + table_bytes
    for item in encoded:
        pointers.append(cursor)
        cursor += len(item)
    table = b"".join(pointer.to_bytes(guest.pointer_size, "little") for pointer in [*pointers, 0])
    if not guest.initialize_memory(address, table + b"".join(encoded)):
        return 0
    guest.crt_buffers[key] = address
    return address


def environment_vector(guest, character_width):
    return _string_vector(guest, ("environ", character_width),
                          [f"{name}={value}" for name, value in process_api.ENVIRONMENT_VALUES.items()], character_width)


def _get_main_arguments(guest, argument_count, argument_vector, environment, character_width):
    """命令行就是带引号的模块路径，所以 argv 只有一项、不带引号。"""
    vector = _string_vector(guest, ("argv", character_width), [guest.filesystem["module_path"]], character_width)
    environment_table = environment_vector(guest, character_width)
    if not vector or not environment_table:
        return -1
    guest.write_memory(argument_count, (1).to_bytes(4, "little"))
    guest.write_pointer(argument_vector, vector)
    guest.write_pointer(environment, environment_table)
    return 0


def _end_process(guest, status):
    guest.execution_kernel.request_process_exit(status)
    return None


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_INT32, decimal_text),))
def __set_app_type(guest, at):
    return None


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def __setusermatherr(guest, pf):
    return None


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text),
              (TYPE_POINTER, hex_text)))
def __getmainargs(guest, _Argc, _Argv, _Env, _DoWildCard, _StartInfo):
    return _get_main_arguments(guest, _Argc, _Argv, _Env, 1)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text),
              (TYPE_POINTER, hex_text)))
def __wgetmainargs(guest, _Argc, _Argv, _Env, _DoWildCard, _StartInfo):
    return _get_main_arguments(guest, _Argc, _Argv, _Env, 2)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_VOID, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def _initterm(guest, _First, _Last):
    """表里非空的函数指针按顺序在 guest 里调用，全部返回后才回到调用方；调用由内核在分派之后接手。"""
    _queue_initializers(guest, _First, _Last, False)
    return None


def _queue_initializers(guest, first, last, check_result):
    size = guest.pointer_size
    if last < first or (last - first) % size:
        guest.record_coverage_gap("the CRT initializer table has an invalid pointer range; its initializers did not run")
        return False
    count = (last - first) // size
    table = guest.read_memory(first, count * size) if count else b""
    if table is None:
        guest.record_coverage_gap(f"the CRT initializer table at {encode_hex(first)} is unreadable; its initializers did not run")
        return False
    pointers = (int.from_bytes(table[offset:offset + size], "little") for offset in range(0, len(table), size))
    guest.execution_kernel.request_guest_calls(_run_initializers(guest, [pointer for pointer in pointers if pointer], check_result))
    return True


def _run_initializers(guest, functions, check_result):
    for function in functions:
        yield function
        if check_result and guest.read_register("eax"):
            return {"result": guest.read_register("eax")}
    return {"result": 0} if check_result else {}


def _run_exit_callbacks(guest, callbacks):
    while callbacks:
        function = callbacks.pop()
        if function:
            yield function
    return {}


def _run_process_exit(guest, callbacks, status):
    yield from _run_exit_callbacks(guest, callbacks)
    _end_process(guest, status)
    return {}


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def _initterm_e(guest, _First, _Last):
    return 0 if _queue_initializers(guest, _First, _Last, True) else -1


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_INT32, decimal_text),))
def _amsg_exit(guest, rterrnum):
    """真实实现打印运行时错误后以 255 调 _exit，不返回调用方。"""
    return _end_process(guest, 255)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ())
def _cexit(guest):
    guest.execution_kernel.request_guest_calls(_run_exit_callbacks(guest, guest.crt_exit_callbacks))


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_INT32, decimal_text),))
@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_VOID, ((TYPE_INT32, decimal_text),))
def _exit(guest, status):
    return _end_process(guest, status)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_INT32, decimal_text),))
def exit(guest, status):
    guest.execution_kernel.request_guest_calls(_run_process_exit(guest, guest.crt_exit_callbacks, status))


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ())
def abort(guest):
    return _end_process(guest, 3)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def _onexit(guest, func):
    guest.crt_exit_callbacks.append(func)
    return func


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def atexit(guest, func):
    guest.crt_exit_callbacks.append(func)
    return 0


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_UINTPTR,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def _beginthreadex(guest, security, stack_size, start_address, arglist, initflag, thrdaddr):
    return process_api.CreateThread(guest, security, stack_size, start_address, arglist, initflag, thrdaddr)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_UINT32, hex_text),))
def _endthreadex(guest, retval):
    return process_api.ExitThread(guest, retval)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def _setjmp(guest, env):
    """只给直接返回的 0，不保存现场：分派边界不能改写返回点，longjmp 不建模，调到它时以 unknown_api_signature 停下。"""
    return 0


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_INT32, decimal_text),))
def _lock(guest, locknum):
    return None


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_INT32, decimal_text),))
def _unlock(guest, locknum):
    return None


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ())
def _errno(guest):
    return _static_bytes(guest, "errno", bytes(4))


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def _XcptFilter(guest, xcptnum, pxcptinfoptrs):
    return _EXCEPTION_CONTINUE_SEARCH


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ())
def __iob_func(guest):
    """stdin / stdout / stderr 三个 FILE；内容全零，只给 fprintf(stderr) 一类调用一个稳定地址。"""
    return _static_bytes(guest, "iob", bytes(_STANDARD_STREAMS * _FILE_BYTES[guest.pointer_size]))


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_INT32, decimal_text), (TYPE_POINTER, hex_text)))
def signal(guest, sig, func):
    """返回先前的处理函数；不登记新处理函数，guest 不会收到信号。"""
    return _SIGNAL_DEFAULT


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text),
              (TYPE_UINTPTR, decimal_text)))
def setvbuf(guest, stream, buffer, mode, size):
    return 0


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def fflush(guest, stream):
    return 0


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_INT32, decimal_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, decimal_text)))
def _read(guest, fd, buffer, count):
    """没有 CRT 文件描述符表（样本也没有 _open 一类的来源），描述符只能是标准输入，一律读到 EOF。"""
    return 0


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_ANSI_TEXT, None),))
def getenv(guest, varname):
    """返回 __initenv / __getmainargs 那份环境表里 `名字=` 之后的地址，名字不分大小写。"""
    name = guest.read_text(varname, 1, _MAX_STRING_CHARACTERS)
    names = list(process_api.ENVIRONMENT_VALUES)
    table = environment_vector(guest, 1)
    if name is None or name.upper() not in names or not table:
        return 0
    index = names.index(name.upper())
    return guest.read_pointer(table + index * guest.pointer_size) + len(name) + 1


# msvcrt 的 _sys_errlist；越界的错误号都是 Unknown error。
_ERROR_MESSAGES = (
    "No error", "Operation not permitted", "No such file or directory", "No such process", "Interrupted function call",
    "Input/output error", "No such device or address", "Arg list too long", "Exec format error", "Bad file descriptor",
    "No child processes", "Resource temporarily unavailable", "Not enough space", "Permission denied", "Bad address",
    "Unknown error", "Resource device", "File exists", "Improper link", "No such device", "Not a directory",
    "Is a directory", "Invalid argument", "Too many open files in system", "Too many open files",
    "Inappropriate I/O control operation", "Unknown error", "File too large", "No space left on device",
    "Invalid seek", "Read-only file system", "Too many links", "Broken pipe", "Domain error", "Result too large",
    "Unknown error", "Resource deadlock avoided", "Unknown error", "Filename too long", "No locks available",
    "Function not implemented", "Directory not empty", "Illegal byte sequence",
)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_INT32, decimal_text),))
def strerror(guest, errnum):
    text = _ERROR_MESSAGES[errnum] if 0 <= errnum < len(_ERROR_MESSAGES) else "Unknown error"
    return _static_bytes(guest, ("strerror", text), text.encode("latin-1") + b"\0")


# struct lconv：十个 char* 字段后接八个 char 字段；C 区域设置下小数点是 "."，其余串为空，char 字段都是 CHAR_MAX。
_LCONV_TEXT_FIELDS = 10
_LCONV_CHARACTER_FIELDS = 8
_CHAR_MAX = 0x7F


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ())
def localeconv(guest):
    cached = guest.crt_buffers.get("lconv")
    if cached is not None:
        return cached
    table_bytes = _LCONV_TEXT_FIELDS * guest.pointer_size + _LCONV_CHARACTER_FIELDS
    address = memory_api.allocate_heap_bytes(guest, table_bytes + 2)
    if not address:
        return 0
    decimal_point = address + table_bytes
    pointers = [decimal_point, *[decimal_point + 1] * (_LCONV_TEXT_FIELDS - 1)]
    content = b"".join(_pointer(guest, pointer) for pointer in pointers) + bytes([_CHAR_MAX]) * _LCONV_CHARACTER_FIELDS
    if not guest.initialize_memory(address, content + b".\0"):
        return 0
    guest.crt_buffers["lconv"] = address
    return address


# msvcrt 的 FILE 不建真实流，样本拿到的流只有 __iob_func 的标准流：写出的文本由 handler 交给分派边界，记进该次调用的 output。
@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_INT32, hex_text), (TYPE_POINTER, hex_text)))
def fputc(guest, c, stream):
    guest.api_output = chr(c & 0xFF)
    return c & 0xFF


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text)))
def fputs(guest, str, stream):
    guest.api_output = guest.read_text(str, 1, _MAX_STRING_CHARACTERS)
    return 0


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_UINTPTR,
             ((TYPE_POINTER, hex_text), (TYPE_UINTPTR, decimal_text), (TYPE_UINTPTR, decimal_text),
              (TYPE_POINTER, hex_text)))
def fwrite(guest, buffer, size, count, stream):
    content = guest.read_memory(buffer, min(size * count, _MAX_STRING_CHARACTERS))
    guest.api_output = None if content is None else content.decode("latin-1")
    return count


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_UINT32, ((TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text)))
def _controlfp(guest, new, mask):
    """只改 mask 选中的位并返回改后的控制字；mask 为 0 就是查询。控制字不作用到 Unicorn 的 FPU。"""
    guest.floating_point_control = (guest.floating_point_control & ~mask) | (new & mask)
    return guest.floating_point_control


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ())
def _fpreset(guest):
    return None


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ())
def __lconv_init(guest):
    return 0


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
@declare_api("vcruntime140d", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def __C_specific_handler(guest, ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext):
    """ExceptionDispatcher owns C scope-table search; a direct call only continues search."""
    return _EXCEPTION_DISPOSITION_CONTINUE_SEARCH


@declare_api("ntdll", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
@export_name("__C_specific_handler")
def ntdll_C_specific_handler(guest, ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext):
    """x64 kernel32 的同名导出转发到这里。"""
    return _EXCEPTION_DISPOSITION_CONTINUE_SEARCH


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_UINT32, ())
def ___lc_codepage_func(guest):
    return PERSONA_CODE_PAGE


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ())
def ___mb_cur_max_func(guest):
    return 1


def _int32(value):
    return value.to_bytes(4, "little")


def _pointer(guest, value):
    return value.to_bytes(guest.pointer_size, "little")


@declare_data_export("msvcrt")
def _fmode(guest):
    return _int32(0)


@declare_data_export("msvcrt")
def _commode(guest):
    return _int32(0)


@declare_data_export("msvcrt")
def _adjust_fdiv(guest):
    """VC6 CRT 入口经导入槽读这个变量（是否需要 Pentium FDIV 补偿）；persona 的处理器没有该缺陷。"""
    return _int32(0)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ())
def __p__fmode(guest):
    """返回与数据导出 _fmode 同一个变量的地址。"""
    return guest.module_installer.resolve_export(guest.find_module("msvcrt"), "_fmode")


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_INT32, hex_text),))
def _set_fmode(guest, mode):
    if mode not in (0x4000, 0x8000, 0x10000):
        return 22
    address = guest.module_installer.resolve_export(guest.find_module("msvcrt"), "_fmode")
    return 0 if guest.write_memory(address, _int32(mode)) else 22


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_INT32, decimal_text),))
@export_name("?_set_new_mode@@YAHH@Z")
def set_new_mode(guest, mode):
    if mode not in (0, 1):
        return -1
    previous = guest.crt_new_mode
    guest.crt_new_mode = mode
    return previous


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ())
def __p__commode(guest):
    return guest.module_installer.resolve_export(guest.find_module("msvcrt"), "_commode")


@declare_data_export("msvcrt")
def _acmdln(guest):
    return _pointer(guest, module_api.command_line_address(guest, 1))


@declare_data_export("msvcrt")
def __initenv(guest):
    """与 __getmainargs 交出的 env 是同一份表。"""
    return _pointer(guest, environment_vector(guest, 1))


@declare_data_export("msvcrt")
def __winitenv(guest):
    return _pointer(guest, environment_vector(guest, 2))


@declare_data_export("msvcrt")
def _environ(guest):
    return _pointer(guest, environment_vector(guest, 1))


@declare_data_export("msvcrt")
def _wenviron(guest):
    return _pointer(guest, environment_vector(guest, 2))


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ())
def __p__environ(guest):
    return guest.module_installer.resolve_export(guest.find_module("msvcrt"), "_environ")


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ())
def __p__wenviron(guest):
    return guest.module_installer.resolve_export(guest.find_module("msvcrt"), "_wenviron")


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ())
def __p___initenv(guest):
    return guest.module_installer.resolve_export(guest.find_module("msvcrt"), "__initenv")


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ())
def __p__acmdln(guest):
    return guest.module_installer.resolve_export(guest.find_module("msvcrt"), "_acmdln")


# 没有长度参数的串函数读到 NUL 为止，上限与 lstr* 族相同。
_MAX_STRING_CHARACTERS = 0x8000
# C 区域设置下的大小写折叠只覆盖 A-Z。
_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}


def _read_bounded(guest, address, character_width, limit):
    """读到 NUL 或满 limit 个字符为止，不要求在 limit 内终止；读不到返回 None。"""
    collected = bytearray()
    while len(collected) < limit * character_width:
        chunk = guest.read_memory(address + len(collected), character_width)
        if chunk is None:
            return None
        if not any(chunk):
            break
        collected += chunk
    return collected.decode("utf-16-le" if character_width == 2 else "latin-1", "replace")


def _compare_strings(guest, first, second, character_width, limit, fold_case):
    """按字符无符号值比较，只给符号；任一侧读不到时返回 0。"""
    left = _read_bounded(guest, first, character_width, limit)
    right = _read_bounded(guest, second, character_width, limit)
    if left is None or right is None:
        return 0
    if fold_case:
        left, right = left.translate(_ASCII_LOWER), right.translate(_ASCII_LOWER)
    return (left > right) - (left < right)


def _string_length(guest, address, character_width):
    text = guest.read_text(address, character_width, _MAX_STRING_CHARACTERS)
    return 0 if text is None else len(text)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_UINTPTR, ((TYPE_ANSI_TEXT, None),))
def strlen(guest, string):
    return _string_length(guest, string, 1)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_UINTPTR, ((TYPE_WIDE_TEXT, None),))
def wcslen(guest, string):
    return _string_length(guest, string, 2)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_ANSI_TEXT, None), (TYPE_ANSI_TEXT, None)))
def strcmp(guest, string1, string2):
    return _compare_strings(guest, string1, string2, 1, _MAX_STRING_CHARACTERS, False)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_ANSI_TEXT, None), (TYPE_UINTPTR, decimal_text)))
def strncmp(guest, string1, string2, count):
    return _compare_strings(guest, string1, string2, 1, count, False)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_ANSI_TEXT, None), (TYPE_ANSI_TEXT, None)))
def _stricmp(guest, string1, string2):
    return _compare_strings(guest, string1, string2, 1, _MAX_STRING_CHARACTERS, True)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_WIDE_TEXT, None), (TYPE_WIDE_TEXT, None)))
def _wcsicmp(guest, string1, string2):
    return _compare_strings(guest, string1, string2, 2, _MAX_STRING_CHARACTERS, True)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_WIDE_TEXT, None), (TYPE_WIDE_TEXT, None), (TYPE_UINTPTR, decimal_text)))
def _wcsnicmp(guest, string1, string2, count):
    return _compare_strings(guest, string1, string2, 2, count, True)


def _copy_string(guest, destination, source, character_width):
    text = guest.read_text(source, character_width, _MAX_STRING_CHARACTERS)
    if text is None:
        return 0
    return destination if guest.write_text(destination, text, character_width) else 0


def _find_character(guest, address, character, character_width, from_end):
    """终止符本身也参与查找：查 0 返回指向 NUL 的指针。"""
    text = guest.read_text(address, character_width, _MAX_STRING_CHARACTERS)
    if text is None:
        return 0
    mask = 0xFF if character_width == 1 else 0xFFFF
    searched = text + "\0"
    index = searched.rfind(chr(character & mask)) if from_end else searched.find(chr(character & mask))
    return 0 if index < 0 else address + index * character_width


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_POINTER, ansi_text), (TYPE_ANSI_TEXT, None)))
def strcpy(guest, destination, source):
    return _copy_string(guest, destination, source, 1)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_POINTER, wide_text), (TYPE_WIDE_TEXT, None)))
def wcscpy(guest, destination, source):
    return _copy_string(guest, destination, source, 2)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER,
             ((TYPE_POINTER, hex_text), (TYPE_ANSI_TEXT, None), (TYPE_UINTPTR, decimal_text)))
def strncpy(guest, destination, source, count):
    """源串不足 count 时补 NUL 到 count；够长时不写终止符。"""
    text = _read_bounded(guest, source, 1, count)
    if text is None:
        return 0
    content = text.encode("latin-1", "replace")
    return destination if guest.write_memory(destination, content + bytes(count - len(content))) else 0


def _append_string(guest, destination, source, character_width):
    first = guest.read_text(destination, character_width, _MAX_STRING_CHARACTERS)
    second = guest.read_text(source, character_width, _MAX_STRING_CHARACTERS)
    if first is None or second is None:
        return 0
    return destination if guest.write_text(destination + len(first) * character_width, second, character_width) else 0


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_POINTER, ansi_text), (TYPE_ANSI_TEXT, None)))
def strcat(guest, destination, source):
    return _append_string(guest, destination, source, 1)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_POINTER, wide_text), (TYPE_WIDE_TEXT, None)))
def wcscat(guest, destination, source):
    return _append_string(guest, destination, source, 2)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_ANSI_TEXT, None), (TYPE_INT32, hex_text)))
def strchr(guest, string, character):
    return _find_character(guest, string, character, 1, False)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_ANSI_TEXT, None), (TYPE_INT32, hex_text)))
def strrchr(guest, string, character):
    return _find_character(guest, string, character, 1, True)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_WIDE_TEXT, None), (TYPE_UINT32, hex_text)))
def wcschr(guest, string, character):
    return _find_character(guest, string, character, 2, False)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_WIDE_TEXT, None), (TYPE_UINT32, hex_text)))
def wcsrchr(guest, string, character):
    return _find_character(guest, string, character, 2, True)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_ANSI_TEXT, None), (TYPE_ANSI_TEXT, None)))
def strstr(guest, string, substring):
    """空子串返回原串起址。"""
    haystack = guest.read_text(string, 1, _MAX_STRING_CHARACTERS)
    needle = guest.read_text(substring, 1, _MAX_STRING_CHARACTERS)
    if haystack is None or needle is None:
        return 0
    index = haystack.find(needle)
    return 0 if index < 0 else string + index


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_INT32, hex_text),))
def isalnum(guest, c):
    """C 区域设置只认 ASCII 字母与数字；真实返回值是字符类掩码，调用方只看是否非零。"""
    return int(0 <= c < 0x80 and chr(c).isalnum())


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_UINT16, ((TYPE_UINT16, hex_text),))
def towlower(guest, c):
    return _ASCII_LOWER.get(c, c)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_ANSI_TEXT, None),))
def _strdup(guest, strSource):
    text = guest.read_text(strSource, 1, _MAX_STRING_CHARACTERS)
    if text is None:
        return 0
    address = memory_api.allocate_heap_bytes(guest, len(text) + 1)
    return address if address and guest.write_text(address, text, 1) else 0


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_ULONG_MAX = 0xFFFFFFFF


def _parse_integer(text, base):
    """跳过前导空白与可选符号，base 为 0 时按 0x / 0 前缀定进制；返回 (带符号值, 消耗的字符数)，没有数字时消耗为 0。"""
    cursor = len(text) - len(text.lstrip(" \t\n\v\f\r"))
    sign = -1 if text[cursor:cursor + 1] == "-" else 1
    cursor += text[cursor:cursor + 1] in ("+", "-")
    hexadecimal = text[cursor:cursor + 2].lower() == "0x" and text[cursor + 2:cursor + 3] in _HEX_DIGITS
    if base in (0, 16) and hexadecimal:
        base, cursor = 16, cursor + 2
    elif base == 0:
        base = 8 if text[cursor:cursor + 1] == "0" else 10
    start = cursor
    while cursor < len(text) and text[cursor].isascii() and text[cursor].isalnum() and int(text[cursor], 36) < base:
        cursor += 1
    return (0, 0) if cursor == start else (sign * int(text[start:cursor], base), cursor)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_ANSI_TEXT, None),))
def atoi(guest, str):
    text = guest.read_text(str, 1, _MAX_STRING_CHARACTERS)
    return 0 if text is None else _parse_integer(text, 10)[0]


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_WIDE_TEXT, None),))
def _wtoi(guest, str):
    text = guest.read_text(str, 2, _MAX_STRING_CHARACTERS)
    return 0 if text is None else _parse_integer(text, 10)[0]


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_UINT32,
             ((TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_INT32, decimal_text)))
def strtoul(guest, nptr, endptr, base):
    """负数按无符号取反；绝对值超出 ULONG_MAX 时返回 ULONG_MAX。endptr 指向第一个未消耗的字符，没有数字时指回 nptr。"""
    text = guest.read_text(nptr, 1, _MAX_STRING_CHARACTERS)
    value, consumed = (0, 0) if text is None else _parse_integer(text, base)
    if endptr:
        guest.write_pointer(endptr, nptr + consumed)
    return _ULONG_MAX if abs(value) > _ULONG_MAX else value & _ULONG_MAX


# MSVC rand 的线性同余参数：状态按 32 位回绕，输出取高 15 位。
_RANDOM_MULTIPLIER = 214013
_RANDOM_INCREMENT = 2531011


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_VOID, ((TYPE_UINT32, hex_text),))
def srand(guest, seed):
    guest.random_seed = seed
    return None


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ())
def rand(guest):
    guest.random_seed = (guest.random_seed * _RANDOM_MULTIPLIER + _RANDOM_INCREMENT) & 0xFFFFFFFF
    return (guest.random_seed >> 16) & 0x7FFF


# ── 格式化 ──────────────────────────────────────────────────────────────

_FORMAT_SPECIFICATION = re.compile(r"%(?P<flags>[-0]*)(?P<width>\d*)(?:\.(?P<precision>\d*))?"
                                   r"(?P<length>ll|l|h)?(?P<conversion>[A-Za-z%])")
_FORMAT_CONVERSIONS = frozenset("sSdiuxXcp%")
_NULL_STRING_TEXT = "(null)"


def _call_slots(guest, first_index):
    """可变参数从本次调用的第 first_index 个参数槽起。"""
    return lambda index: read_call_argument(guest, first_index + index)


def _va_list_slots(guest, va_list):
    """msvcrt 的 va_list 就是指向连续参数槽的指针，槽宽同栈槽：x86 四字节、x64 八字节。"""
    def read_slot(index):
        raw = guest.read_memory(va_list + index * guest.pointer_size, guest.pointer_size)
        return None if raw is None else int.from_bytes(raw, "little")
    return read_slot


def _next_argument(guest, read_slot, index, wide):
    """x86 上 64 位整数占两个槽，低半在前；x64 一律一槽。"""
    low = read_slot(index)
    if not wide or guest.pointer_size == 8 or low is None:
        return low, index + 1
    high = read_slot(index + 1)
    return (None if high is None else low | (high << 32)), index + 2


def _convert_argument(guest, conversion, length, precision, value, wide_function):
    if conversion in "di":
        bits = 16 if length == "h" else 64 if length == "ll" else 32
        value &= (1 << bits) - 1
        value -= (1 << bits) if value >> (bits - 1) else 0
        digits = str(abs(value)).zfill(precision or 0)
        return f"-{digits}" if value < 0 else digits
    if conversion in "uxX":
        bits = 16 if length == "h" else 64 if length == "ll" else 32
        value &= (1 << bits) - 1
        text = {"u": f"{value}", "x": f"{value:x}", "X": f"{value:X}"}[conversion]
        return text.zfill(precision or 0)
    if conversion == "p":
        return f"{value & ((1 << (guest.pointer_size * 8)) - 1):0{guest.pointer_size * 2}X}"
    if conversion == "c":
        wide = length == "l" or (wide_function and length != "h")
        return chr(value & (0xFFFF if wide else 0xFF))
    # %s 取调用函数本身的字符宽度，%S 取相反宽度；l 修饰强制宽串，h 修饰强制窄串。
    natural = wide_function if conversion == "s" else not wide_function
    wide = True if length == "l" else False if length == "h" else natural
    if not value:
        return _NULL_STRING_TEXT
    limit = _MAX_STRING_CHARACTERS if precision is None else precision
    text = _read_bounded(guest, value, 2 if wide else 1, limit)
    return text if text is not None else ""


def _format_text(guest, format_text, read_slot, wide_function):
    """按格式串展开可变参数；遇到不支持的转换或读不到的参数就停在那里，交出已展开的部分并记覆盖缺口。"""
    output, cursor, index = [], 0, 0
    while True:
        percent = format_text.find("%", cursor)
        if percent < 0:
            output.append(format_text[cursor:])
            return "".join(output)
        output.append(format_text[cursor:percent])
        match = _FORMAT_SPECIFICATION.match(format_text, percent)
        if match is None or match["conversion"] not in _FORMAT_CONVERSIONS:
            shown = match.group(0) if match is not None else format_text[percent:percent + 2]
            guest.record_coverage_gap(f"printf-family conversion {shown} is not modelled; output stops before it")
            return "".join(output)
        cursor = match.end()
        if match["conversion"] == "%":
            output.append("%")
            continue
        value, index = _next_argument(guest, read_slot, index, match["length"] == "ll")
        if value is None:
            guest.record_coverage_gap("a printf-family argument is unreadable; output stops before it")
            return "".join(output)
        precision = None if match["precision"] is None else int(match["precision"] or 0)
        piece = _convert_argument(guest, match["conversion"], match["length"], precision, value, wide_function)
        output.append(_pad(piece, match["flags"], int(match["width"] or 0),
                           match["conversion"] in "diuxXp" and precision is None))


def _pad(piece, flags, width, zero_allowed):
    if len(piece) >= width:
        return piece
    if "-" in flags:
        return piece.ljust(width)
    if "0" in flags and zero_allowed:
        sign = "-" if piece.startswith("-") else ""
        return sign + piece[len(sign):].zfill(width - len(sign))
    return piece.rjust(width)


def _printf_output(guest, format, read_slot):
    text = guest.read_text(format, 1, _MAX_STRING_CHARACTERS)
    return None if text is None else _format_text(guest, text, read_slot, False).encode("latin-1", "replace")


def _write_truncated(guest, buffer, count, output):
    """输出不超过 count 时照常返回长度，恰好等于 count 时不写终止符；超出时只写前 count 个字符并返回 -1。"""
    if output is None:
        return -1
    if len(output) > count:
        guest.write_memory(buffer, output[:count])
        return -1
    terminator = b"\0" if len(output) < count else b""
    return len(output) if guest.write_memory(buffer, output + terminator) else -1


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, ansi_text), (TYPE_ANSI_TEXT, None)))
def sprintf(guest, buffer, format):
    output = _printf_output(guest, format, _call_slots(guest, 2))
    return -1 if output is None or not guest.write_memory(buffer, output + b"\0") else len(output)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, ansi_text), (TYPE_UINTPTR, decimal_text), (TYPE_ANSI_TEXT, None)))
def _snprintf(guest, buffer, count, format):
    return _write_truncated(guest, buffer, count, _printf_output(guest, format, _call_slots(guest, 3)))


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, ansi_text), (TYPE_UINTPTR, decimal_text), (TYPE_ANSI_TEXT, None),
              (TYPE_POINTER, hex_text)))
def _vsnprintf(guest, buffer, count, format, argptr):
    return _write_truncated(guest, buffer, count, _printf_output(guest, format, _va_list_slots(guest, argptr)))


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text)))
def _vscprintf(guest, format, argptr):
    output = _printf_output(guest, format, _va_list_slots(guest, argptr))
    return -1 if output is None else len(output)


def _print_to_stream(guest, format, read_slot):
    output = _printf_output(guest, format, read_slot)
    if output is None:
        return -1
    guest.api_output = output.decode("latin-1")
    return len(output)


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_ANSI_TEXT, None)))
def fprintf(guest, stream, format):
    return _print_to_stream(guest, format, _call_slots(guest, 2))


@declare_api("msvcrt", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_ANSI_TEXT, None), (TYPE_POINTER, hex_text)))
def vfprintf(guest, stream, format, argptr):
    return _print_to_stream(guest, format, _va_list_slots(guest, argptr))


# wsprintf 的输出上限是 1024 个字符（含终止符）。
_WSPRINTF_MAX_CHARACTERS = 1024


@declare_api("user32", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, ansi_text), (TYPE_ANSI_TEXT, None)))
def wsprintfA(guest, lpOut, lpFmt):
    """可变参数，调用方清栈：签名库把它登记成 stdcall，回退会多弹两个参数槽，所以必须由 handler 分派。
    返回写入的字符数（不含终止符）。"""
    output = _printf_output(guest, lpFmt, _call_slots(guest, 2))
    if output is None:
        return 0
    output = output[:_WSPRINTF_MAX_CHARACTERS - 1]
    return len(output) if guest.write_memory(lpOut, output + b"\0") else 0


@declare_api("user32", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, wide_text), (TYPE_WIDE_TEXT, None)))
def wsprintfW(guest, lpOut, lpFmt):
    """宽字符版：%s 是宽串、%S 是窄串，其余与 wsprintfA 相同。"""
    text = guest.read_text(lpFmt, 2, _MAX_STRING_CHARACTERS)
    if text is None:
        return 0
    output = _format_text(guest, text, _call_slots(guest, 2), True)[:_WSPRINTF_MAX_CHARACTERS - 1]
    return len(output) if guest.write_text(lpOut, output, 2) else 0


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_VOID, ((TYPE_INT32, decimal_text),))
def _set_app_type(guest, app_type):
    return None


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_POINTER, ())
def __p___argc(guest):
    return _static_bytes(guest, ("ucrtbased", "argc"), bytes(4))


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_POINTER, ())
def __p___argv(guest):
    return _static_bytes(guest, ("ucrtbased", "argv_pointer"), bytes(guest.pointer_size))


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_POINTER, ())
@export_name("__p__commode")
def ucrt_commode(guest):
    return _static_bytes(guest, ("ucrtbased", "commode"), bytes(4))


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_POINTER, ())
@export_name("__p__fmode")
def ucrt_fmode(guest):
    return _static_bytes(guest, ("ucrtbased", "fmode"), _int32(0x4000))


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_INT32, hex_text),))
@export_name("_set_fmode")
def ucrt_set_fmode(guest, mode):
    if mode not in (0x4000, 0x8000, 0x10000):
        return 22
    return 0 if guest.write_memory(ucrt_fmode(guest), _int32(mode)) else 22


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_INT32, decimal_text),))
@export_name("_set_new_mode")
def ucrt_set_new_mode(guest, mode):
    if mode not in (0, 1):
        return -1
    previous = guest.ucrt_new_mode
    guest.ucrt_new_mode = mode
    return previous


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_INT32, decimal_text),))
def _configthreadlocale(guest, mode):
    previous = guest.ucrt_thread_locale
    if mode not in (0, 1, 2):
        return -1
    if mode:
        guest.ucrt_thread_locale = mode
    return previous


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_INT32, decimal_text),))
def _configure_narrow_argv(guest, mode):
    if mode not in (0, 1, 2):
        return 22
    vector = 0 if mode == 0 else _string_vector(
        guest, ("ucrtbased", "argv"), [guest.filesystem["module_path"]], 1)
    if mode and not vector:
        return 12
    guest.write_memory(__p___argc(guest), _int32(int(mode != 0)))
    guest.write_pointer(__p___argv(guest), vector)
    return 0


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_POINTER, ())
def _get_initial_narrow_environment(guest):
    return _string_vector(guest, ("ucrtbased", "environ"),
                          [f"{name}={value}" for name, value in process_api.ENVIRONMENT_VALUES.items()], 1)


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ())
def _initialize_narrow_environment(guest):
    return 0 if _get_initial_narrow_environment(guest) else -1


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_UINT32, decimal_text),))
def __acrt_iob_func(guest, index):
    # UCRT FILE is an opaque pointer-sized placeholder, not the legacy MSVCRT _iobuf.
    if index >= _STANDARD_STREAMS:
        return 0
    address = _static_bytes(guest, ("ucrtbased", "iob"), bytes(_STANDARD_STREAMS * guest.pointer_size))
    return address + index * guest.pointer_size if address else 0


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_UINT64, hex_text), (TYPE_POINTER, hex_text), (TYPE_ANSI_TEXT, None),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def __stdio_common_vfprintf(guest, options, stream, format, locale, arglist):
    # Legacy wide specifiers and floating-point rounding do not change this narrow integer/string subset.
    if options & ~0x24 or locale:
        guest.unsupported_api = "UCRT formatted output options/locales are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return -1
    return _print_to_stream(guest, format, _va_list_slots(guest, arglist))


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def _initialize_onexit_table(guest, table):
    size = 3 * guest.pointer_size
    if not table or not guest.can_write_memory(table, size):
        return -1
    return 0 if guest.write_memory(table, bytes(size)) else -1


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def _register_onexit_function(guest, table, function):
    size = guest.pointer_size
    state = _read_onexit_table(guest, table)
    if not state["status"]:
        return -1
    first, last = state["first"], state["last"]
    content = guest.read_memory(first, last - first) if last != first else b""
    if content is None:
        return -1
    address = memory_api.allocate_heap_bytes(guest, len(content) + size)
    if not address or not guest.write_memory(address, content + _pointer(guest, function)):
        return -1
    guest.write_memory(table, b"".join(_pointer(guest, value) for value in (
        address, address + len(content) + size, address + len(content) + size)))
    if first:
        memory_api.free(guest, first)
    return 0


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def _execute_onexit_table(guest, table):
    state = _read_onexit_table(guest, table)
    if not state["status"]:
        return -1
    guest.execution_kernel.request_guest_calls(_run_onexit_table(guest, table))
    return 0


def _read_onexit_table(guest, table):
    size = guest.pointer_size
    raw = guest.read_memory(table, 3 * size) if table else None
    if raw is None or not guest.can_write_memory(table, 3 * size):
        return {"status": False}
    first, last, end = [int.from_bytes(raw[offset:offset + size], "little") for offset in range(0, len(raw), size)]
    if not first <= last <= end or (last - first) % size:
        return {"status": False}
    return {"status": True, "first": first, "last": last}


def _run_onexit_table(guest, table):
    size = guest.pointer_size
    while True:
        state = _read_onexit_table(guest, table)
        if not state["status"]:
            guest.unsupported_api = "the CRT onexit table became invalid while callbacks were executing"
            guest.record_coverage_gap(guest.unsupported_api)
            return {}
        first, last = state["first"], state["last"]
        if first == last:
            guest.write_memory(table, bytes(3 * size))
            if first:
                memory_api.free(guest, first)
            return {"result": 0}
        function = guest.read_pointer(last - size)
        if function is None:
            guest.unsupported_api = "the CRT onexit callback is unreadable"
            guest.record_coverage_gap(guest.unsupported_api)
            return {}
        guest.write_pointer(table + size, last - size)
        if function:
            yield function


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def _crt_atexit(guest, function):
    guest.ucrt_exit_callbacks.append(function)
    return 0


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_POINTER, hex_text),))
def _crt_at_quick_exit(guest, function):
    guest.unsupported_api = "CRT quick-exit callback execution is not modelled"
    guest.record_coverage_gap(guest.unsupported_api)
    return -1


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def _register_thread_local_exe_atexit_callback(guest, function):
    if function:
        guest.unsupported_api = "CRT TLS exit callbacks requiring DLL_THREAD_DETACH arguments are not modelled"
        guest.record_coverage_gap(guest.unsupported_api)


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_VOID, ())
@export_name("_cexit")
def ucrt_cexit(guest):
    guest.execution_kernel.request_guest_calls(_run_exit_callbacks(guest, guest.ucrt_exit_callbacks))


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_VOID, ((TYPE_INT32, decimal_text),))
@export_name("exit")
def ucrt_exit(guest, status):
    guest.execution_kernel.request_guest_calls(_run_process_exit(guest, guest.ucrt_exit_callbacks, status))


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_VOID, ())
def _c_exit(guest):
    return None


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_VOID, ())
def terminate(guest):
    return _end_process(guest, 3)


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def _seh_filter_exe(guest, code, pointers):
    return _EXCEPTION_CONTINUE_SEARCH


@declare_api("ucrtbased", CONVENTION_CDECL, TYPE_INT32, ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def _seh_filter_dll(guest, code, pointers):
    return _EXCEPTION_CONTINUE_SEARCH


@declare_api("vcruntime140d", CONVENTION_CDECL, TYPE_UINT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, wide_text), (TYPE_UINT32, decimal_text)))
def __vcrt_GetModuleFileNameW(guest, module, filename, size):
    return module_api.GetModuleFileNameW(guest, module, filename, size)


@declare_api("vcruntime140d", CONVENTION_CDECL, TYPE_POINTER, ((TYPE_WIDE_TEXT, None),))
def __vcrt_GetModuleHandleW(guest, name):
    return module_api.GetModuleHandleW(guest, name)


@declare_api("vcruntime140d", CONVENTION_CDECL, TYPE_POINTER,
             ((TYPE_WIDE_TEXT, None), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text)))
def __vcrt_LoadLibraryExW(guest, name, file, flags):
    return module_api.LoadLibraryExW(guest, name, file, flags)


@declare_api("vcruntime140d", CONVENTION_CDECL, TYPE_POINTER, ())
def __current_exception(guest):
    return _static_bytes(guest, ("vcruntime140d", "exception"), bytes(guest.pointer_size))


@declare_api("vcruntime140d", CONVENTION_CDECL, TYPE_POINTER, ())
def __current_exception_context(guest):
    return _static_bytes(guest, ("vcruntime140d", "exception_context"), bytes(guest.pointer_size))


@declare_api("vcruntime140d", CONVENTION_CDECL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def __std_type_info_destroy_list(guest, root):
    if guest.read_memory(root, 2 * guest.pointer_size) != bytes(2 * guest.pointer_size):
        guest.unsupported_api = "destroying a nonempty VCRUNTIME type-info list is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)


@declare_api("vcruntime140d", CONVENTION_CDECL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def __C_specific_handler_noexcept(guest, record, frame, context, dispatcher):
    return _EXCEPTION_DISPOSITION_CONTINUE_SEARCH
