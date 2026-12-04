# 函数 worker 入口：只依赖标准库与 L1 contract，不导入 engine 运行时。
import struct
import zlib
from pathlib import Path

from analyst.core.contract import TOOL_STATUS_LIMITED, TOOL_STATUS_OK

_RAW_CODE_CANDIDATE_KIND_CALL_POP_GETPC = "call_pop_getpc"
_RAW_CODE_CANDIDATE_KIND_XOR_LOOP = "xor_loop"
_RAW_CODE_CANDIDATE_KIND_ROLLING_XOR = "rolling_xor"
_RAW_CODE_CANDIDATE_KIND_ADD_SUB_NOT = "add_sub_not"
_RAW_CODE_CANDIDATE_KIND_RC4_KSA_HINT = "rc4_ksa_hint"
RAW_CODE_CANDIDATE_KINDS = frozenset({
    _RAW_CODE_CANDIDATE_KIND_CALL_POP_GETPC, _RAW_CODE_CANDIDATE_KIND_XOR_LOOP, _RAW_CODE_CANDIDATE_KIND_ROLLING_XOR,
    _RAW_CODE_CANDIDATE_KIND_ADD_SUB_NOT, _RAW_CODE_CANDIDATE_KIND_RC4_KSA_HINT})

# 每类候选与哈希各自的物理线：构造整片重复模式即可让候选无界膨胀，超出部分不交付并以 limited 说明。
_MAX_CANDIDATES_PER_KIND = 64

# (kind, pattern, mask, 原因)；mask 为 0 的位是立即数或寄存器编码通配位。
_DECODE_RULES = (
    (_RAW_CODE_CANDIDATE_KIND_CALL_POP_GETPC, b"\xe8\x00\x00\x00\x00\x58", b"\xff\xff\xff\xff\xff\xf8",
     "matched the call $+5 followed by pop reg self-locating byte pattern"),
    (_RAW_CODE_CANDIDATE_KIND_XOR_LOOP, b"\x30\x00\x40\xe2", b"\xff\x00\xff\xff",
     "matched x86 xor [reg], reg8 + inc eax + loop sequence"),
    (_RAW_CODE_CANDIDATE_KIND_XOR_LOOP, b"\x80\x30\x00", b"\xff\xff\x00", "matched x86 xor byte ptr [eax], imm8"),
    (_RAW_CODE_CANDIDATE_KIND_XOR_LOOP, b"\x31\x06\x83\xc6\x04", b"\xff\xff\xff\xff\xff",
     "matched x86 xor [esi], eax + add esi, 4"),
    (_RAW_CODE_CANDIDATE_KIND_XOR_LOOP, b"\x30\x01\x48\xff\xc1", b"\xff\xff\xff\xff\xff",
     "matched x64 xor [rcx], al + inc rcx"),
    (_RAW_CODE_CANDIDATE_KIND_ROLLING_XOR, b"\x32\x06\x46", b"\xff\xff\xff", "matched x86 xor al, [esi] + inc esi rolling XOR"),
    (_RAW_CODE_CANDIDATE_KIND_ADD_SUB_NOT, b"\x80\x06\x00", b"\xff\xff\x00", "matched x86 add byte ptr [esi], imm8"),
    (_RAW_CODE_CANDIDATE_KIND_ADD_SUB_NOT, b"\x80\x2e\x00", b"\xff\xff\x00", "matched x86 sub byte ptr [esi], imm8"),
    (_RAW_CODE_CANDIDATE_KIND_ADD_SUB_NOT, b"\xf6\x16", b"\xff\xff", "matched x86 not byte ptr [esi]"),
)
_RC4_SWAP = b"\x87\x04\x0a"
_RC4_COUNT_CUES = (b"\x3d\x00\x01\x00\x00", b"\xb9\x00\x01\x00\x00", b"\x68\x00\x01\x00\x00")
_RC4_WINDOW_BEFORE = 96
_RC4_WINDOW_AFTER = 99

# 反查表只给导航候选：命中常量不证明它被当作 API 哈希使用。
_API_NAMES_BY_MODULE = {
    "KERNEL32": (
        "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "GetModuleHandleA",
        "GetModuleHandleW", "FreeLibrary", "VirtualAlloc", "VirtualAllocEx", "VirtualFree", "VirtualProtect",
        "VirtualProtectEx", "VirtualQuery", "HeapAlloc", "HeapFree", "HeapCreate", "LocalAlloc", "GlobalAlloc",
        "CreateProcessA", "CreateProcessW", "CreateThread", "CreateRemoteThread", "OpenProcess", "TerminateProcess",
        "ExitProcess", "ExitThread", "WriteProcessMemory", "ReadProcessMemory", "QueueUserAPC", "ResumeThread",
        "GetThreadContext", "SetThreadContext", "CreateFileA", "CreateFileW", "ReadFile", "WriteFile", "CloseHandle",
        "DeleteFileA", "DeleteFileW", "FindFirstFileA", "FindFirstFileW", "FindNextFileA", "FindNextFileW",
        "GetFileSize", "MoveFileA", "MoveFileW", "CopyFileA", "CopyFileW", "SetFilePointer", "WinExec", "Sleep",
        "GetTickCount", "GetTickCount64", "QueryPerformanceCounter", "GetLastError", "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent", "OutputDebugStringA", "GetComputerNameA", "GetComputerNameW"),
    "NTDLL": (
        "LdrLoadDll", "LdrGetProcedureAddress", "RtlInitUnicodeString", "NtCreateThreadEx", "NtAllocateVirtualMemory",
        "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtReadVirtualMemory", "NtUnmapViewOfSection",
        "NtMapViewOfSection", "NtOpenSection", "NtCreateSection", "NtQueryInformationProcess",
        "NtSetInformationThread", "NtQuerySystemInformation", "ZwQueryInformationProcess"),
    "WS2_32": (
        "WSAStartup", "WSACleanup", "WSASocketA", "WSASocketW", "socket", "connect", "send", "recv", "bind", "listen",
        "accept", "closesocket", "inet_addr", "gethostbyname", "htons", "htonl"),
    "WININET": (
        "InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW", "InternetConnectA",
        "InternetConnectW", "InternetReadFile", "InternetCloseHandle", "HttpOpenRequestA", "HttpOpenRequestW",
        "HttpSendRequestA", "HttpSendRequestW"),
    "WINHTTP": (
        "WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest", "WinHttpSendRequest", "WinHttpReceiveResponse",
        "WinHttpReadData"),
    "ADVAPI32": (
        "RegOpenKeyExA", "RegOpenKeyExW", "RegSetValueExA", "RegSetValueExW", "RegQueryValueExA", "RegQueryValueExW",
        "RegCloseKey", "CryptAcquireContextA", "CryptCreateHash", "CryptHashData", "GetUserNameA", "GetUserNameW"),
    "USER32": ("MessageBoxA", "MessageBoxW", "FindWindowA", "FindWindowW", "GetForegroundWindow", "GetKeyState"),
    "SHELL32": ("ShellExecuteA", "ShellExecuteW"),
}
_MASK32 = 0xFFFFFFFF


def _compute_ror13_hash(name: bytes) -> int:
    value = 0
    for byte in name:
        value = ((((value >> 13) | (value << 19)) & _MASK32) + byte) & _MASK32
    return value


def _compute_djb2_hash(name: bytes) -> int:
    value = 5381
    for byte in name:
        value = (value * 33 + byte) & _MASK32
    return value


def _compute_sdbm_hash(name: bytes) -> int:
    value = 0
    for byte in name:
        value = ((value << 6) + (value << 16) - value + byte) & _MASK32
    return value


def _compute_fnv1a_hash(name: bytes) -> int:
    value = 0x811C9DC5
    for byte in name:
        value = ((value ^ byte) * 0x01000193) & _MASK32
    return value


def _compute_mult31_hash(name: bytes) -> int:
    value = 0
    for byte in name:
        value = (value * 31 + byte) & _MASK32
    return value


def _compute_rol5_add_hash(name: bytes) -> int:
    value = 0
    for byte in name:
        value = ((((value << 5) | (value >> 27)) & _MASK32) + byte) & _MASK32
    return value


_HASH_ALGORITHMS = {"ror13": _compute_ror13_hash, "djb2": _compute_djb2_hash, "sdbm": _compute_sdbm_hash, "crc32": zlib.crc32,
                    "fnv1a": _compute_fnv1a_hash, "mult31": _compute_mult31_hash, "rol5_add": _compute_rol5_add_hash}


_API_CANDIDATES_BY_HASH: dict[int, list[dict]] = {}
for _algorithm, _compute_hash in _HASH_ALGORITHMS.items():
    for _module, _names in _API_NAMES_BY_MODULE.items():
        for _name in _names:
            _API_CANDIDATES_BY_HASH.setdefault(_compute_hash(_name.encode("ascii")), []).append(
                {"algorithm": _algorithm, "api_name": f"{_module}.{_name}"})


def _find_masked(data: bytes, pattern: bytes, mask: bytes) -> list[int]:
    offsets = []
    position = data.find(pattern[:1])
    while 0 <= position <= len(data) - len(pattern):
        if all(data[position + index] & mask_byte == expected & mask_byte
               for index, (expected, mask_byte) in enumerate(zip(pattern, mask, strict=True))):
            offsets.append(position)
        position = data.find(pattern[:1], position + 1)
    return offsets


def collect_raw_code_signals(content_path: str) -> dict[str, object]:
    """ok/limited → {decode_stubs: [{candidate_kind, file_offset, reasons}], api_hashes: [{file_offset, value, candidates}]}；
    limited 另带 detail，说明哪类候选超过物理线后未交付。"""
    data = Path(content_path).read_bytes()
    reasons_by_candidate: dict[tuple[str, int], list[str]] = {}
    for stub_kind, pattern, mask, reason in _DECODE_RULES:
        for stub_offset in _find_masked(data, pattern, mask):
            reasons_by_candidate.setdefault((stub_kind, stub_offset), []).append(reason)
    position = data.find(_RC4_SWAP)
    while position >= 0:
        window = data[max(0, position - _RC4_WINDOW_BEFORE):position + _RC4_WINDOW_AFTER]
        if any(cue in window for cue in _RC4_COUNT_CUES):
            reasons_by_candidate.setdefault((_RAW_CODE_CANDIDATE_KIND_RC4_KSA_HINT, position), []).append(
                "a 0x100 count bound appears near an xchg swap instruction")
        position = data.find(_RC4_SWAP, position + 1)
    all_stubs = [{"candidate_kind": stub_kind, "file_offset": stub_offset, "reasons": reasons}
                 for (stub_kind, stub_offset), reasons in sorted(reasons_by_candidate.items(), key=lambda item: item[0][1])]
    decode_stubs = []
    truncated_kinds = []
    for kind in sorted(RAW_CODE_CANDIDATE_KINDS):
        candidates = [candidate for candidate in all_stubs if candidate["candidate_kind"] == kind]
        if len(candidates) > _MAX_CANDIDATES_PER_KIND:
            truncated_kinds.append(f"decode stub {kind}")
        decode_stubs.extend(candidates[:_MAX_CANDIDATES_PER_KIND])
    api_hashes = [{"file_offset": file_offset, "value": value, "candidates": _API_CANDIDATES_BY_HASH[value]}
                  for file_offset in range(0, len(data) - 3, 4)
                  if (value := struct.unpack_from("<I", data, file_offset)[0]) in _API_CANDIDATES_BY_HASH]
    if len(api_hashes) > _MAX_CANDIDATES_PER_KIND:
        truncated_kinds.append("API hash")
    result = {"status": TOOL_STATUS_OK, "decode_stubs": decode_stubs, "api_hashes": api_hashes[:_MAX_CANDIDATES_PER_KIND]}
    if truncated_kinds:
        result.update(status=TOOL_STATUS_LIMITED, detail=(
            f"{', '.join(truncated_kinds)} candidates exceed {_MAX_CANDIDATES_PER_KIND} per kind; only the first ones by file offset are listed; "
            "no candidates are listed for later positions, so this does not show that there are no hits there"))
    return result
