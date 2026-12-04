import os
import re

EMULATION_ARCHITECTURE_X86 = "x86"
EMULATION_ARCHITECTURE_X64 = "x64"
EMULATION_ARCHITECTURES = frozenset({EMULATION_ARCHITECTURE_X86, EMULATION_ARCHITECTURE_X64})

EMULATION_API_DISPATCH_HANDLER = "handler"
EMULATION_API_DISPATCH_SIGNATURE_FALLBACK = "signature_fallback"
EMULATION_API_DISPATCH_GUEST_CODE = "guest_code"
EMULATION_API_DISPATCHES = frozenset({EMULATION_API_DISPATCH_HANDLER, EMULATION_API_DISPATCH_SIGNATURE_FALLBACK,
                                     EMULATION_API_DISPATCH_GUEST_CODE})

# 阶段准入的两种口径：只有 executed 带已观测的入口，写观察那一档交字节但不交入口。
EMULATION_BLOCK_ADMISSION_EXECUTED = "executed"
EMULATION_BLOCK_ADMISSION_WRITTEN_REGION = "written_region"
EMULATION_BLOCK_ADMISSIONS = frozenset({EMULATION_BLOCK_ADMISSION_EXECUTED,
                                        EMULATION_BLOCK_ADMISSION_WRITTEN_REGION})

EMULATION_FILE_RESOLUTION_PATH = "path"
EMULATION_FILE_RESOLUTION_NAME = "name"
EMULATION_FILE_RESOLUTION_CREATED = "created"
EMULATION_FILE_RESOLUTION_UNRESOLVED = "unresolved"
EMULATION_FILE_RESOLUTION_HANDLE_EXHAUSTED = "handle_exhausted"
EMULATION_FILE_RESOLUTIONS = frozenset({
    EMULATION_FILE_RESOLUTION_PATH, EMULATION_FILE_RESOLUTION_NAME, EMULATION_FILE_RESOLUTION_CREATED,
    EMULATION_FILE_RESOLUTION_UNRESOLVED, EMULATION_FILE_RESOLUTION_HANDLE_EXHAUSTED,
})

EMULATION_TERMINAL_REASON_NORMAL_EXIT = "normal_exit"
EMULATION_TERMINAL_REASON_WALL_LIMIT = "wall_limit"
EMULATION_TERMINAL_REASON_IDLE_LOOP = "idle_loop"
EMULATION_TERMINAL_REASON_MEMORY_FAULT = "memory_fault"
EMULATION_TERMINAL_REASON_INVALID_INSTRUCTION = "invalid_instruction"
EMULATION_TERMINAL_REASON_BLOCKED_SYSCALL = "blocked_syscall"
EMULATION_TERMINAL_REASON_UNKNOWN_API_SIGNATURE = "unknown_api_signature"
EMULATION_TERMINAL_REASON_EXCEPTION = "exception"
EMULATION_TERMINAL_REASON_UNHANDLED_EXCEPTION = "unhandled_exception"
EMULATION_TERMINAL_REASON_UNSUPPORTED_API = "unsupported_api"
# 以下三档只由进程内 emu_start 的 until、count 与脚本钩子里的 emu_stop 触发，进程入口的信封里不会出现。
EMULATION_TERMINAL_REASON_STOP_ADDRESS = "stop_address"
EMULATION_TERMINAL_REASON_INSTRUCTION_LIMIT = "instruction_limit"
EMULATION_TERMINAL_REASON_EMU_STOP = "emu_stop"
EMULATION_TERMINAL_REASONS = frozenset({
    EMULATION_TERMINAL_REASON_NORMAL_EXIT, EMULATION_TERMINAL_REASON_WALL_LIMIT,
    EMULATION_TERMINAL_REASON_IDLE_LOOP, EMULATION_TERMINAL_REASON_MEMORY_FAULT,
    EMULATION_TERMINAL_REASON_INVALID_INSTRUCTION, EMULATION_TERMINAL_REASON_BLOCKED_SYSCALL,
    EMULATION_TERMINAL_REASON_UNKNOWN_API_SIGNATURE, EMULATION_TERMINAL_REASON_EXCEPTION,
    EMULATION_TERMINAL_REASON_UNHANDLED_EXCEPTION, EMULATION_TERMINAL_REASON_UNSUPPORTED_API,
    EMULATION_TERMINAL_REASON_STOP_ADDRESS, EMULATION_TERMINAL_REASON_INSTRUCTION_LIMIT,
    EMULATION_TERMINAL_REASON_EMU_STOP,
})

# 故障地址只在这几种终止原因下是已取得事实；exception 的故障 PC 另按是否取得决定出现。
_FAIL_PC_REASONS = frozenset({
    EMULATION_TERMINAL_REASON_MEMORY_FAULT, EMULATION_TERMINAL_REASON_INVALID_INSTRUCTION,
    EMULATION_TERMINAL_REASON_BLOCKED_SYSCALL, EMULATION_TERMINAL_REASON_UNKNOWN_API_SIGNATURE,
    EMULATION_TERMINAL_REASON_UNHANDLED_EXCEPTION, EMULATION_TERMINAL_REASON_UNSUPPORTED_API,
})

POINTER_SIZES = {EMULATION_ARCHITECTURE_X86: 4, EMULATION_ARCHITECTURE_X64: 8}

_UNSAFE_FILE_NAME_CHARACTERS = re.compile(r"[^A-Za-z0-9._-]")


def encode_hex(value):
    return f"0x{value:x}"


def block_file_name(sequence, base_address):
    return f"block_{sequence}_{encode_hex(base_address)}.bin"


def guest_file_name(index, guest_path):
    base = _UNSAFE_FILE_NAME_CHARACTERS.sub("_", guest_path.replace("\\", "/").rsplit("/", 1)[-1])[:64]
    return f"guestfile_{index}_{base or 'unnamed'}"


def write_output_file(output_dir, file_name, content):
    with open(os.path.join(output_dir, file_name), "wb") as handle:
        handle.write(content)


def build_blocks(output_dir, captures):
    """captures 是 guest 按交付顺序给出的首末快照；字节在这里落盘，每份快照一个独立文件名，信封只留文件名。
    entry_offset 只在 executed 口径下出现——没有观测到的入口就不写，硬给 0 会让读方照着一个
    我方编出来的落点去读代码。writer 与 permissions 随各自采集时点出现。"""
    blocks = []
    for sequence, capture in enumerate(captures):
        file_name = block_file_name(sequence, capture["base_address"])
        write_output_file(output_dir, file_name, capture["content"])
        origin = {"base_address": encode_hex(capture["base_address"]), "architecture": capture["architecture"],
                  "permissions": capture["permissions"]}
        if "entry_offset" in capture:
            origin["entry_offset"] = encode_hex(capture["entry_offset"])
        block = {
            "sequence": sequence,
            "workspace_file_name": file_name,
            "final_snapshot": capture["final_snapshot"],
            "size": len(capture["content"]),
            "region_kind": capture["region_kind"],
            "admission": capture["admission"],
            "origin": origin,
        }
        block["api_pointers"] = [{**pointer, "offset": encode_hex(pointer["offset"])} for pointer in capture["api_pointers"]]
        if "writer" in capture:
            block["writer"] = {key: encode_hex(value) if key == "pc" else value
                               for key, value in capture["writer"].items()}
        blocks.append(block)
    return blocks


def build_guest_written_files(output_dir, written_files):
    """written_files 按 guest 收尾状态给出 {guest_path, projected, content}。"""
    records = []
    for index, written in enumerate(written_files):
        file_name = guest_file_name(index, written["guest_path"])
        write_output_file(output_dir, file_name, written["content"])
        records.append({"workspace_file_name": file_name, "guest_path": written["guest_path"],
                        "size": len(written["content"]), "projected": written["projected"]})
    return records


def build_envelope(outcome, facts, diagnostics, locate):
    """outcome 是内核的终止现场 {terminal_reason, terminal_detail, fail_pc, fail_address, traceback, call_stack,
    trigger_instruction}；locate 把 guest 地址说成所在模块或区域。已取得才有值的键按契约缺席，不写 null 占位。"""
    reason = outcome["terminal_reason"]
    facts["terminal_reason"] = reason
    facts["terminal_detail"] = outcome["terminal_detail"]
    if outcome["fail_pc"] is not None and (reason in _FAIL_PC_REASONS or reason == EMULATION_TERMINAL_REASON_EXCEPTION):
        facts["fail_pc"] = encode_hex(outcome["fail_pc"])
        facts["call_stack"] = [{"stack_address": encode_hex(slot), "return_address": encode_hex(address),
                                "location": locate(address)} for slot, address in outcome["call_stack"]]
        trigger = outcome["trigger_instruction"]
        if trigger is not None:
            facts["trigger_instruction"] = {"address": encode_hex(trigger["address"]),
                                            "instruction": trigger["instruction"],
                                            "location": locate(trigger["address"])}
    if reason == EMULATION_TERMINAL_REASON_MEMORY_FAULT and outcome["fail_address"] is not None:
        facts["fail_address"] = encode_hex(outcome["fail_address"])
    if outcome["traceback"] is not None:
        diagnostics["traceback"] = outcome["traceback"]
    return {"facts": facts, "diagnostics": diagnostics}
