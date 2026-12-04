import ctypes
import time
import traceback
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
from capstone.x86 import (
    X86_INS_CMP,
    X86_INS_DEC,
    X86_INS_JE,
    X86_INS_JMP,
    X86_INS_JNE,
    X86_INS_NOP,
    X86_INS_SUB,
    X86_INS_TEST,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_EIP,
    X86_REG_ESP,
    X86_REG_RIP,
    X86_REG_RSP,
)
from unicorn import (
    UC_ERR_EXCEPTION,
    UC_ERR_FETCH_PROT,
    UC_ERR_FETCH_UNMAPPED,
    UC_ERR_INSN_INVALID,
    UC_ERR_READ_PROT,
    UC_ERR_READ_UNMAPPED,
    UC_ERR_WRITE_PROT,
    UC_ERR_WRITE_UNMAPPED,
    UC_HOOK_BLOCK,
    UC_HOOK_INSN,
    UC_HOOK_INSN_INVALID,
    UC_HOOK_INTR,
    UC_HOOK_MEM_INVALID,
    UC_PROT_EXEC,
    UcError,
    x86_const,
)
from unicorn.unicorn_py3.unicorn import uccallback, uclib
from unicorn.x86_const import UC_X86_INS_CPUID, UC_X86_INS_RDTSC, UC_X86_INS_RDTSCP, UC_X86_INS_SYSCALL

from emulate.dispatch import TYPE_VOID, ApiDispatcher
from emulate.guest import (
    NON_COUNTER_REGISTERS,
    PAGE_SIZE,
    PERSONA_CORE_COUNT,
    PERSONA_PROCESSOR_COUNT,
    PERSONA_PROCESSOR_NAME,
    PROCESS_STATE_EXITING,
    PROCESS_STATE_INTERRUPTED,
    PROCESS_STATE_RUNNING,
    PROCESS_STATE_TERMINATED,
    REGION_KIND_MODULE,
    REGISTER_NAMES,
    THREAD_STATE_TERMINATED,
)
from emulate.loader import GUEST_CALL_RETURN_OFFSET, call_guest_function, refresh_shared_user_data
from emulate.protocol import (
    EMULATION_TERMINAL_REASON_BLOCKED_SYSCALL,
    EMULATION_TERMINAL_REASON_EMU_STOP,
    EMULATION_TERMINAL_REASON_EXCEPTION,
    EMULATION_TERMINAL_REASON_IDLE_LOOP,
    EMULATION_TERMINAL_REASON_INSTRUCTION_LIMIT,
    EMULATION_TERMINAL_REASON_INVALID_INSTRUCTION,
    EMULATION_TERMINAL_REASON_MEMORY_FAULT,
    EMULATION_TERMINAL_REASON_NORMAL_EXIT,
    EMULATION_TERMINAL_REASON_STOP_ADDRESS,
    EMULATION_TERMINAL_REASON_UNKNOWN_API_SIGNATURE,
    EMULATION_TERMINAL_REASON_UNSUPPORTED_API,
    EMULATION_TERMINAL_REASON_WALL_LIMIT,
    encode_hex,
)
from emulate.threads import ThreadScheduler
from emulate.windows import process_api
from emulate.windows.exception_api import EXCEPTION_RETURN_OFFSET, ExceptionDispatcher

EXECUTION_SCOPE_PROCESS = "process"
EXECUTION_SCOPE_ROUTINE = "routine"

# 执行分块的目标指令数，允许最后一个基本块越过目标；块内不进入 Python。
CHUNK_INSTRUCTIONS = 0x40000
_CHUNK_TIMEOUT_MICROSECONDS = 2_000_000
_SOFTWARE_INTERRUPT_SYSCALL = 0x2E
# 支持的 CPU 向量统一投递，栈链与映像展开由架构分派器拥有。
_CPU_FAULT_VECTORS = {0x00: "divide error", 0x01: "debug trap", 0x03: "breakpoint", 0x04: "overflow",
                      0x05: "bound range exceeded", 0x06: "invalid opcode", 0x08: "double fault", 0x0C: "stack fault",
                      0x0D: "general protection fault"}

# 调用栈从栈顶向上扫描：只认紧跟在一条 call 指令之后的值，扫描深度与条数各有上限。
_STACK_SCAN_SLOTS = 512
_MAX_RETURN_ADDRESSES = 12
# x86 call 指令的全部可能长度：E8 rel32 为 5，FF /2 的寄存器、内存、带位移与 REX 形式落在 2–7。
# 从长到短认：REX 形式的尾部字节本身也是一条更短的 call（41 FF D3 的 FF D3 是 call rbx），前缀属于这条指令。
_CALL_LENGTHS = (7, 6, 5, 4, 3, 2)
_MAX_INSTRUCTION_BYTES = 15
_STACK_POINTER_REGISTERS = frozenset({X86_REG_RSP, X86_REG_ESP})
_INSTRUCTION_POINTER_REGISTERS = frozenset({X86_REG_RIP, X86_REG_EIP})

_FETCH_ERRORS = frozenset({UC_ERR_FETCH_PROT, UC_ERR_FETCH_UNMAPPED})
_MEMORY_ERRORS = frozenset({UC_ERR_READ_PROT, UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_PROT, UC_ERR_WRITE_UNMAPPED})

# 空转收敛按 modeled wait 的次数与墙钟判断，不使用指令计数。
_IDLE_WAIT_SECONDS = 5.0
_IDLE_WAIT_API_CALLS = 200
_IDLE_WAIT_APIS = frozenset({"kernel32.Sleep", "kernel32.SleepEx", "kernelbase.Sleep", "kernelbase.SleepEx",
                             "ntdll.NtDelayExecution", "ntdll.ZwDelayExecution"})

_DELAY_CHECK_INTERVAL_SECONDS = 0.5
_DELAY_MAX_LOOP_BLOCKS = 64
_DELAY_MIN_REMAINING_ITERATIONS = 1_000
_DELAY_RESIDUAL_ITERATIONS = 2
_ACCESS_FAULT_DETAILS = {UC_ERR_READ_UNMAPPED: "read from unmapped memory",
                         UC_ERR_WRITE_UNMAPPED: "write to unmapped memory",
                         UC_ERR_READ_PROT: "read from a page without read permission",
                         UC_ERR_WRITE_PROT: "write to a page without write permission"}


class _BlockCounter(ctypes.Structure):
    # 与 counter.c 共享的原生可变状态，唯一读者/owner 是 EmulationKernel。
    _fields_ = [("instructions", ctypes.c_uint64), ("limit", ctypes.c_uint64),
                ("error", ctypes.c_int), ("shared_write_pending", ctypes.c_uint8),
                ("control", ctypes.c_void_p), ("stop", ctypes.c_void_p),
                ("exports", ctypes.c_void_p), ("export_count", ctypes.c_uint64),
                ("observe_export", ctypes.c_void_p)]


_COUNTER_LIBRARY = ctypes.CDLL(str(Path(__file__).resolve().parents[3] / "runtime-deps/tools/emulate-counter.so"))
_COUNTER_LIBRARY.emulate_install_counter.argtypes = [ctypes.c_void_p, ctypes.POINTER(_BlockCounter),
                                                    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
_COUNTER_LIBRARY.emulate_install_counter.restype = ctypes.c_int
_COUNTER_LIBRARY.emulate_install_shared_code_guard.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(_BlockCounter), ctypes.POINTER(ctypes.c_size_t),
    ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64]
_COUNTER_LIBRARY.emulate_install_shared_code_guard.restype = ctypes.c_int


class EmulationKernel:
    """原生块入口累计静态指令数，执行分块边界回 Python 判断停止与收敛。
    导出调用与新增可执行块的首次取指都走同一条路——不可执行页的取指故障记录地址后停块，由这里分类。"""

    def __init__(self, guest):
        self.guest = guest
        self._invocation_thread_id = guest.current_thread_id
        self.dispatcher = ApiDispatcher(guest)
        self.disassembler = Cs(CS_ARCH_X86, CS_MODE_64 if guest.pointer_size == 8 else CS_MODE_32)
        # 读操作数要 detail；只在 API 分派时解一条指令，不进热路径。
        self.operand_disassembler = Cs(CS_ARCH_X86, CS_MODE_64 if guest.pointer_size == 8 else CS_MODE_32)
        self.operand_disassembler.detail = True
        self.program_counter_name = "rip" if guest.pointer_size == 8 else "eip"
        self.max_wall_seconds = 0.0
        self.stop_addresses = frozenset()
        self.instruction_limit = 0
        self.execution_scope = EXECUTION_SCOPE_PROCESS
        self._pending_guest_call = None
        self._guest_call_frames = []
        self.run_instructions = 0
        self.fault = None
        # 本块引擎报出的 UcError 错误码：进程内 emu_start 按 Unicorn 的方式把故障以同一 errno 抛给脚本。
        self.engine_errno = None
        self.hook_stop = None
        self.hook_fail_pc = None
        self.delay_check_time = 0.0
        self.outcome = None
        self.wall_ms = 0
        self.signature = ()
        self.signature_time = 0.0
        self.signature_api_calls = 0
        self.pending_exception = None
        self.exceptions = ExceptionDispatcher(self)
        self.thread_scheduler = ThreadScheduler(self)
        guest.exception_dispatcher = self.exceptions
        self._clock_hooks = []
        self._block_counter = _BlockCounter()
        self._shared_code_ranges = []
        self._module_hooks = []
        self._guest_exports = None
        callback_type = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_void_p)
        self._export_observer = uccallback(guest.uc, callback_type)(self._on_guest_export)
        self._block_counter.observe_export = ctypes.cast(self._export_observer, ctypes.c_void_p)
        self.module_hooks_dirty = False
        guest.execution_kernel = self
        self._hook_setup_error = None
        self._install_hooks()

    def install_shared_code_guard(self, base, size):
        handle = ctypes.c_size_t()
        status = _COUNTER_LIBRARY.emulate_install_shared_code_guard(
            self.guest.uc._uch, ctypes.byref(self._block_counter), ctypes.byref(handle), uclib.uc_hook_add,
            base, base + size - 1)
        if status:
            return {"status": status}
        self.guest.uc._callbacks[handle.value] = self._block_counter
        return {"status": 0, "hook": handle.value}

    def invalidate_shared_code(self, address, size):
        self._shared_code_ranges.append({"address": address, "size": size})
        self._block_counter.shared_write_pending = 1

    def _flush_shared_code(self):
        ranges = self._shared_code_ranges
        self._shared_code_ranges = []
        self._block_counter.shared_write_pending = 0
        for changed in ranges:
            self.guest.uc.ctl_remove_cache(changed["address"], changed["address"] + changed["size"])

    def _install_hooks(self):
        """全空间只安装原生块计数回调；Python 块回调限定于模块范围，接住并分派导出调用。"""
        guest = self.guest
        uc = guest.uc
        status = _COUNTER_LIBRARY.emulate_install_counter(uc._uch, ctypes.byref(self._block_counter),
                                                         uclib.uc_hook_add, uclib.uc_ctl, uclib.uc_emu_stop)
        if status:
            self._hook_setup_error = f"block counter hook unavailable: {UcError(status)}"
            guest.record_coverage_gap(self._hook_setup_error)
        uc.hook_add(UC_HOOK_MEM_INVALID, self._on_invalid_memory)
        uc.hook_add(UC_HOOK_INSN_INVALID, self._on_invalid_instruction)
        uc.hook_add(UC_HOOK_INTR, self._on_interrupt)
        uc.hook_add(UC_HOOK_INSN, self._on_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
        uc.hook_add(UC_HOOK_INSN, self._on_cpuid, None, 1, 0, UC_X86_INS_CPUID)
        if guest.pointer_size == 8:
            # Unicorn 2.1.4 supports these through its C API, but its Python instruction
            # whitelist omits them. Retain callbacks for the engine's lifetime; uccallback
            # propagates Python errors through emu_start just like the other Unicorn hooks.
            callback_type = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
            for instruction, callback in ((UC_X86_INS_RDTSC, self._on_rdtsc), (UC_X86_INS_RDTSCP, self._on_rdtscp)):
                native = uccallback(uc, callback_type)(lambda handle, data, callback=callback: callback(uc, data))
                handle = ctypes.c_size_t()
                status = uclib.uc_hook_add(uc._uch, ctypes.byref(handle), UC_HOOK_INSN, native, None,
                                          ctypes.c_uint64(1), ctypes.c_uint64(0), instruction)
                if status:
                    self._hook_setup_error = f"timestamp instruction hook unavailable: {UcError(status)}"
                    guest.record_coverage_gap(self._hook_setup_error)
                    break
                self._clock_hooks.append(native)
        self.refresh_module_hooks()
        # 停止地址走引擎的 exits：可以落在基本块中间，也不需要逐指令回调；开启后 emu_start 的 until 参数不再生效。
        uc.ctl_exits_enabled(True)

    def refresh_module_hooks(self):
        guest = self.guest
        addresses = sorted(address for address, slot in guest.export_slots.items() if slot.get("native_execution"))
        self._guest_exports = (ctypes.c_uint64 * len(addresses))(*addresses)
        self._block_counter.exports = ctypes.cast(self._guest_exports, ctypes.c_void_p)
        self._block_counter.export_count = len(addresses)
        for hook in self._module_hooks:
            guest.uc.hook_del(hook)
        self._module_hooks.clear()
        cursor = guest.layout["module_base"]
        libraries = sorted((region for region in guest.regions if region.get("native_execution")),
                           key=lambda region: region["base"])
        for region in libraries:
            if cursor < region["base"]:
                self._module_hooks.append(guest.uc.hook_add(UC_HOOK_BLOCK, self._on_module_block, None,
                                                            cursor, region["base"] - 1))
            cursor = region["base"] + region["size"]
        if cursor < guest.layout["module_limit"]:
            self._module_hooks.append(guest.uc.hook_add(UC_HOOK_BLOCK, self._on_module_block, None,
                                                        cursor, guest.layout["module_limit"] - 1))
        guest.uc.ctl_flush_tb()
        self.module_hooks_dirty = False

    def _on_guest_export(self, handle, address, size, user_data):
        guest = self.guest
        if guest.export_slots[address].get("service_boundary"):
            self._on_module_block(guest.uc, address, size, user_data)
            return
        guest.bump_counter("guest_export_observations")
        stack = guest.read_register("rsp" if guest.pointer_size == 8 else "esp")
        return_address = guest.read_pointer(stack)
        call = None if return_address is None else self._find_call_before(return_address)
        if call is not None:
            self._track_called_slot(call, address)
        guest.check_api_pointers()
        self.dispatcher.observe_guest_call(guest.export_slots[address], None if call is None else call.address)

    def _on_module_block(self, uc, address, size, user_data):
        """槽位地址上开始的基本块就是一次导出调用，就地分派并把 PC 改到返回地址。"""
        self.guest.bump_counter("module_block_callbacks")
        slot = self.dispatcher.find_slot(address)
        if slot is None:
            region = self.guest.find_region(address)
            if region is not None and region["region_kind"] == REGION_KIND_MODULE:
                self.guest.record_coverage_gap(f"synthetic DLL has no executable code at {encode_hex(address)}")
                self.hook_stop = (EMULATION_TERMINAL_REASON_UNKNOWN_API_SIGNATURE,
                                  "execution reached a synthetic DLL outside a service slot")
                uc.emu_stop()
            return
        guest = self.guest
        declaration = slot["declaration"]
        if declaration is None:
            name = f"{slot['module']}.{slot['name']}"
            guest.record_coverage_gap(f"{name} has no handler and no prototype for safe dispatch")
            self.hook_stop = (EMULATION_TERMINAL_REASON_UNKNOWN_API_SIGNATURE,
                              f"{name} has no handler and no offline prototype")
            uc.emu_stop()
            return
        guest.bump_counter("export_dispatches")
        stack_pointer = guest.read_register("rsp" if guest.pointer_size == 8 else "esp")
        return_address = guest.read_pointer(stack_pointer)
        call = None if return_address is None else self._find_call_before(return_address)
        if call is not None:
            self._track_called_slot(call, address)
        guest.check_api_pointers()
        libraries_before = {module["base"] for module in guest.module_installer.initialization_order}
        guest.write_register(self.program_counter_name,
                             self.dispatcher.dispatch(declaration, None if call is None else call.address))
        new_libraries = [module for module in guest.module_installer.initialization_order
                         if module["base"] not in libraries_before]
        if self._pending_guest_call is None and guest.unsupported_api is None and new_libraries:
            self.request_guest_calls(guest.module_installer.initialize_libraries(
                new_libraries))
        if self._pending_guest_call is not None:
            self._begin_api_calls()
        self.thread_scheduler.bind_wait_call(guest.api_calls[-1], declaration["return_type"] != TYPE_VOID)
        if guest.unsupported_api:
            self.hook_stop = (EMULATION_TERMINAL_REASON_UNSUPPORTED_API, guest.unsupported_api)
            self.hook_fail_pc = address if call is None else call.address
            uc.emu_stop()
        if guest.process_object["state"] == PROCESS_STATE_TERMINATED \
                or "exit_requested_code" in guest.threads[guest.current_thread_id]:
            uc.emu_stop()
        if self.module_hooks_dirty:
            uc.emu_stop()
        if self.thread_scheduler.yield_requested:
            uc.emu_stop()
        if self.pending_exception is not None:
            uc.emu_stop()

    # ── 故障与中断只记录现场并停块 ─────────────────────────────────────────

    def _on_invalid_memory(self, uc, access, address, size, value, user_data):
        self.fault = {"access": access, "address": address}
        return False

    def _on_invalid_instruction(self, uc, user_data):
        return False

    def _on_interrupt(self, uc, number, user_data):
        if number == _SOFTWARE_INTERRUPT_SYSCALL:
            resume = self._read_program_counter()
            self._dispatch_system_service(uc, resume - 2, resume, False)
            return
        codes = {0: 0xC0000094, 1: 0x80000004, 3: 0x80000003, 4: 0xC0000095,
                 5: 0xC000008C, 6: 0xC000001D}
        if number in codes:
            address = self._read_program_counter()
            if number == 3:
                address -= 1
                if self.guest.pointer_size == 4:
                    self.guest.write_register("eip", address)
            self.pending_exception = (codes[number], address, ())
            uc.emu_stop()
            return
        fault = _CPU_FAULT_VECTORS.get(number)
        described = f"CPU fault {encode_hex(number)} ({fault})" if fault is not None \
            else f"software interrupt {encode_hex(number)}"
        self.guest.record_coverage_gap(f"no guest exception delivery model for {described}")
        self.hook_stop = (EMULATION_TERMINAL_REASON_INVALID_INSTRUCTION,
                          f"the guest raised {described} and the emulator does not deliver it")
        uc.emu_stop()

    def _on_cpuid(self, uc, user_data):
        guest = self.guest
        leaf = guest.read_register("eax")
        subleaf = guest.read_register("ecx")
        cpu = (guest.thread_affinity_mask & -guest.thread_affinity_mask).bit_length() - 1
        values = None
        if leaf == 0:
            values = (0x1F, 0x756E6547, 0x6C65746E, 0x49656E69)
        elif leaf == 1:
            # Alder Lake identity; feature bits stay within the execution engine's supported subset.
            values = (0x90672, cpu << 24 | PERSONA_PROCESSOR_COUNT << 16 | 8 << 8, 0x4ED82203, 0x178BFBFD)
        elif leaf in (0xB, 0x1F):
            values = ((1, 2, 0x100, cpu) if subleaf == 0 else
                      (5, PERSONA_PROCESSOR_COUNT, 0x201, cpu) if subleaf == 1 else (0, 0, subleaf, cpu))
        elif leaf == 0x16:
            values = (3600, 5000, 100, 0)
        elif 0x80000002 <= leaf <= 0x80000004:
            brand = PERSONA_PROCESSOR_NAME.encode("ascii").ljust(48, b"\0")
            offset = (leaf - 0x80000002) * 16
            values = tuple(int.from_bytes(brand[index:index + 4], "little") for index in range(offset, offset + 16, 4))
        elif leaf == 4:
            caches = ((0x121, 0x1C0003F, 0x3F, 1), (0x122, 0x1C0003F, 0x3F, 1),
                      (0x143, 0x3C0003F, 0xFFF, 1))
            values = ((caches[subleaf][0] | (PERSONA_CORE_COUNT - 1) << 26, *caches[subleaf][1:])
                      if subleaf < len(caches) else (0, 0, 0, 0))
        elif 0x40000000 <= leaf < 0x50000000:
            values = (0, 0, 0, 0)
        if values is None:
            return False
        for name, value in zip(("eax", "ebx", "ecx", "edx"), values, strict=True):
            guest.write_register(name, value)
        return True

    def _on_rdtsc(self, uc, user_data):
        self.guest.bump_counter("timestamp_reads")
        self.guest.advance_clock_instructions(1)
        value = self.guest.timestamp_counter()
        self.guest.write_register("eax", value & 0xFFFFFFFF)
        self.guest.write_register("edx", value >> 32)
        return True

    def _on_rdtscp(self, uc, user_data):
        self._on_rdtsc(uc, user_data)
        mask = self.guest.thread_affinity_mask
        self.guest.write_register("ecx", (mask & -mask).bit_length() - 1)
        return True

    def stop_from_script(self):
        """进程内脚本的钩子调用 emu_stop：当前块停下后按 emu_stop 结束本次运行，不续跑下一块。"""
        self.hook_stop = (EMULATION_TERMINAL_REASON_EMU_STOP, "a script hook called emu_stop")
        self.guest.uc.emu_stop()

    def _on_syscall(self, uc, user_data):
        program_counter = self._read_program_counter()
        self._dispatch_system_service(uc, program_counter, program_counter + 2, True)

    def _dispatch_system_service(self, uc, program_counter, resume, syscall_instruction):
        guest = self.guest
        number = guest.read_register("eax")
        entry = guest.syscall_declarations.get(number)
        declaration = None if entry is None else entry["declaration"]
        if declaration is not None and declaration["handler"] is not None:
            # 系统调用的首参在 R10，栈帧不弹出；RCX / R11 是体系结构规定的返回 PC / flags。
            if guest.pointer_size == 8:
                guest.write_register("rcx", guest.read_register("r10"))
            guest.check_api_pointers()
            self.dispatcher.dispatch_system_service(declaration, program_counter)
            self.guest.api_calls[-1]["syscall"] = {"number": encode_hex(number), **entry["source"]}
            self.thread_scheduler.bind_wait_call(guest.api_calls[-1], declaration["return_type"] != TYPE_VOID)
            if guest.unsupported_api is not None:
                self.hook_stop = (EMULATION_TERMINAL_REASON_UNSUPPORTED_API, guest.unsupported_api)
                self.hook_fail_pc = program_counter
                uc.emu_stop()
                return
            if guest.pointer_size == 8 and syscall_instruction:
                guest.write_register("rcx", resume)
                guest.write_register("r11", guest.read_register("rflags"))
            guest.bump_counter("syscall_dispatches")
            if guest.process_object["state"] == PROCESS_STATE_TERMINATED \
                    or "exit_requested_code" in guest.threads[guest.current_thread_id]:
                uc.emu_stop()
            if self.thread_scheduler.yield_requested:
                uc.emu_stop()
            if self._pending_guest_call is not None:
                uc.emu_stop()
            return
        name = "unknown" if entry is None else entry["name"]
        guest.record_coverage_gap(f"syscall {hex(number)} ({name}) has no modelled handler")
        self.hook_fail_pc = self._read_program_counter()
        self.hook_stop = (EMULATION_TERMINAL_REASON_BLOCKED_SYSCALL,
                          f"syscall {hex(number)} ({name}) has no modelled handler; it is not forwarded to the host kernel")
        uc.emu_stop()

    # ── 执行循环 ───────────────────────────────────────────────────────────

    def run(self, max_wall_seconds, stop_addresses, instruction_limit, execution_scope):
        """例程返回结束本次调用；进程入口返回仍需完成线程及进程生命周期。"""
        started_at = time.monotonic()
        deadline = started_at + max_wall_seconds
        self.max_wall_seconds = max_wall_seconds
        self.stop_addresses = frozenset(stop_addresses)
        self.instruction_limit = instruction_limit
        self.execution_scope = execution_scope
        self._invocation_thread_id = self.guest.current_thread_id
        self.run_instructions = 0
        self.fault = None
        self.hook_stop = None
        self.outcome = None
        self.signature = ()
        self.signature_time = started_at
        self.delay_check_time = started_at
        self.signature_api_calls = len(self.guest.api_calls)
        self.guest.unsupported_api = None
        self.pending_exception = None
        self.guest.uc.ctl_set_exits([self.guest.return_sentinel, *stop_addresses])
        try:
            if self.guest.process_object["state"] != PROCESS_STATE_RUNNING:
                self._finish(EMULATION_TERMINAL_REASON_UNSUPPORTED_API,
                             "a terminated or interrupted guest process cannot start a new invocation",
                             self._read_program_counter(), None, None)
            elif self._hook_setup_error is not None:
                self._finish(EMULATION_TERMINAL_REASON_EXCEPTION, self._hook_setup_error,
                             self._read_program_counter(), None, None)
            else:
                self.begin_guest_calls(self.guest.module_installer.initialize_process())
                if self.guest.unsupported_api is not None:
                    self._finish(EMULATION_TERMINAL_REASON_UNSUPPORTED_API, self.guest.unsupported_api,
                                 self._read_program_counter(), None, None)
                else:
                    self._run_chunks(deadline)
        except Exception as error:
            # 引擎异常也是观测：精简类型与消息进 facts，完整 traceback 只进 diagnostics。
            self._finish(EMULATION_TERMINAL_REASON_EXCEPTION, f"{type(error).__name__}: {error}",
                         self._read_program_counter(), None, traceback.format_exc())
        finally:
            self.wall_ms = int((time.monotonic() - started_at) * 1000)
            initialization_incomplete = self.guest.module_installer.interrupt_initialization()
            unfinished = bool(self._guest_call_frames) or self._pending_guest_call is not None \
                or self.exceptions.dispatching or self.pending_exception is not None or initialization_incomplete
            if self.guest.process_object["state"] != PROCESS_STATE_TERMINATED and (
                    self.guest.process_object["state"] == PROCESS_STATE_EXITING
                    or self.execution_scope == EXECUTION_SCOPE_PROCESS
                    or self.outcome["terminal_reason"] != EMULATION_TERMINAL_REASON_NORMAL_EXIT and (
                        unfinished or any(thread["id"] != self._invocation_thread_id
                                          and thread["state"] != THREAD_STATE_TERMINATED
                                          for thread in self.guest.threads.values()))):
                self.guest.process_object["state"] = PROCESS_STATE_INTERRUPTED
            self.exceptions.abandon_dispatch(self.outcome["terminal_reason"], self.outcome["terminal_detail"])
            if self.outcome["terminal_reason"] != EMULATION_TERMINAL_REASON_NORMAL_EXIT \
                    or self.guest.process_object["state"] != PROCESS_STATE_RUNNING:
                self.thread_scheduler.abandon_thread_dispatches(self.outcome["terminal_reason"], self.outcome["terminal_detail"])
            self.abandon_guest_calls()
            self.pending_exception = None
        return self.outcome

    def _run_chunks(self, deadline):
        guest = self.guest
        while self.outcome is None:
            if guest.unsupported_api is not None:
                self._finish(EMULATION_TERMINAL_REASON_UNSUPPORTED_API, guest.unsupported_api,
                             self._read_program_counter(), None, None)
                return
            if guest.process_object["state"] == PROCESS_STATE_TERMINATED:
                detail = "the guest asked to end the process" if guest.process_exit_code is not None \
                    else "the last guest thread ended"
                self._finish(EMULATION_TERMINAL_REASON_NORMAL_EXIT, detail, None, None, None)
                return
            if guest.threads[guest.current_thread_id]["state"] == THREAD_STATE_TERMINATED:
                self.thread_scheduler.switch(True)
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._finish(EMULATION_TERMINAL_REASON_WALL_LIMIT,
                             f"the guest reached the {self.max_wall_seconds:g}s emulation wall clock", None, None,
                             None)
                return
            chunk_instructions = CHUNK_INSTRUCTIONS
            if self.instruction_limit:
                if self.run_instructions >= self.instruction_limit:
                    self._finish(EMULATION_TERMINAL_REASON_INSTRUCTION_LIMIT,
                                 f"the guest reached the {self.instruction_limit} instruction target "
                                 f"at a block boundary ({self.run_instructions} counted)", None, None,
                                 None)
                    return
                chunk_instructions = min(chunk_instructions, self.instruction_limit - self.run_instructions)
            self.fault = None
            self.engine_errno = None
            self.hook_stop = None
            self.hook_fail_pc = None
            guest.bump_counter("chunks")
            if self.module_hooks_dirty:
                self.refresh_module_hooks()
            self._execute_chunk(self._read_program_counter(), remaining, chunk_instructions)
            executed = self._block_counter.instructions
            guest.executed_instructions += executed
            self.run_instructions += executed
            guest.advance_clock_instructions(executed)
            if self.pending_exception is not None:
                exception = self.pending_exception
                self.pending_exception = None
                self.exceptions.begin_exception(*exception)
                continue
            program_counter = self._read_program_counter()
            reached_sentinel = program_counter == guest.return_sentinel
            reached_stop = program_counter in self.stop_addresses
            refresh_shared_user_data(guest)
            if self.outcome is not None:
                return
            if self.hook_stop is not None:
                self._finish(self.hook_stop[0], self.hook_stop[1],
                             program_counter if self.hook_fail_pc is None else self.hook_fail_pc, None, None)
                return
            if self._pending_guest_call is not None:
                self._begin_api_calls()
                continue
            if reached_stop:
                self._finish(EMULATION_TERMINAL_REASON_STOP_ADDRESS,
                             f"execution reached the requested stop address {encode_hex(program_counter)}", None, None,
                             None)
                return
            if self.thread_scheduler.yield_requested:
                self.thread_scheduler.switch(True)
                if guest.unsupported_api is not None:
                    self._finish(EMULATION_TERMINAL_REASON_UNSUPPORTED_API, guest.unsupported_api,
                                 self._read_program_counter(), None, None)
                    return
                continue
            if guest.process_object["state"] == PROCESS_STATE_TERMINATED:
                continue
            if guest.threads[guest.current_thread_id]["state"] == THREAD_STATE_TERMINATED:
                continue
            if reached_sentinel and self.exceptions.dispatching:
                self.exceptions.reject_incomplete_return()
                return
            thread = guest.threads[guest.current_thread_id]
            if reached_sentinel or "exit_requested_code" in thread:
                if reached_sentinel and self._guest_call_frames:
                    guest.unsupported_api = "the guest entry returned before its synchronous callbacks completed"
                    guest.record_coverage_gap(guest.unsupported_api)
                    continue
                if reached_sentinel and "exit_requested_code" not in thread \
                        and self.execution_scope == EXECUTION_SCOPE_ROUTINE \
                        and guest.current_thread_id == self._invocation_thread_id:
                    self._finish(EMULATION_TERMINAL_REASON_NORMAL_EXIT, "the emulated routine returned", None, None, None)
                    return
                if thread.get("detaching"):
                    guest.unsupported_api = "a guest thread exited before its detach callbacks completed"
                    guest.record_coverage_gap(guest.unsupported_api)
                    continue
                code = thread.pop("exit_requested_code", guest.read_register("eax"))
                self.abandon_guest_calls()
                self.exceptions.abandon_dispatch(EMULATION_TERMINAL_REASON_NORMAL_EXIT, "the guest thread ended")
                self.begin_guest_calls(self._finalize_thread(thread, code))
                continue
            if self.execution_scope == EXECUTION_SCOPE_PROCESS and not self.thread_scheduler.loader_locked() and any(
                    thread["id"] != guest.current_thread_id and thread["state"] != THREAD_STATE_TERMINATED
                    for thread in guest.threads.values()):
                self.thread_scheduler.switch()
                if guest.unsupported_api is not None:
                    self._finish(EMULATION_TERMINAL_REASON_UNSUPPORTED_API, guest.unsupported_api,
                                 self._read_program_counter(), None, None)
                    return
            self._observe_progress()

    def _execute_chunk(self, program_counter, remaining_seconds, chunk_instructions):
        """预算由原生块入口检查，Unicorn count 始终为 0，避免安装逐指令计数钩子。
        until 由引擎 exits 接管，PC 0 仍按未映射取指报告故障。"""
        timeout = min(int(remaining_seconds * 1_000_000), _CHUNK_TIMEOUT_MICROSECONDS)
        self._block_counter.instructions = 0
        self._block_counter.limit = chunk_instructions
        self._block_counter.error = 0
        try:
            self.guest.uc.emu_start(program_counter, 0, timeout, 0)
        except UcError as error:
            self._handle_engine_error(error)
        finally:
            self._flush_shared_code()
        if self._block_counter.error:
            self.engine_errno = self._block_counter.error
            self._finish(EMULATION_TERMINAL_REASON_EXCEPTION,
                         f"block instruction count unavailable: {UcError(self.engine_errno)}",
                         self._read_program_counter(), None, None)

    def _handle_engine_error(self, error):
        self.engine_errno = error.errno
        program_counter = self._read_program_counter()
        if error.errno in _FETCH_ERRORS and self.fault is not None:
            self._handle_fetch_trap(self.fault["address"])
            return
        if error.errno in _MEMORY_ERRORS:
            address = self.fault["address"] if self.fault is not None else None
            if address is not None:
                self.exceptions.begin_exception(0xC0000005, program_counter,
                                                (int(error.errno in (UC_ERR_WRITE_PROT, UC_ERR_WRITE_UNMAPPED)), address))
                return
            self._finish(EMULATION_TERMINAL_REASON_MEMORY_FAULT,
                         _ACCESS_FAULT_DETAILS.get(error.errno, "invalid memory access"), program_counter, address,
                         None)
            return
        if error.errno == UC_ERR_INSN_INVALID:
            # Unicorn rejects ICEBP instead of producing #DB. Its architectural effect is a
            # post-instruction debug trap; other invalid bytes remain fault-class exceptions.
            mapped_end = next((end + 1 for begin, end, permissions in self.guest.uc.mem_regions()
                               if begin <= program_counter <= end), program_counter)
            raw = self.guest.read_memory(program_counter, min(_MAX_INSTRUCTION_BYTES, mapped_end - program_counter))
            instruction = None if raw is None else next(self.disassembler.disasm(raw, program_counter, 1), None)
            if instruction is not None and instruction.mnemonic == "int1":
                resume = program_counter + instruction.size
                self.guest.write_register(self.program_counter_name, resume)
                self.exceptions.begin_exception(0x80000004, resume)
            else:
                self.exceptions.begin_exception(0xC000001D, program_counter)
            return
        detail = "the guest raised a CPU exception the emulator does not model" \
            if error.errno == UC_ERR_EXCEPTION else f"UcError: {error}"
        self._finish(EMULATION_TERMINAL_REASON_EXCEPTION, detail, program_counter, None, traceback.format_exc())

    def _handle_fetch_trap(self, address):
        guest = self.guest
        sentinel = guest.return_sentinel
        if address == sentinel + EXCEPTION_RETURN_OFFSET and self.exceptions.dispatching:
            self.exceptions.return_from_handler()
            return
        if address == sentinel + GUEST_CALL_RETURN_OFFSET and self._guest_call_frames:
            self._continue_guest_calls()
            return
        if sentinel <= address < sentinel + PAGE_SIZE:
            guest.write_register(self.program_counter_name, sentinel)
            return
        region = guest.find_region(address)
        if region is not None and region.get("system_image"):
            guest.record_coverage_gap(f"execution of mapped persona DLL bytes at {encode_hex(address)} is not modelled")
            self._finish(EMULATION_TERMINAL_REASON_UNKNOWN_API_SIGNATURE,
                         "persona DLL native code is not executed", address, address, None)
            return
        if region is not None and region["candidate"] and guest.effective_execute(guest.permissions_at(address)):
            guest.admit_execution_handoff(address)
            guest.write_register(self.program_counter_name, address)
            return
        self.exceptions.begin_exception(0xC0000005, address, (8, address))

    # ── 被调用的指针槽 ───────────────────────────────────────────────────────

    def _track_called_slot(self, call, export_address):
        """API 由 call [mem] 调到时，[mem] 就是样本存放这个导出地址的指针槽。分派时 call 已压栈，栈指针基址要加回一个指针宽度。"""
        instruction = next(self.operand_disassembler.disasm(bytes(call.bytes), call.address, 1), None)
        if instruction is None or not instruction.operands or instruction.operands[0].type != X86_OP_MEM:
            return
        slot = self._operand_memory_address(instruction, instruction.operands[0], self.guest.pointer_size)
        if slot is not None and self.guest.read_pointer(slot) == export_address:
            self.guest.track_api_pointer(slot, export_address)

    def _operand_memory_address(self, instruction, operand, stack_adjustment):
        memory = operand.mem
        if memory.segment:
            return None
        address = memory.disp
        if memory.base in _INSTRUCTION_POINTER_REGISTERS:
            address += instruction.address + instruction.size
        elif memory.base:
            address += self._read_capstone_register(instruction, memory.base)
            if memory.base in _STACK_POINTER_REGISTERS:
                address += stack_adjustment
        if memory.index:
            address += self._read_capstone_register(instruction, memory.index) * memory.scale
        return address & ((1 << (self.guest.pointer_size * 8)) - 1)

    def _read_capstone_register(self, instruction, register):
        return self.guest.uc.reg_read(getattr(x86_const, f"UC_X86_REG_{instruction.reg_name(register).upper()}"))

    def request_process_exit(self, exit_code, terminate=False):
        guest = self.guest
        if guest.process_object["state"] != PROCESS_STATE_RUNNING:
            guest.unsupported_api = "reentering guest process teardown is not modelled"
            guest.record_coverage_gap(guest.unsupported_api)
            return
        guest.process_object["state"] = PROCESS_STATE_EXITING
        self.exceptions.abandon_dispatch(EMULATION_TERMINAL_REASON_NORMAL_EXIT, "the guest process is exiting")
        self.thread_scheduler.terminate_other_threads(exit_code or 0)
        if terminate:
            process_api.release_process_resources(guest)
            self.thread_scheduler.complete_thread_exit(guest.threads[guest.current_thread_id], exit_code)
            guest.process_exit_code = exit_code & 0xFFFFFFFF
            guest.process_object["state"] = PROCESS_STATE_TERMINATED
        else:
            self.request_guest_calls(self._finalize_process(exit_code, exit_code))

    def _finalize_process(self, exit_code, thread_exit_code):
        guest = self.guest
        guest.process_object["state"] = PROCESS_STATE_EXITING
        yield from process_api.release_fiber_values(guest, tuple(guest.fiber_local_callbacks), False)
        if guest.unsupported_api is not None:
            return {}
        yield from guest.module_installer.finalize_libraries()
        if guest.unsupported_api is not None:
            return {}
        if any(value for thread in guest.threads.values() for value in thread["fiber_local_values"].values()):
            guest.unsupported_api = "FLS values recreated during process detach are not modelled"
            guest.record_coverage_gap(guest.unsupported_api)
            return {}
        process_api.release_process_resources(guest)
        for thread in guest.threads.values():
            code = thread_exit_code if thread["id"] == guest.current_thread_id else thread["exit_code"]
            self.thread_scheduler.complete_thread_exit(thread, code)
        if exit_code is not None:
            guest.process_exit_code = exit_code & 0xFFFFFFFF
        guest.process_object["state"] = PROCESS_STATE_TERMINATED
        return {}

    def _finalize_thread(self, thread, exit_code):
        guest = self.guest
        thread["detaching"] = True
        yield from process_api.release_fiber_values(guest, tuple(guest.fiber_local_callbacks), False, (thread,))
        if guest.unsupported_api is not None:
            return {}
        yield from guest.module_installer.finalize_thread_libraries()
        if guest.unsupported_api is not None:
            return {}
        if any(thread["fiber_local_values"].values()):
            guest.unsupported_api = "FLS values recreated during thread detach are not modelled"
            guest.record_coverage_gap(guest.unsupported_api)
            return {}
        if any(other is not thread and other["state"] != THREAD_STATE_TERMINATED
               for other in guest.threads.values()):
            self.thread_scheduler.complete_thread_exit(thread, exit_code)
        else:
            yield from self._finalize_process(None, exit_code)
        return {}

    def request_guest_calls(self, calls):
        self._pending_guest_call = calls

    def suspend_guest_calls(self):
        calls = self._guest_call_frames
        self._guest_call_frames = []
        return calls

    def resume_guest_calls(self, calls):
        self._guest_call_frames = calls

    def abandon_guest_calls(self):
        self._pending_guest_call = None
        self._guest_call_frames.clear()

    def _begin_api_calls(self):
        """分派已把 PC 与 SP 收尾到调用方，这一对就是整条调用链跑完后的恢复点。"""
        guest = self.guest
        frame = {
            "calls": self._pending_guest_call, "resume_address": self._read_program_counter(),
            "resume_stack_pointer": guest.read_register("rsp" if guest.pointer_size == 8 else "esp"),
            "api_call": guest.api_calls[-1],
        }
        if "result" in frame["api_call"]:
            frame["return_value"] = guest.read_register("rax" if guest.pointer_size == 8 else "eax")
        self._guest_call_frames.append(frame)
        self._pending_guest_call = None
        guest.api_calls[-1].pop("result", None)
        self._continue_guest_calls()

    def _continue_guest_calls(self):
        guest = self.guest
        frame = self._guest_call_frames[-1]
        try:
            entry_address = next(frame["calls"])
        except StopIteration as completed:
            self._guest_call_frames.pop()
            if "return_value" in frame and guest.unsupported_api is None \
                    and guest.process_object["state"] == PROCESS_STATE_RUNNING:
                value = completed.value["result"] if "result" in completed.value else frame["return_value"]
                guest.write_register("rax" if guest.pointer_size == 8 else "eax", value)
                frame["api_call"]["result"] = encode_hex(value)
            guest.write_register("rsp" if guest.pointer_size == 8 else "esp", frame["resume_stack_pointer"])
            guest.write_register(self.program_counter_name, frame["resume_address"])
            if "registers" in frame:
                for name, value in frame["registers"].items():
                    guest.write_register(name, value)
            if guest.unsupported_api is not None:
                self.hook_stop = (EMULATION_TERMINAL_REASON_UNSUPPORTED_API, guest.unsupported_api)
                call_site = frame.get("api_call", {}).get("call_site")
                self.hook_fail_pc = frame["resume_address"] if call_site is None else int(call_site, 16)
                guest.uc.emu_stop()
            elif self._pending_guest_call is not None:
                calls = self._pending_guest_call
                self._pending_guest_call = None
                self.begin_guest_calls(calls)
            return
        arguments = ()
        if isinstance(entry_address, dict):
            arguments = entry_address["arguments"]
            entry_address = entry_address["entry"]
        call_guest_function(guest, entry_address, frame["resume_stack_pointer"], arguments)
        guest.record_diagnostic(f"calling guest function {encode_hex(entry_address)}")

    def begin_guest_calls(self, calls):
        guest = self.guest
        names = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11") if guest.pointer_size == 8 else ("eax", "ecx", "edx")
        self._guest_call_frames.append({
            "calls": calls,
            "resume_address": self._read_program_counter(),
            "resume_stack_pointer": guest.read_register("rsp" if guest.pointer_size == 8 else "esp"),
            "registers": {name: guest.read_register(name) for name in names},
        })
        self._continue_guest_calls()

    # ── 空转收敛与延时快进 ─────────────────────────────────────────────────

    def _observe_progress(self):
        guest = self.guest
        signature = (len(guest.regions), guest.permission_changes, guest.execution_handoffs,
                     len(guest.delay_loop_skips), len(self.dispatcher.distinct_calls))
        now = time.monotonic()
        if signature != self.signature:
            self.signature = signature
            self.signature_time = now
            self.signature_api_calls = len(guest.api_calls)
            self.delay_check_time = now
            return
        elapsed = now - self.signature_time
        api_calls = len(guest.api_calls) - self.signature_api_calls
        if elapsed >= _IDLE_WAIT_SECONDS and api_calls >= _IDLE_WAIT_API_CALLS and all(
                call["name"] in _IDLE_WAIT_APIS for call in guest.api_calls[-_IDLE_WAIT_API_CALLS:]):
            self._finish(EMULATION_TERMINAL_REASON_IDLE_LOOP,
                         f"only modeled waits with no new analysis facts for {elapsed:.0f}s", None, None,
                         None)
            return
        if now - self.delay_check_time >= _DELAY_CHECK_INTERVAL_SECONDS:
            self.delay_check_time = now
            self._fast_forward_delay_loop()

    def _fast_forward_delay_loop(self):
        """以当前块入口为固定锚点，沿非零分支检查回到同一入口的完整循环。
        只接受同一计数器的递减、零比较和直接跳转；保留锚点到条件检查之间的计数相位。"""
        guest = self.guest
        anchor = self._read_program_counter()
        address = anchor
        blocks = {}
        executable = [(begin, end + 1) for begin, end, protection in guest.uc.mem_regions()
                      if protection & UC_PROT_EXEC]
        counter = None
        name = None
        step = 0
        guard_step = None
        exit_address = None
        flags_ready = False
        guard_needs_flags = False
        while address not in blocks:
            if len(blocks) >= _DELAY_MAX_LOOP_BLOCKS or address in self.stop_addresses \
                    or address == guest.return_sentinel or not any(begin <= address < end for begin, end in executable):
                return
            _, instruction_count, size = guest.uc.ctl_request_cache(address)
            if not size or not any(begin <= address and address + size <= end for begin, end in executable) \
                    or any(address <= stop < address + size for stop in self.stop_addresses):
                return
            content = guest.read_memory(address, size)
            if content is None:
                return
            instructions = list(self.operand_disassembler.disasm(content, address))
            if not instructions or len(instructions) != instruction_count \
                    or sum(item.size for item in instructions) != size:
                return
            blocks[address] = address + size
            next_address = address + size
            for item in instructions:
                # LOCK 或 REP 不属于可确认的普通寄存器算术，不能绕过原有的指令故障。
                if item.prefix[0] in (0xF0, 0xF2, 0xF3):
                    return
                if item.id == X86_INS_NOP:
                    continue
                operands = item.operands
                if item.id in (X86_INS_JMP, X86_INS_JE, X86_INS_JNE):
                    if item is not instructions[-1] or operands[0].type != X86_OP_IMM:
                        return
                    target = operands[0].imm
                    if item.id == X86_INS_JMP:
                        next_address = target
                    else:
                        if guard_step is not None:
                            return
                        guard_step = step
                        guard_needs_flags = not flags_ready
                        exit_address = next_address if item.id == X86_INS_JNE else target
                        next_address = target if item.id == X86_INS_JNE else next_address
                    continue
                if item.id not in (X86_INS_DEC, X86_INS_SUB, X86_INS_TEST, X86_INS_CMP) \
                        or operands[0].type != X86_OP_REG or operands[0].size not in (4, 8):
                    return
                if counter is None:
                    counter = operands[0]
                    name = item.reg_name(counter.reg)
                elif operands[0].reg != counter.reg:
                    return
                if item.id == X86_INS_DEC:
                    step += 1
                elif item.id == X86_INS_SUB:
                    if operands[1].type != X86_OP_IMM or operands[1].imm <= 0:
                        return
                    step += operands[1].imm
                elif not ((item.id == X86_INS_TEST and operands[1].type == X86_OP_REG
                           and operands[1].reg == counter.reg)
                          or (item.id == X86_INS_CMP and operands[1].type == X86_OP_IMM and operands[1].imm == 0)):
                    return
                flags_ready = True
            address = next_address
        if address != anchor or not step or guard_step is None \
                or any(begin <= exit_address < end for begin, end in blocks.items()):
            return
        if guest.pointer_size == 8:
            name = "r" + name[1:] if name.startswith("e") else name.removesuffix("d")
        if name not in REGISTER_NAMES[guest.architecture] or name in NON_COUNTER_REGISTERS:
            return
        before_value = guest.read_register(name) & ((1 << (counter.size * 8)) - 1)
        remaining, residue = divmod(before_value - guard_step, step)
        if residue or remaining < _DELAY_MIN_REMAINING_ITERATIONS \
                or (guard_needs_flags and guest.read_register("rflags" if guest.pointer_size == 8 else "eflags") & 0x40):
            return
        after_value = before_value % step + step * _DELAY_RESIDUAL_ITERATIONS
        guest.write_register(name, after_value)
        guest.delay_loop_skips.append({
            "anchor_pc": encode_hex(anchor), "counter_register": name,
            "before_value": encode_hex(before_value), "after_value": encode_hex(after_value),
            "skipped_iterations": (before_value - after_value) // step,
        })

    # ── 现场读取与收场 ─────────────────────────────────────────────────────

    def _read_program_counter(self):
        return self.guest.read_register(self.program_counter_name)

    def _finish(self, terminal_reason, terminal_detail, fail_pc, fail_address, formatted_traceback):
        """有故障 PC 的结局一并留下停止时的调用栈与触发指令，供读方从故障点往回查。"""
        if self.outcome is not None:
            return
        call_stack = trigger_instruction = None
        if fail_pc is not None:
            call_stack = self._collect_return_addresses()
            trigger_instruction = self._find_trigger_instruction(terminal_reason, fail_pc, fail_address, call_stack)
        self.outcome = {"terminal_reason": terminal_reason, "terminal_detail": terminal_detail,
                        "fail_pc": fail_pc, "fail_address": fail_address, "traceback": formatted_traceback,
                        "call_stack": call_stack, "trigger_instruction": trigger_instruction}

    def _find_trigger_instruction(self, terminal_reason, fail_pc, fail_address, call_stack):
        """返回 {address, instruction}；从现场认不出时为 None。
        取指故障与未知导入是被控制转移带过去的：栈顶恰是紧跟 call 的返回地址时，那条 call 就是触发指令；
        经 ret 或 jmp 过去的不在栈上留痕，认不出。其余故障由 fail_pc 处那条指令自己触发。"""
        if fail_pc == fail_address or terminal_reason == EMULATION_TERMINAL_REASON_UNKNOWN_API_SIGNATURE:
            stack_pointer = self.guest.read_register("rsp" if self.guest.pointer_size == 8 else "esp")
            if not call_stack or call_stack[0][0] != stack_pointer:
                return None
            call = self._find_call_before(call_stack[0][1])
            return {"address": call.address, "instruction": f"{call.mnemonic} {call.op_str}".strip()}
        raw = self.guest.read_memory(fail_pc, _MAX_INSTRUCTION_BYTES)
        if raw is None:
            return None
        instruction = next(self.disassembler.disasm(raw, fail_pc, 1), None)
        if instruction is None:
            return {"address": fail_pc, "instruction": f"undecodable bytes {raw.hex(' ')}"}
        return {"address": fail_pc, "instruction": f"{instruction.mnemonic} {instruction.op_str}".strip()}

    def _collect_return_addresses(self):
        """从栈顶向上扫描指针宽度的槽位，保留紧跟在一条 call 指令之后的值，返回 [(槽位地址, 返回地址)]。
        这是按字节事实找出的返回地址，不是按帧链展开：栈上残留的旧返回地址也会出现。"""
        guest = self.guest
        size = guest.pointer_size
        stack_pointer = guest.read_register("rsp" if size == 8 else "esp")
        region = guest.find_region(stack_pointer)
        if region is None:
            return []
        limit = min(region["base"] + region["size"], stack_pointer + _STACK_SCAN_SLOTS * size)
        raw = guest.read_memory(stack_pointer, limit - stack_pointer)
        found = []
        for offset in range(0, len(raw) - size + 1, size):
            address = int.from_bytes(raw[offset:offset + size], "little")
            if self._find_call_before(address) is not None:
                found.append((stack_pointer + offset, address))
                if len(found) == _MAX_RETURN_ADDRESSES:
                    break
        return found

    def _find_call_before(self, address):
        if not self.guest.effective_execute(self.guest.permissions_at(address)) or address < max(_CALL_LENGTHS):
            return None
        preceding = self.guest.read_memory(address - max(_CALL_LENGTHS), max(_CALL_LENGTHS))
        if preceding is None:
            return None
        for length in _CALL_LENGTHS:
            instruction = next(self.disassembler.disasm(preceding[-length:], address - length, 1), None)
            if instruction is not None and instruction.size == length and instruction.mnemonic == "call":
                return instruction
        return None

    def locate(self, address):
        """地址所在：模块名+偏移、区域类型与基址+偏移，或 unmapped。"""
        for module in self.guest.modules.values():
            if module["base"] <= address < module["base"] + module["size"]:
                return f"{module['name']}+{address - module['base']:#x}"
        region = self.guest.find_region(address)
        if region is None:
            return "unmapped"
        return f"{region['region_kind']} region {region['base']:#x}+{address - region['base']:#x}"
