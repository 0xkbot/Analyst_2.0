import os
import sys
import tempfile

from unicorn import (
    UC_ERR_ARG,
    UC_ERR_EXCEPTION,
    UC_ERR_FETCH_UNMAPPED,
    UC_ERR_MAP,
    UC_MODE_32,
    UC_MODE_64,
    UC_PROT_ALL,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
)

from emulate.guest import PERSONA_PROFILE_DIRECTORY, PROCESS_STATE_RUNNING, REGION_KIND_VIRTUAL_ALLOC, REGISTER_NAMES, GuestState
from emulate.kernel import EXECUTION_SCOPE_ROUTINE, EmulationKernel
from emulate.loader import (
    WindowsUcError,
    install_loaded_file,
    install_process,
    map_subject,
    read_host_file,
    reject_unloadable_pe,
    start_thread,
    validate_portable_executable,
)
from emulate.protocol import (
    EMULATION_ARCHITECTURE_X64,
    EMULATION_ARCHITECTURE_X86,
    EMULATION_TERMINAL_REASON_BLOCKED_SYSCALL,
    EMULATION_TERMINAL_REASON_EMU_STOP,
    EMULATION_TERMINAL_REASON_EXCEPTION,
    EMULATION_TERMINAL_REASON_IDLE_LOOP,
    EMULATION_TERMINAL_REASON_INSTRUCTION_LIMIT,
    EMULATION_TERMINAL_REASON_INVALID_INSTRUCTION,
    EMULATION_TERMINAL_REASON_MEMORY_FAULT,
    EMULATION_TERMINAL_REASON_NORMAL_EXIT,
    EMULATION_TERMINAL_REASON_STOP_ADDRESS,
    EMULATION_TERMINAL_REASON_UNHANDLED_EXCEPTION,
    EMULATION_TERMINAL_REASON_UNKNOWN_API_SIGNATURE,
    EMULATION_TERMINAL_REASON_UNSUPPORTED_API,
    EMULATION_TERMINAL_REASON_WALL_LIMIT,
)
from emulate.signatures import load_signature_library

_ARCHITECTURES = {UC_MODE_32: EMULATION_ARCHITECTURE_X86, UC_MODE_64: EMULATION_ARCHITECTURE_X64}
# 宿主会话（IDA worker）在一次脚本执行期间打开的观测会话：本期间建的实例登记在这里，脚本结束后由宿主收走观测写回。
_observation_session = None
# 与 Unicorn 一样正常返回的结局：停在 until、例程返回、跑满 timeout 或 count、空转收敛、钩子里 emu_stop。
_RETURNING_REASONS = frozenset({
    EMULATION_TERMINAL_REASON_STOP_ADDRESS, EMULATION_TERMINAL_REASON_NORMAL_EXIT,
    EMULATION_TERMINAL_REASON_WALL_LIMIT, EMULATION_TERMINAL_REASON_IDLE_LOOP,
    EMULATION_TERMINAL_REASON_INSTRUCTION_LIMIT, EMULATION_TERMINAL_REASON_EMU_STOP,
})
# 引擎没有报出 UcError 的停止结局取 Unicorn 里最接近的错误码：调用没有原型的导入在裸 Unicorn 里就是跳进未映射地址。
_FALLBACK_ERRNOS = {
    EMULATION_TERMINAL_REASON_MEMORY_FAULT: UC_ERR_FETCH_UNMAPPED,
    EMULATION_TERMINAL_REASON_INVALID_INSTRUCTION: UC_ERR_EXCEPTION,
    EMULATION_TERMINAL_REASON_BLOCKED_SYSCALL: UC_ERR_EXCEPTION,
    EMULATION_TERMINAL_REASON_UNKNOWN_API_SIGNATURE: UC_ERR_FETCH_UNMAPPED,
    EMULATION_TERMINAL_REASON_EXCEPTION: UC_ERR_EXCEPTION,
    EMULATION_TERMINAL_REASON_UNHANDLED_EXCEPTION: UC_ERR_EXCEPTION,
    EMULATION_TERMINAL_REASON_UNSUPPORTED_API: UC_ERR_EXCEPTION,
}


class WindowsUc:
    """与 Unicorn 同名同参的进程内仿真对象；map_file 装入样本时一并建好 Windows 进程环境，
    emu_start 走 emulate 内核：导入调用在 fake 模块里就地分派，热路径不挂逐指令回调。"""

    def __init__(self, mode, guest_libraries=(), environment_profile=None):
        self._guest = GuestState(_ARCHITECTURES[mode], environment_profile)
        self._library = load_signature_library()
        # guest 的文件 API 只碰这里的副本，内容库原件不被改写；目录随实例回收。
        self._host_directory = tempfile.TemporaryDirectory(prefix="windows_uc_")
        self._mapped_files = 0
        self._kernel = None
        self._main_file = None
        self._guest_libraries = []
        for path in guest_libraries:
            target = os.path.join(self._host_directory.name, os.path.basename(path))
            with open(target, "wb") as handle:
                handle.write(read_host_file(path))
            self._guest_libraries.append(target)
        if _observation_session is not None:
            _observation_session["instances"].append(self)
        self.last_outcome = None
        self.api_calls = self._guest.api_calls
        self.coverage_gaps = self._guest.coverage_gaps
        self.delay_loop_skips = self._guest.delay_loop_skips

    def map_file(self, path, address):
        """磁盘布局的完整 PE 按节、重定位与 IAT 装到 address，其余文件整份平铺为可读写执行。第一份文件成为进程主模块，
        同时建立 TEB / PEB、栈、堆与 fake 系统模块，rsp / esp 指向已压好返回哨兵的栈；之后的文件登记为已加载模块。"""
        guest = self._guest
        content = read_host_file(path)
        image = validate_portable_executable(content, guest.architecture)
        try:
            if image is None:
                reject_unloadable_pe(content, guest.architecture, path)
            if not map_subject(guest, content, image, address):
                raise WindowsUcError(UC_ERR_MAP, f"{path} at {address:#x} overlaps an existing mapping")
            file_name = os.path.basename(path)
            host_path = os.path.join(self._host_directory.name, f"{self._mapped_files}_{file_name}")
            self._mapped_files += 1
            with open(host_path, "wb") as handle:
                handle.write(content)
            guest_path = f"{PERSONA_PROFILE_DIRECTORY}\\{file_name}"
            if self._kernel is not None:
                size = len(content) if image is None else image.OPTIONAL_HEADER.SizeOfImage
                install_loaded_file(guest, image, address, size, guest_path, host_path)
                return
            request = {"content_path": host_path, "host_files_dir": self._host_directory.name,
                       "guest_libraries": self._guest_libraries,
                       "filesystem": {"cwd": PERSONA_PROFILE_DIRECTORY, "module_path": guest_path, "entries": []}}
            install_process(guest, self._library, image, address, request)
            self._main_file = (os.path.realpath(path), address)
            start_thread(guest, address, ())
            self._kernel = EmulationKernel(guest)
        finally:
            if image is not None:
                image.close()

    def emu_start(self, begin, until, timeout=0, count=0):
        """timeout 以微秒计且必须为正：IDA 会话里跑过脚本墙钟会被看门狗终止并使会话失效。
        count 为基本块边界的近似指令目标，允许末块越过目标，块内中断按整块计数。
        停在 until、例程返回、跑满 timeout 或 count 时正常返回；其余停止抛 WindowsUcError，现场（含栈上返回地址与寄存器）
        同时留在 last_outcome。"""
        if self._kernel is None:
            raise WindowsUcError(UC_ERR_ARG, "map_file must load the sample before emu_start")
        if timeout <= 0:
            raise WindowsUcError(UC_ERR_ARG, "timeout must be a positive number of microseconds below the script "
                                             "wall clock")
        guest = self._guest
        if guest.process_object["state"] != PROCESS_STATE_RUNNING:
            raise WindowsUcError(UC_ERR_ARG, "the guest process terminated or its interrupted lifecycle cannot be resumed")
        guest.write_register(guest.program_counter_name, begin)
        stack_pointer_name = "rsp" if guest.pointer_size == 8 else "esp"
        stack_pointer = guest.read_register(stack_pointer_name)
        instructions_before = guest.executed_instructions
        api_calls_before = len(guest.api_calls)
        outcome = self._kernel.run(timeout / 1_000_000, (until,), count, EXECUTION_SCOPE_ROUTINE)
        self.last_outcome = {"terminal_reason": outcome["terminal_reason"],
                             "terminal_detail": outcome["terminal_detail"],
                             "executed_instructions": guest.executed_instructions - instructions_before}
        for key in ("fail_pc", "fail_address", "traceback", "trigger_instruction"):
            if outcome[key] is not None:
                self.last_outcome[key] = outcome[key]
        if guest.process_exit_code is not None:
            self.last_outcome["process_exit_code"] = guest.process_exit_code
        if outcome["terminal_reason"] == EMULATION_TERMINAL_REASON_NORMAL_EXIT \
                and guest.process_object["state"] == PROCESS_STATE_RUNNING:
            # 例程返回时弹掉了返回哨兵（stdcall 还弹了参数）；栈指针退回调用前，哨兵仍在该槽，下一次调用同样返回即停。
            guest.write_register(stack_pointer_name, stack_pointer)
        if outcome["terminal_reason"] in _RETURNING_REASONS:
            return
        self.last_outcome["call_stack"] = outcome["call_stack"]
        self.last_outcome["registers"] = {name: guest.read_register(name) for name in REGISTER_NAMES[guest.architecture]}
        errno = self._kernel.engine_errno
        if errno is None:
            errno = _FALLBACK_ERRNOS[outcome["terminal_reason"]]
        error = WindowsUcError(errno, self._describe_stop(outcome, api_calls_before))
        # 脚本常把仿真异常吞掉；现场先落 stderr，回执里一定看得到。
        print(error, file=sys.stderr)
        raise error

    def emu_stop(self):
        if self._kernel is None:
            self._guest.uc.emu_stop()
            return
        self._kernel.stop_from_script()

    def mem_map(self, address, size, perms=UC_PROT_ALL):
        self._guest.uc.mem_map(address, size, perms)
        letters = "".join(letter for flag, letter in ((UC_PROT_READ, "r"), (UC_PROT_WRITE, "w"), (UC_PROT_EXEC, "x"))
                          if perms & flag)
        self._guest.record_region(address, size, letters, REGION_KIND_VIRTUAL_ALLOC, False)

    def mem_unmap(self, address, size):
        self._guest.uc.mem_unmap(address, size)

    def mem_protect(self, address, size, perms=UC_PROT_ALL):
        self._guest.uc.mem_protect(address, size, perms)

    def mem_regions(self):
        return self._guest.uc.mem_regions()

    def mem_read(self, address, size):
        return self._guest.uc.mem_read(address, size)

    def mem_write(self, address, data):
        self._guest.write_host_memory(address, data)

    def reg_read(self, reg_id, aux=None):
        return self._guest.uc.reg_read(reg_id, aux)

    def reg_write(self, reg_id, value):
        self._guest.uc.reg_write(reg_id, value)

    def hook_add(self, htype, callback, user_data=None, begin=1, end=0, aux1=0, aux2=0):
        """回调收到的第一个参数是本对象，钩子里的 emu_stop 才会结束本次 emu_start 而不是只停当前块。
        已翻译的块不会回头调用新钩子，增删钩子都刷新翻译缓存。"""
        handle = self._guest.uc.hook_add(htype, lambda uc, *arguments: callback(self, *arguments), user_data, begin,
                                         end, aux1, aux2)
        self._guest.uc.ctl_flush_tb()
        return handle

    def hook_del(self, handle):
        self._guest.uc.hook_del(handle)
        self._guest.uc.ctl_flush_tb()

    def _describe_stop(self, outcome, api_calls_before):
        """第一行是停止原因、故障位置与触发指令；随后是栈上找到的返回地址（最内层在前）与停止时的寄存器。"""
        locate = self._kernel.locate
        parts = [f"{outcome['terminal_reason']}: {outcome['terminal_detail']}"]
        if outcome["fail_pc"] is not None:
            parts.append(f"pc={outcome['fail_pc']:#x} ({locate(outcome['fail_pc'])})")
        if outcome["fail_address"] is not None:
            parts.append(f"address={outcome['fail_address']:#x} ({locate(outcome['fail_address'])})")
        if outcome["trigger_instruction"] is not None:
            trigger = outcome["trigger_instruction"]
            parts.append(f"triggered by {trigger['address']:#x} ({locate(trigger['address'])}) {trigger['instruction']}")
        if len(self._guest.api_calls) > api_calls_before:
            parts.append(f"last api {self._guest.api_calls[-1]['name']}")
        stack_pointer = self.last_outcome["registers"]["rsp" if self._guest.pointer_size == 8 else "esp"]
        frames = [f"{address:#x} ({locate(address)}) at sp+{slot - stack_pointer:#x}"
                  for slot, address in self.last_outcome["call_stack"]]
        registers = " ".join(f"{name}={value:#x}" for name, value in self.last_outcome["registers"].items())
        return "\n".join(("; ".join(parts),
                          "return addresses on stack: " + ("; ".join(frames) if frames else "none found"),
                          "registers: " + registers))


def begin_observation_session():
    """宿主在执行一段可能创建 WindowsUc 的代码前调用。"""
    global _observation_session
    _observation_session = {"instances": []}


def end_observation_session():
    """关闭会话，交回期间装过主文件的各实例的观测：{main_path, main_address, api_pointers {address: {module_file, export}}}，
    地址都是 guest 地址。"""
    global _observation_session
    session, _observation_session = _observation_session, None
    return [{"main_path": instance._main_file[0], "main_address": instance._main_file[1],
             **instance._guest.collect_observations()}
            for instance in session["instances"] if instance._main_file is not None]
