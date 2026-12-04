import ctypes
import struct

from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_BLOCK,
    UC_HOOK_MEM_WRITE,
    UC_MODE_32,
    UC_MODE_64,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
    x86_const,
)
from unicorn.x86_const import (
    UC_CPU_X86_HASWELL,
    UC_X86_REG_DS,
    UC_X86_REG_ES,
    UC_X86_REG_FS,
    UC_X86_REG_GDTR,
    UC_X86_REG_GS_BASE,
    UC_X86_REG_SS,
)

from emulate.configuration import load_entropy, load_registry_values
from emulate.environment import load_environment
from emulate.protocol import (
    EMULATION_ARCHITECTURE_X64,
    EMULATION_ARCHITECTURE_X86,
    EMULATION_BLOCK_ADMISSION_EXECUTED,
    EMULATION_BLOCK_ADMISSION_WRITTEN_REGION,
    POINTER_SIZES,
    encode_hex,
)

PAGE_SIZE = 0x1000

# 导入表里的模块名带各种扩展名（winspool.drv、某些 ocx），归一时一并剥掉，否则这些模块永远对不上。
_MODULE_EXTENSIONS = (".dll", ".drv", ".ocx", ".exe", ".cpl", ".sys")


def normalize_module_name(name):
    lowered = name.lower()
    for extension in _MODULE_EXTENSIONS:
        if lowered.endswith(extension):
            return lowered[:-len(extension)]
    return lowered

MODULE_LOAD_STATE_BINDING = "binding"
MODULE_LOAD_STATE_READY = "ready"
MODULE_LOAD_STATE_FAILED = "failed"

HANDLE_KIND_THREAD = "thread"
HANDLE_KIND_PROCESS = "process"
HANDLE_KIND_EVENT = "event"
HANDLE_KIND_SEMAPHORE = "semaphore"
HANDLE_KIND_DEVICE = "device"
HANDLE_KIND_MAPPING = "mapping"
HANDLE_KIND_CONSOLE = "console"
THREAD_STATE_QUEUED = "queued"
THREAD_STATE_RUNNING = "running"
THREAD_STATE_TERMINATED = "terminated"
PROCESS_STATE_RUNNING = "running"
PROCESS_STATE_EXITING = "exiting"
PROCESS_STATE_TERMINATED = "terminated"
PROCESS_STATE_INTERRUPTED = "interrupted"

_OBJECT_ACCESS_MASKS = {
    HANDLE_KIND_THREAD: {"all": 0x1FFFFF, "read": 0x20040, "write": 0x20020, "execute": 0x120000},
    HANDLE_KIND_PROCESS: {"all": 0x1FFFFF, "read": 0x20410, "write": 0x20BEA, "execute": 0x120001},
    HANDLE_KIND_EVENT: {"all": 0x1F0003, "read": 0x20001, "write": 0x20002, "execute": 0x120000},
    HANDLE_KIND_SEMAPHORE: {"all": 0x1F0003, "read": 0x20001, "write": 0x20002, "execute": 0x120000},
    HANDLE_KIND_DEVICE: {"all": 0x1F01FF, "read": 0x120089, "write": 0x120116, "execute": 0x1200A0},
    HANDLE_KIND_MAPPING: {"all": 0xF001F, "read": 0x20005, "write": 0x20002, "execute": 0x20008},
    HANDLE_KIND_CONSOLE: {"all": 0x1F0003, "read": 0x120001, "write": 0x120002, "execute": 0x120000},
}


def map_object_access(kind, access):
    masks = _OBJECT_ACCESS_MASKS[kind]
    mapped = access & 0x0FFFFFFF
    for flag, rights in ((0x80000000, masks["read"]), (0x40000000, masks["write"]),
                        (0x20000000, masks["execute"]), (0x10000000, masks["all"])):
        if access & flag:
            mapped |= rights
    return masks["all"] if mapped & 0x2000000 else mapped

REGION_KIND_IMAGE = "image"
REGION_KIND_BLOB = "blob"
REGION_KIND_HEAP = "heap"
REGION_KIND_VIRTUAL_ALLOC = "virtual_alloc"
REGION_KIND_MAPPING = "mapping"
REGION_KIND_STACK = "stack"
REGION_KIND_MODULE = "module"
REGION_KIND_ENVIRONMENT = "environment"

# 逻辑分配是写事实与首末快照的唯一 owner，按样本实际申请的起址与长度登记。blob 与 image 也是逻辑分配：
# 原地解壳的交接要交出整幅主体映像。栈、fake 模块、环境区域与堆 arena 是本模块搭的容器，不是样本的分配；
# 堆子分配由分配 API 以实际返回指针另行登记。
ALLOCATION_REGION_KINDS = frozenset({REGION_KIND_BLOB, REGION_KIND_IMAGE, REGION_KIND_VIRTUAL_ALLOC,
                                     REGION_KIND_MAPPING})
# 进入写观察的分配类型：除栈以外的写都观察。主体 blob / image 在起跑那一刻才挂观察（begin_observing_writes），
# 装载期的重定位与导入写入不计；运行期带执行权的观察单位被写过之后再挂执行观察。
OBSERVED_REGION_KINDS = frozenset({REGION_KIND_HEAP, REGION_KIND_VIRTUAL_ALLOC, REGION_KIND_MAPPING,
                                   REGION_KIND_BLOB, REGION_KIND_IMAGE})
# 候选块（引擎里扣住执行权、等首次取指）只认运行期新增或改权限取得执行权的内存，
# 主体与 fake 环境不因已有执行权成为候选。
_SUBJECT_REGION_KINDS = frozenset({REGION_KIND_BLOB, REGION_KIND_IMAGE})
_NON_CANDIDATE_REGION_KINDS = frozenset({REGION_KIND_IMAGE, REGION_KIND_BLOB, REGION_KIND_MODULE,
                                         REGION_KIND_ENVIRONMENT})

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
_PAGE_PROTECTION_LETTERS = {
    PAGE_NOACCESS: "", PAGE_READONLY: "r", PAGE_READWRITE: "rw", PAGE_WRITECOPY: "rw",
    PAGE_EXECUTE: "x", PAGE_EXECUTE_READ: "rx", PAGE_EXECUTE_READWRITE: "rwx", PAGE_EXECUTE_WRITECOPY: "rwx",
}
_LETTER_PROTECTION = {"": PAGE_NOACCESS, "r": PAGE_READONLY, "rw": PAGE_READWRITE, "x": PAGE_EXECUTE,
                      "rx": PAGE_EXECUTE_READ, "rwx": PAGE_EXECUTE_READWRITE}
# PAGE_GUARD / PAGE_NOCACHE / PAGE_WRITECOMBINE 是修饰位，不改变读写执行语义。
_PAGE_MODIFIER_MASK = 0x700

_LAYOUTS = {
    EMULATION_ARCHITECTURE_X86: {
        "global_descriptor_table": 0x00003000, "stack_base": 0x00140000, "stack_size": 0x00100000,
        "heap_base": 0x20000000, "heap_size": 0x00400000, "allocation_base": 0x21000000,
        "allocation_limit": 0x60000000, "module_base": 0x70000000, "module_limit": 0x7F000000,
        "loader_data": 0x7FFA0000, "loader_data_size": 0x00020000, "loader_list_heads": 0x7FFC0000,
        "thread_environment_block": 0x7FFDE000, "thread_environment_block_size": 0x1000,
        "process_environment_block": 0x7FFDF000, "shared_user_data": 0x7FFE0000, "return_sentinel": 0x7FFF0000,
    },
    EMULATION_ARCHITECTURE_X64: {
        "global_descriptor_table": 0x00003000, "stack_base": 0x00140000, "stack_size": 0x00100000,
        "heap_base": 0x20000000, "heap_size": 0x00400000, "allocation_base": 0x21000000,
        "allocation_limit": 0x0000000060000000, "module_base": 0x00007FF800000000,
        "module_limit": 0x00007FFF00000000, "loader_data": 0x7FFA0000, "loader_data_size": 0x00020000,
        "loader_list_heads": 0x7FFC0000, "thread_environment_block": 0x7FFDC000,
        "thread_environment_block_size": 0x2000, "process_environment_block": 0x7FFDF000, "shared_user_data": 0x7FFE0000, "return_sentinel": 0x7FFF0000,
    },
}

REGISTER_NAMES = {
    EMULATION_ARCHITECTURE_X86: ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags"),
    EMULATION_ARCHITECTURE_X64: ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
                                 "r12", "r13", "r14", "r15", "rip", "rflags"),
}
REGISTER_IDS = {name: getattr(x86_const, f"UC_X86_REG_{name.upper()}")
                for names in REGISTER_NAMES.values() for name in names}
# 延时循环的计数器候选只取通用寄存器：PC、栈指针、帧指针与标志位的变化不是「计数」。
NON_COUNTER_REGISTERS = frozenset({"eip", "rip", "esp", "rsp", "ebp", "rbp", "eflags", "rflags"})

PERSONA_COMPUTER_NAME = "WORKSTATION"
PERSONA_USER_NAME = "analyst"
PERSONA_WINDOWS_DIRECTORY = "C:\\Windows"
PERSONA_SYSTEM_DIRECTORY = "C:\\Windows\\system32"
PERSONA_PROFILE_DIRECTORY = f"C:\\Users\\{PERSONA_USER_NAME}"
PERSONA_PROGRAM_DATA_DIRECTORY = "C:\\ProgramData"
PERSONA_ROAMING_DIRECTORY = f"{PERSONA_PROFILE_DIRECTORY}\\AppData\\Roaming"
PERSONA_TEMP_DIRECTORY = f"{PERSONA_PROFILE_DIRECTORY}\\AppData\\Local\\Temp"
PERSONA_PROCESS_ID = 0x0A30
PERSONA_THREAD_ID = 0x0A34
PERSONA_KEYBOARD = {"type": 4, "subtype": 0, "function_keys": 12}
PERSONA_PROCESSOR_COUNT = 20
PERSONA_CORE_COUNT = 12
PERSONA_PROCESSOR_NAME = "12th Gen Intel(R) Core(TM) i7-12700K"
PERSONA_DISPLAY_NAME = "NVIDIA GeForce RTX 4090"
PERSONA_DISPLAY_DEVICE_ID = "PCI\\VEN_10DE&DEV_2684"
PERSONA_MAINBOARD_TEMPERATURE_C = 42.0
PERSONA_CPU_FAN_RPM = 1200.0
PERSONA_PHYSICAL_MEMORY_BYTES = 32 * 1024 * 1024 * 1024
PERSONA_MAJOR_VERSION = 10
PERSONA_MINOR_VERSION = 0
PERSONA_BUILD_NUMBER = 22631
PERSONA_PLATFORM_ID = 2  # VER_PLATFORM_WIN32_NT
PERSONA_LANGUAGE_ID = 0x0409
PERSONA_CODE_PAGE = 1252
PERSONA_OEM_CODE_PAGE = 437
# persona 是本地管理员，进程令牌是已提权的完全令牌，不是 SYSTEM。组属性 7 为 MANDATORY|ENABLED_BY_DEFAULT|ENABLED，
# Administrators 另带 OWNER（8）。
PERSONA_USER_SID = "S-1-5-21-1004336348-1177238915-682003330-1001"
PERSONA_TOKEN_GROUPS = (("S-1-1-0", 7), ("S-1-5-32-544", 0xF), ("S-1-5-32-545", 7), ("S-1-5-11", 7))
PERSONA_INTEGRITY_SID = "S-1-16-12288"
PERSONA_TOKEN_ELEVATION_TYPE = 2  # TokenElevationTypeFull
PERSONA_TOKEN_ELEVATED = 1
# 确定性起点：2024-01-01T00:00:00Z 的 FILETIME，与 tick 基准同源。
PERSONA_EPOCH_FILE_TIME = 133485696000000000
PERSONA_BOOT_TICK_MS = 0x0036EE80
PERFORMANCE_FREQUENCY = 10_000_000
# guest 时钟按已执行指令推进：一条指令折算 1 ns，足以让轮询循环看到单调前进而不虚增墙钟。
_NANOSECONDS_PER_INSTRUCTION = 1


def _page_span(address, size):
    low = address & ~(PAGE_SIZE - 1)
    return low, (address + size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)


# 同一分配的首末快照按整块逐字节比较：两份都是零的字节不进分母，否则大片共同零填充会把少量有效内容变化稀释成「相似」。
# 有效字节里最多 1/这个数 可以不同才算高度相似。
_SIMILARITY_DIFFERING_BYTE_RATIO = 64
# 不超过这个申请长度的分配不交付：解码后的短字符串、句柄表这类小块不是阶段产物。
MIN_DELIVERED_BLOCK_BYTES = 1024


def _is_highly_similar(first, final):
    """同一分配两份完整快照是否高度相似：长度必然相同，整块按字节比较，只统计至少一份非零的字节。
    比较只在两份都完整取得时进行，截断或缺失的字节不参与。大整数运算把逐字节比较留在 C 里。"""
    left, right = int.from_bytes(first, "little"), int.from_bytes(final, "little")
    length = len(first)
    differing = length - (left ^ right).to_bytes(length, "little").count(0)
    significant = length - (left | right).to_bytes(length, "little").count(0)
    return differing * _SIMILARITY_DIFFERING_BYTE_RATIO <= significant


def protection_letters(protection):
    return _PAGE_PROTECTION_LETTERS.get(protection & ~_PAGE_MODIFIER_MASK, "rw")


def letters_protection(letters):
    return _LETTER_PROTECTION[letters]


def _unicorn_protection(letters, withhold_execute, dep_disabled):
    value = 0
    if "r" in letters:
        value |= UC_PROT_READ
    if "w" in letters:
        value |= UC_PROT_WRITE
    if letters and (dep_disabled or "x" in letters) and not withhold_execute:
        value |= UC_PROT_EXEC
    return value


_FLAT_DATA_SELECTOR = 1 * 8
_FLAT_CODE_SELECTOR = 2 * 8
_TEB_SELECTOR = 3 * 8


def _segment_descriptor(base, limit, access, flags):
    return struct.pack("<HHBBBB", limit & 0xFFFF, base & 0xFFFF, (base >> 16) & 0xFF, access,
                       ((limit >> 16) & 0xF) | (flags << 4), (base >> 24) & 0xFF)


_TRANSLATION_BUFFER_BYTES = 32 * 1024 * 1024


class GuestState:
    def __init__(self, architecture, environment_profile=None):
        self.architecture = architecture
        self.pointer_size = POINTER_SIZES[architecture]
        self.layout = _LAYOUTS[architecture]
        self.program_counter_name = "eip" if architecture == EMULATION_ARCHITECTURE_X86 else "rip"
        self.uc = Uc(UC_ARCH_X86, UC_MODE_32 if architecture == EMULATION_ARCHITECTURE_X86 else UC_MODE_64)
        if self.pointer_size == 8:
            self.uc.ctl_set_cpu_model(UC_CPU_X86_HASWELL)
        # Unicorn 默认为每个实例预留 1 GiB 翻译缓冲；IDA 会话进程在 RLIMIT_AS 下累积几个实例就分配失败并直接退出进程。
        self.uc.ctl_set_tcg_buffer_size(_TRANSLATION_BUFFER_BYTES)
        self.regions = []
        self.allocations = []
        self.modules = {}
        self.export_slots = {}
        self.syscall_declarations = {}
        self.active_api = None
        # 流写入类 handler 把本次实际写出的文本放在这里，分派边界记进该次 API 记录的 output 后清空。
        self.api_output = None
        # 写观察只在 guest 起跑后登记的分配上生效：初始堆 arena 与环境区域是我方搭的容器，不是样本的分配，
        # 把它们算进去会让每次运行都交出一份 4MB 的 arena 当载荷。
        self.observing_writes = False
        self.module_installer = None
        self.wmi_state = None
        self.main_module_base = 0
        self.handles = {}
        self.lz_streams = {}
        self.named_objects = {}
        self.devices = {}
        self.environment = load_environment(environment_profile)
        self.nls_views = {}
        profile = self.environment["metadata"]
        self.windows_version = tuple(profile.get("windows_version", (PERSONA_MAJOR_VERSION, PERSONA_MINOR_VERSION, PERSONA_BUILD_NUMBER))) if profile else (PERSONA_MAJOR_VERSION, PERSONA_MINOR_VERSION, PERSONA_BUILD_NUMBER)
        self.registry_values = {} if profile and profile.get("registry_mode") == "replace" else load_registry_values()
        for path, values in self.environment["registry"].items():
            target = self.registry_values.setdefault(path.lower(), {})
            for name, value in values.items():
                item = {"type": value["type"], "data": bytes.fromhex(value["data"]), "name": name}
                if name.lower() in target and target[name.lower()] != item:
                    raise ValueError("conflicting registry input: " + path + "\\" + name)
                target[name.lower()] = item
        self.entropy = load_entropy()
        self.console = {"input": {"kind": HANDLE_KIND_CONSOLE, "input": True, "mode": 0x1F7},
                        "output": {"kind": HANDLE_KIND_CONSOLE, "input": False, "mode": 3},
                        "input_code_page": PERSONA_OEM_CODE_PAGE, "output_code_page": PERSONA_OEM_CODE_PAGE}
        self.threads = {PERSONA_THREAD_ID: {"kind": HANDLE_KIND_THREAD, "id": PERSONA_THREAD_ID,
            "affinity": (1 << PERSONA_PROCESSOR_COUNT) - 1, "hidden": False, "state": THREAD_STATE_RUNNING,
            "exit_code": 0x103, "fiber_local_values": {}, "locale": PERSONA_LANGUAGE_ID}}
        self.current_thread_id = PERSONA_THREAD_ID
        self.process_object = {"kind": HANDLE_KIND_PROCESS, "id": PERSONA_PROCESS_ID, "state": PROCESS_STATE_RUNNING}
        self.next_thread_id = PERSONA_THREAD_ID + 1
        self.filesystem = {"cwd": "", "module_path": "", "entries": {}, "names": {}}
        self.resource_module = None
        self.thread_environment_block = 0
        self._descriptor_table = 0
        self.static_thread_local_templates = []
        self.thread_attach_callbacks = []
        self.process_environment_block = 0
        self.loader_data = 0
        self.loader_list_heads = 0
        self.return_sentinel = 0
        self.stack_base = 0
        # 主体映像未声明 NX 兼容：进程不开 DEP，随后映射的栈与堆也放开取指。
        self.dep_disabled = False
        self.heap_base = 0
        self.heap_cursor = 0
        self.heap_blocks = {}
        self.heaps = {}
        self.written_paths = {}
        self.command_line_buffers = {}
        self.environment_blocks = {}
        # CRT 惰性建立的进程级缓冲（argv / envp 指针表、errno、_iob），按名字只建一份，重复调用返回同一地址。
        self.crt_buffers = {}
        # msvcrt rand 的线性同余状态；未调 srand 时真实种子为 1。
        self.random_seed = 1
        # msvcrt _controlfp 的浮点控制字；起点是 CRT 默认值 _CW_DEFAULT。
        self.floating_point_control = 0x0009001F
        self.crt_new_mode = 0
        self.ucrt_thread_locale = 2
        self.ucrt_new_mode = 0
        self.crt_exit_callbacks = []
        self.ucrt_exit_callbacks = []
        # GetTempFileName 在 uUnique 为 0 时取的下一个序号；确定性起点，不读宿主时间。
        self.temp_file_number = 1
        self.thread_affinity_mask = (1 << PERSONA_PROCESSOR_COUNT) - 1
        self.thread_hidden_from_debugger = False
        self.thread_local_index = 1
        self.fiber_local_index = 1
        self.fiber_local_callbacks = {}
        self.process_exit_code = None
        self.unsupported_api = None
        self.exception_dispatcher = None
        self.execution_kernel = None
        self.exception_events = []
        self.function_tables = []
        self.unhandled_exception_filter = 0
        self.vectored_handlers = {"exception": [], "continue": []}
        self.permission_changes = 0
        self.execution_handoffs = 0
        self.executed_instructions = 0
        # 样本内存里指向导出槽位的指针：地址 → {value, changes}。登记之后每个检查点核对一次，值变过就记一次改写。
        self.api_pointer_slots = {}
        # 本次分派交回的导出槽位地址：到下一个检查点之前，样本把它写进哪里，哪里就是指针槽。
        self.pending_api_values = set()
        self._pending_write_hook = None
        self.api_calls = []
        self.file_requests = []
        self.delay_loop_skips = []
        self.coverage_gaps = []
        self.diagnostic_messages = []
        self.internal_counters = {}
        self._clock_nanoseconds = 0
        self._next_handle = 0x100
        self._next_delivery_order = 0

    # ── 观测账 ──────────────────────────────────────────────────────────────

    def record_coverage_gap(self, tag):
        if tag not in self.coverage_gaps:
            self.coverage_gaps.append(tag)

    def record_diagnostic(self, message):
        self.diagnostic_messages.append(message)

    def bump_counter(self, name):
        self.internal_counters[name] = self.internal_counters.get(name, 0) + 1

    # ── guest 时钟：所有时间面的唯一来源 ───────────────────────────────────

    @property
    def stack_base(self):
        return self.threads[self.current_thread_id].get("stack_base", 0)

    @stack_base.setter
    def stack_base(self, value):
        self.threads[self.current_thread_id]["stack_base"] = value

    def advance_clock_instructions(self, count):
        self._clock_nanoseconds += count * _NANOSECONDS_PER_INSTRUCTION

    def advance_clock_milliseconds(self, milliseconds):
        self._clock_nanoseconds += int(milliseconds) * 1_000_000

    def tick_count_milliseconds(self):
        return PERSONA_BOOT_TICK_MS + self._clock_nanoseconds // 1_000_000

    def system_file_time(self):
        return PERSONA_EPOCH_FILE_TIME + self._clock_nanoseconds // 100

    def performance_counter(self):
        return self._clock_nanoseconds * PERFORMANCE_FREQUENCY // 1_000_000_000

    def timestamp_counter(self):
        return PERSONA_BOOT_TICK_MS * 1_000_000 + self._clock_nanoseconds

    # ── 逻辑分配表 ─────────────────────────────────────────────────────────

    def map_region(self, base, size, letters, region_kind, candidate):
        """按页映射一段 guest 内存。candidate 为真时在引擎里扣住执行权，等首次取指交接。

        映射必须按页，但逻辑分配的起址和长度取样本实际申请的那一对：阶段产物按它交出，
        否则同一份载荷会因为页对齐的起址和页尾零填充成为不同的内容，下游 FileGraph 无法按内容去重。"""
        low, high = _page_span(base, size)
        if self.find_overlap(low, high - low) is not None:
            return None
        candidate = candidate or (self.dep_disabled and bool(letters) and region_kind not in _NON_CANDIDATE_REGION_KINDS)
        self.uc.mem_map(low, high - low, _unicorn_protection(letters, candidate, self.dep_disabled))
        return self.record_region(base, size, letters, region_kind, candidate)

    def record_region(self, base, size, letters, region_kind, candidate):
        """登记一段已在引擎里映射好的内存；进程内脚本自己 mem_map 的区域也经这里入账，后续分配才会绕开它。"""
        low, high = _page_span(base, size)
        region = {"base": low, "size": high - low, "region_kind": region_kind, "candidate": candidate,
                  "spans": [{"base": low, "size": high - low, "letters": letters}]}
        self.regions.append(region)
        self.regions.sort(key=lambda item: item["base"])
        if region_kind in ALLOCATION_REGION_KINDS:
            self.register_allocation(region, base, size, region_kind)
        return region

    def reserve_region(self, preferred_base, size, letters, region_kind):
        """优先放在约定位置；被主体占了就浮到第一个空档。只有 KUSER_SHARED_DATA 的地址真的不能动。"""
        region = self.map_region(preferred_base, size, letters, region_kind, False)
        return region if region is not None else self.allocate_region(0, size, letters, region_kind, False)

    def unmap_region(self, region):
        self.uc.mem_unmap(region["base"], region["size"])
        if "shared_write_hook" in region:
            self.uc.hook_del(region["shared_write_hook"])
        if "shared_code_hook" in region:
            self.uc.hook_del(region["shared_code_hook"])
        for allocation in [item for item in self.allocations if item["region"] is region]:
            for unit in allocation["units"]:
                for name in ("write_hook", "execution_hook"):
                    if unit[name] is not None:
                        self.uc.hook_del(unit[name])
            self.allocations.remove(allocation)
        self.regions.remove(region)
        if "section" in region:
            self._update_shared_hooks()

    def map_shared_view(self, section, base, size, offset, letters):
        if not base:
            base = self._find_free_address(size, 0x10000)
            if base is None:
                return None
        low, high = _page_span(base, size)
        if self.find_overlap(low, high - low) is not None:
            return None
        pointer = ctypes.addressof(ctypes.c_char.from_buffer(section["backing"])) + offset
        candidate = self.effective_execute(letters)
        self.uc.mem_map_ptr(low, high - low, _unicorn_protection(letters, candidate, self.dep_disabled), pointer)
        try:
            region = self.record_region(base, size, letters, REGION_KIND_MAPPING, candidate)
            region.update(section=section, section_offset=offset)
            installed = self._update_shared_hooks()
        except BaseException:
            region = self.find_region(low)
            if region is None:
                self.uc.mem_unmap(low, high - low)
            else:
                self.unmap_region(region)
            raise
        if not installed:
            self.unmap_region(region)
            return None
        return region

    def _update_shared_hooks(self):
        for region in self.regions:
            if "section" not in region:
                continue
            has_alias = next(self._iter_shared_aliases(region["base"], region["size"]), None) is not None
            if has_alias:
                if "shared_code_hook" not in region:
                    installed = self.execution_kernel.install_shared_code_guard(region["base"], region["size"])
                    if installed["status"]:
                        self.record_coverage_gap(f"shared Section code guard is unavailable: {UcError(installed['status'])}")
                        return False
                    region["shared_code_hook"] = installed["hook"]
                if "shared_write_hook" not in region:
                    region["shared_write_hook"] = self.uc.hook_add(
                        UC_HOOK_MEM_WRITE, self._on_shared_write, None, region["base"], region["base"] + region["size"] - 1)
            else:
                for name in ("shared_write_hook", "shared_code_hook"):
                    if name in region:
                        self.uc.hook_del(region.pop(name))
        return True

    def _iter_shared_aliases(self, address, size):
        for source in self.regions:
            if "section" not in source or address >= source["base"] + source["size"] or source["base"] >= address + size:
                continue
            section = source["section"]
            start = source["section_offset"] + max(address - source["base"], 0)
            end = source["section_offset"] + min(address + size - source["base"], source["size"])
            for target in self.regions:
                if target is source or "section" not in target:
                    continue
                other = target["section"]
                same_file = "file_record" in section and "file_record" in other \
                    and section["file_record"]["host_path"] == other["file_record"]["host_path"]
                if section is not other and not same_file:
                    continue
                low = max(start, target["section_offset"])
                high = min(end, target["section_offset"] + target["size"])
                if low < high:
                    yield {"address": target["base"] + low - target["section_offset"], "size": high - low}

    def _on_shared_write(self, uc, access, address, size, value, data):
        if not self.can_write_memory(address, size):
            return
        # Bytes already share native backing; only observation and translated-code identity need propagation.
        for alias in self._iter_shared_aliases(address, size):
            self.execution_kernel.invalidate_shared_code(alias["address"], alias["size"])
            for unit in self._observation_units():
                if alias["address"] < unit["base"] + unit["size"] and unit["base"] < alias["address"] + alias["size"]:
                    self._record_observed_write(unit, self._current_writer())

    def record_file_write(self, host_path, offset, size):
        for region in self.regions:
            if "section" not in region or "file_record" not in region["section"] \
                    or region["section"]["file_record"]["host_path"] != host_path:
                continue
            low = max(offset, region["section_offset"])
            high = min(offset + size, region["section_offset"] + region["size"])
            if low < high:
                address = region["base"] + low - region["section_offset"]
                self.uc.ctl_remove_cache(address, address + high - low)
                self._record_host_write(address, high - low)

    def register_allocation(self, region, base, size, region_kind):
        """登记一个逻辑分配：它是写事实、首个写入来源与首末快照的唯一 owner。
        受支持的堆子分配用实际返回指针与申请长度登记，不以整个 arena 替代。"""
        allocation = {"region": region, "base": base, "size": max(size, 1), "region_kind": region_kind,
                      "written": False, "writer": None, "captured": False, "entry_address": None,
                      "delivery_order": None, "handoff": None, "units": [], "original": None}
        self.allocations.append(allocation)
        if self.observing_writes and region_kind in OBSERVED_REGION_KINDS:
            self.observe_range(allocation, allocation["base"], allocation["size"],
                               self.effective_execute(self.permissions_at(base)))
        return allocation

    def begin_observing_writes(self):
        """起跑前最后一步：此后登记的分配按类型自动观察；起跑前已登记的 blob / image 主体在这里按 span 补挂观察，
        每个 span 带自己的执行权标记，映像里只有被写过且可执行的那一段才会挂执行观察，普通数据节写入只形成写事实。"""
        self.observing_writes = True
        for allocation in self.allocations:
            if allocation["region_kind"] in _SUBJECT_REGION_KINDS:
                # 主体装载完成时的字节：收尾时与它高度相似的主体快照不是新阶段。
                allocation["original"] = self.read_memory(allocation["base"], allocation["size"])
            if allocation["region_kind"] in OBSERVED_REGION_KINDS and not allocation["units"]:
                region = allocation["region"]
                for span in region["spans"]:
                    self.observe_range(allocation, span["base"], span["size"],
                                       self.effective_execute(span["letters"]))

    def find_allocation(self, address):
        for allocation in self.allocations:
            if allocation["base"] <= address < allocation["base"] + allocation["size"]:
                return allocation
        return None

    def observe_range(self, allocation, base, size, execute_granted):
        """登记一个写观察单位：整段范围内任意位置的首次有效写入形成所属分配的写事实与首个写入来源。
        同一范围重复改权限只升级执行观察，不重建写统计，也不重置首个写者。

        execute_granted 为真表示这一段带执行权：它被写过之后另挂一条块回调观察控制流有没有进来——
        没有这条，主体映像里的原地解壳拿不到执行交接（映像按契约不是候选块，不可执行取指的陷阱对它不触发）。"""
        for unit in allocation["units"]:
            if unit["base"] == base and unit["size"] == size:
                if execute_granted and not unit["execute_granted"]:
                    unit["execute_granted"] = True
                    if unit["written"]:
                        self._arm_execution_observation(unit)
                return
        unit = {"allocation": allocation, "base": base, "size": size, "execute_granted": execute_granted,
                "written": False, "write_hook": None, "execution_hook": None}
        allocation["units"].append(unit)
        unit["write_hook"] = self.uc.hook_add(UC_HOOK_MEM_WRITE, self._on_observed_write, unit,
                                             base, base + size - 1)

    def _on_observed_write(self, uc, access, address, size, value, unit):
        self._record_observed_write(unit, self._current_writer())

    def _current_writer(self):
        """写入来源：handler 期间的写入归到当前建模 API 名下，其余归到当前 guest PC。"""
        return {"api": self.active_api} if self.active_api is not None \
            else {"pc": self.read_register(self.program_counter_name)}

    def _record_observed_write(self, unit, writer):
        """取得「这一段被写过」这一个事实就够了，随即注销本单位的写 hook：引擎在增删 hook 时自己失效
        对应的翻译块，摘掉当场生效，一次 MB 级解密因此只进一次 Python 回调。
        首个写入来源不被后续写入覆盖，重叠单位复用所属分配已取得的事实。"""
        if unit["written"]:
            return
        unit["written"] = True
        allocation = unit["allocation"]
        if not allocation["written"]:
            allocation["written"] = True
            allocation["writer"] = writer
            self._mark_delivery_order(allocation)
            section = allocation["region"].get("section")
            if section is not None and "file_record" in section:
                file = section["file_record"]
                self.written_paths.setdefault(file["normalized"], {
                    "host_path": file["host_path"], "guest_path": file["guest_path"], "projected": True})
        self.uc.hook_del(unit["write_hook"])
        unit["write_hook"] = None
        if unit["execute_granted"]:
            self._arm_execution_observation(unit)

    def _record_host_write(self, address, size):
        """建模 API 的实际写入走宿主 uc.mem_write，不触发引擎的写回调，所以在这里按写入区间与各观察范围的
        交集显式登记：内部偏移写入与跨边界复制分别影响每个相交单位。"""
        ranges = [{"address": address, "size": size}, *self._iter_shared_aliases(address, size)]
        for written in ranges:
            for unit in self._observation_units():
                if written["address"] < unit["base"] + unit["size"] and unit["base"] < written["address"] + written["size"]:
                    self._record_observed_write(unit, self._current_writer())

    def _observation_units(self):
        """所有分配上的写观察单位。单位归属所属分配，这里只是跨分配的遍历面；
        单位范围取样本请求的那一段，可以越过所属分配的末尾，所以不按分配边界先筛。"""
        for allocation in self.allocations:
            yield from allocation["units"]

    def _arm_execution_observation(self, unit):
        """只在这一段真的被写过之后才挂执行观察：没写过就只是改了权限继续跑，不构成阶段交接，
        而块回调在范围内是按块收费的，不能让它白挂一整次运行。"""
        if unit["allocation"]["captured"]:
            return
        unit["execution_hook"] = self.uc.hook_add(UC_HOOK_BLOCK, self._on_execution_entered, unit,
                                                  unit["base"], unit["base"] + unit["size"] - 1)

    def _on_execution_entered(self, uc, address, size, unit):
        """被写过、又带执行权的那一段上控制流进来了：按阶段交接受理所在逻辑分配，这条回调随即注销。"""
        self.admit_execution_handoff(address)
        self.uc.hook_del(unit["execution_hook"])
        unit["execution_hook"] = None

    def _mark_delivery_order(self, allocation):
        """交付顺序按分配首次满足交付条件（首次写入或首次交接）的先后固定。"""
        if allocation["delivery_order"] is None:
            allocation["delivery_order"] = self._next_delivery_order
            self._next_delivery_order += 1

    def find_overlap(self, base, size):
        for region in self.regions:
            if base < region["base"] + region["size"] and region["base"] < base + size:
                return region
        return None

    def find_region(self, address):
        for region in self.regions:
            if region["base"] <= address < region["base"] + region["size"]:
                return region
        return None

    def allocate_region(self, requested_base, size, letters, region_kind, candidate, alignment=PAGE_SIZE):
        """按页找位置，但把申请长度原样交给 map_region：逻辑分配的长度是申请的那个数，不是对齐后的页数。"""
        if requested_base:
            return self.map_region(requested_base, size, letters, region_kind, candidate)
        base = self._find_free_address(size, alignment)
        return None if base is None else self.map_region(base, size, letters, region_kind, candidate)

    def _find_free_address(self, size, alignment, top_down=False, minimum=0, maximum=None):
        low, high = _page_span(self.layout["allocation_base"], size)
        span = high - low
        low = (max(low, minimum) + alignment - 1) & ~(alignment - 1)
        limit = min(self.layout["allocation_limit"], maximum if maximum is not None else self.layout["allocation_limit"])
        if top_down:
            address = (limit - span) & ~(alignment - 1)
            while address >= low:
                occupied = self.find_overlap(address, span)
                if occupied is None:
                    return address
                address = (occupied["base"] - span) & ~(alignment - 1)
            return None
        while low + span <= limit:
            occupied = self.find_overlap(low, span)
            if occupied is None:
                return low
            low = (occupied["base"] + occupied["size"] + alignment - 1) & ~(alignment - 1)
        return None

    def permissions_at(self, address):
        region = self.find_region(address)
        if region is None:
            return ""
        for span in region["spans"]:
            if span["base"] <= address < span["base"] + span["size"]:
                return span["letters"]
        return ""

    def set_permissions(self, base, size, letters):
        """改写既有映射内一段的 guest 权限。首次加上执行权的新增分配成为候选块：引擎里继续扣住执行权，
        让第一次取指落到故障回调，由内核按阶段判据处理。"""
        low, high = _page_span(base, size)
        region = self.find_region(low)
        if region is None or high > region["base"] + region["size"]:
            return None
        if region.get("no_change") and any(span["base"] < high and low < span["base"] + span["size"]
                                               and span["letters"] != letters for span in region["spans"]):
            return None
        previous = self.permissions_at(low)
        self.permission_changes += 1
        self._replace_span(region, low, high, letters)
        allocation = self.find_allocation(low)
        gains_execute = self.effective_execute(letters) and not self.effective_execute(previous)
        if gains_execute and not region["candidate"] and region["region_kind"] not in _NON_CANDIDATE_REGION_KINDS \
                and (allocation is None or not allocation["captured"]):
            region["candidate"] = True
        # 判据是「改完之后这一段带执行权」，不是「刚拿到执行权」：原地解壳的常见写法是把已经可执行的代码段
        # 从 rx 改成 rwx，拿到的是写权限。候选块（扣执行权那条）仍只看新获得执行权，否则重复改权限会让
        # 正在那儿执行的代码立刻取指失败。同起点已登记过的单位在这里升级执行观察，不被当成重复请求忽略。
        if self.effective_execute(letters) and self.observing_writes and allocation is not None:
            # 观察单位取样本请求的那一段，不取页对齐后的范围：页对齐是引擎改权限的需要，
            # 而观察要罩住样本真正改权限的那一段。
            self.observe_range(allocation, base, max(size, 1), True)
        self.uc.mem_protect(low, high - low, _unicorn_protection(letters, region["candidate"],
                                                                 self.dep_disabled))
        return region

    def _replace_span(self, region, low, high, letters):
        spans = []
        for span in region["spans"]:
            span_high = span["base"] + span["size"]
            if span_high <= low or span["base"] >= high:
                spans.append(span)
                continue
            if span["base"] < low:
                spans.append({"base": span["base"], "size": low - span["base"], "letters": span["letters"]})
            if span_high > high:
                spans.append({"base": high, "size": span_high - high, "letters": span["letters"]})
        spans.append({"base": low, "size": high - low, "letters": letters})
        region["spans"] = sorted(spans, key=lambda item: item["base"])

    def admit_execution_handoff(self, address):
        """实际取指或执行回调触发准入，同一分配只登记一次入口并采集第一份完整快照。
        后续执行会继续改写同一分配，第一份在首次执行交接时取。

        准入同时撤掉「扣住执行权」这一件事：逐段恢复各自的 guest 权限。拿入口那一段的权限去刷整个区域，
        会让同一分配里本该可写的数据段失去写权限，解密链随后写回就被拦住。"""
        region = self.find_region(address)
        if region is not None and region["candidate"]:
            region["candidate"] = False
            for span in region["spans"]:
                self.uc.mem_protect(span["base"], span["size"],
                                    _unicorn_protection(span["letters"], False, self.dep_disabled))
        allocation = self.find_allocation(address)
        if allocation is None or allocation["captured"]:
            return
        allocation["captured"] = True
        allocation["entry_address"] = address
        self._mark_delivery_order(allocation)
        self.execution_handoffs += 1
        content = self.read_memory(allocation["base"], allocation["size"])
        if content is None:
            self.record_coverage_gap(f"the snapshot of the allocation at {encode_hex(allocation['base'])} "
                                     "taken when it received execution could not be read back")
            return
        allocation["handoff"] = {"content": content, "permissions": self.permissions_at(address),
                                "writer": allocation["writer"]}

    def effective_execute(self, letters):
        return bool(letters) and (self.dep_disabled or "x" in letters)

    def set_dep_disabled(self, disabled):
        self.dep_disabled = disabled
        for region in self.regions:
            for span in list(region["spans"]):
                self.set_permissions(span["base"], span["size"], span["letters"])

    def collect_captures(self, api_pointer_names):
        """按逻辑分配独立交付首末快照，顺序按各分配首次满足交付条件的先后。
        一个分配的交接不抑制其它已写分配；未写且无交接的分配不交，申请长度不超过 MIN_DELIVERED_BLOCK_BYTES 的分配也不交。

        capture · dict：{base_address, architecture, region_kind, admission, final_snapshot, permissions,
        content}，另有仅交接时出现的 entry_offset 与采集该快照前已观测到写入来源时出现的 writer。
        api_pointers 是落在本分配、快照字节里仍是该指针值的 API 指针槽 [{offset, module_file, export}]，
        读方据此给快照命名并重建导入表。
        读方是 protocol.build_blocks。"""
        captures = []
        for allocation in sorted((item for item in self.allocations if item["delivery_order"] is not None),
                                 key=lambda item: item["delivery_order"]):
            # The subject itself (blob / image) is written by any program that runs; only self-decryption that is then
            # executed is a stage, so a subject that never received execution is not delivered.
            if allocation["region_kind"] in _SUBJECT_REGION_KINDS and not allocation["captured"]:
                continue
            if allocation["size"] <= MIN_DELIVERED_BLOCK_BYTES:
                continue
            for capture in self._collect_allocation_captures(allocation):
                capture["api_pointers"] = self._find_capture_api_pointers(capture, api_pointer_names)
                # A loader that re-maps the same image per iteration yields dozens of near-copies that differ only by
                # relocation; one copy carries the facts.
                if not any(len(delivered["content"]) == len(capture["content"])
                           and _is_highly_similar(delivered["content"], capture["content"]) for delivered in captures):
                    captures.append(capture)
        return captures

    def _collect_allocation_captures(self, allocation):
        """收尾时读一份最终完整快照，和准入时已取得的首次交接快照一起判断：高度相似只交最终版本，
        否则两份都交。某个时点没能读回完整快照时保留另一份，并在 coverage_gaps 说明实际缺失，不造空文件、
        也不让截断内容参与相似度比较。"""
        final_content = self.read_memory(allocation["base"], allocation["size"])
        if not allocation["captured"] and final_content \
                and final_content.count(final_content[:1]) == len(final_content):
            self.bump_counter("uniform_data_snapshots_excluded")
            return []
        if final_content is None:
            self.record_coverage_gap(f"the final snapshot of the allocation at "
                                     f"{encode_hex(allocation['base'])} could not be read back")
        handoff = allocation["handoff"]
        final = None if final_content is None else self._build_capture(
            allocation, final_content, True,
            self.permissions_at(allocation["base"] if allocation["entry_address"] is None
                                else allocation["entry_address"]),
            allocation["writer"])
        if handoff is None:
            captures = [] if final is None else [final]
        else:
            first = self._build_capture(allocation, handoff["content"], False, handoff["permissions"],
                                        handoff["writer"])
            if final is None:
                captures = [first]
            else:
                captures = [final] if _is_highly_similar(handoff["content"], final_content) else [first, final]
        original = allocation["original"]
        if original is None:
            return captures
        # 主体的快照与装载时的字节几乎相同（例如只改了几十字节的桩）时，它不是新阶段，不交付。
        return [capture for capture in captures if not _is_highly_similar(original, capture["content"])]

    def _find_capture_api_pointers(self, capture, api_pointer_names):
        base, content = capture["base_address"], capture["content"]
        found = []
        for address, pointer in sorted(api_pointer_names.items()):
            offset = address - base
            value = self.api_pointer_slots[address]["value"]
            if 0 <= offset <= len(content) - self.pointer_size and int.from_bytes(
                    content[offset:offset + self.pointer_size], "little") == value:
                found.append({"offset": offset, **pointer})
        return found

    def _build_capture(self, allocation, content, final_snapshot, permissions, writer):
        capture = {
            "base_address": allocation["base"], "architecture": self.architecture,
            "region_kind": allocation["region_kind"],
            "admission": EMULATION_BLOCK_ADMISSION_EXECUTED if allocation["captured"]
            else EMULATION_BLOCK_ADMISSION_WRITTEN_REGION,
            "final_snapshot": final_snapshot, "permissions": permissions, "content": content,
        }
        if allocation["entry_address"] is not None:
            capture["entry_offset"] = allocation["entry_address"] - allocation["base"]
        if writer is not None:
            capture["writer"] = writer
        return capture

    # ── API 指针槽 ─────────────────────────────────────────────────────────

    def _pointer_scope_allocations(self):
        """指针槽只在样本自己的内存里找：主体与运行期分配，栈与 fake 环境不算。"""
        return [allocation for allocation in self.allocations if allocation["region_kind"] in OBSERVED_REGION_KINDS]

    def find_api_export(self, address):
        """COM 方法共用分派槽，但不具有可重建为 DLL 导入的地址身份。"""
        slot = self.export_slots.get(address)
        return slot if slot is not None and "interface" not in slot else None

    def track_api_pointer(self, address, value):
        if address in self.api_pointer_slots or self.find_api_export(value) is None:
            return
        if any(allocation["base"] <= address < allocation["base"] + allocation["size"]
               for allocation in self._pointer_scope_allocations()):
            self.api_pointer_slots[address] = {"value": value, "changes": 0}

    def watch_api_value(self, value):
        """分派交回了导出槽位地址：样本多半随即把它存进内存。挂一个只认这些值的临时写钩子，到下一个检查点摘掉；
        已翻译的块不会回头调用新钩子，增删都刷新翻译缓存。"""
        self.pending_api_values.add(value)
        scope = self._pointer_scope_allocations()
        if self._pending_write_hook is None and scope:
            # 只罩样本内存所在的地址跨度：栈与 fake 环境在它之外，循环里的压栈不进回调。
            self._pending_write_hook = self.uc.hook_add(
                UC_HOOK_MEM_WRITE, self._on_pending_write, None, min(allocation["base"] for allocation in scope),
                max(allocation["base"] + allocation["size"] for allocation in scope) - 1)
            self.uc.ctl_flush_tb()

    def _on_pending_write(self, uc, access, address, size, value, user_data):
        if size == self.pointer_size and value in self.pending_api_values:
            self.track_api_pointer(address, value)

    def check_api_pointers(self):
        """检查点：摘掉上次的落点写钩子，再按页读回全部已登记槽位，值变了记一次改写。
        两个检查点之间改回原值的改写看不到；指针槽的改写之间必然夹着 API 调用，这个粒度够用。"""
        if self._pending_write_hook is not None:
            self.uc.hook_del(self._pending_write_hook)
            self.uc.ctl_flush_tb()
            self._pending_write_hook = None
            self.pending_api_values = set()
        pages = {}
        for address in self.api_pointer_slots:
            pages.setdefault(address & ~(PAGE_SIZE - 1), []).append(address)
        for page, addresses in pages.items():
            content = self.read_memory(page, PAGE_SIZE)
            for address in addresses:
                slot = self.api_pointer_slots[address]
                offset = address - page
                value = None if content is None or offset + self.pointer_size > PAGE_SIZE \
                    else int.from_bytes(content[offset:offset + self.pointer_size], "little")
                if value is None:
                    value = self.read_pointer(address)
                if value != slot["value"]:
                    slot["changes"] += 1
                    slot["value"] = value

    def collect_api_pointers(self):
        """收尾：最后核对一次，再把样本内存里此前没登记、但最终值指向导出槽位的对齐指针补成未追踪槽位（改写次数未知，按未改写计）。
        返回 {address: {module_file, export}}：只含没被改写、最终值仍指向导出的槽位；export 只按序号导出时为 "#<序号>"。"""
        self.check_api_pointers()
        for allocation in self._pointer_scope_allocations():
            content = self.read_memory(allocation["base"], allocation["size"])
            if content is None:
                continue
            usable = len(content) - len(content) % self.pointer_size
            for index, value in enumerate(memoryview(content[:usable]).cast("Q" if self.pointer_size == 8 else "I")):
                if self.find_api_export(value) is not None:
                    address = allocation["base"] + index * self.pointer_size
                    if address not in self.api_pointer_slots:
                        self.api_pointer_slots[address] = {"value": value, "changes": 0}
        names = {}
        for address, slot in self.api_pointer_slots.items():
            if not slot["changes"] and self.find_api_export(slot["value"]) is not None:
                export = self.export_slots[slot["value"]]
                names[address] = {"module_file": export["module_file"], "export": export["name"]}
        return names

    def collect_observations(self):
        """写回读方要的观测：主体范围内未改写的 API 指针槽 {address: {module_file, export}} 与全部指针槽（快照按它取各自范围）。"""
        names = self.collect_api_pointers()
        subject = [(allocation["base"], allocation["base"] + allocation["size"]) for allocation in self.allocations
                   if allocation["region_kind"] in _SUBJECT_REGION_KINDS]

        return {"api_pointers": {address: name for address, name in names.items()
                                 if any(start <= address < end for start, end in subject)},
                "all_api_pointers": names}

    # ── guest 内存访问 ─────────────────────────────────────────────────────

    def can_write_memory(self, address, size):
        """NT 输出指针按 guest 权限检查；Unicorn 的宿主 mem_write 本身会绕过页权限。"""
        end = address + size
        while address < end:
            region = self.find_region(address)
            if region is None:
                return False
            span = next(span for span in region["spans"] if span["base"] <= address < span["base"] + span["size"])
            if "w" not in span["letters"]:
                return False
            address = min(end, span["base"] + span["size"])
        return True

    def read_memory(self, address, size):
        try:
            return bytes(self.uc.mem_read(address, size))
        except UcError:
            return None

    def write_memory(self, address, data):
        """建模 API 的实际写入：与 guest 指令写使用同一判据，按区间登记写事实。"""
        if not self.initialize_memory(address, data):
            return False
        if data:
            self._record_host_write(address, len(data))
            if len(data) == self.pointer_size:
                self.track_api_pointer(address, int.from_bytes(data, "little"))
        return True

    def initialize_memory(self, address, data):
        """本模块自己建立初始内容的写入：主体装载、fake 环境构建与新分配的准备性零初始化走这里，
        不充当样本写入——把它们算成写事实会让每个零初始化的缓冲都成为交付产物。"""
        try:
            self.write_host_memory(address, data)
        except UcError:
            return False
        return True

    def write_host_memory(self, address, data):
        for alias in self._iter_shared_aliases(address, len(data)):
            self.uc.ctl_remove_cache(alias["address"], alias["address"] + alias["size"])
        self.uc.mem_write(address, data)

    def read_pointer(self, address):
        raw = self.read_memory(address, self.pointer_size)
        return None if raw is None else int.from_bytes(raw, "little")

    def write_pointer(self, address, value):
        return self.write_memory(address, (value & ((1 << (self.pointer_size * 8)) - 1))
                                 .to_bytes(self.pointer_size, "little"))

    def read_text(self, address, character_width, max_characters):
        """读 guest 里的 NUL 结尾字符串；不可读或未终止都回 None，调用方据此写 <unreadable>。"""
        if not address:
            return None
        collected = bytearray()
        while len(collected) < max_characters * character_width:
            chunk = self.read_memory(address + len(collected), character_width)
            if chunk is None:
                return None
            if not any(chunk):
                return collected.decode("utf-16-le" if character_width == 2 else "latin-1", "replace")
            collected += chunk
        return None

    def write_text(self, address, text, character_width):
        encoded = text.encode("utf-16-le" if character_width == 2 else "latin-1", "replace")
        return self.write_memory(address, encoded + bytes(character_width))

    # ── 句柄与模块 ─────────────────────────────────────────────────────────

    @property
    def last_error(self):
        offset = 0x68 if self.pointer_size == 8 else 0x34
        return int.from_bytes(self.uc.mem_read(self.thread_environment_block + offset, 4), "little")

    @last_error.setter
    def last_error(self, value):
        offset = 0x68 if self.pointer_size == 8 else 0x34
        self.initialize_memory(self.thread_environment_block + offset, (value & 0xFFFFFFFF).to_bytes(4, "little"))

    @property
    def fiber_local_values(self):
        return self.threads[self.current_thread_id]["fiber_local_values"]

    @property
    def thread_affinity_mask(self):
        return self.threads[self.current_thread_id]["affinity"]

    @thread_affinity_mask.setter
    def thread_affinity_mask(self, value):
        self.threads[self.current_thread_id]["affinity"] = value

    @property
    def thread_hidden_from_debugger(self):
        return self.threads[self.current_thread_id]["hidden"]

    @thread_hidden_from_debugger.setter
    def thread_hidden_from_debugger(self, value):
        self.threads[self.current_thread_id]["hidden"] = value

    @property
    def standard_handles(self):
        """Derived view; the guest ProcessParameters slots own standard handles."""
        parameters = self.read_pointer(self.process_environment_block + (0x10 if self.pointer_size == 4 else 0x20))
        if not parameters:
            return {}
        start = parameters + (0x18 if self.pointer_size == 4 else 0x20)
        return {identifier: self.read_pointer(start + index * self.pointer_size)
                for index, identifier in enumerate((0xFFFFFFF6, 0xFFFFFFF5, 0xFFFFFFF4))}

    def create_object_handle(self, record, access, inherit=False):
        return self.create_handle({"kind": record["kind"], "object": record, "access": access, "inherit": bool(inherit)})

    def resolve_object_handle(self, handle, kind, access=0):
        mask = (1 << (8 * self.pointer_size)) - 1
        pseudo = handle & mask
        if kind == HANDLE_KIND_THREAD and pseudo == mask - 1:
            return {"status": 0, "object": self.threads[self.current_thread_id]}
        if kind == HANDLE_KIND_PROCESS and pseudo == mask:
            return {"status": 0, "object": self.process_object}
        record = self.handles.get(handle)
        if record is None or record["kind"] != kind or "object" not in record:
            return {"status": 0xC0000008}
        if access & ~record["access"]:
            return {"status": 0xC0000022}
        return {"status": 0, "object": record["object"]}

    def close_handle(self, handle):
        record = self.handles.get(handle)
        if record is None:
            self.last_error = 6
            return False
        if record.get("protect_from_close", False):
            self.last_error = 5
            return False
        del self.handles[handle]
        if "object" in record:
            obj = record["object"]
            if "name" in obj and "namespace_owner" not in obj and not any(item.get("object") is obj for item in self.handles.values()):
                del self.named_objects[obj["name"]]
        return True

    def create_handle(self, record):
        handle = self._next_handle
        self._next_handle += 4
        self.handles[handle] = record
        return handle

    def find_handle(self, handle, kind):
        record = self.handles.get(handle)
        return record if record is not None and record["kind"] == kind else None

    def register_module(self, name, base, size):
        self.modules[name.lower()] = {"name": name, "base": base, "size": size,
                                      "load_state": MODULE_LOAD_STATE_READY}

    def find_module(self, name):
        return self.modules.get(normalize_module_name(name))

    def find_module_by_handle(self, handle):
        for module in self.modules.values():
            if module["base"] == handle:
                return module
        return None

    # ── 段与栈 ─────────────────────────────────────────────────────────────

    def install_thread_environment_segment(self):
        """x86 的 fs 基址只能经 GDT 设置：UC_X86_REG_FS_BASE 在 32 位模式是 no-op。两处必须一起做对——
        写 fs 选择子会让引擎开始真正解释段描述符，此后 ss 仍沿用复位时的 16 位缓存，栈地址会被截成 16 位；
        而段寄存器只在 RPL 与描述符 DPL 都等于当前 CPL（0）时才装得上，所以描述符一律建成 ring 0 并用 RPL 0 装载。"""
        teb = self.thread_environment_block
        if self.architecture == EMULATION_ARCHITECTURE_X64:
            self.uc.reg_write(UC_X86_REG_GS_BASE, teb)
            return True
        if not self._descriptor_table:
            descriptors = self.reserve_region(self.layout["global_descriptor_table"], PAGE_SIZE, "rw",
                                              REGION_KIND_ENVIRONMENT)
            if descriptors is None:
                return False
            self._descriptor_table = descriptors["base"]
        table = self._descriptor_table
        self.uc.mem_write(table + _FLAT_DATA_SELECTOR, _segment_descriptor(0, 0xFFFFFFFF, 0x93, 0xC))
        self.uc.mem_write(table + _FLAT_CODE_SELECTOR, _segment_descriptor(0, 0xFFFFFFFF, 0x9B, 0xC))
        self.uc.mem_write(table + _TEB_SELECTOR, _segment_descriptor(teb, PAGE_SIZE - 1, 0x93, 0x4))
        self.uc.reg_write(UC_X86_REG_GDTR, (0, table, _TEB_SELECTOR + 8 - 1, 0))
        self.uc.reg_write(UC_X86_REG_FS, _TEB_SELECTOR)
        for register in (UC_X86_REG_SS, UC_X86_REG_DS, UC_X86_REG_ES):
            self.uc.reg_write(register, _FLAT_DATA_SELECTOR)
        return True

    def read_register(self, name):
        return self.uc.reg_read(REGISTER_IDS[name])

    def write_register(self, name, value):
        self.uc.reg_write(REGISTER_IDS[name], value)

    def final_registers(self):
        return {name: encode_hex(self.read_register(name)) for name in REGISTER_NAMES[self.architecture]}
