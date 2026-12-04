import struct

from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from unicorn import UC_ERR_EXCEPTION, x86_const

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_BOOL8,
    TYPE_POINTER,
    TYPE_UINT32,
    TYPE_UINT64,
    TYPE_VOID,
    declare_api,
    hex_text,
    pointer_target_text,
)
from emulate.protocol import EMULATION_TERMINAL_REASON_UNHANDLED_EXCEPTION, encode_hex
from emulate.windows import memory_api

EXCEPTION_RETURN_OFFSET = 0x20
_INTEGER_REGISTERS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                      "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip")
_DEBUG_REGISTERS = ("dr0", "dr1", "dr2", "dr3", "dr6", "dr7")
_CONTEXT_BYTES = 0x4D0
_CONTEXT_FLAGS = 0x10001F
_X86_REGISTERS = ("edi", "esi", "ebx", "edx", "ecx", "eax", "ebp", "eip")
_TF = 0x100
_MAX_FRAMES = 128


class ExceptionDispatcher:
    """A suspended guest exception search. Callbacks run on the same guest stack below its context records."""

    def __init__(self, kernel):
        self.kernel = kernel
        self.guest = kernel.guest
        self.active = None
        self.calls = []
        self.pending_unwind = None
        self.parents = []

    @property
    def dispatching(self):
        return self.active is not None

    def suspend_dispatch(self):
        state = {"active": self.active, "calls": self.calls, "parents": self.parents,
                 "pending_unwind": self.pending_unwind}
        self.active, self.calls, self.parents, self.pending_unwind = None, [], [], None
        return state

    def resume_dispatch(self, state):
        self.active = state.pop("active")
        self.calls = state.pop("calls")
        self.parents = state.pop("parents")
        self.pending_unwind = state.pop("pending_unwind")

    def abandon_dispatch(self, reason, detail):
        if self.active is not None:
            self.record_interruption(reason, detail)
            if self.guest.pointer_size == 4:
                active = self.parents[0]["active"] if self.parents else self.active
                self.guest.write_pointer(self.guest.thread_environment_block, active["chain_head"])
        self.active, self.calls, self.parents, self.pending_unwind = None, [], [], None

    def reject_incomplete_return(self):
        self._fail("the guest entry returned before its exception callback completed; "
                   "manual nonlocal exception transfers are not modelled")

    def request_x86_unwind(self, target_frame, record_address, return_value, context_address=0, argument_bytes=16):
        guest = self.guest
        if self.active is not None and "unwind" in self.active:
            guest.unsupported_api = "x86 collided unwind is not modelled"
            guest.record_coverage_gap(guest.unsupported_api)
            return
        context = self.capture_context()
        return_address = guest.read_pointer(context["rsp"])
        raw = guest.read_memory(record_address, 0x50) if record_address else bytes(0x50)
        low = guest.read_pointer(guest.thread_environment_block + 8)
        high = guest.read_pointer(guest.thread_environment_block + 4)
        if raw is None or return_address is None or target_frame and (
                low is None or high is None or target_frame & 3 or not low <= target_frame <= high - 8) \
                or context_address and not guest.can_write_memory(context_address, 0x2CC):
            guest.unsupported_api = "x86 RtlUnwind target, exception record or CONTEXT workspace is unavailable"
            guest.record_coverage_gap(guest.unsupported_api)
            return
        count = struct.unpack_from("<I", raw, 0x10)[0]
        if count > 15:
            guest.unsupported_api = "x86 RtlUnwind exception parameters exceed EXCEPTION_RECORD capacity"
            guest.record_coverage_gap(guest.unsupported_api)
            return
        code = struct.unpack_from("<I", raw)[0] if record_address else 0xC0000027
        flags = struct.unpack_from("<I", raw, 4)[0] | 2 | (0 if target_frame else 4)
        information = struct.unpack_from("<" + "I" * count, raw, 0x14)
        context.update(rip=return_address, rsp=context["rsp"] + 4 + argument_bytes, rax=return_value)
        if context_address:
            self.write_context(context_address, context)
        if record_address:
            if not guest.can_write_memory(record_address + 4, 4):
                guest.unsupported_api = "x86 RtlUnwind exception flags are not writable"
                guest.record_coverage_gap(guest.unsupported_api)
                return
            guest.write_memory(record_address + 4, struct.pack("<I", flags))
        unwind = {"target": target_frame, "context": context}
        if self.active is not None:
            unwind["suspended"] = {"active": self.active, "calls": self.calls, "parents": self.parents}
        self.parents = []
        self.active = None
        self.calls = []
        self.restore_context(context)
        self.begin_exception(code, return_address, information, flags, unwind)
        if self.active is not None:
            self.active["unwind_start"] = True
            self.pending_unwind = self.capture_context()
        elif self.kernel.outcome is None:
            self.pending_unwind = context

    def request_unwind(self, target_frame, target_ip, record, return_value, context_address):
        guest = self.guest
        detail = ""
        if guest.pointer_size != 8:
            if not context_address:
                guest.unsupported_api = "x86 RtlUnwindEx CONTEXT workspace is unavailable"
                guest.record_coverage_gap(guest.unsupported_api)
                return
            self.request_x86_unwind(target_frame, record, return_value, context_address, 24)
            return
        elif not target_frame:
            detail = "RtlUnwindEx exit unwind is not modelled"
        elif target_frame & 7 or not guest.stack_base <= target_frame < guest.stack_base + guest.layout["stack_size"]:
            detail = "RtlUnwindEx target frame is outside the aligned guest stack"
        elif not guest.effective_execute(guest.permissions_at(target_ip)):
            detail = "RtlUnwindEx target IP is not executable"
        elif not guest.can_write_memory(context_address, _CONTEXT_BYTES):
            detail = "RtlUnwindEx CONTEXT workspace is not writable"
        elif record and (not guest.can_write_memory(record + 4, 4) or guest.read_memory(record, 0x98) is None):
            detail = "RtlUnwindEx exception record is unavailable"
        elif record and guest.read_memory(record, 4) == struct.pack("<I", 0x80000029):
            detail = "RtlUnwindEx unwind-consolidation callbacks are not modelled"
        if not detail:
            current = self.capture_context()
            if self.active is not None:
                # Exception callbacks live on a synthetic dispatch stack. Bridge back to the suspended
                # application context rather than treating the callback's return sentinel as a real frame.
                context = dict(self.active["original"])
                context["rflags"] = current["rflags"]
            else:
                context = current
                context["rip"] = guest.read_pointer(context["rsp"])
                context["rsp"] += 8
            visited = set()
            for index in range(_MAX_FRAMES):
                key = (context["rip"], context["rsp"])
                if key in visited or not context["rip"] or context["rip"] == guest.return_sentinel \
                        or not guest.stack_base <= context["rsp"] <= target_frame:
                    detail = "RtlUnwindEx target frame is not reachable through the guest stack"
                    break
                visited.add(key)
                frame = self._unwind_frame(context, context["rip"] - bool(
                    index or self.active is None or self.active.get("return_address", False)))
                if not frame["status"]:
                    detail = frame["detail"]
                    break
                if frame["flags"] & 2:
                    detail = "RtlUnwindEx termination-handler callbacks are not modelled"
                    break
                if self.active is not None and any(
                        any(target == 0 and begin <= frame["control_pc"] - saved["base"] < end
                            for begin, end, handler, target in saved.get("c_scopes", ()))
                        for saved in self.active["frames"] if saved["establisher"] == frame["establisher"]):
                    detail = "RtlUnwindEx cannot skip a C SEH __finally"
                    break
                if frame["establisher"] > target_frame:
                    detail = "RtlUnwindEx target does not identify an establisher frame"
                    break
                if frame["establisher"] == target_frame:
                    context = dict(frame["context"])
                    context.update(rip=target_ip, rax=return_value)
                    self.write_context(context_address, context)
                    if record:
                        guest.write_memory(record + 4, struct.pack("<I", 2))
                    self.pending_unwind = context
                    return
                context = frame["caller"]
            else:
                detail = "RtlUnwindEx exceeded the supported stack depth"
        guest.unsupported_api = detail
        guest.record_coverage_gap(detail)

    def complete_unwind(self):
        context = self.pending_unwind
        self.pending_unwind = None
        if self.active is not None and self.active.pop("unwind_start", False):
            self.restore_context(context)
            return context["rip"]
        suspended = None if self.active is None else self.active.get("unwind", {}).get("suspended")
        if self.active is not None:
            self.active["event"].update(outcome="unwind_target", resume_rip=encode_hex(context["rip"]))
            self.guest.uc.context_restore(self.active["machine"])
        self.restore_context(context)
        if suspended is not None:
            self.active, self.calls, self.parents = suspended["active"], suspended["calls"], suspended["parents"]
            self.calls[-1]["previous_registration"] = self.guest.read_pointer(self.guest.thread_environment_block)
            return context["rip"]
        self.active = None
        self.calls.clear()
        self.kernel.abandon_guest_calls()
        return context["rip"]

    def capture_context(self):
        guest = self.guest
        names = _INTEGER_REGISTERS if guest.pointer_size == 8 else _INTEGER_REGISTERS[:8] + ("rip",)
        registers = (*names, "rflags", *_DEBUG_REGISTERS,
                     *(f"xmm{index}" for index in range(16 if guest.pointer_size == 8 else 8)), "mxcsr",
                     "fpcw", "fpsw", "fptag", "fip", "fdp", "fop", *(f"fp{index}" for index in range(8)))
        ids = [getattr(x86_const, "UC_X86_REG_" + (
            "e" + name[1:] if guest.pointer_size == 4 and name.startswith("r") else name).upper()) for name in registers]
        context = dict(zip(registers, guest.uc.reg_read_batch(ids), strict=True))
        for index in range(8):
            mantissa, exponent = context[f"fp{index}"]
            context[f"fp{index}"] = mantissa | exponent << 64
        return context

    def _write_floating_context(self, raw, offset, context):
        struct.pack_into("<HHBBHQQII", raw, offset, context["fpcw"], context["fpsw"],
                         sum(1 << i for i in range(8) if context["fptag"] >> (2 * i) & 3 != 3),
                         0, context["fop"], context["fip"], context["fdp"], context["mxcsr"], 0xFFFF)
        top = context["fpsw"] >> 11 & 7
        for index in range(8):
            raw[offset + 32 + index * 16:offset + 42 + index * 16] = context[f"fp{(top + index) & 7}"].to_bytes(10, "little")
        for index in range(16 if self.guest.pointer_size == 8 else 8):
            raw[offset + 160 + index * 16:offset + 176 + index * 16] = context[f"xmm{index}"].to_bytes(16, "little")

    def _read_floating_context(self, raw, offset, context):
        cw, sw, tag, _, op, ip, dp, mxcsr, _ = struct.unpack_from("<HHBBHQQII", raw, offset)
        context.update(fpcw=cw, fpsw=sw, fop=op, fip=ip, fdp=dp, mxcsr=mxcsr, fptag=0)
        top = sw >> 11 & 7
        for index in range(8):
            physical = (top + index) & 7
            value = int.from_bytes(raw[offset + 32 + index * 16:offset + 42 + index * 16], "little")
            context[f"fp{physical}"] = value
            exponent, mantissa = value >> 64 & 0x7FFF, value & ((1 << 64) - 1)
            kind = 3 if not tag & (1 << physical) else 1 if not exponent and not mantissa \
                else 0 if 0 < exponent < 0x7FFF and mantissa >> 63 else 2
            context["fptag"] |= kind << (2 * physical)
        for index in range(16 if self.guest.pointer_size == 8 else 8):
            context[f"xmm{index}"] = int.from_bytes(raw[offset + 160 + index * 16:offset + 176 + index * 16], "little")

    def write_context(self, address, context, flags=None):
        size = 0x2CC if self.guest.pointer_size == 4 else _CONTEXT_BYTES
        original = self.guest.read_memory(address, size)
        if original is None:
            return False
        raw = bytearray(original)
        if self.guest.pointer_size == 4:
            flags = 0x1003F if flags is None else flags
            struct.pack_into("<I", raw, 0, flags)
            for index, name in enumerate(_DEBUG_REGISTERS):
                if flags & 0x10:
                    struct.pack_into("<I", raw, 4 + index * 4, context[name])
            for offset, name in ((0x8C, "gs"), (0x90, "fs"), (0x94, "es"), (0x98, "ds"),
                                 (0xBC, "cs"), (0xC8, "ss")):
                if flags & (1 if name in ("cs", "ss") else 4):
                    struct.pack_into("<I", raw, offset, self.guest.uc.reg_read(getattr(x86_const, "UC_X86_REG_" + name.upper())))
            for index, name in enumerate(_X86_REGISTERS):
                if flags & (1 if name in ("ebp", "eip") else 2):
                    struct.pack_into("<I", raw, 0x9C + 4 * index, context["r" + name[1:]])
            if flags & 1:
                struct.pack_into("<II", raw, 0xC0, context["rflags"], context["rsp"])
            if flags & 8:
                struct.pack_into("<7I", raw, 0x1C, context["fpcw"], context["fpsw"], context["fptag"],
                                 context["fip"] & 0xFFFFFFFF, context["fop"] << 16, context["fdp"] & 0xFFFFFFFF, 0)
                top = context["fpsw"] >> 11 & 7
                for index in range(8):
                    raw[0x38 + index * 10:0x42 + index * 10] = context[f"fp{(top + index) & 7}"].to_bytes(10, "little")
            if flags & 0x20:
                self._write_floating_context(raw, 0xCC, context)
            return self.guest.write_memory(address, bytes(raw))
        flags = _CONTEXT_FLAGS if flags is None else flags
        struct.pack_into("<I", raw, 0x30, flags)
        for index, name in enumerate(("cs", "ds", "es", "fs", "gs", "ss")):
            if flags & (1 if name in ("cs", "ss") else 4):
                struct.pack_into("<H", raw, 0x38 + 2 * index,
                                 self.guest.uc.reg_read(getattr(x86_const, f"UC_X86_REG_{name.upper()}")))
        if flags & 1:
            struct.pack_into("<I", raw, 0x44, context["rflags"] & 0xFFFFFFFF)
        for index, name in enumerate(_DEBUG_REGISTERS):
            if flags & 0x10:
                struct.pack_into("<Q", raw, 0x48 + 8 * index, context[name])
        for index, name in enumerate(_INTEGER_REGISTERS):
            if flags & (1 if name in ("rsp", "rip") else 2):
                struct.pack_into("<Q", raw, 0x78 + 8 * index, context[name])
        if flags & 8:
            struct.pack_into("<I", raw, 0x34, context["mxcsr"])
            self._write_floating_context(raw, 0x100, context)
        return self.guest.write_memory(address, bytes(raw))

    def read_context(self, address, original, flags=None):
        if self.guest.pointer_size == 4:
            raw = self.guest.read_memory(address, 0x2CC)
            if raw is None:
                return {"status": False, "detail": "x86 exception CONTEXT is unreadable"}
            flags = struct.unpack_from("<I", raw)[0] if flags is None else flags
            if flags & 0x40:
                return {"status": False, "detail": "x86 XSTATE CONTEXT is not modelled"}
            for offset, name in ((0x8C, "gs"), (0x90, "fs"), (0x94, "es"), (0x98, "ds"),
                                 (0xBC, "cs"), (0xC8, "ss")):
                if flags & (1 if name in ("cs", "ss") else 4) and struct.unpack_from("<I", raw, offset)[0] != self.guest.uc.reg_read(
                        getattr(x86_const, "UC_X86_REG_" + name.upper())):
                    return {"status": False, "detail": "changing segment selectors through x86 CONTEXT is not modelled"}
            context = dict(original)
            if flags & 8:
                cw, sw, tag, ip, op, dp, _ = struct.unpack_from("<7I", raw, 0x1C)
                context.update(fpcw=cw & 0xFFFF, fpsw=sw & 0xFFFF, fptag=tag & 0xFFFF, fip=ip, fop=op >> 16, fdp=dp)
                for index in range(8):
                    context[f"fp{((sw >> 11) + index) & 7}"] = int.from_bytes(raw[0x38 + index * 10:0x42 + index * 10], "little")
            if flags & 0x20:
                self._read_floating_context(raw, 0xCC, context)
            for index, name in enumerate(_X86_REGISTERS):
                if flags & (1 if name in ("ebp", "eip") else 2):
                    context["r" + name[1:]] = struct.unpack_from("<I", raw, 0x9C + 4 * index)[0]
            if flags & 1:
                context["rflags"], context["rsp"] = struct.unpack_from("<II", raw, 0xC0)
            if flags & 0x10:
                for index, name in enumerate(_DEBUG_REGISTERS):
                    context[name] = struct.unpack_from("<I", raw, 4 + index * 4)[0]
            return {"status": True, "context": context}
        raw = self.guest.read_memory(address, _CONTEXT_BYTES)
        if raw is None:
            return {"status": False, "detail": "exception CONTEXT is unreadable"}
        flags = struct.unpack_from("<I", raw, 0x30)[0] if flags is None else flags
        if flags & 0x40:
            return {"status": False, "detail": "x64 XSTATE CONTEXT is not modelled"}
        if flags & 4 and any(struct.unpack_from("<H", raw, 0x38 + 2 * index)[0] != self.guest.uc.reg_read(
                getattr(x86_const, f"UC_X86_REG_{name.upper()}"))
                for index, name in enumerate(("cs", "ds", "es", "fs", "gs", "ss"))):
            return {"status": False, "detail": "changing segment selectors through x64 CONTEXT is not modelled"}
        context = dict(original)
        if flags & 8:
            self._read_floating_context(raw, 0x100, context)
            context["mxcsr"] = struct.unpack_from("<I", raw, 0x34)[0]
        for index, name in enumerate(_INTEGER_REGISTERS):
            if flags & (1 if name in ("rsp", "rip") else 2):
                context[name] = struct.unpack_from("<Q", raw, 0x78 + 8 * index)[0]
        if flags & 1:
            context["rflags"] = struct.unpack_from("<I", raw, 0x44)[0]
        if flags & 0x10:
            for index, name in enumerate(_DEBUG_REGISTERS):
                context[name] = struct.unpack_from("<Q", raw, 0x48 + 8 * index)[0]
        return {"status": True, "context": context}

    def restore_context(self, context):
        registers = []
        for name, value in context.items():
            register = "e" + name[1:] if self.guest.pointer_size == 4 and name.startswith("r") else name
            if name.startswith("fp") and name[2:].isdigit():
                value = (value & ((1 << 64) - 1), value >> 64)
            registers.append((getattr(x86_const, f"UC_X86_REG_{register.upper()}"), value))
        self.guest.uc.reg_write_batch(registers)

    def _lookup_function(self, control_pc):
        guest = self.guest
        tables = list(guest.function_tables)
        region = guest.find_region(control_pc)
        if region is not None:
            base = region["base"]
            header = guest.read_memory(base, 0x40)
            if header is not None and header[:2] == b"MZ":
                pe_address = base + struct.unpack_from("<I", header, 0x3C)[0]
                header = guest.read_memory(pe_address, 0xA8)
                if header is None or header[:4] != b"PE\0\0" or header[24:26] != b"\x0b\x02":
                    return {"status": False, "detail": "x64 exception image header is unavailable"}
                rva, size = struct.unpack_from("<II", header, 24 + 112 + 3 * 8)
                if rva and size:
                    tables.append({"base": base, "address": base + rva, "count": size // 12})
        for table in tables:
            low, high = 0, table["count"]
            while low < high:
                index = (low + high) // 2
                entry = table["address"] + 12 * index
                raw = guest.read_memory(entry, 12)
                if raw is None:
                    return {"status": False, "detail": "x64 runtime function table is unreadable"}
                begin, end, unwind = struct.unpack("<III", raw)
                if control_pc < table["base"] + begin:
                    high = index
                elif control_pc >= table["base"] + end:
                    low = index + 1
                else:
                    return {"status": True, "base": table["base"], "entry": entry,
                            "begin": begin, "end": end, "unwind": unwind}
        return {"status": True}

    def _unwind_frame(self, context, control_pc, function=None):
        guest = self.guest
        found = self._lookup_function(control_pc) if function is None else function
        if not found["status"]:
            return found
        caller = dict(context)
        frame = {"status": True, "context": dict(context), "caller": caller, "control_pc": control_pc,
                 "establisher": context["rsp"], "flags": 0, "saved_registers": {}}
        machine_frame = False
        fixed_frame = context["rsp"]
        if "entry" in found:
            frame.update({"base": found["base"], "entry": found["entry"]})
            unwind_address = found["base"] + found["unwind"]
            seen = set()
            in_prolog = False
            while True:
                if unwind_address in seen or len(seen) == 32:
                    return {"status": False, "detail": "cyclic or excessive chained x64 UNWIND_INFO"}
                seen.add(unwind_address)
                raw = guest.read_memory(unwind_address, 4)
                if raw is None:
                    return {"status": False, "detail": "x64 UNWIND_INFO is unreadable"}
                version_flags, prolog_size, count, frame_register = raw
                if version_flags & 7 != 1:
                    return {"status": False, "detail": f"x64 unwind version {version_flags & 7} is not modelled"}
                flags = version_flags >> 3
                if flags & ~7:
                    return {"status": False, "detail": f"x64 unwind flags {flags:#x} are not modelled"}
                offset = control_pc - (found["base"] + found["begin"])
                if len(seen) == 1:
                    in_prolog = offset < prolog_size
                codes = guest.read_memory(unwind_address + 4, 2 * count)
                if codes is None:
                    return {"status": False, "detail": "x64 unwind codes are unreadable"}
                register = frame_register & 15
                if register and len(seen) == 1:
                    frame_established = not in_prolog
                    if not frame_established:
                        code_index = 0
                        while code_index < count:
                            code_offset, operation = codes[2 * code_index:2 * code_index + 2]
                            opcode, info = operation & 15, operation >> 4
                            if opcode == 3 and code_offset <= offset:
                                frame_established = True
                                break
                            code_index += {1: 2 if info == 0 else 3, 4: 2, 5: 3, 8: 2, 9: 3}.get(opcode, 1)
                    if frame_established:
                        fixed_frame = caller[_INTEGER_REGISTERS[register]] - (frame_register >> 4) * 16
                if len(seen) == 1:
                    frame["establisher"] = fixed_frame
                if len(seen) == 1 and offset >= prolog_size:
                    epilog = self._unwind_epilog(caller, control_pc, found["base"] + found["end"])
                    if not epilog["status"]:
                        return epilog
                    if "context" in epilog:
                        frame["caller"] = epilog["context"]
                        frame["saved_registers"] = epilog["saved_registers"]
                        return frame
                index = 0
                while index < count:
                    code_offset, operation = codes[2 * index:2 * index + 2]
                    opcode, info = operation & 15, operation >> 4
                    slots = {0: 1, 1: 2 if info == 0 else 3, 2: 1, 3: 1, 4: 2, 5: 3, 8: 2, 9: 3, 10: 1}.get(opcode)
                    if slots is None or opcode in (1, 10) and info > 1 or index + slots > count:
                        return {"status": False, "detail": f"x64 unwind opcode {opcode}/{info} is not modelled"}
                    extra = int.from_bytes(codes[2 * index + 2:2 * (index + slots)], "little")
                    index += slots
                    if len(seen) == 1 and code_offset > offset:
                        continue
                    if machine_frame:
                        return {"status": False, "detail": "x64 unwind operation follows a machine frame"}
                    if opcode == 0:
                        value = guest.read_pointer(caller["rsp"])
                        if value is None:
                            return {"status": False, "detail": "x64 saved register is unreadable"}
                        caller[_INTEGER_REGISTERS[info]] = value
                        frame["saved_registers"][_INTEGER_REGISTERS[info]] = caller["rsp"]
                        caller["rsp"] += 8
                    elif opcode in (1, 2):
                        caller["rsp"] += (extra * 8 if info == 0 else extra) if opcode == 1 else info * 8 + 8
                    elif opcode == 3:
                        caller["rsp"] = fixed_frame
                    elif opcode == 10:
                        size = 40 + 8 * info
                        stack_end = guest.stack_base + guest.layout["stack_size"]
                        if not guest.stack_base <= caller["rsp"] <= stack_end - size:
                            return {"status": False, "detail": "x64 machine frame crosses the guest stack boundary"}
                        raw = guest.read_memory(caller["rsp"], size)
                        if raw is None:
                            return {"status": False, "detail": "x64 machine frame is unreadable"}
                        rip = struct.unpack_from("<Q", raw, 8 * info)[0]
                        rsp = struct.unpack_from("<Q", raw, 24 + 8 * info)[0]
                        if not guest.stack_base <= rsp <= stack_end:
                            return {"status": False, "detail": "x64 machine frame saved RSP is outside the guest stack"}
                        # Virtual unwind recovers the caller's RIP/RSP; it does not perform an IRET.
                        caller.update({"rip": rip, "rsp": rsp})
                        machine_frame = True
                    else:
                        width = 16 if opcode in (8, 9) else 8
                        scale = width if opcode in (4, 8) else 1
                        value = guest.read_memory(fixed_frame + extra * scale, width)
                        if value is None:
                            return {"status": False, "detail": "x64 saved register range is unreadable"}
                        name = f"xmm{info}" if width == 16 else _INTEGER_REGISTERS[info]
                        caller[name] = int.from_bytes(value, "little")
                        frame["saved_registers"][name] = fixed_frame + extra * scale
                tail = unwind_address + 4 + ((count + 1) & ~1) * 2
                if flags & 4:
                    raw = guest.read_memory(tail, 12)
                    if raw is None or flags & 3:
                        return {"status": False, "detail": "invalid chained x64 unwind record"}
                    begin, end, unwind = struct.unpack("<III", raw)
                    unwind_address = found["base"] + unwind
                    continue
                frame["flags"] = 0 if in_prolog else flags
                if frame["flags"] & 3:
                    raw = guest.read_memory(tail, 4)
                    if raw is None:
                        return {"status": False, "detail": "x64 language handler RVA is unreadable"}
                    frame["handler"] = found["base"] + int.from_bytes(raw, "little")
                    frame["handler_data"] = tail + 4
                break
        if machine_frame:
            return frame
        address = guest.read_pointer(caller["rsp"])
        if address is None:
            return {"status": False, "detail": "x64 unwind return address is unreadable"}
        caller["rip"] = address
        caller["rsp"] += 8
        return frame

    def _unwind_epilog(self, context, control_pc, function_end):
        caller = dict(context)
        saved_registers = {}
        raw = self.guest.read_memory(control_pc, 64)
        if raw is None:
            return {"status": True}
        for index, instruction in enumerate(self.kernel.operand_disassembler.disasm(raw, control_pc)):
            operands = instruction.operands
            if instruction.mnemonic == "add" and index == 0 and instruction.op_str.startswith("rsp, ") \
                    and operands[1].type == X86_OP_IMM:
                caller["rsp"] += operands[1].imm
            elif instruction.mnemonic == "lea" and index == 0 and instruction.op_str.startswith("rsp, ") \
                    and operands[1].type == X86_OP_MEM and operands[1].mem.index == 0:
                name = instruction.reg_name(operands[1].mem.base)
                if name not in caller:
                    break
                caller["rsp"] = caller[name] + operands[1].mem.disp
            elif instruction.mnemonic == "pop" and operands[0].type == X86_OP_REG:
                value = self.guest.read_pointer(caller["rsp"])
                if value is None:
                    return {"status": False, "detail": "x64 epilog saved register is unreadable"}
                caller[instruction.reg_name(operands[0].reg)] = value
                saved_registers[instruction.reg_name(operands[0].reg)] = caller["rsp"]
                caller["rsp"] += 8
            elif instruction.mnemonic == "ret":
                value = self.guest.read_pointer(caller["rsp"])
                if value is None:
                    return {"status": False, "detail": "x64 epilog return address is unreadable"}
                caller["rip"] = value
                caller["rsp"] += 8 + (operands[0].imm if operands else 0)
                return {"status": True, "context": caller, "saved_registers": saved_registers}
            elif instruction.mnemonic == "jmp" and (index or instruction.address + instruction.size == function_end):
                return {"status": False, "detail": "x64 tail-jump epilog unwind is not modelled"}
            else:
                break
        return {"status": True}

    def begin_exception(self, code, address, information=(), flags=0, unwind=None, record_link=0, return_address=False):
        guest = self.guest
        if self.active is not None and len(self.parents) < _MAX_FRAMES:
            self.parents.append({"active": self.active, "calls": self.calls})
            self.active = None
            self.calls = []
        elif self.active is not None:
            self.active["event"]["dispatch_failure"] = {
                "code": encode_hex(code), "address": encode_hex(address),
                "context_rip": encode_hex(guest.read_register(guest.program_counter_name)),
                "context_rsp": encode_hex(guest.read_register("rsp" if guest.pointer_size == 8 else "esp"))}
            if information:
                self.active["event"]["dispatch_failure"]["parameters"] = [encode_hex(value) for value in information]
            self._fail("nested exception while executing a guest exception handler is not modelled")
            return
        context = self.capture_context()
        scratch = (context["rsp"] - 0x700) & ~15
        self.active = {"original": context, "machine": guest.uc.context_save(), "search": context,
                       "return_address": return_address,
                       "record": scratch, "context_address": scratch + 0xA0, "dispatcher": scratch + 0x570,
                       "pointers": scratch + 0x5C0, "stack": scratch, "frames": [], "visited": set(),
                       "event": {"code": encode_hex(code), "address": encode_hex(address),
                                 "context_rip": encode_hex(context["rip"]), "context_rsp": encode_hex(context["rsp"])}}
        if unwind is not None:
            self.active["unwind"] = unwind
        guest.exception_events.append(self.active["event"])
        if information:
            self.active["event"]["parameters"] = [encode_hex(value) for value in information]
        if guest.pointer_size == 4:
            self.active.update(record=scratch, context_address=scratch + 0x50, dispatcher=scratch + 0x320,
                               pointers=scratch + 0x330, registration=guest.read_pointer(guest.thread_environment_block),
                               chain_head=guest.read_pointer(guest.thread_environment_block))
            record = bytearray(0x50)
            struct.pack_into("<IIIII", record, 0, code, flags, record_link, address, len(information))
            for index, value in enumerate(information):
                struct.pack_into("<I", record, 0x14 + index * 4, value)
            if not guest.can_write_memory(scratch, 0x340):
                self._fail("guest stack cannot hold x86 exception records")
                return
            guest.write_memory(scratch, bytes(record))
            self.write_context(scratch + 0x50, context)
            guest.write_memory(scratch + 0x330, struct.pack("<II", scratch, scratch + 0x50))
            guest.write_register("eflags", context["rflags"] & ~_TF)
            self._begin_search()
            return
        record = bytearray(0x98)
        struct.pack_into("<IIQQI", record, 0, code, flags, record_link, address, len(information))
        for index, value in enumerate(information):
            struct.pack_into("<Q", record, 0x20 + index * 8, value)
        if not guest.can_write_memory(scratch, 0x5D0):
            self._fail("guest stack cannot hold x64 exception records")
            return
        guest.write_memory(scratch, bytes(record))
        self.write_context(scratch + 0xA0, context)
        guest.write_memory(scratch + 0x5C0, struct.pack("<QQ", scratch, scratch + 0xA0))
        # TF remains in the saved CONTEXT. Dispatch/filter execution itself is not single-stepped.
        guest.write_register("rflags", context["rflags"] & ~_TF)
        self._begin_search()

    def _begin_search(self):
        if "unwind" not in self.active:
            self.active["exception_tokens"] = [entry["token"] for entry in self.guest.vectored_handlers["exception"]]
            self._dispatch_vectored("exception")
        elif self.guest.pointer_size == 4:
            self._search_x86_handler()
        else:
            self._search_handler()

    def _dispatch_vectored(self, kind):
        tokens = self.active[kind + "_tokens"]
        while tokens:
            token = tokens.pop(0)
            entry = next((entry for entry in self.guest.vectored_handlers[kind] if entry["token"] == token), None)
            if entry is not None:
                self._call_guest(entry["handler"], [self.active["pointers"]], "vectored_" + kind)
                return
        if kind == "continue":
            self._continue_execution()
        elif self.guest.pointer_size == 4:
            self._search_x86_handler()
        else:
            self._search_handler()

    def _search_x86_handler(self):
        active = self.active
        guest = self.guest
        frame = active["registration"]
        if frame is None:
            self._fail("x86 exception registration head is unreadable")
            return
        if "unwind" in active:
            target = active["unwind"]["target"]
            if frame == target or frame == 0xFFFFFFFF and not target:
                self.pending_unwind = active["unwind"]["context"]
                self.complete_unwind()
                return
            if frame == 0xFFFFFFFF or target and frame > target:
                self._fail("x86 RtlUnwind target is not reachable through the registration chain")
                return
        if frame == 0xFFFFFFFF:
            if guest.unhandled_exception_filter:
                self._call_guest(guest.unhandled_exception_filter, [active["pointers"]], "unhandled_filter")
            else:
                self._fail("no x86 exception handler accepted the exception", False)
            return
        low = guest.read_pointer(guest.thread_environment_block + 8)
        high = guest.read_pointer(guest.thread_environment_block + 4)
        if low is None or high is None or frame is None or frame & 3 or not low <= frame <= high - 8 \
                or frame in active["visited"] or len(active["visited"]) >= _MAX_FRAMES:
            self._fail("x86 SEH registration is unaligned, outside stack bounds, cyclic or excessive")
            return
        raw = guest.read_memory(frame, 8)
        if raw is None:
            self._fail("x86 SEH registration is unreadable")
            return
        following, handler = struct.unpack("<II", raw)
        if following != 0xFFFFFFFF and following <= frame:
            self._fail("x86 SEH chain does not advance toward the stack base")
            return
        guards = [call for parent in self.parents for call in parent["calls"]]
        suspended = active.get("unwind", {}).get("suspended")
        if suspended is not None:
            guards.extend(suspended["calls"])
            guards.extend(call for parent in suspended["parents"] for call in parent["calls"])
        guard_call = next((call for call in guards if call.get("guard") == frame), None)
        if guard_call is None and not any(begin <= handler <= end and permissions & 4
                                          for begin, end, permissions in guest.uc.mem_regions()):
            self._fail("x86 SEH handler is not executable")
            return
        # RtlpExecuteHandler's registration catches faults in the callback itself. Its
        # nested disposition identifies the interrupted application registration frame.
        if guard_call is not None:
            if "unwind" in active:
                guest.write_pointer(guest.thread_environment_block, following)
            else:
                active["nested_frame"] = max(guard_call["establisher"], active.get("nested_frame", 0))
                flags = int.from_bytes(guest.read_memory(active["record"] + 4, 4), "little")
                guest.write_memory(active["record"] + 4, struct.pack("<I", flags | 0x10))
            active["visited"].add(frame)
            active["registration"] = following
            self._search_x86_handler()
            return
        if any(parent["active"].get("frame", {}).get("establisher") == frame for parent in self.parents):
            flags = int.from_bytes(guest.read_memory(active["record"] + 4, 4), "little")
            guest.write_memory(active["record"] + 4, struct.pack("<I", flags | 0x10))
            active["nested_frame"] = max(frame, active.get("nested_frame", 0))
        active["visited"].add(frame)
        active["registration"] = following
        active["frame"] = {"context": active["original"], "establisher": frame}
        guest.write_pointer(active["dispatcher"], 0)
        self._call_guest(handler, [active["record"], frame, active["context_address"], active["dispatcher"]],
                         "unwind" if "unwind" in active else "language")

    def _search_handler(self):
        active = self.active
        guest = self.guest
        while len(active["frames"]) < _MAX_FRAMES:
            context = active["search"]
            if context["rip"] == guest.return_sentinel or context["rip"] == 0:
                break
            key = (context["rip"], context["rsp"])
            if key in active["visited"] or not guest.stack_base <= context["rsp"] < guest.stack_base + guest.layout["stack_size"]:
                self._fail("exception search reached an invalid or cyclic guest stack")
                return
            active["visited"].add(key)
            frame = self._unwind_frame(context, context["rip"] - bool(active["frames"] or active["return_address"]))
            if not frame["status"]:
                self._fail(frame["detail"])
                return
            active["frames"].append(frame)
            active["search"] = frame["caller"]
            if frame["flags"] & 1:
                active["frame"] = frame
                self._dispatch_language_handler(frame)
                return
        if len(active["frames"]) == _MAX_FRAMES:
            self._fail("x64 exception search exceeded the supported stack depth")
        elif guest.unhandled_exception_filter:
            self._call_guest(guest.unhandled_exception_filter, [active["pointers"]], "unhandled_filter")
        else:
            self._fail("no x64 exception handler accepted the exception", False)

    def _dispatch_language_handler(self, frame):
        active = self.active
        guest = self.guest
        handler = frame["handler"]
        # MSVC import jump thunks are guest code, resolved only to identify this language's scope-table format.
        for _ in range(8):
            slot = guest.export_slots.get(handler)
            if slot is not None:
                if slot["name"] in ("__C_specific_handler", "__C_specific_handler_noexcept"):
                    if slot["name"] == "__C_specific_handler_noexcept" and int(active["event"]["code"], 16) == 0xE06D7363:
                        self._fail("C++ exception termination through __C_specific_handler_noexcept is not modelled")
                        return
                    raw = guest.read_memory(frame["handler_data"], 4)
                    count = None if raw is None else int.from_bytes(raw, "little")
                    region = guest.find_region(frame["handler_data"])
                    if count is None or region is None or frame["handler_data"] + 4 + count * 16 > region["base"] + region["size"]:
                        self._fail("C SEH scope table crosses the available guest mapping")
                        return
                    records = guest.read_memory(frame["handler_data"] + 4, count * 16)
                    if records is None:
                        self._fail("C SEH scope table is unreadable")
                        return
                    active["scopes"] = list(struct.iter_unpack("<IIII", records))
                    frame["c_scopes"] = list(active["scopes"])
                    self._search_scope()
                    return
                break
            raw = guest.read_memory(handler, 16)
            instruction = None if raw is None else next(self.kernel.operand_disassembler.disasm(raw, handler, 1), None)
            if instruction is None or instruction.mnemonic != "jmp":
                break
            operand = instruction.operands[0]
            if operand.type == X86_OP_IMM:
                handler = operand.imm
            elif operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP and operand.mem.index == 0:
                handler = guest.read_pointer(instruction.address + instruction.size + operand.mem.disp)
                if handler is None:
                    break
            else:
                break
        guest.write_memory(active["dispatcher"], struct.pack(
            "<QQQQQQQQQII", frame["control_pc"], frame["base"], frame["entry"], frame["establisher"],
            0, active["context_address"], frame["handler"], frame["handler_data"], 0, 0, 0))
        self._call_guest(frame["handler"], [active["record"], frame["establisher"], active["context_address"],
                                          active["dispatcher"]], "language")

    def _search_scope(self):
        active = self.active
        frame = active["frame"]
        relative_pc = frame["control_pc"] - frame["base"]
        while active["scopes"]:
            begin, end, handler, target = active["scopes"].pop(0)
            if not begin <= relative_pc < end or not target:
                continue
            active["target"] = frame["base"] + target
            if handler == 1:
                self._enter_scope_target()
            else:
                self._call_guest(frame["base"] + handler, [active["pointers"], frame["establisher"]], "filter")
            return
        self._search_handler()

    def _call_guest(self, address, arguments, kind):
        active = self.active
        guest = self.guest
        self.calls.append({"kind": kind, "machine": guest.uc.context_save()})
        self.restore_context(active["frame"]["context"] if kind in ("language", "unwind", "filter") else active["original"])
        if guest.pointer_size == 4:
            frame_base = (active["stack"] - 0x40) & ~15
            guard = frame_base - 12
            stack = guard - 4 * (len(arguments) + 1)
            values = [guest.return_sentinel + EXCEPTION_RETURN_OFFSET, *arguments]
            if not guest.can_write_memory(stack, frame_base + 0x20 - stack):
                self._fail("x86 exception callback stack is unavailable")
                return
            previous = guest.read_pointer(guest.thread_environment_block)
            establisher = active.get("frame", {}).get("establisher", previous)
            guest.write_memory(guard, struct.pack("<III", previous, guest.return_sentinel + 0x30, establisher))
            self.calls[-1].update(guard=guard, previous_registration=previous,
                                 establisher=active.get("frame", {}).get("establisher", previous))
            guest.write_pointer(guest.thread_environment_block, guard)
            guest.write_memory(stack, struct.pack("<" + "I" * len(values), *values))
            # Fixed x86 NTDLL RtlpExecuteHandler wrapper: its own EBP/SEH frame and
            # cleared nonvolatile integers are distinct from the fault CONTEXT.
            guest.write_memory(frame_base, struct.pack("<II", active["original"]["rbp"], guest.return_sentinel))
            if kind in ("language", "unwind"):
                guest.write_memory(frame_base + 8, struct.pack("<5I", *arguments, address))
                for register in ("eax", "ebx", "esi", "edi"):
                    guest.write_register(register, 0)
                guest.write_register("ecx", address)
                guest.write_register("edx", guest.return_sentinel + 0x30)
                guest.write_register("eflags", (guest.read_register("eflags") & ~(0x8D5 | _TF)) | 0x44)
            guest.write_register("ebp", frame_base)
            guest.write_register("esp", stack)
            guest.write_register("eip", address)
            guest.write_register("eflags", guest.read_register("eflags") & ~_TF)
            return
        stack = ((active["stack"] - 0x40) & ~15) - 8
        if not guest.can_write_memory(stack, 0x28):
            self._fail("guest exception callback stack is unavailable")
            return
        guest.write_pointer(stack, guest.return_sentinel + EXCEPTION_RETURN_OFFSET)
        for name, value in zip(("rcx", "rdx", "r8", "r9"), arguments, strict=False):
            guest.write_register(name, value)
        guest.write_register("rsp", stack)
        guest.write_register("rip", address)
        guest.write_register("rflags", guest.read_register("rflags") & ~_TF)

    def return_from_handler(self):
        result = self.guest.read_register("eax")
        call = self.calls.pop()
        if self.guest.pointer_size == 4:
            self.guest.write_pointer(self.guest.thread_environment_block, call["previous_registration"])
        self.guest.uc.context_restore(call["machine"])
        kind = call["kind"]
        if self.guest.pointer_size == 4 and "nested_frame" in self.active and self.active["nested_frame"] == self.active.get("frame", {}).get("establisher"):
            flags = int.from_bytes(self.guest.read_memory(self.active["record"] + 4, 4), "little")
            self.guest.write_memory(self.active["record"] + 4, struct.pack("<I", flags & ~0x10))
            del self.active["nested_frame"]
        if kind == "vectored_exception":
            if result == 0xFFFFFFFF:
                self._continue_execution()
            else:
                self._dispatch_vectored("exception")
        elif kind == "vectored_continue":
            self._dispatch_vectored("continue")
        elif kind == "unwind":
            if result != 1:
                self._fail(f"x86 unwind disposition {result} is not modelled")
                return
            self.guest.write_pointer(self.guest.thread_environment_block, self.active["registration"])
            self._search_x86_handler()
        elif kind == "language":
            if result == 0:
                self._continue_execution()
            elif result == 1:
                if self.guest.pointer_size == 4:
                    self._search_x86_handler()
                else:
                    self._search_handler()
            elif result == 2 and self.guest.pointer_size == 4:
                nested = self.guest.read_pointer(self.active["dispatcher"])
                frame = self.active["frame"]["establisher"]
                if nested is None or nested < frame or nested & 3:
                    self._fail("x86 nested-exception disposition has an invalid registration pointer")
                    return
                self.active["nested_frame"] = max(nested, self.active.get("nested_frame", 0))
                flags = int.from_bytes(self.guest.read_memory(self.active["record"] + 4, 4), "little")
                self.guest.write_memory(self.active["record"] + 4, struct.pack("<I", flags | 0x10))
                self._search_x86_handler()
            else:
                self._fail(f"exception disposition {result} (nested/collided unwind) is not modelled")
        elif result & 0x80000000:
            self._continue_execution()
        elif kind == "filter" and result:
            self._enter_scope_target()
        elif kind == "filter":
            self._search_scope()
        else:
            self._fail("unhandled exception filter did not request continued execution", False)

    def _continue_execution(self):
        active = self.active
        raw = self.guest.read_memory(active["record"] + 4, 4)
        if raw is None or int.from_bytes(raw, "little") & 1:
            self._fail("continuation of a noncontinuable or unreadable exception record is not modelled")
            return
        context = self.read_context(active["context_address"], active["original"])
        if not context["status"]:
            self._fail(context["detail"])
            return
        if "continue_tokens" not in active:
            active["continue_tokens"] = [entry["token"] for entry in self.guest.vectored_handlers["continue"]]
            self._dispatch_vectored("continue")
            return
        active["event"]["outcome"] = "continue_execution"
        active["event"]["resume_rip"] = encode_hex(context["context"]["rip"])
        self.guest.uc.context_restore(active["machine"])
        self.restore_context(context["context"])
        if self.parents:
            parent = self.parents.pop()
            self.active, self.calls = parent["active"], parent["calls"]
        else:
            self.active = None
            self.calls.clear()

    def _enter_scope_target(self):
        active = self.active
        # Termination callbacks need a second unwind pass. Never jump past an unexecuted __finally.
        for frame in active["frames"]:
            if frame["flags"] & 2:
                self._fail("x64 termination-handler unwind is not modelled")
                return
            if any(begin <= frame["control_pc"] - frame["base"] < end and target == 0
                   for begin, end, handler, target in frame.get("c_scopes", ())):
                self._fail("C SEH __finally unwind is not modelled")
                return
        frame = active["frame"]
        context = dict(frame["context"])
        context.update({"rip": active["target"], "rsp": frame["establisher"],
                        "rflags": context["rflags"] & ~_TF,
                        "rax": int(active["event"]["code"], 16)})
        active["event"].update({"outcome": "execute_handler", "resume_rip": encode_hex(context["rip"])})
        self.guest.uc.context_restore(active["machine"])
        self.restore_context(context)
        self.active = None
        self.calls.clear()

    def _fail(self, detail, coverage=True):
        active = self.active
        suspended = active.get("unwind", {}).get("suspended")
        if suspended is not None:
            self.parents = [*suspended["parents"], {"active": suspended["active"], "calls": suspended["calls"]}]
        if self.parents:
            active["event"].update(outcome="unhandled", detail=detail)
            nested = active["event"]
            for parent in reversed(self.parents):
                parent["active"]["event"].update(outcome="unhandled", detail=detail, dispatch_failure={
                    key: value for key, value in nested.items() if key in ("code", "address", "context_rip", "context_rsp", "parameters")})
            active = self.parents[0]["active"]
            self.parents.clear()
        active["event"].update({"outcome": "unhandled", "detail": detail})
        active["event"].setdefault("dispatch_failure", {}).update({
            "detail": detail, "search_rip": encode_hex(active["search"]["rip"]),
            "search_rsp": encode_hex(active["search"]["rsp"])})
        if coverage:
            self.guest.record_coverage_gap(detail)
        self.guest.record_diagnostic(f"exception: {active['event']}; registers: " + " ".join(
            f"{key}={encode_hex(value)}" for key, value in active["original"].items()))
        self.guest.record_diagnostic("exception dispatch registers: " + " ".join(
            f"{key}={encode_hex(value)}" for key, value in self.capture_context().items()))
        if self.guest.pointer_size == 4:
            self.guest.write_pointer(self.guest.thread_environment_block, active["chain_head"])
        self.guest.uc.context_restore(active["machine"])
        self.active = None
        self.calls.clear()
        self.kernel.engine_errno = UC_ERR_EXCEPTION
        event = active["event"]
        fault_address = int(event["parameters"][1], 16) if event["code"] == "0xc0000005" \
            and len(event.get("parameters", ())) >= 2 else None
        self.kernel._finish(EMULATION_TERMINAL_REASON_UNHANDLED_EXCEPTION, detail,
                            active["original"]["rip"], fault_address, None)

    def record_interruption(self, reason, detail):
        suspended = self.active.get("unwind", {}).get("suspended")
        if suspended is not None:
            suspended["active"]["event"].update(outcome="interrupted", detail=detail)
            for parent in suspended["parents"]:
                parent["active"]["event"].update(outcome="interrupted", detail=detail)
        for parent in self.parents:
            parent["active"]["event"].update(outcome="interrupted", detail=detail)
        active = self.active
        active["event"].update({"outcome": "interrupted", "detail": detail, "dispatch_failure": {
            "terminal_reason": reason, "detail": detail,
            "context_rip": encode_hex(self.guest.read_register(self.guest.program_counter_name)),
            "context_rsp": encode_hex(self.guest.read_register("rsp" if self.guest.pointer_size == 8 else "esp"))}})
        for label, context in (("original exception", active["original"]),
                               ("exception dispatch", self.capture_context())):
            self.guest.record_diagnostic(label + " registers: " + " ".join(
                f"{key}={encode_hex(value)}" for key, value in context.items()))


def _add_vectored_handler(guest, first, handler, kind):
    token = memory_api.allocate_heap_bytes(guest, guest.pointer_size)
    if not token:
        return 0
    guest.write_pointer(token, handler)
    entry = {"token": token, "handler": handler}
    handlers = guest.vectored_handlers[kind]
    handlers.insert(0 if first else len(handlers), entry)
    return token


def _remove_vectored_handler(guest, token, kind):
    handlers = guest.vectored_handlers[kind]
    for entry in handlers:
        if entry["token"] == token:
            handlers.remove(entry)
            guest.heap_blocks.pop(token, None)
            return 1
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def RtlAddVectoredExceptionHandler(guest, First, Handler):
    return _add_vectored_handler(guest, First, Handler, "exception")


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def AddVectoredExceptionHandler(guest, First, Handler):
    return _add_vectored_handler(guest, First, Handler, "exception")


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text),))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text),))
def RtlRemoveVectoredExceptionHandler(guest, Handle):
    return _remove_vectored_handler(guest, Handle, "exception")


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text),))
def RemoveVectoredExceptionHandler(guest, Handle):
    return _remove_vectored_handler(guest, Handle, "exception")


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def RtlAddVectoredContinueHandler(guest, First, Handler):
    return _add_vectored_handler(guest, First, Handler, "continue")


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def AddVectoredContinueHandler(guest, First, Handler):
    return _add_vectored_handler(guest, First, Handler, "continue")


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text),))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text),))
def RtlRemoveVectoredContinueHandler(guest, Handle):
    return _remove_vectored_handler(guest, Handle, "continue")


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_POINTER, hex_text),))
def RemoveVectoredContinueHandler(guest, Handle):
    return _remove_vectored_handler(guest, Handle, "continue")


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_POINTER, hex_text),))
def SetUnhandledExceptionFilter(guest, lpTopLevelExceptionFilter):
    previous = guest.unhandled_exception_filter
    guest.unhandled_exception_filter = lpTopLevelExceptionFilter
    return previous


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID,
             ((TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def RaiseException(guest, dwExceptionCode, dwExceptionFlags, nNumberOfArguments, lpArguments):
    count = min(nNumberOfArguments, 15) if lpArguments else 0
    raw = guest.read_memory(lpArguments, count * guest.pointer_size) if count else b""
    if raw is None:
        guest.unsupported_api = "RaiseException argument array is unreadable"
        guest.record_coverage_gap(guest.unsupported_api)
        return
    information = tuple(int.from_bytes(raw[index:index + guest.pointer_size], "little")
                        for index in range(0, len(raw), guest.pointer_size))
    guest.execution_kernel.pending_exception = (dwExceptionCode, guest.read_register(guest.program_counter_name),
                                                 information, dwExceptionFlags & 1, None, 0, True)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlRaiseException(guest, ExceptionRecord):
    raw = guest.read_memory(ExceptionRecord, 0x98 if guest.pointer_size == 8 else 0x50)
    if raw is None:
        guest.unsupported_api = "RtlRaiseException EXCEPTION_RECORD is unreadable"
        guest.record_coverage_gap(guest.unsupported_api)
        return
    code, flags = struct.unpack_from("<II", raw)
    offset = 16 + guest.pointer_size * 2 if guest.pointer_size == 8 else 20
    count = struct.unpack_from("<I", raw, 8 + guest.pointer_size * 2)[0]
    if count > 15:
        guest.unsupported_api = "RtlRaiseException parameter count exceeds EXCEPTION_RECORD capacity"
        guest.record_coverage_gap(guest.unsupported_api)
        return
    information = tuple(int.from_bytes(raw[offset + index * guest.pointer_size:offset + (index + 1) * guest.pointer_size], "little")
                        for index in range(count))
    link = int.from_bytes(raw[8:8 + guest.pointer_size], "little")
    address = guest.read_pointer(guest.read_register("rsp" if guest.pointer_size == 8 else "esp"))
    if address is None:
        guest.unsupported_api = "RtlRaiseException caller return address is unavailable"
        guest.record_coverage_gap(guest.unsupported_api)
        return
    guest.execution_kernel.pending_exception = (code, address, information, flags, None, link, True)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RtlUnwindEx(guest, TargetFrame, TargetIp, ExceptionRecord, ReturnValue, ContextRecord, HistoryTable):
    guest.exception_dispatcher.request_unwind(TargetFrame, TargetIp, ExceptionRecord, ReturnValue, ContextRecord)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_BOOL8,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT64, hex_text)))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_BOOL8,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT64, hex_text)))
def RtlAddFunctionTable(guest, FunctionTable, EntryCount, BaseAddress):
    region = guest.find_region(FunctionTable)
    if guest.pointer_size != 8 or region is None or FunctionTable + EntryCount * 12 > region["base"] + region["size"]:
        return 0
    guest.function_tables.append({"address": FunctionTable, "count": EntryCount, "base": BaseAddress})
    return 1


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_BOOL8, ((TYPE_POINTER, hex_text),))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_BOOL8, ((TYPE_POINTER, hex_text),))
def RtlDeleteFunctionTable(guest, FunctionTable):
    for table in guest.function_tables:
        if table["address"] == FunctionTable:
            guest.function_tables.remove(table)
            return 1
    return 0


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_UINT64, hex_text), (TYPE_POINTER, pointer_target_text), (TYPE_POINTER, hex_text)))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_UINT64, hex_text), (TYPE_POINTER, pointer_target_text), (TYPE_POINTER, hex_text)))
def RtlLookupFunctionEntry(guest, ControlPc, ImageBase, HistoryTable):
    if guest.pointer_size != 8:
        guest.unsupported_api = "x86 runtime function lookup is not modelled"
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    found = guest.exception_dispatcher._lookup_function(ControlPc)
    if not found["status"]:
        guest.unsupported_api = found["detail"]
        guest.record_coverage_gap(guest.unsupported_api)
        return 0
    if "entry" not in found or not guest.write_pointer(ImageBase, found["base"]):
        return 0
    return found["entry"]


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID, ((TYPE_POINTER, hex_text),))
def RtlCaptureContext(guest, ContextRecord):
    dispatcher = guest.exception_dispatcher
    context = dispatcher.capture_context()
    if guest.pointer_size == 8:
        context["rip"] = guest.read_pointer(context["rsp"])
        context["rsp"] += 8
        flags = 0x10000F
    else:
        frame = guest.read_memory(context["rbp"], 8)
        if frame is None:
            guest.unsupported_api = "x86 RtlCaptureContext caller frame is unreadable"
            guest.record_coverage_gap(guest.unsupported_api)
            return
        context["rbp"], context["rip"] = struct.unpack("<II", frame)
        context["rsp"] = guest.read_register("ebp") + 8
        flags = 0x10007
    size = 0x2CC if guest.pointer_size == 4 else _CONTEXT_BYTES
    if context["rip"] is None or not guest.can_write_memory(ContextRecord, size) \
            or not dispatcher.write_context(ContextRecord, context, flags):
        guest.unsupported_api = "RtlCaptureContext output is unavailable"
        guest.record_coverage_gap(guest.unsupported_api)


@declare_api("kernel32", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_UINT32, hex_text), (TYPE_UINT64, hex_text), (TYPE_UINT64, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, pointer_target_text),
              (TYPE_POINTER, pointer_target_text), (TYPE_POINTER, hex_text)))
@declare_api("ntdll", CONVENTION_STDCALL, TYPE_POINTER,
             ((TYPE_UINT32, hex_text), (TYPE_UINT64, hex_text), (TYPE_UINT64, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, pointer_target_text),
              (TYPE_POINTER, pointer_target_text), (TYPE_POINTER, hex_text)))
def RtlVirtualUnwind(guest, HandlerType, ImageBase, ControlPc, FunctionEntry, ContextRecord,
                     HandlerData, EstablisherFrame, ContextPointers):
    dispatcher = guest.exception_dispatcher
    detail = ""
    if guest.pointer_size != 8 or HandlerType not in (0, 1, 2):
        detail = "RtlVirtualUnwind architecture or handler type is not modelled"
    elif not guest.can_write_memory(ContextRecord, _CONTEXT_BYTES) \
            or not guest.can_write_memory(HandlerData, 8) or not guest.can_write_memory(EstablisherFrame, 8) \
            or ContextPointers and not guest.can_write_memory(ContextPointers, 256):
        detail = "RtlVirtualUnwind output workspace is unavailable"
    if detail:
        guest.unsupported_api = detail
        guest.record_coverage_gap(detail)
        return 0
    parsed = dispatcher.read_context(ContextRecord, dispatcher.capture_context(), 0x10000F)
    if parsed["status"]:
        function = {"status": True}
        if FunctionEntry:
            raw = guest.read_memory(FunctionEntry, 12)
            if raw is None:
                parsed = {"status": False, "detail": "RtlVirtualUnwind function entry is unreadable"}
            else:
                begin, end, unwind = struct.unpack("<III", raw)
                if not ImageBase + begin <= ControlPc < ImageBase + end:
                    parsed = {"status": False, "detail": "RtlVirtualUnwind control PC is outside its function entry"}
                function.update(base=ImageBase, entry=FunctionEntry, begin=begin, end=end, unwind=unwind)
        if parsed["status"]:
            frame = dispatcher._unwind_frame(parsed["context"], ControlPc, function)
            if frame["status"]:
                caller = frame["caller"]
                flags = int.from_bytes(guest.read_memory(ContextRecord + 0x30, 4), "little")
                dispatcher.write_context(ContextRecord, caller, 0x10000F)
                guest.write_memory(ContextRecord + 0x30, struct.pack("<I", flags))
                handler = frame.get("handler", 0) if frame["flags"] & HandlerType else 0
                guest.write_pointer(HandlerData, frame.get("handler_data", 0) if handler else 0)
                guest.write_pointer(EstablisherFrame, frame["establisher"])
                if ContextPointers:
                    for name, address in frame["saved_registers"].items():
                        offset = int(name[3:]) * 8 if name.startswith("xmm") else 128 + _INTEGER_REGISTERS.index(name) * 8
                        guest.write_pointer(ContextPointers + offset, address)
                return handler
            parsed = frame
    guest.unsupported_api = parsed["detail"]
    guest.record_coverage_gap(guest.unsupported_api)
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_VOID,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
@declare_api("kernel32", CONVENTION_STDCALL, TYPE_VOID,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def RtlUnwind(guest, TargetFrame, TargetIp, ExceptionRecord, ReturnValue):
    if guest.pointer_size == 4:
        guest.exception_dispatcher.request_x86_unwind(TargetFrame, ExceptionRecord, ReturnValue)
    else:
        guest.unsupported_api = "x64 RtlUnwind requires the RtlUnwindEx CONTEXT interface"
        guest.record_coverage_gap(guest.unsupported_api)
