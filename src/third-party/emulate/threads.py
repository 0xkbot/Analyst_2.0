from emulate.guest import (
    PROCESS_STATE_EXITING,
    REGION_KIND_STACK,
    THREAD_STATE_QUEUED,
    THREAD_STATE_RUNNING,
    THREAD_STATE_TERMINATED,
)
from emulate.loader import initialize_thread_start_frame, start_thread


class ThreadScheduler:
    """Thread CPU snapshots belong to the kernel; TEB, stack, waits and handles share guest thread objects."""

    def __init__(self, kernel):
        self.kernel = kernel
        self.guest = kernel.guest
        self.yield_requested = False

    def _failure(self, detail):
        self.guest.unsupported_api = detail
        self.guest.record_coverage_gap(detail)

    def loader_locked(self):
        guest = self.guest
        return guest.process_object["state"] == PROCESS_STATE_EXITING \
            or any(m["initializing"] for m in guest.module_installer.initialization_order) \
            or guest.module_installer.initializing_process \
            or guest.threads[guest.current_thread_id].get("detaching", False) \
            or guest.threads[guest.current_thread_id].get("attaching", False)

    def prepare(self, thread):
        guest = self.guest
        if "machine" in thread:
            return True
        old_id, old_teb = guest.current_thread_id, guest.thread_environment_block
        machine = guest.uc.context_save()
        try:
            guest.current_thread_id = thread["id"]
            stack = guest.allocate_region(0, guest.layout["stack_size"], "rw", REGION_KIND_STACK, False)
            if stack is None:
                self._failure("no guest address space remains for a thread stack")
                return False
            guest.stack_base = stack["base"]
            start_thread(guest, thread["entry"], (thread["parameter"],))
            if guest.unsupported_api is not None:
                return False
            initialize_thread_start_frame(guest)
            thread.update(machine=guest.uc.context_save(), calls=[], started=False)
            return True
        finally:
            guest.current_thread_id, guest.thread_environment_block = old_id, old_teb
            guest.uc.context_restore(machine)
            guest.install_thread_environment_segment()

    def _save(self):
        guest, dispatcher = self.guest, self.kernel.exceptions
        thread = guest.threads[guest.current_thread_id]
        if thread["state"] == THREAD_STATE_TERMINATED:
            return
        thread.update(machine=guest.uc.context_save(), calls=self.kernel.suspend_guest_calls(),
                      exception_state=dispatcher.suspend_dispatch())
        thread["state"] = THREAD_STATE_QUEUED

    def access_context(self, thread, address, flags, write):
        guest, dispatcher = self.guest, self.kernel.exceptions
        machine = guest.uc.context_save()
        try:
            guest.uc.context_restore(thread["machine"])
            context = dispatcher.capture_context()
            if write:
                parsed = dispatcher.read_context(address, context)
                if not parsed["status"]:
                    self._failure(parsed["detail"])
                    return False
                dispatcher.restore_context(parsed["context"])
                thread["machine"] = guest.uc.context_save()
                return True
            return dispatcher.write_context(address, context, flags)
        finally:
            guest.uc.context_restore(machine)
            guest.install_thread_environment_segment()

    def _restore_thread(self, thread):
        guest, dispatcher = self.guest, self.kernel.exceptions
        guest.current_thread_id = thread["id"]
        guest.thread_environment_block = thread["teb"]
        guest.uc.context_restore(thread.pop("machine"))
        guest.install_thread_environment_segment()
        self.kernel.resume_guest_calls(thread.pop("calls"))
        if "exception_state" in thread:
            dispatcher.resume_dispatch(thread.pop("exception_state"))

    def _activate(self, thread):
        guest = self.guest
        self._restore_thread(thread)
        thread["state"] = THREAD_STATE_RUNNING
        if not thread.get("started", True):
            thread.update(started=True, attaching=True)
            self.kernel.begin_guest_calls(self._initialize_thread())
        guest.bump_counter("thread_context_switches")

    def _initialize_thread(self):
        yield from self.guest.module_installer.initialize_thread_libraries()
        self.guest.threads[self.guest.current_thread_id]["attaching"] = False
        return {}

    def request_wait(self, objects, wait_all, milliseconds=0xFFFFFFFF, timeout_result=258, *, timeout_100ns=None):
        if self.loader_locked():
            self._failure("blocking thread scheduling while DLL/TLS notifications hold the loader lock is not modelled")
            return
        deadline = None if milliseconds == 0xFFFFFFFF else self.guest.timestamp_counter() + milliseconds * 1_000_000
        if timeout_100ns is not None:
            deadline = self.guest.timestamp_counter() + timeout_100ns * 100
        self.guest.threads[self.guest.current_thread_id]["wait"] = {
            "objects": objects, "all": wait_all, "deadline": deadline, "timeout_result": timeout_result}
        self.yield_requested = True

    def request_critical_section(self, address):
        if self.loader_locked():
            self._failure("critical section contention during DLL/TLS notification is not modelled")
            return
        self.guest.threads[self.guest.current_thread_id]["wait"] = {
            "critical_section": address, "deadline": None, "timeout_result": 0}
        self.yield_requested = True

    def bind_wait_call(self, call, returns_value):
        wait = self.guest.threads[self.guest.current_thread_id].get("wait")
        if wait is not None and "api_call" not in wait:
            wait.update(api_call=call, returns_value=returns_value)
            call.pop("result", None)

    def _wake_waiters(self):
        from emulate.windows.process_api import acquire_critical_section
        from emulate.windows.time_api import poll_wait_objects

        guest = self.guest
        for thread in guest.threads.values():
            wait = thread.get("wait")
            if wait is None or "api_call" not in wait or thread.get("suspend_count", 0) \
                    or thread["state"] == THREAD_STATE_TERMINATED:
                continue
            if "critical_section" in wait:
                ready = acquire_critical_section(guest, wait["critical_section"], thread["id"])
                value = 0 if ready else None
            else:
                value = poll_wait_objects(wait["objects"], wait["all"])
            ready = value is not None
            if not ready and wait["deadline"] is not None and guest.timestamp_counter() >= wait["deadline"]:
                ready, value = True, wait["timeout_result"]
            if not ready:
                continue
            if wait["returns_value"] and value is not None:
                machine = guest.uc.context_save()
                guest.uc.context_restore(thread["machine"])
                guest.write_register("eax", value)
                thread["machine"] = guest.uc.context_save()
                guest.uc.context_restore(machine)
                wait["api_call"]["result"] = hex(value)
            del thread["wait"]

    def switch(self, required=False):
        guest = self.guest
        if self.loader_locked():
            if required:
                self._failure("thread scheduling is blocked by DLL/TLS initialization or teardown")
            return False
        self._save()
        current = guest.current_thread_id
        order = list(guest.threads)
        start = order.index(current) + 1
        while True:
            self._wake_waiters()
            for index in range(len(order)):
                thread = guest.threads[order[(start + index) % len(order)]]
                if thread["state"] == THREAD_STATE_TERMINATED or thread.get("suspend_count", 0) or "wait" in thread:
                    continue
                self._activate(thread)
                self.yield_requested = False
                return True
            deadlines = [t["wait"]["deadline"] for t in guest.threads.values()
                         if t["state"] != THREAD_STATE_TERMINATED and "wait" in t
                         and t["wait"]["deadline"] is not None and not t.get("suspend_count", 0)]
            if deadlines:
                guest.advance_clock_milliseconds(max(0, (min(deadlines) - guest.timestamp_counter() + 999999) // 1000000))
                continue
            if guest.threads[current]["state"] != THREAD_STATE_TERMINATED:
                self._restore_thread(guest.threads[current])
            if required and any(t["state"] != THREAD_STATE_TERMINATED for t in guest.threads.values()):
                self._failure("no runnable guest thread can satisfy the outstanding wait or suspension")
            self.yield_requested = False
            return False

    def abandon_thread_dispatches(self, reason, detail):
        guest, dispatcher = self.guest, self.kernel.exceptions
        old_id, old_teb = guest.current_thread_id, guest.thread_environment_block
        machine = guest.uc.context_save()
        state = dispatcher.suspend_dispatch()
        try:
            for thread in guest.threads.values():
                if thread["id"] == old_id or "exception_state" not in thread:
                    continue
                guest.current_thread_id, guest.thread_environment_block = thread["id"], thread["teb"]
                guest.uc.context_restore(thread["machine"])
                guest.install_thread_environment_segment()
                dispatcher.resume_dispatch(thread.pop("exception_state"))
                dispatcher.abandon_dispatch(reason, detail)
        finally:
            guest.current_thread_id, guest.thread_environment_block = old_id, old_teb
            guest.uc.context_restore(machine)
            guest.install_thread_environment_segment()
            dispatcher.resume_dispatch(state)

    def terminate_other_threads(self, status):
        guest = self.guest
        self.abandon_thread_dispatches("normal_exit", "the guest thread was forcibly terminated")
        for thread in guest.threads.values():
            if thread["id"] == guest.current_thread_id or thread["state"] == THREAD_STATE_TERMINATED:
                continue
            self.complete_thread_exit(thread, status)

    def complete_thread_exit(self, thread, status):
        guest = self.guest
        if thread["state"] == THREAD_STATE_TERMINATED:
            return
        for name in ("wait", "exit_requested_code", "machine", "calls", "exception_state", "attaching", "detaching"):
            thread.pop(name, None)
        region = guest.find_region(thread["stack_base"])
        if region is not None and region["region_kind"] == REGION_KIND_STACK:
            guest.unmap_region(region)
        for address in (*thread.get("static_tls_blocks", ()), thread.get("static_tls_pointer", 0)):
            guest.heap_blocks.pop(address, None)
        thread.update(state=THREAD_STATE_TERMINATED, exit_code=status & 0xFFFFFFFF)
