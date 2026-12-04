import ctypes
import json
import os
import resource
import struct
import sys

FENCE_DENY_NETWORK = "deny_network"
FENCE_ALLOW_NETWORK = "allow_network"

_PR_SET_NO_NEW_PRIVS = 38
# Landlock 系统调用号在所有架构上相同；不添加任何规则，所以用不到 landlock_add_rule。
_SYSCALL_LANDLOCK_CREATE_RULESET = 444
_SYSCALL_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
_LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0
_LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1
_LANDLOCK_NETWORK_ABI_MINIMUM = 4
# struct landlock_ruleset_attr {__u64 handled_access_fs; __u64 handled_access_net;}；文件系统不纳入管辖。
_LANDLOCK_RULESET_ATTR_LAYOUT = "=QQ"
# 纳入管辖且无规则即拒绝；Landlock 没有整片放行 connect 的规则形态，放行只能是不纳入管辖。
_HANDLED_ACCESS_NET_BY_FENCE = {
    FENCE_DENY_NETWORK: _LANDLOCK_ACCESS_NET_BIND_TCP | _LANDLOCK_ACCESS_NET_CONNECT_TCP,
    FENCE_ALLOW_NETWORK: _LANDLOCK_ACCESS_NET_BIND_TCP,
}


def run_launcher() -> int:
    process_limits = json.loads(sys.argv[1])  # ProcessLimits；argv[2] 恒为 "--"
    target_argv = sys.argv[3:]

    cpu_s = int(process_limits["cpu_s"])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
    resource.setrlimit(resource.RLIMIT_FSIZE, (process_limits["file_size_bytes"], process_limits["file_size_bytes"]))
    # AS 放最后：之后本解释器的任何分配都受它约束。
    resource.setrlimit(resource.RLIMIT_AS, (process_limits["memory_bytes"], process_limits["memory_bytes"]))

    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(ctypes.c_int(_PR_SET_NO_NEW_PRIVS), ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)):
        return _refuse_launch(f"prctl(_PR_SET_NO_NEW_PRIVS) failed: {os.strerror(ctypes.get_errno())}")
    abi_version = libc.syscall(ctypes.c_long(_SYSCALL_LANDLOCK_CREATE_RULESET), ctypes.c_void_p(None),
                               ctypes.c_size_t(0), ctypes.c_uint32(_LANDLOCK_CREATE_RULESET_VERSION))
    if abi_version < _LANDLOCK_NETWORK_ABI_MINIMUM:
        return _refuse_launch(f"landlock network domain needs ABI >= {_LANDLOCK_NETWORK_ABI_MINIMUM}, kernel reports {abi_version}")
    ruleset_attr = struct.pack(_LANDLOCK_RULESET_ATTR_LAYOUT, 0, _HANDLED_ACCESS_NET_BY_FENCE[process_limits["fence"]])
    ruleset_fd = libc.syscall(ctypes.c_long(_SYSCALL_LANDLOCK_CREATE_RULESET), ctypes.c_char_p(ruleset_attr),
                              ctypes.c_size_t(len(ruleset_attr)), ctypes.c_uint32(0))
    if ruleset_fd < 0:
        return _refuse_launch(f"landlock_create_ruleset failed: {os.strerror(ctypes.get_errno())}")
    restrict_status = libc.syscall(ctypes.c_long(_SYSCALL_LANDLOCK_RESTRICT_SELF), ctypes.c_int(ruleset_fd), ctypes.c_uint32(0))
    restrict_errno = ctypes.get_errno()
    os.close(ruleset_fd)
    if restrict_status:
        return _refuse_launch(f"landlock_restrict_self failed: {os.strerror(restrict_errno)}")
    os.execv(target_argv[0], target_argv)


def _refuse_launch(reason: str) -> int:
    sys.stderr.write(f"launcher: {reason}\n")
    return 2


if __name__ == "__main__":
    sys.exit(run_launcher())
