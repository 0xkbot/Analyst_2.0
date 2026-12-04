import ipaddress
import random

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_ANSI_TEXT,
    TYPE_POINTER,
    TYPE_UINT16,
    TYPE_UINT32,
    ansi_text,
    declare_api,
    hex_text,
)
from emulate.windows import memory_api

# 网络本身不建模；这里只有纯函数的字节序与地址文本转换，让后续 connect / sendto 记录里的 sockaddr 是样本真实算出的值；
# gethostbyname 解析成随机公网地址，让样本走到后续的连接调用。
_INADDR_NONE = 0xFFFFFFFF
_AF_INET = 2


def _swap16(value):
    return int.from_bytes((value & 0xFFFF).to_bytes(2, "little"), "big")


def _swap32(value):
    return int.from_bytes((value & 0xFFFFFFFF).to_bytes(4, "little"), "big")


@declare_api("ws2_32", CONVENTION_STDCALL, TYPE_UINT16, ((TYPE_UINT16, hex_text),))
def htons(guest, hostshort):
    return _swap16(hostshort)


@declare_api("ws2_32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_UINT32, hex_text),))
def htonl(guest, hostlong):
    return _swap32(hostlong)


@declare_api("ws2_32", CONVENTION_STDCALL, TYPE_UINT16, ((TYPE_UINT16, hex_text),))
def ntohs(guest, netshort):
    return _swap16(netshort)


@declare_api("ws2_32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_UINT32, hex_text),))
def ntohl(guest, netlong):
    return _swap32(netlong)


@declare_api("ws2_32", CONVENTION_STDCALL, TYPE_UINT32, ((TYPE_ANSI_TEXT, ansi_text),))
def inet_addr(guest, cp):
    text = guest.read_text(cp, 1, 64)
    try:
        packed = ipaddress.IPv4Address(text).packed if text is not None else None
    except ValueError:
        packed = None
    # 返回值按网络字节序存放：内存里就是 a.b.c.d，所以按小端解释这四个字节。
    return _INADDR_NONE if packed is None else int.from_bytes(packed, "little")


@declare_api("ws2_32", CONVENTION_STDCALL, TYPE_POINTER, ((TYPE_ANSI_TEXT, ansi_text),))
def gethostbyname(guest, name):
    """一次分配 hostent、空别名表、单地址表、地址与名字；hostent 的 h_addrtype / h_length 两个 short 之后按指针宽度对齐。"""
    size = guest.pointer_size
    address = ipaddress.IPv4Address(random.getrandbits(32))
    while not address.is_global or address.is_multicast:
        address = ipaddress.IPv4Address(random.getrandbits(32))
    host_name = (guest.read_text(name, 1, 255) or "").encode("latin-1", "replace") + b"\0"
    hostent_bytes = 4 * size
    block = memory_api.allocate_heap_bytes(guest, hostent_bytes + 3 * size + 4 + len(host_name))
    if not block:
        return 0
    aliases, addresses = block + hostent_bytes, block + hostent_bytes + size
    packed, name_address = addresses + 2 * size, addresses + 2 * size + 4
    content = (name_address.to_bytes(size, "little") + aliases.to_bytes(size, "little")
               + _AF_INET.to_bytes(2, "little") + (4).to_bytes(2, "little") + bytes(size - 4)
               + addresses.to_bytes(size, "little") + bytes(size)
               + packed.to_bytes(size, "little") + bytes(size) + address.packed + host_name)
    return block if guest.initialize_memory(block, content) else 0
