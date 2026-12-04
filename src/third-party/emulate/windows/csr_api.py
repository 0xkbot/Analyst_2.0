"""CSR environment inputs and the public NT transport failure boundary.

A supplied shared section is an ordinary guest Section. No CSR success reply or
server-private data is synthesized when the source data/transport is unavailable.
"""

import struct

from emulate.dispatch import CONVENTION_STDCALL, TYPE_INT32, TYPE_POINTER, TYPE_UINT32, declare_api, hex_text
from emulate.guest import HANDLE_KIND_MAPPING
from emulate.windows import memory_api, module_api

_SHARED_SECTION = "\\Windows\\SharedSection"
_NOT_FOUND = 0xC0000034
_NOT_SUPPORTED = 0xC00000BB
_ACCESS_VIOLATION = 0xC0000005


def install_csr_inputs(guest):
    manifest = guest.environment["metadata"]
    descriptor = None if manifest is None else manifest.get("csr", {}).get(guest.architecture)
    if descriptor is None:
        return
    data = guest.environment["files"][descriptor["section"]]
    if not 0 <= descriptor["readonly_offset"] < len(data):
        raise ValueError("CSR server read-only data is outside its supplied Section")
    result = memory_api._create_section(guest, None, len(data), 2, 0x08000000)
    if result["status"]:
        raise ValueError("invalid supplied CSR Section")
    section = result["section"]
    section.update(initial_content=data, name=_SHARED_SECTION, namespace_owner="csr", allowed_access=5, csr_source=descriptor)
    # The namespace owner, handle aliases and views all retain this same object.
    guest.named_objects[_SHARED_SECTION] = section


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def NtConnectPort(guest, PortHandle, PortName, SecurityQos, ClientView, ServerView,
                  MaxMessageLength, ConnectionInformation, ConnectionInformationLength):
    name = module_api._read_counted_string(guest, PortName, 2)
    if name is None or not guest.can_write_memory(PortHandle, guest.pointer_size):
        return _ACCESS_VIOLATION
    if name.casefold() != "\\windows\\apiport":
        return _NOT_FOUND
    raw = guest.read_memory(ConnectionInformationLength, 4) if ConnectionInformationLength else None
    if raw is None or not guest.can_write_memory(ConnectionInformationLength, 4):
        return _ACCESS_VIOLATION
    length = struct.unpack("<I", raw)[0]
    if length > 0x10000:
        return 0xC000000D
    data = guest.read_memory(ConnectionInformation, length) if length else b""
    if data is None or not guest.can_write_memory(ConnectionInformation, length):
        return _ACCESS_VIOLATION
    guest.record_diagnostic({"csr_connect": {"name": name, "length": length, "request": data.hex()}})
    section = guest.named_objects.get(_SHARED_SECTION)
    if section is None or guest.pointer_size != 8:
        guest.record_coverage_gap("CSR ApiPort server input is unavailable; no connection handle or success reply was created")
        return _NOT_SUPPORTED
    if length != 0x30 or struct.unpack_from("<I", data, 0x20)[0] != 1:
        return _NOT_SUPPORTED
    qos = guest.read_memory(SecurityQos, 12)
    client = guest.read_memory(ClientView, 48)
    server = guest.read_memory(ServerView, 24) if ServerView else None
    if qos is None or client is None or ServerView and server is None:
        return _ACCESS_VIOLATION
    guest.record_diagnostic({"csr_connect_views": {"qos": qos.hex(), "client": client.hex(),
                                                  "server": server.hex() if server is not None else None}})
    # This NTDLL supplies Length=0; the kernel consumes the fixed QoS fields.
    if struct.unpack_from("<I", qos)[0] not in (0, 12) or struct.unpack_from("<I", client)[0] != 48 \
            or server is not None and struct.unpack_from("<I", server)[0] != 24 \
            or struct.unpack_from("<I", qos, 4)[0] > 3 or qos[8] > 1 or qos[9] > 1:
        return 0xC000000D
    if not guest.can_write_memory(ClientView, 48) or ServerView and not guest.can_write_memory(ServerView, 24) \
            or MaxMessageLength and not guest.can_write_memory(MaxMessageLength, 4):
        return _ACCESS_VIOLATION
    handle, offset, size = (struct.unpack_from("<Q", client, 8)[0], struct.unpack_from("<I", client, 16)[0],
                            struct.unpack_from("<Q", client, 24)[0])
    resolved = guest.resolve_object_handle(handle, HANDLE_KIND_MAPPING, 2 | 4)
    if resolved["status"]:
        return resolved["status"]
    view = memory_api._map_section_view(guest, resolved["object"], 0, size, offset, 4)
    if view["status"]:
        return view["status"]
    region = view["region"]
    descriptor = section["csr_source"]
    source_base = int(descriptor["server_base"], 16)
    reply = bytearray(data)
    # Serialize the connection fields consumed by this installation's NTDLL.
    # Addresses and server identity come from the captured server view; no DLL
    # private global is written. The original client publishes its own PEB.
    struct.pack_into("<QQQ", reply, 0, source_base, source_base + descriptor["readonly_offset"], descriptor["server_pid"])
    struct.pack_into("<I", reply, 0x24, 0)
    client = bytearray(client)
    struct.pack_into("<QQQ", client, 24, region["size"], region["base"], region["base"])
    obj = {"kind": "csr_port", "name": "\\Windows\\ApiPort", "capture_view": region,
           "server_section": section, "maximum_message_length": 0x1000}
    port = guest.create_object_handle(obj, 0x1F0001)
    # Port identity is not a named-object-table entry (the server owns that
    # namespace); its public handle is closed by the common handle owner.
    obj.pop("name")
    guest.write_memory(ConnectionInformation, bytes(reply))
    guest.write_memory(ClientView, bytes(client))
    if MaxMessageLength:
        guest.write_memory(MaxMessageLength, struct.pack("<I", obj["maximum_message_length"]))
    guest.write_pointer(PortHandle, port)
    return 0



@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text),
              (TYPE_UINT32, hex_text), (TYPE_POINTER, hex_text)))
def NtWow64CsrClientConnectToServer(guest, ObjectDirectory, ServerDllIndex, ConnectionInformation,
                                   ConnectionInformationLength, CalledFromServer):
    if guest.pointer_size != 4:
        return _NOT_SUPPORTED
    directory = guest.read_text(ObjectDirectory, 2, 0x8000)
    if ConnectionInformationLength > 0x10000:
        return 0xC000000D
    if directory is None \
            or ConnectionInformationLength and guest.read_memory(ConnectionInformation, ConnectionInformationLength) is None \
            or CalledFromServer and not guest.can_write_memory(CalledFromServer, 1):
        return _ACCESS_VIOLATION
    if directory.casefold() != "\\windows":
        return _NOT_FOUND
    section = guest.named_objects.get(_SHARED_SECTION)
    if section is None:
        guest.record_coverage_gap("WOW64 CSR server connection is unavailable; PEB and caller outputs were preserved")
        return _NOT_SUPPORTED
    if ServerDllIndex != 1 or ConnectionInformationLength != 8:
        return _NOT_SUPPORTED
    region = guest.process_object.get("csr_connection_view")
    if region is None or not any(region is item for item in guest.regions):
        view = memory_api._map_section_view(guest, section, 0, 0, 0, 2)
        if view["status"]:
            return view["status"]
        region = view["region"]
        guest.process_object["csr_connection_view"] = region
    region["no_change"] = True
    descriptor = section["csr_source"]
    guest.write_pointer(guest.process_environment_block + 0x4C, region["base"])
    guest.write_pointer(guest.process_environment_block + 0x54, region["base"] + descriptor["readonly_offset"])
    guest.write_pointer(guest.process_environment_block + 0x248, int(descriptor["server_base"], 16))
    if CalledFromServer:
        guest.write_memory(CalledFromServer, b"\0")
    guest.process_object["csr_server_pid"] = descriptor["server_pid"]
    return 0


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_UINT32, ())
def NtWow64CsrGetProcessId(guest):
    return guest.process_object.get("csr_server_pid", 0)


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_UINT32, hex_text), (TYPE_UINT32, hex_text)))
def NtWow64CsrClientCallServer(guest, ApiMessage, CaptureBuffer, ApiNumber, DataLength):
    guest.record_coverage_gap(f"WOW64 CSR request {ApiNumber:#x} is not supported by the minimal environment server")
    return _NOT_SUPPORTED


@declare_api("ntdll", CONVENTION_STDCALL, TYPE_INT32,
             ((TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text), (TYPE_POINTER, hex_text)))
def NtRequestWaitReplyPort(guest, PortHandle, RequestMessage, ReplyMessage):
    record = guest.find_handle(PortHandle, "csr_port")
    if record is None:
        return 0xC0000008
    header = guest.read_memory(RequestMessage, 4)
    if header is None:
        return _ACCESS_VIOLATION
    length = struct.unpack_from("<H", header, 2)[0]
    if length < 40 or length > record["object"]["maximum_message_length"]:
        return 0xC000000D
    if guest.read_memory(RequestMessage, length) is None:
        return _ACCESS_VIOLATION
    guest.record_coverage_gap("CSR request is not supported by the minimal environment server")
    return _NOT_SUPPORTED
