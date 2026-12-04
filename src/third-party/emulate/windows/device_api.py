"""Guest-only device endpoints. No host device or driver IOCTL is forwarded."""

import struct

from emulate.guest import HANDLE_KIND_DEVICE, HANDLE_KIND_EVENT

_KSEC_DEVICE = "\\DEVICE\\KSECDD"
_CNG_DEVICE = "\\DEVICE\\CNG"


def open_device(guest, path, access, disposition, share, synchronous, inherit):
    from emulate.windows.file_api import file_share_conflict

    # Public Windows object namespace identities, independent of the caller DLL,
    # input file, algorithm or expected output. The endpoint has no file body.
    canonical = path.upper()
    if canonical.startswith(("\\\\.\\", "\\??\\")):
        canonical = "\\DEVICE\\" + canonical[4:]
    if canonical not in (_KSEC_DEVICE, _CNG_DEVICE):
        return {"status": 0xC0000034, "information": 0}
    if disposition == 2:  # FILE_CREATE: the device is already installed.
        return {"status": 0xC0000035, "information": 4}
    if disposition not in (1, 3):  # FILE_OPEN / FILE_OPEN_IF; no truncation/creation.
        return {"status": 0xC000000D, "information": 0}
    if not synchronous:
        guest.record_coverage_gap("asynchronous KsecDD device opens are not modelled")
        return {"status": 0xC00000BB, "information": 0}
    obj = guest.devices.get(canonical)
    for record in guest.handles.values():
        if record.get("object") is obj and obj is not None and file_share_conflict(record, access, share):
            return {"status": 0xC0000043, "information": 0}
    if obj is None:
        obj = {"kind": HANDLE_KIND_DEVICE, "device_path": canonical}
        guest.devices[canonical] = obj
    handle = guest.create_object_handle(obj, access, inherit)
    guest.handles[handle].update(share=share, synchronous=True)
    guest.record_diagnostic("opened guest device " + canonical)
    return {"status": 0, "handle": handle, "information": 1}


def control_device(guest, handle, event, apc, context, io_status, code, input_buffer, input_length,
                   output_buffer, output_length):
    from emulate.windows.file_api import _write_io_status

    record = guest.handles[handle]
    device = record["object"].get("device_path")
    if event or apc or context:
        return 0xC00000BB
    if not guest.can_write_memory(io_status, 2 * guest.pointer_size):
        return 0xC0000005
    if device in (_KSEC_DEVICE, _CNG_DEVICE) and code in (0x390004, 0x390008):
        if input_length:
            return 0xC00000BB
        if output_length and not guest.can_write_memory(output_buffer, output_length):
            return 0xC0000005
        source = guest.entropy
        end = source["cursor"] + output_length
        if end > len(source["data"]):
            guest.record_coverage_gap("supplied guest entropy input is absent or exhausted")
            return 0xC00000A3
        content = source["data"][source["cursor"]:end]
        guest.write_memory(output_buffer, content)
        source["cursor"] = end
        _write_io_status(guest, io_status, 0, output_length)
        return 0
    if device != _KSEC_DEVICE:
        guest.record_coverage_gap(f"device {device} IOCTL {code:#x} is not modelled")
        return 0xC0000010
    if code != 0x390400:
        return 0xC0000010
    if input_length < 8:
        return 0xC000000D
    data = guest.read_memory(input_buffer, 8)
    if data is None or output_length and not guest.can_write_memory(output_buffer, output_length):
        return 0xC0000005
    magic, operation = struct.unpack_from("<II", data)
    if magic != 0x1A2B3C4D:
        return 0xC000000D
    if operation == 0x20000:
        from emulate.windows import cng_configuration

        if input_length > 0x10000:
            return 0xC000000D
        data = guest.read_memory(input_buffer, input_length)
        if data is None:
            return 0xC0000005
        status, response = cng_configuration.resolve(guest, data)
        if status:
            return status
        if output_length < len(response):
            if output_length < 8:
                return 0xC0000023
            guest.write_memory(output_buffer, struct.pack("<II", 0xC0000023, len(response)))
            _write_io_status(guest, io_status, 0x80000005, 8)
            return 0x80000005
        guest.write_memory(output_buffer, response)
        _write_io_status(guest, io_status, 0, len(response))
        return 0
    if operation not in (0x10500, 0x10501):
        guest.record_coverage_gap(f"KsecDD CNG configuration operation {operation:#x} is not modelled")
        return 0xC00000BB
    if input_length != 0x68:
        return 0xC000000D
    data = guest.read_memory(input_buffer, input_length)
    if data is None:
        return 0xC0000005
    event_handle = struct.unpack_from("<Q", data, 0x60)[0]
    resolved = guest.resolve_object_handle(event_handle, HANDLE_KIND_EVENT, 2)
    if resolved["status"]:
        return resolved["status"]
    obj = resolved["object"]
    if "name" in obj:
        guest.record_coverage_gap("named CNG configuration notification events are not modelled")
        return 0xC00000BB
    notifications = record["object"].get("notifications", {})
    identity = id(obj)
    if operation == 0x10500:
        if identity in notifications:
            return 0xC000000D
        record["object"]["notifications"] = notifications
        notifications[identity] = obj
    else:
        if identity not in notifications:
            return 0xC000000D
        del notifications[identity]
    # Notification registration has no response body. The existing event is the
    # subscribed object, not an invented provider/driver handle or output blob.
    _write_io_status(guest, io_status, 0, 0)
    return 0


def notify_configuration_changed(guest):
    obj = guest.devices.get(_KSEC_DEVICE)
    notifications = () if obj is None else obj.get("notifications", {}).values()
    for event in notifications:
        event["signaled"] = True
    return len(notifications)
