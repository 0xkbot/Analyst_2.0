"""Local read-only WMI hardware queries; COM addresses share the existing API dispatcher."""
import re
import struct
from uuid import UUID

from emulate.dispatch import (
    CONVENTION_STDCALL,
    TYPE_INT32,
    TYPE_POINTER,
    TYPE_UINT32,
    TYPE_VOID,
    declare_api,
    hex_text,
)
from emulate.guest import (
    PERSONA_COMPUTER_NAME,
    PERSONA_CORE_COUNT,
    PERSONA_CPU_FAN_RPM,
    PERSONA_DISPLAY_DEVICE_ID,
    PERSONA_DISPLAY_NAME,
    PERSONA_MAINBOARD_TEMPERATURE_C,
    PERSONA_PHYSICAL_MEMORY_BYTES,
    PERSONA_PROCESSOR_COUNT,
    PERSONA_PROCESSOR_NAME,
)
from emulate.windows.memory_api import allocate_heap_bytes

_P = (TYPE_POINTER, hex_text)
_U = (TYPE_UINT32, hex_text)
_I = (TYPE_INT32, hex_text)
_E_POINTER = 0x80004003
_E_INVALIDARG = 0x80070057
_E_NOTIMPL = 0x80004001
_WBEM_E_NOT_SUPPORTED = 0x8004100C
_WBEM_E_NOT_FOUND = 0x80041002
_MAX_STRING_UNITS = 32768
_CLSID_LOCATOR = UUID('4590f811-1d3a-11d0-891f-00aa004b2e24').bytes_le
_IID_UNKNOWN = UUID('00000000-0000-0000-c000-000000000046').bytes_le
_INTERFACES = {
    'IWbemLocator': ('dc12a687-737f-11cf-884d-00aa004b2e24', 4, {3: 'ConnectServer'}),
    'IWbemServices': ('9556dc99-828c-11cf-a37e-00aa003240c7', 26, {20: 'ExecQuery'}),
    'IEnumWbemClassObject': ('027947e1-d731-11ce-a357-000000000001', 8, {3: 'Reset', 4: 'Next'}),
    'IWbemClassObject': ('dc12a681-737f-11cf-884d-00aa004b2e24', 27, {4: 'Get'}),
}


class WmiState:
    """One guest's apartment, object reference counts, vtables and owned BSTR allocations."""
    def __init__(self, guest):
        self.guest = guest
        self.objects = {}
        self.vtables = {}
        self.bstrs = {}
        self.apartment = None
        self.initializations = 0
        self.security_initialized = False

    def create_object(self, interface, **fields):
        guest = self.guest
        if interface not in self.vtables:
            _, count, methods = _INTERFACES[interface]
            names = {0: 'QueryInterface', 1: 'AddRef', 2: 'Release', **methods}
            stubs = guest.module_installer.install_import_stubs([
                ('wmi', '<local WMI interface>', interface + '.' + names.get(i, str(i))) for i in range(count)])
            for index, address in enumerate(stubs):
                slot = guest.export_slots[address]
                slot['interface'] = interface
                handler = globals().get(names.get(index, ''))
                slot['declaration'] = handler.declarations[0] if handler is not None else None
            table = allocate_heap_bytes(guest, count * guest.pointer_size)
            for index, address in enumerate(stubs):
                guest.write_pointer(table + index * guest.pointer_size, address)
            self.vtables[interface] = table
        address = allocate_heap_bytes(guest, guest.pointer_size)
        guest.write_pointer(address, self.vtables[interface])
        self.objects[address] = {'interface': interface, 'references': 1, **fields}
        return address

    def allocate_bstr(self, payload):
        base = allocate_heap_bytes(self.guest, 8 + len(payload) + 2)
        if not base:
            return 0
        pointer = base + 8
        self.guest.write_memory(pointer - 4, struct.pack('<I', len(payload)) + payload + b'\0\0')
        self.bstrs[pointer] = base
        return pointer


def _state(guest):
    if guest.wmi_state is None:
        guest.wmi_state = WmiState(guest)
    return guest.wmi_state


def _bstr_text(guest, address):
    if not address:
        return None
    raw = guest.read_memory(address - 4, 4)
    size = int.from_bytes(raw, 'little') if raw else 0xFFFFFFFF
    if size % 2 or size > 2 * _MAX_STRING_UNITS:
        return None
    payload = guest.read_memory(address, size)
    return payload.decode('utf-16-le', 'surrogatepass') if payload is not None else None


def _object(guest, address, interface=None):
    record = _state(guest).objects.get(address)
    return record if record and (interface is None or record['interface'] == interface) else None


def _unsupported(guest, detail):
    guest.record_coverage_gap('local WMI: ' + detail)
    return _WBEM_E_NOT_SUPPORTED


def _hardware_rows(namespace):
    """Typed CIM properties. Sensor values are fixed reference inputs, never host measurements."""
    if namespace == 'root\\wmi':
        return {'msacpi_thermalzonetemperature': [{
            'InstanceName': (8, 'ACPI\\ThermalZone\\TZ00_0'), 'Active': (11, True),
            'CurrentTemperature': (19, round((PERSONA_MAINBOARD_TEMPERATURE_C + 273.15) * 10)),
        }]}
    if namespace == 'root\\librehardwaremonitor':
        return {'sensor': [
            {'Name': (8, 'CPU Fan'), 'SensorType': (8, 'Fan'), 'Value': (4, PERSONA_CPU_FAN_RPM),
             'Identifier': (8, '/reference/mainboard/fan/0'), 'Parent': (8, '/reference/mainboard')},
            {'Name': (8, 'Mainboard'), 'SensorType': (8, 'Temperature'),
             'Value': (4, PERSONA_MAINBOARD_TEMPERATURE_C),
             'Identifier': (8, '/reference/mainboard/temperature/0'), 'Parent': (8, '/reference/mainboard')},
        ]}
    return {
        'win32_computersystem': [{'Name': (8, PERSONA_COMPUTER_NAME),
            'TotalPhysicalMemory': (21, PERSONA_PHYSICAL_MEMORY_BYTES),
            'NumberOfLogicalProcessors': (19, PERSONA_PROCESSOR_COUNT), 'NumberOfProcessors': (19, 1)}],
        'win32_processor': [{'Name': (8, PERSONA_PROCESSOR_NAME), 'Manufacturer': (8, 'GenuineIntel'),
            'DeviceID': (8, 'CPU0'), 'NumberOfCores': (19, PERSONA_CORE_COUNT),
            'NumberOfLogicalProcessors': (19, PERSONA_PROCESSOR_COUNT), 'MaxClockSpeed': (19, 5000)}],
        'win32_videocontroller': [{'Name': (8, PERSONA_DISPLAY_NAME),
            'VideoProcessor': (8, PERSONA_DISPLAY_NAME), 'AdapterCompatibility': (8, 'NVIDIA'),
            'PNPDeviceID': (8, PERSONA_DISPLAY_DEVICE_ID), 'DeviceID': (8, 'VideoController1')}],
        'win32_fan': [{'Name': (8, 'CPU Fan'), 'DeviceID': (8, 'CPU_FAN'),
            'ActiveCooling': (11, True), 'VariableSpeed': (11, True), 'DesiredSpeed': (21, int(PERSONA_CPU_FAN_RPM)),
            'Status': (8, 'OK')}],
        'win32_temperatureprobe': [{'Name': (8, 'Mainboard'), 'DeviceID': (8, 'MAINBOARD_TEMP'),
            'CurrentReading': (18, None), 'Status': (8, 'OK')}],
    }


@declare_api('ole32', CONVENTION_STDCALL, TYPE_INT32, (_P, _U))
def CoInitializeEx(guest, pvReserved, dwCoInit):
    if pvReserved or dwCoInit & ~0xE:
        return _E_INVALIDARG
    state = _state(guest)
    apartment = dwCoInit & 2
    if state.initializations and state.apartment != apartment:
        return 0x80010106  # RPC_E_CHANGED_MODE
    result = int(state.initializations > 0)
    state.apartment = apartment
    state.initializations += 1
    return result


@declare_api('ole32', CONVENTION_STDCALL, TYPE_INT32, (_P,))
def CoInitialize(guest, pvReserved):
    return CoInitializeEx(guest, pvReserved, 2)


@declare_api('ole32', CONVENTION_STDCALL, TYPE_VOID, ())
def CoUninitialize(guest):
    state = _state(guest)
    state.initializations = max(0, state.initializations - 1)
    if not state.initializations:
        state.apartment = None


@declare_api('ole32', CONVENTION_STDCALL, TYPE_INT32, (_P, _I, _P, _P, _U, _U, _P, _U, _P))
def CoInitializeSecurity(guest, pSecDesc, cAuthSvc, asAuthSvc, pReserved1, dwAuthnLevel,
                         dwImpLevel, pAuthList, dwCapabilities, pReserved3):
    state = _state(guest)
    cAuthSvc &= 0xFFFFFFFF
    if state.security_initialized:
        return 0x80010119  # RPC_E_TOO_LATE
    if (pSecDesc or cAuthSvc != 0xFFFFFFFF or asAuthSvc or pReserved1 or pAuthList or pReserved3
            or dwAuthnLevel not in (0, 1, 2, 3, 4, 5, 6) or dwImpLevel not in (1, 2, 3, 4) or dwCapabilities):
        return _unsupported(guest, 'COM security options outside the local default policy')
    state.security_initialized = True
    return 0


@declare_api('ole32', CONVENTION_STDCALL, TYPE_INT32, (_P, _P, _U, _P, _P))
def CoCreateInstance(guest, rclsid, pUnkOuter, dwClsContext, riid, ppv):
    if not guest.can_write_memory(ppv, guest.pointer_size):
        return _E_POINTER
    guest.write_pointer(ppv, 0)
    state = _state(guest)
    if not state.initializations:
        return 0x800401F0
    if pUnkOuter:
        return 0x80040110
    clsid, iid = guest.read_memory(rclsid, 16), guest.read_memory(riid, 16)
    if clsid is None or iid is None:
        return _E_POINTER
    if clsid != _CLSID_LOCATOR or not dwClsContext & 1 or dwClsContext & ~0x17:
        _unsupported(guest, 'CoCreateInstance supports only the local WbemLocator')
        return 0x80040154
    if iid not in (_IID_UNKNOWN, UUID(_INTERFACES['IWbemLocator'][0]).bytes_le):
        return 0x80004002
    guest.write_pointer(ppv, state.create_object('IWbemLocator'))
    return 0


@declare_api('ole32', CONVENTION_STDCALL, TYPE_INT32, (_P, _U, _U, _P, _U, _U, _P, _U))
def CoSetProxyBlanket(guest, pProxy, dwAuthnSvc, dwAuthzSvc, pServerPrincName,
                      dwAuthnLevel, dwImpLevel, pAuthInfo, dwCapabilities):
    if not _object(guest, pProxy):
        return _E_INVALIDARG
    if (dwAuthnSvc not in (10, 0xFFFFFFFF) or dwAuthzSvc not in (0, 0xFFFFFFFF) or pServerPrincName
            or dwAuthnLevel not in (0, 1, 2, 3, 4, 5, 6) or dwImpLevel not in (2, 3)
            or pAuthInfo or dwCapabilities):
        return _unsupported(guest, 'non-default proxy authentication')
    return 0


@declare_api('wmi', CONVENTION_STDCALL, TYPE_INT32, (_P, _P, _P))
def QueryInterface(guest, This, riid, ppvObject):
    if not guest.can_write_memory(ppvObject, guest.pointer_size):
        return _E_POINTER
    guest.write_pointer(ppvObject, 0)
    obj, iid = _object(guest, This), guest.read_memory(riid, 16)
    if not obj or iid is None:
        return _E_POINTER
    if iid not in (_IID_UNKNOWN, UUID(_INTERFACES[obj['interface']][0]).bytes_le):
        return 0x80004002
    obj['references'] += 1
    guest.write_pointer(ppvObject, This)
    return 0


@declare_api('wmi', CONVENTION_STDCALL, TYPE_UINT32, (_P,))
def AddRef(guest, This):
    obj = _object(guest, This)
    if not obj:
        return 0
    obj['references'] += 1
    return obj['references']


@declare_api('wmi', CONVENTION_STDCALL, TYPE_UINT32, (_P,))
def Release(guest, This):
    obj = _object(guest, This)
    if not obj:
        return 0
    obj['references'] -= 1
    if not obj['references']:
        del _state(guest).objects[This]
        guest.heap_blocks.pop(This, None)
    return obj['references']


@declare_api('wmi', CONVENTION_STDCALL, TYPE_INT32, (_P, _P, _P, _P, _P, _I, _P, _P, _P))
def ConnectServer(guest, This, strNetworkResource, strUser, strPassword, strLocale,
                   lSecurityFlags, strAuthority, pCtx, ppNamespace):
    if not _object(guest, This, 'IWbemLocator'):
        return _E_POINTER
    if not guest.can_write_memory(ppNamespace, guest.pointer_size):
        return _E_POINTER
    guest.write_pointer(ppNamespace, 0)
    resource = _bstr_text(guest, strNetworkResource)
    if resource is None:
        return _E_INVALIDARG
    namespace = resource.replace('/', '\\').casefold()
    if namespace.startswith('\\\\'):
        parts = namespace[2:].split('\\', 1)
        if len(parts) != 2 or parts[0] not in ('.', 'localhost', PERSONA_COMPUTER_NAME.casefold()):
            return _unsupported(guest, 'remote WMI connection')
        namespace = parts[1]
    if any((strUser, strPassword, strLocale, strAuthority, pCtx)) or lSecurityFlags not in (0, 0x80):
        return _unsupported(guest, 'ConnectServer credentials, locale or context')
    if namespace not in ('root\\cimv2', 'root\\wmi', 'root\\librehardwaremonitor'):
        _unsupported(guest, 'namespace ' + namespace)
        return 0x8004100E
    guest.write_pointer(ppNamespace, _state(guest).create_object('IWbemServices', namespace=namespace))
    return 0


@declare_api('wmi', CONVENTION_STDCALL, TYPE_INT32, (_P, _P, _P, _I, _P, _P))
def ExecQuery(guest, This, strQueryLanguage, strQuery, lFlags, pCtx, ppEnum):
    obj = _object(guest, This, 'IWbemServices')
    if not obj or not guest.can_write_memory(ppEnum, guest.pointer_size):
        return _E_POINTER
    guest.write_pointer(ppEnum, 0)
    if _bstr_text(guest, strQueryLanguage) not in ('WQL', 'wql') or pCtx or lFlags & ~0x30:
        return _unsupported(guest, 'query language, flags or context')
    query = _bstr_text(guest, strQuery)
    match = re.fullmatch(r'\s*SELECT\s+(\*|\w+(?:\s*,\s*\w+)*)\s+FROM\s+(\w+)(?:\s+WHERE\s+(\w+)\s*=\s*(?:\'([^\']*)\'|"([^"]*)"|(\d+)))?\s*', query or '', re.I)
    if not match:
        _unsupported(guest, 'WQL outside SELECT columns FROM class [WHERE property = literal]')
        return 0x80041017
    columns, cls, key, single, double, number = match.groups()
    rows = _hardware_rows(obj['namespace']).get(cls.casefold())
    if rows is None:
        _unsupported(guest, 'class ' + cls)
        return 0x80041010
    rows = [{**row, '__CLASS': (8, cls)} for row in rows]
    selected = None if columns == '*' else {name.strip().casefold() for name in columns.split(',')}
    available = {name.casefold() for row in rows for name in row}
    if (selected and not selected <= available) or (key and key.casefold() not in available):
        _unsupported(guest, 'unmodelled property in query ' + query)
        return _WBEM_E_NOT_FOUND
    if key:
        expected = int(number) if number is not None else (single if single is not None else double)
        rows = [row for row in rows if any(name.casefold() == key.casefold() and
                (value == expected or isinstance(value, str) and isinstance(expected, str)
                 and value.casefold() == expected.casefold()) for name, (_, value) in row.items())]
    if selected:
        rows = [{name: value for name, value in row.items() if name.casefold() in selected or name == '__CLASS'} for row in rows]
    guest.write_pointer(ppEnum, _state(guest).create_object('IEnumWbemClassObject', rows=rows, cursor=0,
                                                         forward_only=bool(lFlags & 0x20)))
    return 0


@declare_api('wmi', CONVENTION_STDCALL, TYPE_INT32, (_P,))
def Reset(guest, This):
    obj = _object(guest, This, 'IEnumWbemClassObject')
    if not obj:
        return _E_POINTER
    if obj['forward_only']:
        return _WBEM_E_NOT_SUPPORTED
    obj['cursor'] = 0
    return 0


@declare_api('wmi', CONVENTION_STDCALL, TYPE_INT32, (_P, _I, _U, _P, _P))
def Next(guest, This, lTimeout, uCount, apObjects, puReturned):
    obj = _object(guest, This, 'IEnumWbemClassObject')
    if not obj:
        return _E_POINTER
    if not 1 <= uCount <= 64:
        return _E_INVALIDARG
    if not guest.can_write_memory(apObjects, uCount * guest.pointer_size) or not guest.can_write_memory(puReturned, 4):
        return _E_POINTER
    rows = obj['rows'][obj['cursor']:obj['cursor'] + uCount]
    for index, row in enumerate(rows):
        pointer = _state(guest).create_object('IWbemClassObject', properties=row)
        guest.write_pointer(apObjects + index * guest.pointer_size, pointer)
    obj['cursor'] += len(rows)
    guest.write_memory(puReturned, struct.pack('<I', len(rows)))
    return 0 if len(rows) == uCount else 1


@declare_api('wmi', CONVENTION_STDCALL, TYPE_INT32, (_P, _P, _I, _P, _P, _P))
def Get(guest, This, wszName, lFlags, pVal, pType, plFlavor):
    obj = _object(guest, This, 'IWbemClassObject')
    name = guest.read_text(wszName, 2, _MAX_STRING_UNITS)
    if not obj or name is None:
        return _E_POINTER
    if lFlags:
        return _E_INVALIDARG
    size = 24 if guest.pointer_size == 8 else 16
    if ((pVal and not guest.can_write_memory(pVal, size)) or (pType and not guest.can_write_memory(pType, 4))
            or (plFlavor and not guest.can_write_memory(plFlavor, 4))):
        return _E_POINTER
    property_value = next((value for key, value in obj['properties'].items() if key.casefold() == name.casefold()), None)
    if property_value is None:
        _unsupported(guest, 'property ' + name)
        return _WBEM_E_NOT_FOUND
    cim_type, value = property_value
    variant = bytearray(size)
    if value is None:
        vt = 1  # VT_NULL: Win32_TemperatureProbe does not provide a current reading.
    elif cim_type in (8, 21):
        vt = 8  # CIM_UINT64 is represented by an Automation decimal BSTR.
        pointer = _state(guest).allocate_bstr(str(value).encode('utf-16-le')) if pVal else 0
        struct.pack_into('<Q' if guest.pointer_size == 8 else '<I', variant, 8, pointer)
    elif cim_type == 11:
        vt = 11
        struct.pack_into('<h', variant, 8, -1 if value else 0)
    elif cim_type == 4:
        vt = 4
        struct.pack_into('<f', variant, 8, value)
    else:
        vt = 3
        struct.pack_into('<I', variant, 8, value)
    struct.pack_into('<H', variant, 0, vt)
    if pVal:
        guest.write_memory(pVal, bytes(variant))
    if pType:
        guest.write_memory(pType, struct.pack('<I', cim_type))
    if plFlavor:
        guest.write_memory(plFlavor, struct.pack('<I', 0))  # WBEM_FLAVOR_ORIGIN_LOCAL
    return 0


@declare_api('oleaut32', CONVENTION_STDCALL, TYPE_POINTER, (_P,))
def SysAllocString(guest, psz):
    if not psz:
        return 0
    text = guest.read_text(psz, 2, _MAX_STRING_UNITS)
    return _state(guest).allocate_bstr(text.encode('utf-16-le', 'surrogatepass')) if text is not None else 0


@declare_api('oleaut32', CONVENTION_STDCALL, TYPE_POINTER, (_P, _U))
def SysAllocStringLen(guest, strIn, ui):
    if ui > _MAX_STRING_UNITS:
        return 0
    payload = guest.read_memory(strIn, 2 * ui) if strIn else bytes(2 * ui)
    return _state(guest).allocate_bstr(payload) if payload is not None else 0


@declare_api('oleaut32', CONVENTION_STDCALL, TYPE_INT32, (_P, _P, _U))
def SysReAllocStringLen(guest, pbstr, psz, length):
    if not guest.can_write_memory(pbstr, guest.pointer_size):
        _unsupported(guest, 'SysReAllocStringLen target pointer is unavailable')
        return 0
    if length > _MAX_STRING_UNITS:
        return 0
    state = _state(guest)
    previous = guest.read_pointer(pbstr)
    if previous and previous not in state.bstrs:
        _unsupported(guest, 'SysReAllocStringLen received an unowned BSTR')
        return 0
    payload = guest.read_memory(psz, 2 * length) if psz else bytes(2 * length)
    if payload is None:
        _unsupported(guest, 'SysReAllocStringLen source is unavailable')
        return 0
    replacement = state.allocate_bstr(payload)
    if not replacement:
        return 0
    guest.write_pointer(pbstr, replacement)
    if previous:
        SysFreeString(guest, previous)
    return 1


@declare_api('oleaut32', CONVENTION_STDCALL, TYPE_UINT32, (_P,))
def SysStringLen(guest, pbstr):
    text = _bstr_text(guest, pbstr)
    return len(text.encode('utf-16-le', 'surrogatepass')) // 2 if text is not None else 0


@declare_api('oleaut32', CONVENTION_STDCALL, TYPE_VOID, (_P,))
def SysFreeString(guest, bstrString):
    if not bstrString:
        return
    base = _state(guest).bstrs.pop(bstrString, None)
    if base is None:
        _unsupported(guest, 'SysFreeString received an unowned BSTR')
        return
    guest.heap_blocks.pop(base, None)


@declare_api('oleaut32', CONVENTION_STDCALL, TYPE_VOID, (_P,))
def VariantInit(guest, pvarg):
    guest.write_memory(pvarg, bytes(24 if guest.pointer_size == 8 else 16))


@declare_api('oleaut32', CONVENTION_STDCALL, TYPE_INT32, (_P,))
def VariantClear(guest, pvarg):
    size = 24 if guest.pointer_size == 8 else 16
    raw = guest.read_memory(pvarg, size)
    if raw is None or not guest.can_write_memory(pvarg, size):
        return _E_INVALIDARG
    vt = int.from_bytes(raw[:2], 'little')
    if vt == 8:
        SysFreeString(guest, guest.read_pointer(pvarg + 8))
    elif vt not in (0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 14, 16, 17, 18, 19, 20, 21, 22, 23):
        _unsupported(guest, 'VariantClear type ' + str(vt))
        return 0x80020008
    guest.write_memory(pvarg, bytes(size))
    return 0
