"""KsecDD configuration protocol over the shared, supplied registry projection."""

import struct

from emulate.configuration import registry_children, registry_value

_ROOT = "\\registry\\machine\\system\\currentcontrolset\\control\\cryptography"
_NULL = 0xFFFFFFFFFFFFFFFF


def _text(value):
    if value is None or value["type"] not in (1, 7):
        return None
    return value["data"].decode("utf-16-le").rstrip("\0")


def _request_string(data, offset):
    pointer = struct.unpack_from("<Q", data, offset)[0]
    if pointer == _NULL:
        return None
    if pointer < 48 or pointer % 2 or pointer >= len(data):
        raise ValueError("invalid CNG string offset")
    for end in range(pointer, len(data) - 1, 2):
        if data[end:end + 2] == b"\0\0":
            return data[pointer:end].decode("utf-16-le")
    raise ValueError("unterminated CNG string")


def resolve(guest, data):
    if not 48 <= len(data) <= 0x10000:
        return 0xC000000D, None
    try:
        context, function, provider = (_request_string(data, offset) for offset in (8, 24, 32))
    except (ValueError, UnicodeDecodeError):
        return 0xC000000D, None
    interface, mode, flags = (struct.unpack_from("<I", data, offset)[0] for offset in (16, 40, 44))
    if mode not in (1, 2, 3) or flags & ~3 or not interface and not function:
        return 0xC000000D, None
    context_path = _ROOT + "\\configuration\\local\\" + (context or "Default").lower()
    if "\\" in (context or ""):
        return 0xC000000D, None
    references, seen = [], set()
    selected_provider = None
    for interface_name in registry_children(guest, context_path):
        try:
            identifier = int(interface_name, 16)
        except ValueError:
            continue
        if interface and identifier != interface:
            continue
        interface_path = context_path + "\\" + interface_name
        for registered_function in registry_children(guest, interface_path):
            if function and registered_function.casefold() != function.casefold():
                continue
            function_path = interface_path + "\\" + registered_function
            names = _text(registry_value(guest, function_path, "Providers"))
            for registered_provider in (names or "").split("\0"):
                if not registered_provider or provider and registered_provider.casefold() != provider.casefold():
                    continue
                if not flags & 2 and selected_provider is not None and registered_provider != selected_provider:
                    continue
                if not flags & 1 and registered_provider in seen:
                    continue
                images = {}
                canonical_function = registered_function
                for bit, layer in ((1, "UM"), (2, "KM")):
                    if not mode & bit:
                        continue
                    path = _ROOT + "\\providers\\" + registered_provider.lower() + "\\" + layer.lower()
                    registration = path + "\\" + interface_name
                    functions = _text(registry_value(guest, registration, "Functions"))
                    if registered_function.casefold() not in {s.casefold() for s in (functions or "").split("\0")}:
                        continue
                    canonical_function = next(s for s in functions.split("\0") if s.casefold() == registered_function.casefold())
                    image = _text(registry_value(guest, path, "Image"))
                    image_flags = registry_value(guest, registration, "Flags")
                    if image and image_flags and image_flags["type"] == 4 and len(image_flags["data"]) == 4:
                        images[layer] = (image, int.from_bytes(image_flags["data"], "little"))
                if not images:
                    continue
                properties = guest.registry_values.get(function_path + "\\properties", {})
                if any(value["type"] != 3 for value in properties.values()):
                    return 0xC00000BB, None
                references.append((identifier, canonical_function, registered_provider, properties, images))
                seen.add(registered_provider)
                selected_provider = registered_provider
    if not references:
        return 0xC0000225, None
    return 0, _pack_references(references)


def _pack_references(references):
    # Protocol uses 64-bit relative offsets on both architectures. bcrypt owns
    # validation, relocation and the in-place conversion to x86 pointer layout.
    data = bytearray(struct.pack("<IIQ", len(references), 0x20000, 16) + bytes(8 * len(references)))

    def reserve(size):
        data.extend(bytes((-len(data)) % 8))
        offset = len(data)
        data.extend(bytes(size))
        return offset

    def append(content):
        offset = reserve(len(content))
        data[offset:offset + len(content)] = content
        return offset

    def text(value):
        return append((value + "\0").encode("utf-16-le"))

    for index, (interface, function, provider, properties, images) in enumerate(references):
        record = reserve(56)
        struct.pack_into("<Q", data, 16 + index * 8, record)
        function_pointer, provider_pointer = text(function), text(provider)
        property_array = reserve(len(properties) * 8) if properties else _NULL
        for property_index, value in enumerate(properties.values()):
            entry = reserve(24)
            struct.pack_into("<Q", data, property_array + property_index * 8, entry)
            name_pointer, value_pointer = text(value["name"]), append(value["data"])
            struct.pack_into("<QI4xQ", data, entry, name_pointer, len(value["data"]), value_pointer)
        image_pointers = {}
        for layer, (image, flags) in images.items():
            entry = reserve(16)
            name_pointer = text(image)
            struct.pack_into("<QI4x", data, entry, name_pointer, flags)
            image_pointers[layer] = entry
        struct.pack_into("<I4xQQI4xQQQ", data, record, interface, function_pointer, provider_pointer,
                         len(properties), property_array, image_pointers.get("UM", _NULL), image_pointers.get("KM", _NULL))
    data.extend(bytes((-len(data)) % 8))
    return bytes(data)
