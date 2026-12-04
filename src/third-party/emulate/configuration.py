"""A supplied registry projection, shared by NT/Win32 registry and CNG services."""

import json
from pathlib import Path


def load_registry_values():
    path = Path(__file__).with_name("data") / "cng_registry.json"
    if not path.is_file():
        return {}
    document = json.loads(path.read_text())
    if document["schema"] != 1:
        raise ValueError("unsupported registry projection schema")
    return {path.lower(): {name.lower(): {"type": value["type"], "data": bytes.fromhex(value["data"]), "name": name}
                           for name, value in values.items()} for path, values in document["keys"].items()}


def registry_children(guest, path):
    prefix = path.lower().rstrip("\\") + "\\"
    return list(dict.fromkeys(key[len(prefix):].split("\\", 1)[0]
                             for key in guest.registry_values if key.startswith(prefix)))


def registry_value(guest, path, name):
    return guest.registry_values.get(path.lower(), {}).get(name.lower())


def value_bytes(value, width=2):
    data = value["data"]
    if width == 1 and value["type"] in (1, 2, 7):
        return data.decode("utf-16-le").encode("cp1252", errors="replace")
    return data


def load_entropy():
    path = Path(__file__).resolve().parents[3] / "runtime-deps/tools/emulate-entropy.bin"
    return {"data": path.read_bytes() if path.is_file() else b"", "cursor": 0}
