"""Verified, explicitly selected environment inputs; no guest resource ownership."""

import hashlib
import json
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[3] / "runtime-deps/tools/emulate-environments"


def load_environment(profile):
    if profile is None:
        return {"files": {}, "registry": {}, "metadata": None}
    if not isinstance(profile, str) or re.fullmatch(r"[a-z0-9][a-z0-9-]{0,79}", profile) is None:
        raise ValueError("invalid environment profile name")
    root = _ROOT / profile
    manifest = json.loads((root / "manifest.json").read_text())
    if manifest.get("schema") != 1:
        raise ValueError("unsupported environment profile schema")
    files = {}
    for name, entry in manifest["files"].items():
        path = (root / entry["file"]).resolve()
        if not path.is_relative_to(root.resolve()):
            raise ValueError("environment input escapes its profile")
        data = path.read_bytes()
        if len(data) != entry["size"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise ValueError("environment input integrity failure: " + name)
        files[name] = data
    registry = json.loads(files["registry"]) if "registry" in files else {}
    return {"files": files, "registry": registry, "metadata": manifest, "root": root}


def read_profile_dll(environment, architecture, module):
    manifest = None if environment is None else environment["metadata"]
    if manifest is None or "dlls" not in manifest:
        return None
    entry = manifest["dlls"][architecture].get(module)
    if entry is None:
        return {"status": False, "detail": f"selected environment has no {architecture}/{module} DLL"}
    root = environment["root"].resolve()
    path = (root / entry["file"]).resolve()
    if not path.is_relative_to(root):
        raise ValueError("profile DLL escapes its environment")
    try:
        content = path.read_bytes()
    except FileNotFoundError:
        return {"status": False, "detail": f"selected environment DLL is absent: {architecture}/{module}"}
    if len(content) != entry["size"] or hashlib.sha256(content).hexdigest() != entry["sha256"]:
        return {"status": False, "integrity_error": True, "detail": f"environment DLL integrity failure: {architecture}/{module}"}
    return {"status": True, "content": content, "file": path.name}
