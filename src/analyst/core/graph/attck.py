import json
from pathlib import Path

_ATTCK_CATALOG = json.loads(Path(__file__).with_name("attck_techniques.json").read_text(encoding="utf-8"))
ATTCK_VERSION: str = _ATTCK_CATALOG["attack_version"]
# 技术 id → AttckTechnique；历史版本只保留比它新的版本里都没有的 id，各版本 id 互不重叠。
_TECHNIQUES: dict[str, dict] = {
    technique_id: {"name": metadata["name"], "tactics": metadata["tactics"],
                   "description": catalog["techniques"][technique_id], "attack_version": catalog["attack_version"]}
    for catalog in (_ATTCK_CATALOG, *_ATTCK_CATALOG["historical"])
    for technique_id, metadata in catalog["technique_metadata"].items()}

def has_technique(technique_id: str) -> bool:
    return technique_id in _TECHNIQUES


def get_technique_metadata(technique_id: str) -> dict:  # AttckTechnique
    technique = _TECHNIQUES[technique_id]
    return {**technique, "tactics": list(technique["tactics"])}
