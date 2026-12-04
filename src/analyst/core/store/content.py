import os
import shutil
import sys
import tempfile
from pathlib import Path

from analyst.core.contract import AnalysisId, NodeId, TaskId, read_id_number

_REPOSITORY_ROOT = Path(__file__).resolve().parents[4]
_TOOLS_ROOT = _REPOSITORY_ROOT / "runtime-deps" / "tools"

DIEC_PATH = str(_TOOLS_ROOT / "diec")
OSSLSIGNCODE_PATH = str(_TOOLS_ROOT / "osslsigncode")
SEVENZIP_PATH = str(_TOOLS_ROOT / "7zz")
UNRAR_PATH = str(_TOOLS_ROOT / "unrar")
UPX_PATH = str(_TOOLS_ROOT / "upx")
UPX_ELF_RECOVERY_PATH = str(_TOOLS_ROOT / "upx-elf-recovery")
JADX_PATH = str(_TOOLS_ROOT / "jadx")
APKSIGNER_PATH = str(_TOOLS_ROOT / "apksigner")
ILSPYCMD_PATH = str(_TOOLS_ROOT / "ilspycmd")
DE4DOT_PATH = str(_TOOLS_ROOT / "de4dotEx")
UNPACK200_PATH = str(_TOOLS_ROOT / "unpack200")
EXTERNAL_TOOL_PATHS = frozenset({DIEC_PATH, OSSLSIGNCODE_PATH, SEVENZIP_PATH, UNRAR_PATH, UPX_PATH,
                                 UPX_ELF_RECOVERY_PATH, JADX_PATH,
                                 APKSIGNER_PATH, ILSPYCMD_PATH, DE4DOT_PATH, UNPACK200_PATH})

SOURCE_ROOT_PATH = str(_REPOSITORY_ROOT / "src")
DIEC_DATABASE_PATH = str(_TOOLS_ROOT / "die-data" / "db")
DIEC_EXTRA_DATABASE_PATH = str(_TOOLS_ROOT / "die-data" / "db_extra")
DIEC_CUSTOM_SIGNATURE_PATHS = frozenset(
    str(Path(DIEC_EXTRA_DATABASE_PATH) / relative_path) for relative_path in (
        "CFBF/installer_Microsoft_Installer.2.sg",
        "CFBF/format_HWP.1.sg",
        "PE/library_NET_Native.4.sg",
        "PE/compiler_LLVM_MinGW.6.sg",
        "PE/linker_Microsoft_Linker_no_Rich.6.sg",
        "PE/installer_Advanced_Installer_footer.1.sg",
        "PE/installer_InstallShield_payload.1.sg",
        "PE/installer_Install4j_overlay.1.sg",
        "PE/packer_NET_single_file_bundle.1.sg",
        "PE/packer_UPX_modified.1.sg",
        "PE/library_zlib_static.4.sg",
        "PE/library_SQLite_static.4.sg",
        "PE/library_mbedTLS_static.4.sg",
        "PE/library_MFC_static.4.sg",
        "PE/library_LibTomCrypt_static.4.sg",
        "PE/library_libsodium_static.4.sg",
        "PE/library_OpenSSL_static.4.sg",
        "PE/library_Curl_static.4.sg",
        "PE/library_JsonCpp_static.4.sg",
        "PE/library_Protobuf_static.4.sg",
        "PE/library_Boost_static.4.sg",
        "PE/library_Qt_QML.4.sg",
        "ELF/library_Qt_QML.4.sg",
        "ELF/packer_UPX_modified.1.sg",
        "MACH/library_Qt_QML.3.sg",
    )
)


def _build_id_number(id_value: str) -> str:
    return f"{read_id_number(id_value):x}"


def _ensure_dir(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _ensure_parent(file_path: Path) -> Path:
    _ensure_dir(file_path.parent)
    return file_path


def _build_task_log_path(analysis_dir: Path, task_id: TaskId, log_name: str) -> Path:
    return analysis_dir / "logs" / f"task-{_build_id_number(task_id)}.{log_name}.jsonl"


def build_analysis_dir(data_root: Path, analysis_id: AnalysisId) -> Path:
    return data_root / "analyses" / _build_id_number(analysis_id)


def create_analysis_dir(data_root: Path, analysis_id: AnalysisId) -> Path:
    # 分析目录树只在这里建一次：engine 与读方此后只派生路径，不再创建固定目录。
    analysis_dir = build_analysis_dir(data_root, analysis_id)
    analysis_dir.mkdir(parents=True, exist_ok=False)
    for name in ("content", "work", "logs", "temp"):
        (analysis_dir / name).mkdir()
    return analysis_dir


def ensure_incoming_upload_dir(data_root: Path) -> Path:
    return _ensure_dir(data_root / "temp" / "uploads")


def create_incoming_upload_file(data_root: Path) -> Path:
    descriptor, upload_path = tempfile.mkstemp(suffix=".tmp", dir=ensure_incoming_upload_dir(data_root))
    os.close(descriptor)
    return Path(upload_path)


def build_upload_path(analysis_dir: Path) -> Path:
    return analysis_dir / "upload"


def build_content_dir(analysis_dir: Path) -> Path:
    return analysis_dir / "content"


def build_work_dir(analysis_dir: Path) -> Path:
    return analysis_dir / "work"


def ensure_script_call_paths(work_dir: Path) -> dict:  # ScriptCallPaths
    script_calls_dir = work_dir.absolute() / "script_calls"
    _ensure_dir(script_calls_dir / "data")
    return {
        "source_path": str(script_calls_dir / "source.py"),
        "stdout_path": str(script_calls_dir / "stdout.txt"),
        "stderr_path": str(script_calls_dir / "stderr.txt"),
        "data_dir": str(script_calls_dir / "data"),
    }


def build_analysis_data_path(analysis_dir: Path) -> Path:
    return analysis_dir / "analysis_data.json"


def build_tools_log_path(analysis_dir: Path) -> Path:
    return analysis_dir / "logs" / "tools.jsonl"


def build_task_diagnostic_log_path(analysis_dir: Path, task_id: TaskId) -> Path:
    return _build_task_log_path(analysis_dir, task_id, "diagnostic")


def build_analysis_issue_log_path(analysis_dir: Path) -> Path:
    return analysis_dir / "logs" / "issues.jsonl"


def remove_analysis_files(data_root: Path, analysis_id: AnalysisId) -> None:
    try:
        shutil.rmtree(build_analysis_dir(data_root, analysis_id))
    except FileNotFoundError as error:
        print(f"分析 {analysis_id} 的目录已不存在，跳过清理：{error}", file=sys.stderr)


def build_task_llm_log_path(analysis_dir: Path, task_id: TaskId) -> Path:
    return _build_task_log_path(analysis_dir, task_id, "llm")


def build_worker_log_path(analysis_dir: Path, process_id: str) -> Path:
    return analysis_dir / "logs" / f"{process_id}.log"


def ensure_frame_message_root(analysis_dir: Path) -> Path:
    return _ensure_dir(analysis_dir / "temp" / "frame_messages")


def ensure_preparation_workspace_dir(analysis_dir: Path, node_id: NodeId) -> Path:
    return _ensure_dir(analysis_dir / "temp" / "preparation" / _build_id_number(node_id))


def ensure_workspace_dir(analysis_dir: Path, task_id: TaskId) -> Path:
    return _ensure_dir(analysis_dir / "temp" / _build_id_number(task_id))


def ensure_database_path(data_root: Path) -> Path:
    return _ensure_parent(data_root / "analyst.sqlite3")


def ensure_system_log_path(data_root: Path, date: str) -> Path:
    return _ensure_parent(data_root / "logs" / f"{date}.jsonl")
