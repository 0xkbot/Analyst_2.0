from pathlib import Path

from advinst_vendor import extract_advanced_installer
from autoit_unpack import extract_autoit
from bitrock_vendor import extract_bitrock
from dotnet_bundle_vendor import extract_dotnet_bundle
from install4j_vendor import extract_install4j
from installshield_vendor import extract_installshield
from pyinstaller_vendor import extract_pyinstaller
from qt_vendor import extract_qt_ifw
from wise_vendor import extract_wise

EXTRACTION_LIMITS = {"max_members": 10_000, "max_member_bytes": 512 * 1024 ** 2, "max_total_bytes": 1024 ** 3}


def extract_autoit_members(content_path: str, output_dir: str) -> dict:  # AutoItExtraction，data 换成 data_path
    return _write_member_files(extract_autoit(Path(content_path).read_bytes(), EXTRACTION_LIMITS), Path(output_dir))


def extract_pyinstaller_members(content_path: str, output_dir: str) -> dict:  # PyInstallerArchive，data 换成 data_path
    return _write_member_files(extract_pyinstaller(Path(content_path).read_bytes(), EXTRACTION_LIMITS), Path(output_dir))


def extract_dotnet_bundle_members(content_path: str, output_dir: str) -> dict:  # DotnetBundleExtraction，data 换成 data_path
    return _write_member_files(extract_dotnet_bundle(Path(content_path).read_bytes(), EXTRACTION_LIMITS), Path(output_dir))


def extract_wise_members(content_path: str, output_dir: str) -> dict:  # WiseExtraction，data 换成 data_path
    return _write_member_files(extract_wise(Path(content_path).read_bytes(), EXTRACTION_LIMITS), Path(output_dir))


def extract_bitrock_members(content_path: str, output_dir: str) -> dict:  # BitRockExtraction，data 换成 data_path
    return _write_member_files(extract_bitrock(Path(content_path).read_bytes(), EXTRACTION_LIMITS), Path(output_dir))


def extract_qt_ifw_members(content_path: str, output_dir: str) -> dict:  # QtIfwExtraction，data 换成 data_path
    return _write_member_files(extract_qt_ifw(Path(content_path).read_bytes(), EXTRACTION_LIMITS), Path(output_dir))


def extract_advanced_installer_members(content_path: str, output_dir: str) -> dict:  # AdvancedInstallerExtraction，data 换成 data_path
    return _write_member_files(extract_advanced_installer(Path(content_path).read_bytes(), EXTRACTION_LIMITS), Path(output_dir))


def extract_installshield_members(content_path: str, output_dir: str) -> dict:  # InstallShieldExtraction，data 换成 data_path
    return _write_member_files(extract_installshield(Path(content_path).read_bytes(), EXTRACTION_LIMITS), Path(output_dir))


def extract_install4j_members(content_path: str, output_dir: str) -> dict:  # Install4jExtraction，data 换成 data_path
    return _write_member_files(extract_install4j(Path(content_path).read_bytes(), EXTRACTION_LIMITS), Path(output_dir))


def _write_member_files(extraction: dict, output_dir: Path) -> dict:
    # 函数帧是 JSON，成员字节按序号落在 output_dir，由 engine 侧移到占好的成员路径。
    for index, member in enumerate(extraction["members"]):
        data_path = output_dir / str(index)
        data_path.write_bytes(member.pop("data"))
        member["data_path"] = str(data_path)
    return extraction
