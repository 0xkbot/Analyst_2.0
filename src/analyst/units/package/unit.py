import functools
import re
import tempfile
from collections import Counter
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path, PurePosixPath

from inno_vendor import extract_inno
from msi_vendor import unpack_msi
from package_info import SEVENZIP_INFO_SWITCH, UNRAR_INFO_SWITCH, read_package_info
from sfextract_vendor import extract_setup_factory

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
import analyst.units.package.extract as extract
from analyst.core.classify.contract import (
    FAMILY_INSTALLER_SCRIPT,
    IDENTIFICATION_KIND_CONTENT,
    IDENTIFICATION_KIND_DECLARED,
    PARTITION_TABLE_FAMILIES,
)
from analyst.core.classify.identification import (
    FAMILY_ADVANCED_INSTALLER,
    FAMILY_AR,
    FAMILY_AUTOIT,
    FAMILY_BITROCK,
    FAMILY_CRAMFS,
    FAMILY_DOTNET_SINGLE_FILE,
    FAMILY_EXT,
    FAMILY_FAT,
    FAMILY_INNO,
    FAMILY_INSTALL4J,
    FAMILY_INSTALLSHIELD,
    FAMILY_ISO,
    FAMILY_MSI,
    FAMILY_NSIS,
    FAMILY_NTFS,
    FAMILY_PYINSTALLER,
    FAMILY_QT_INSTALLER,
    FAMILY_RAR,
    FAMILY_RAR_SFX,
    FAMILY_SETUP_FACTORY,
    FAMILY_SEVENZIP_SFX,
    FAMILY_SQUASHFS,
    FAMILY_VHD,
    FAMILY_VHDX,
    FAMILY_WINZIP_SFX,
    FAMILY_WISE,
    FAMILY_ZIP_SFX,
)
from analyst.core.contract import STAGE_ID_PREFIX, StageId, TaskId, build_id, split_edge_id
from analyst.core.graph.contract import EDGE_KIND_ADVANCE, EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_CONFLICT, STAGE_WRITE_DISPOSITION_EDGE
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.runtime.render import render_text_record
from analyst.core.runtime.tools.preview_member import PREVIEW_DETAILS_KEY, build_file_information
from analyst.core.sandbox.launcher import FENCE_DENY_NETWORK
from analyst.core.store.content import SEVENZIP_PATH, UNRAR_PATH, ensure_preparation_workspace_dir
from analyst.units.contract import (
    MEMBER_KIND_ALTERNATE_DATA_STREAM,
    MEMBER_KIND_CONTROL_SCRIPT,
    MEMBER_KIND_DIRECTORY,
    MEMBER_KIND_FILE,
    MEMBER_KIND_SYMBOLIC_LINK,
)
from analyst.units.members import MEMBER_KIND_LABELS, render_member_notes
from analyst.units.native.projection import render_header_defect_lines
from analyst.units.package.adapters import adapt_function_unpacker, adapt_thread_extractor, adapt_tool_unpacker
from analyst.units.package.adapters.autoit import adapt_autoit
from analyst.units.package.adapters.dotnet_bundle import adapt_dotnet_bundle
from analyst.units.package.adapters.install4j import adapt_install4j
from analyst.units.package.adapters.pyinstaller import adapt_pyinstaller
from analyst.units.package.extract import EXTRACTION_LIMITS
from analyst.units.signature.authenticode import render_authenticode_lines

# 预览用：family → 打包类型与控制内容形式。
_PACKAGE_FORMS = {
    FAMILY_INNO: {"package_type": "Inno Setup", "control_form": "ISS sectioned text, including [CompiledCode] IFPS disassembly"},
    FAMILY_NSIS: {"package_type": "NSIS", "control_form": "deterministically recovered .nsi script"},
    FAMILY_MSI: {"package_type": "MSI", "control_form": "control script rendered from MSI tables or inline JS / VBS scripts"},
    FAMILY_SETUP_FACTORY: {"package_type": "Setup Factory", "control_form": "recovered Lua control script"},
    FAMILY_WISE: {"package_type": "Wise Installation System", "control_form": "WiseScript.bin actions rendered as text"},
    FAMILY_BITROCK: {"package_type": "BitRock InstallBuilder", "control_form": "InstallBuilder project.xml"},
    FAMILY_QT_INSTALLER: {"package_type": "Qt Installer Framework",
                          "control_form": "IFW config.xml, Updates.xml and component Qt Script (.qs)"},
    FAMILY_ADVANCED_INSTALLER: {"package_type": "Advanced Installer",
                                "control_form": "original bootstrapper [GeneralOptions] configuration (INI)"},
    FAMILY_INSTALLSHIELD: {"package_type": "InstallShield",
                           "control_form": "original launcher Setup.ini, or the Suite Setup.xml definition"},
    FAMILY_INSTALL4J: {"package_type": "install4j", "control_form": "original installer configuration launcher/i4jparams.conf (XML)"},
    FAMILY_PYINSTALLER: {"package_type": "PyInstaller", "control_form": "user entry .pyc from the last TOC entry s"},
    FAMILY_AUTOIT: {"package_type": "AutoIt / AutoHotkey", "control_form": "recovered AutoIt / AHK source"},
    FAMILY_DOTNET_SINGLE_FILE: {"package_type": ".NET single-file bundle",
                                "control_form": "entry assembly named by the bundled runtimeconfig.json"},
    FAMILY_WINZIP_SFX: {"package_type": "WinZip SFX", "control_form": "raw archive comment of the carried ZIP"},
    FAMILY_ZIP_SFX: {"package_type": "ZIP SFX", "control_form": "raw EOCD archive comment"},
    FAMILY_SEVENZIP_SFX: {"package_type": "7-Zip SFX", "control_form": "raw ;!@Install@! configuration block"},
    FAMILY_RAR_SFX: {"package_type": "RAR SFX", "control_form": "raw archive comment"},
}

# family → 适配器；共用骨架的 family 在这里绑定本 family 的 vendor 入口、工具路径与额度。
# NSIS 与四种 SFX 不在表中：成员与控制文本都出自归档后端那一次 7zz / unrar 运行。
_ADAPTERS_BY_FAMILY: dict[str, Callable[[TaskId | None, StageId], Awaitable[dict]]] = {
    FAMILY_INNO: functools.partial(adapt_thread_extractor, extract_function=extract_inno, limits={
        **EXTRACTION_LIMITS, "max_ifps_functions": 20_000, "max_ifps_instructions": 2_000_000}),
    FAMILY_MSI: functools.partial(adapt_tool_unpacker, unpack_function=unpack_msi, tool_path=SEVENZIP_PATH),
    FAMILY_SETUP_FACTORY: functools.partial(adapt_thread_extractor, extract_function=extract_setup_factory,
                                            limits=EXTRACTION_LIMITS),
    FAMILY_WISE: functools.partial(adapt_function_unpacker, function_name=extract.extract_wise_members.__name__,
                                   format_name="Wise"),
    FAMILY_BITROCK: functools.partial(adapt_function_unpacker, function_name=extract.extract_bitrock_members.__name__,
                                      format_name="BitRock"),
    FAMILY_QT_INSTALLER: functools.partial(adapt_function_unpacker, function_name=extract.extract_qt_ifw_members.__name__,
                                           format_name="Qt Installer Framework"),
    FAMILY_ADVANCED_INSTALLER: functools.partial(adapt_function_unpacker,
                                                 function_name=extract.extract_advanced_installer_members.__name__,
                                                 format_name="Advanced Installer"),
    FAMILY_INSTALLSHIELD: functools.partial(adapt_function_unpacker, function_name=extract.extract_installshield_members.__name__,
                                            format_name="InstallShield"),
    FAMILY_INSTALL4J: adapt_install4j,
    FAMILY_PYINSTALLER: adapt_pyinstaller,
    FAMILY_AUTOIT: adapt_autoit,
    FAMILY_DOTNET_SINGLE_FILE: adapt_dotnet_bundle,
}


# 后端逐项 result → 成员 detail；ok 不在表中。
_ITEM_RESULT_DETAILS = {
    "wrong_password": "encrypted content not obtained",
    "unsupported_method": "compression or encryption method not supported; content not obtained",
    "data_error": "content failed the unpacker's integrity check; not registered",
    "crc_error": "content failed the unpacker's integrity check; not registered",
    "unexpected_end": "content is truncated in the archive; not registered",
    "not_written": "the unpacker did not write this member",
}
_BACKEND_LIMITS = {"wall_s": 600.0, "cpu_s": 600.0, "memory_bytes": 4 << 30, "file_size_bytes": 512 << 20,
                   "fence": FENCE_DENY_NETWORK}
# 磁盘与文件系统镜像的成员常是整个分区或大文件，单输出文件放宽到 1 GiB。
_DISK_IMAGE_BACKEND_LIMITS = {**_BACKEND_LIMITS, "file_size_bytes": 1 << 30}
_DISK_IMAGE_FAMILIES = frozenset({FAMILY_ISO, FAMILY_VHD, FAMILY_VHDX, FAMILY_FAT, FAMILY_NTFS, FAMILY_EXT, FAMILY_SQUASHFS,
                                  FAMILY_CRAMFS})
_UNRAR_FAMILIES = frozenset({FAMILY_RAR, FAMILY_RAR_SFX})
# 显式格式：deb 按 ar 打开才同时得到 control 与 data 归档；NSIS 免得先被当 PE 打开；7z SFX 让 7zz 在 stub 后找 7z 归档。
_SEVENZIP_TYPES = {FAMILY_AR: "ar", FAMILY_NSIS: "nsis", FAMILY_SEVENZIP_SFX: "7z"}
# 定制 7zz 在 NSIS 成员之外重建的控制文本，见 docs/third-party/7zip.md。
_NSIS_SCRIPT_PATH = "[NSIS].nsi"
# SFX 的控制文本取自包记录的字段，写成成员落盘位置上的这个文件名。
_SFX_CONTROL_SOURCES = {FAMILY_ZIP_SFX: ("comment", "sfx_comment.txt"), FAMILY_WINZIP_SFX: ("comment", "sfx_comment.txt"),
                        FAMILY_RAR_SFX: ("comment", "sfx_comment.txt"), FAMILY_SEVENZIP_SFX: ("sfx_config", "sfx_config.txt")}
_SEVENZIP_DIRECTIVE_LINE = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(.*?)\s*$")
# 扩展模块允许 AutoInstall 后缀一个字母或数字区分多套安装命令。
_SEVENZIP_EXECUTION_DIRECTIVE = re.compile(r"RunProgram|ExecuteFile|AutoInstall[0-9A-Za-z]?", re.IGNORECASE)
# 安装型 7z stub 在配置块没有显式执行指令时运行解出目录里的 setup.exe。
_SEVENZIP_DEFAULT_ENTRY = "setup.exe"
_DEFAULT_TOPIC_COLUMNS = ("declared_topic", "file_path")
_SINGLE_MEMBER_DESCRIPTION = "the only complete file content extracted from the package"


class PackageInventoryUnit(DeterministicUnit):
    """全部包的解包：按 family 选安装器适配器或归档后端，物化成员与控制文本。"""
    unit_id = "package.inventory"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        stage = state.g_file_graph.get_stage(stage_id)
        if stage["family"] in PARTITION_TABLE_FAMILIES:
            return
        if stage["family"] in _ADAPTERS_BY_FAMILY:
            await _inventory_with_adapter(source_task_id, stage)
        else:
            await _unpack_archive(source_task_id, stage)

    @staticmethod
    async def preview_member(file_path: str) -> dict:  # {facts, diagnostics}
        stage = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(file_path))
        return _preview_installer(stage) if stage["family"] in _ADAPTERS_BY_FAMILY else _preview_archive(stage)


# ═══════════════════ member publication ═══════════════════

def _build_request(source_task_id: TaskId | None, stage: dict, member_path: str, content_path: Path, branch_description: str,
                   identification: dict, is_advance: bool) -> dict:  # MaterializeRequest
    if is_advance:
        edge_kind = EDGE_KIND_ADVANCE
        edge_attributes = {"restart_route": True, "description": _SINGLE_MEMBER_DESCRIPTION}
    else:
        edge_kind = EDGE_KIND_BRANCH
        edge_attributes = {"request_analysis": False, "description": branch_description}
    return {"content_path": content_path, "file_path": f"{stage['relative_path']}.extracted/{member_path}",
            "producer": PackageInventoryUnit.unit_id, "source_file_path": stage["relative_path"],
            "source_task_id": source_task_id, "edge_kind": edge_kind, "edge_attributes": edge_attributes,
            "identification": identification}


def _read_published_path(source_task_id: TaskId | None, request: dict, stage_result: dict) -> str | None:
    """内容复用 link 同样取目标 Stage 的规范路径，而不是本次出现路径。"""
    if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_EDGE:
        return state.g_file_graph.get_stage(
            build_id(STAGE_ID_PREFIX, split_edge_id(stage_result['edge']['edge_id'])["target_number"]))["relative_path"]
    if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_CONFLICT:
        driver.record_problem(source_task_id, request["file_path"], "unpacked output path conflicts with an existing file; not registered", stage_result["detail"])
    return None


# ═══════════════════ installer backend ═══════════════════

async def _inventory_with_adapter(source_task_id: TaskId | None, stage: dict) -> None:
    file_graph = state.g_file_graph
    stage_id = stage["stage_id"]
    family = stage["family"]
    extraction = await _ADAPTERS_BY_FAMILY[family](source_task_id, stage_id)
    members, observations = extraction["members"], extraction["observations"]
    fields = {"member_observations": observations}
    if not members:
        observations.append(f"{family}: no members or control script obtained")
        await file_graph.save_stage_file_view(stage_id, fields)
        return
    workspace_dir = ensure_preparation_workspace_dir(state.g_analysis_dir, file_graph.get_node_of_stage(stage_id)["node_id"])
    requests = tuple(_build_member_request(source_task_id, stage, member, workspace_dir) for member in members)
    materialized = await driver.materialize_outputs(requests)
    stage_results = materialized["stage_results"]
    member_results = []
    for member, request, stage_result in zip(members, requests, stage_results, strict=True):
        member_result = {"member_path": member["relative_path"], "kind": member["kind"],
                         **{key: member[key] for key in ("name", "host_path") if key in member}}
        published_path = _read_published_path(source_task_id, request, stage_result)
        if published_path is None:
            member_result["detail"] = "member bytes extracted but not registered"
        else:
            member_result["file_path"] = published_path
        member_results.append(member_result)
    await file_graph.save_stage_file_view(stage_id, {**fields, "member_results": member_results})


def _preview_installer(stage: dict) -> dict:  # {facts, diagnostics}
    file_graph = state.g_file_graph
    stage_id = stage["stage_id"]
    file_view = stage["file_view"]
    package_form = _PACKAGE_FORMS[stage["family"]]
    # 验签只在节点原始 Stage 上保存，修复或脱壳后的形态不继承；行形状与原生、.NET 预览共用。
    origin_view = file_graph.get_stage(file_graph.get_node_of_stage(stage_id)["origin_stage_id"])["file_view"]
    facts = {**build_file_information(stage, [*render_authenticode_lines(origin_view), *render_header_defect_lines(file_graph, stage_id)]),
             "Package type": package_form["package_type"]}
    if "encrypted" in file_view:
        facts["Encryption declaration"] = "encryption declaration carried by CFB: encrypted" if file_view["encrypted"] else "encryption declaration carried by CFB: not encrypted"
    member_results = file_view.get("member_results", [])
    if member_results:
        registered = sum("file_path" in member_result for member_result in member_results)
        member_head = [f"# Registered members: {registered} (files actually produced by this unpacking, not the total the installer declares)"]
        if any(member_result["kind"] == MEMBER_KIND_CONTROL_SCRIPT for member_result in member_results):
            member_head.append(f"# Control script form: {package_form['control_form']}")
        facts["Members and streams"] = "\n".join([*member_head, render_member_notes(f"{stage['relative_path']}.extracted", member_results)])
    details = list(file_view.get("member_observations", []))
    if "member_observations" not in file_view:
        details.append("Installer members and control script not yet obtained; only the saved signature facts are shown")
    elif not member_results:
        details.append("No installer members or control script obtained; this does not mean the installer has no members")
    elif any("file_path" not in member_result for member_result in member_results):
        details.append("Some installer members or control scripts not obtained")
    if details:
        facts[PREVIEW_DETAILS_KEY] = "\n".join(details)
    return {"facts": facts, "diagnostics": []}


def _build_member_request(source_task_id: TaskId | None, stage: dict, member: dict, workspace_dir: Path) -> dict:  # MaterializeRequest
    family = stage["family"]
    identification = {"kind": IDENTIFICATION_KIND_CONTENT}
    description = f"member extracted from {family}"
    if member["kind"] == MEMBER_KIND_CONTROL_SCRIPT and family == FAMILY_PYINSTALLER:
        description = "last TOC entry `s`: user entry `.pyc`"
    elif member["kind"] == MEMBER_KIND_CONTROL_SCRIPT and family == FAMILY_DOTNET_SINGLE_FILE:
        # 入口程序集按内容识别为 .NET；名字由宿主的 runtimeconfig 查找规则反推。
        entry_name = PurePosixPath(member.get("name", member["relative_path"]))
        description = f"entry assembly named by `{entry_name.with_suffix('.runtimeconfig.json')}`"
    elif member["kind"] == MEMBER_KIND_CONTROL_SCRIPT and family in (FAMILY_QT_INSTALLER, FAMILY_ADVANCED_INSTALLER, FAMILY_INSTALLSHIELD,
                                                                FAMILY_INSTALL4J):
        # IFW 控制文件、Advanced Installer 配置、InstallShield 启动配置与 install4j 安装器配置是原文而非重建文本，类型按内容识别。
        description = f"{family} control script {member['relative_path']}"
    elif member["kind"] == MEMBER_KIND_CONTROL_SCRIPT:
        identification = {"kind": IDENTIFICATION_KIND_DECLARED, "family": FAMILY_INSTALLER_SCRIPT}
        description = f"{family} control script {member['relative_path']}"
    content_path = workspace_dir / f"{stage['relative_path']}.extracted/{member['relative_path']}"
    return _build_request(source_task_id, stage, member["relative_path"], content_path, description, identification, False)


# ═══════════════════ archive backend ═══════════════════

async def _unpack_archive(source_task_id: TaskId | None, stage: dict) -> None:
    family = stage["family"]
    file_path = stage["relative_path"]
    workspace_dir = ensure_preparation_workspace_dir(
        state.g_analysis_dir, state.g_file_graph.get_node_of_stage(stage["stage_id"])["node_id"])
    # 同一 Node 的多个形态共用准备工作区（gz → tar），每次解包另开子目录。
    unpack_dir = Path(tempfile.mkdtemp(prefix="archive-", dir=workspace_dir))
    output_dir = unpack_dir / "out"
    info_path = unpack_dir / "package_info.jsonl"
    content_path = str(state.g_content_dir / file_path)
    limits = _DISK_IMAGE_BACKEND_LIMITS if family in _DISK_IMAGE_FAMILIES else _BACKEND_LIMITS
    # 解包与包信息出自同一次运行：后端逐项写出落盘路径与处理结果，成员事实只读这份记录。
    # 定制 unrar 连同 RAR4 / RAR5 的原生 STM 一起写出（`宿主:流名`）；同名成员由 -or / -aou 改名，路径与内容一一对应。
    if family in _UNRAR_FAMILIES:
        argv = [UNRAR_PATH, "x", "-or", "-p-", "-idq", "-c-", f"{UNRAR_INFO_SWITCH}{info_path}", content_path, f"{output_dir}/"]
    else:
        argv = [SEVENZIP_PATH, "x", f"-o{output_dir}", "-y", "-aou", "-bd", "-p", "-sns", f"{SEVENZIP_INFO_SWITCH}{info_path}",
                *((f"-t{_SEVENZIP_TYPES[family]}",) if family in _SEVENZIP_TYPES else ()), content_path]
    output_dir.mkdir()
    execution = await state.g_process_pool.run_child({"argv": argv, "limits": limits, "cwd": str(unpack_dir), "env": {}})
    state.add_diagnostic_lines(source_task_id, execution["diagnostics"], file_path)
    if not execution["status"]:
        driver.record_problem(source_task_id, file_path, "the unpacker did not finish within its limits",
                              "Members the unpacker reported as fully extracted are registered; the other member contents were not obtained")
    info = read_package_info(info_path)
    package, items, is_listing_closed = info.get("package"), info["items"], info["is_closed"]
    is_opened = package is not None and package["opened"]

    observations = []
    if not is_opened:
        observations.append("The unpacker could not open the file; no member declarations or contents obtained")
    elif not is_listing_closed:
        observations.append("Directory declaration not closed; it cannot be confirmed that all members were obtained")
    if not execution["status"] or execution["exit_code"] != 0:
        observations.append("Unpacking did not finish normally; only members the unpacker reported as fully extracted are registered")

    members, targets = [], []
    for item in items:
        is_control = family == FAMILY_NSIS and item["path"] == _NSIS_SCRIPT_PATH
        member = {"member_path": item["path"], "kind": MEMBER_KIND_CONTROL_SCRIPT if is_control else item["kind"]}
        if item["kind"] == MEMBER_KIND_ALTERNATE_DATA_STREAM:
            member["name"] = item["path"][len(item["host"]) + 1:]
            member["host_path"] = item["host"]
        member.update({key: item[key] for key in ("size", "encrypted") if key in item})
        members.append(member)
        if item["kind"] in (MEMBER_KIND_DIRECTORY, MEMBER_KIND_SYMBOLIC_LINK) and item["result"] == "ok":
            if item["kind"] == MEMBER_KIND_SYMBOLIC_LINK:
                member["detail"] = "symbolic link with no content of its own"
            continue
        disk_path = output_dir / item["path"]
        if item["result"] != "ok":
            member["detail"] = _ITEM_RESULT_DETAILS.get(item["result"], "complete content not obtained")
        elif not disk_path.is_file() or disk_path.is_symlink():
            member["detail"] = "complete content not obtained"
        elif disk_path.stat().st_size == 0:
            # 落盘为空而声明有内容时是内容没取到；声明为空或没有声明时才是空文件，其大小随之确认为 0。
            if member.get("size", 0) == 0:
                member["size"] = 0
                member["detail"] = "empty file; no content"
            else:
                member["detail"] = "complete content not obtained"
        else:
            targets.append((member, disk_path))

    if is_opened and family in _SFX_CONTROL_SOURCES:
        # SFX 的控制文本是包记录里已转成 UTF-8 的 comment 或 7z 配置块；写在成员落盘目录里不与任何成员同名的位置。
        field_name, control_name = _SFX_CONTROL_SOURCES[family]
        if field_name == "sfx_config" and field_name in package:
            control_text = package["sfx_config"]
            if not any((matched := _SEVENZIP_DIRECTIVE_LINE.match(line)) and _SEVENZIP_EXECUTION_DIRECTIVE.fullmatch(matched.group(1))
                       for line in control_text.splitlines()):
                control_text += f"\n; Format default if the stub accepts this configuration and no execution directive applies: {_SEVENZIP_DEFAULT_ENTRY}\n"
        elif field_name == "sfx_config":
            control_text = None
        elif field_name not in package:
            control_text = None
            observations.append("The archive comment was not obtained; the stub's post-extraction command was not obtained")
        elif not package["comment"].strip():
            control_text = None
            observations.append("The archive has no archive comment; the stub's post-extraction command has no source it can be reliably recovered from")
        else:
            control_text = package["comment"]
        if control_text is not None:
            control_path = output_dir / control_name
            suffix_number = 1
            while control_path.exists(follow_symlinks=False):
                suffix_number += 1
                control_path = output_dir / f"{Path(control_name).stem}~{suffix_number}{Path(control_name).suffix}"
            control_path.write_text(control_text, encoding="utf-8", errors="surrogateescape")
            member = {"member_path": control_path.name, "kind": MEMBER_KIND_CONTROL_SCRIPT}
            members.append(member)
            targets.append((member, control_path))

    content_members = [member for member in members if member["kind"] != MEMBER_KIND_DIRECTORY]
    is_single_member = (is_listing_closed and len(content_members) == 1 and len(targets) == 1
                        and content_members[0]["kind"] == MEMBER_KIND_FILE)
    fields = {}
    if package is not None and (package.get("headers_encrypted") or any(member.get("encrypted") for member in members)):
        fields["encrypted"] = True
    elif is_listing_closed and package.get("headers_encrypted") is False:
        fields["encrypted"] = False
    # CHM 的默认主题由 7zz 从 #SYSTEM 读出；内部条目（# / $ 开头）不是成员，后端不解出。
    if package is not None and "default_topic" in package:
        fields["default_topic"] = package["default_topic"]

    requests = []
    for member, disk_path in targets:
        # 后端还原归档自带的权限位（000 很常见），不改回来后面的哈希、识别与工作区清理都打不开它。
        disk_path.chmod(0o600)
        if member["kind"] == MEMBER_KIND_CONTROL_SCRIPT:
            identification = {"kind": IDENTIFICATION_KIND_DECLARED, "family": FAMILY_INSTALLER_SCRIPT}
            description = f"{family} control script {member['member_path']}"
        else:
            identification = {"kind": IDENTIFICATION_KIND_CONTENT}
            description = "member extracted from the archive"
        requests.append(_build_request(source_task_id, stage, member["member_path"], disk_path, description, identification,
                                       is_single_member))
    for directory, directory_names, _ in output_dir.walk():
        for directory_name in directory_names:
            if not (directory / directory_name).is_symlink():
                (directory / directory_name).chmod(0o700)
    materialized = await driver.materialize_outputs(tuple(requests))
    for (member, _), request, stage_result in zip(targets, requests, materialized["stage_results"], strict=True):
        published_path = _read_published_path(source_task_id, request, stage_result)
        if published_path is None:
            member["detail"] = "complete content extracted but not registered"
        else:
            member["file_path"] = published_path
    if content_members and not any("file_path" in member for member in members):
        observations.append("No member content registered")
    if "default_topic" in fields:
        # CHM 主题按本地成员路径大小写不敏感查找；片段不入路径，带协议或 `::` 的外部目标不对应本地成员。
        topic = fields["default_topic"].split("#", 1)[0]
        if ":" not in topic:
            topic_key = "/".join(part for part in topic.replace("\\", "/").split("/") if part not in ("", ".", "..")).casefold()
            topic_paths = [member["file_path"] for member in members
                           if "file_path" in member and member["member_path"].casefold() == topic_key]
            if len(topic_paths) == 1:
                fields["default_topic_file_path"] = topic_paths[0]

    fields["recovery_observations"] = observations
    if members:
        fields["member_results"] = members
    await state.g_file_graph.save_stage_file_view(stage["stage_id"], fields)


# ═══════════════════ archive preview ═══════════════════

def _preview_archive(stage: dict) -> dict:  # {facts, diagnostics}
    file_graph = state.g_file_graph
    file_view = stage["file_view"]
    family = stage["family"]
    members = file_view.get("member_results")
    if family in _PACKAGE_FORMS:
        # 走归档后端的 NSIS 与 SFX 是 PE 承载，签名与头部缺陷行与安装器预览相同。
        origin_view = file_graph.get_stage(file_graph.get_node_of_stage(stage["stage_id"])["origin_stage_id"])["file_view"]
        facts = {**build_file_information(stage, [*render_authenticode_lines(origin_view),
                                                  *render_header_defect_lines(file_graph, stage["stage_id"])]),
                 "Package type": _PACKAGE_FORMS[family]["package_type"]}
    else:
        facts = build_file_information(stage, [])
    if "recovery_observations" not in file_view:
        details = ["Member directory and contents not yet obtained; this does not mean the container is empty"]
    else:
        details = list(file_view["recovery_observations"])
        # 目录、符号链接与确认的空文件本来就没有正文；其余没有 file_path 的成员是正文未登记。
        unregistered = sum(member["kind"] not in (MEMBER_KIND_DIRECTORY, MEMBER_KIND_SYMBOLIC_LINK) and "file_path" not in member
                           and member.get("size") != 0 for member in members or [])
        if unregistered:
            details.append(f"{unregistered} member contents not registered; their reasons are in the member notes")

    if "encrypted" in file_view:
        facts["Container encryption declaration"] = "encrypted" if file_view["encrypted"] else "not encrypted"
    if "default_topic" in file_view:
        topic = {"declared_topic": file_view["default_topic"]}
        if "default_topic_file_path" in file_view:
            topic["file_path"] = file_view["default_topic_file_path"]
        facts["Default entry"] = render_text_record(topic, _DEFAULT_TOPIC_COLUMNS)
    if members is not None:
        member_head = [
            f"# Declared entries: {_render_counts(MEMBER_KIND_LABELS[member['kind']] for member in members)}",
            f"# Registered contents: {sum('file_path' in member for member in members)}",
            "# Regular file encryption declarations: " + _render_counts(("encrypted" if member["encrypted"] else "not encrypted") if "encrypted" in member
                                              else "not obtained" for member in members if member["kind"] == MEMBER_KIND_FILE)]
        # 磁盘分区表文本的形式由该成员自身的 description 说明。
        if family in _PACKAGE_FORMS and any(member["kind"] == MEMBER_KIND_CONTROL_SCRIPT for member in members):
            member_head.append(f"# Control script form: {_PACKAGE_FORMS[family]['control_form']}")
        facts["Members and streams"] = "\n".join([*member_head, render_member_notes(f"{stage['relative_path']}.extracted", members)])
    if details:
        facts[PREVIEW_DETAILS_KEY] = "\n".join(details)
    return {"facts": facts, "diagnostics": []}


def _render_counts(labels: Iterable[str]) -> str:
    return " · ".join(f"{label} {count}" for label, count in Counter(labels).items()) or "none"
