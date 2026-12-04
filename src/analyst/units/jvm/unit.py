import asyncio
import os
import re
import shutil
import stat
from collections.abc import Callable
from pathlib import Path

import analyst.core.runtime.driver as driver
import analyst.core.runtime.state as state
from analyst.core.classify.contract import (
    IDENTIFICATION_KIND_CONTENT,
    IDENTIFICATION_KIND_DECLARED,
    JVM_PACKAGE_FAMILIES,
    PACKAGE_FAMILIES,
    PE_CODE_FAMILIES,
    UNIX_CODE_FAMILIES,
)
from analyst.core.classify.identification import FAMILY_APK, FAMILY_DEX, FAMILY_JAR, FAMILY_JAVA_SOURCE, FAMILY_JVM_CLASS
from analyst.core.classify.identify import identify_files
from analyst.core.contract import (
    STAGE_ID_PREFIX,
    TOOL_STATUS_FAILED,
    Diagnostic,
    StageId,
    TaskId,
    build_id,
    split_edge_id,
)
from analyst.core.graph.contract import EDGE_KIND_BRANCH
from analyst.core.graph.file_graph import STAGE_WRITE_DISPOSITION_EDGE
from analyst.core.llm.prompt import escape_line_value
from analyst.core.runtime.contract import DeterministicUnit
from analyst.core.runtime.render import (
    attach_tree_row,
    build_tree_node,
    build_tree_root,
    merge_tree_headers,
    prune_tree,
    render_file_tree,
    render_tree,
    render_tsv,
)
from analyst.core.runtime.tools.preview_member import PREVIEW_DETAILS_KEY, build_file_information
from analyst.core.sandbox.launcher import FENCE_DENY_NETWORK
from analyst.core.store.content import APKSIGNER_PATH, JADX_PATH, ensure_preparation_workspace_dir
from analyst.units.file_info import parse_file_info

_JVM_ENTRY_MAIN_CLASS = "main_class"
_JVM_ENTRY_PREMAIN_CLASS = "premain_class"
_JVM_ENTRY_AGENT_CLASS = "agent_class"
_JVM_ENTRY_LAUNCHER_AGENT_CLASS = "launcher_agent_class"

_FORMATS_MODULE = "analyst.units.jvm.formats"
# CPU 计全部 JVM 线程；地址空间含 metaspace / code cache 的虚拟预留，几百 MiB 时 JVM 连线程都起不来。
_JADX_LIMITS = {"wall_s": 900.0, "cpu_s": 2700.0, "memory_bytes": 8 * 1024 ** 3, "file_size_bytes": 2 * 1024 ** 3,
                "fence": FENCE_DENY_NETWORK}
_APKSIGNER_LIMITS = {**_JADX_LIMITS, "wall_s": 120.0, "cpu_s": 240.0}
# 后端按扩展名选择输入路线，content 中的规范字节没有扩展名。
_TOOL_INPUT_SUFFIXES = {FAMILY_JAR: "jar", FAMILY_APK: "apk", FAMILY_JVM_CLASS: "class", FAMILY_DEX: "dex"}
# --log-level error 下 JADX 只把失败写成以此开头的行；部分类失败时退出码不可靠。
_JADX_ERROR_MARKER = b"ERROR - "
_MEMBER_TARGET_FAMILIES = PE_CODE_FAMILIES | UNIX_CODE_FAMILIES | {FAMILY_DEX} | PACKAGE_FAMILIES | JVM_PACKAGE_FAMILIES
_NATIVE_LIBRARY_PATTERN = re.compile(r"lib/([^/]+)/[^/]+\.so")
_JAR_ENTRY_ATTRIBUTES = {"Main-Class": _JVM_ENTRY_MAIN_CLASS, "Premain-Class": _JVM_ENTRY_PREMAIN_CLASS,
                         "Agent-Class": _JVM_ENTRY_AGENT_CLASS, "Launcher-Agent-Class": _JVM_ENTRY_LAUNCHER_AGENT_CLASS}
_MANIFEST_MEMBER_NAMES = {FAMILY_JAR: "META-INF/MANIFEST.MF", FAMILY_APK: "AndroidManifest.xml"}
_ENTRY_KIND_CLASS = "class"
# 平台与通用 SDK 的包根：这些根下的非入口类不进类型声明，源码排在包档位末档。没有名字语法可判，只能按根表。
_LIBRARY_PACKAGE_ROOTS = ("java.", "javax.", "jdk.", "sun.", "android.", "androidx.", "dalvik.", "kotlin.", "kotlinx.",
                          "com.android.", "com.google.", "org.jetbrains.", "org.intellij.", "org.apache.", "org.json.",
                          "okhttp3.", "okio.", "retrofit2.", "io.reactivex.", "org.bouncycastle.", "org.slf4j.", "scala.")
# 预览四个树形小节的字节上限；APK 的入口与声明另有更大的上限。
_APK_ENTRIES_MAX_BYTES = 32 * 1024
_ENTRIES_MAX_BYTES = 16 * 1024
_APK_DECLARATIONS_MAX_BYTES = 96 * 1024
_DECLARATIONS_MAX_BYTES = 64 * 1024
_DIRECTORY_MAX_BYTES = 12 * 1024
_DERIVED_MAX_BYTES = 8 * 1024
_DIRECTORY_COLUMNS = ("name", "size", "kind", "encrypted")
_DERIVED_COLUMNS = ("name", "family", "file_path", "detail")
_ORIGIN_JAVA_SOURCE = "java_source"
_ORIGIN_PACKAGE_MEMBER = "package_member"
_ORIGIN_DECODED_RESOURCE = "decoded_resource"
_APKSIGNER_SIGNER_PATTERN = re.compile(r"Signer #\d+ certificate DN: (.*)")


class JvmDecompileUnit(DeterministicUnit):
    """JVM 字节码反编译：每份 Java 源码和选中的非代码成员成为 FileGraph 子对象，并写包级事实。"""
    unit_id = "jvm.decompile"

    async def run_preprocess(self, source_task_id: TaskId | None, stage_id: StageId) -> None:
        """完成反编译、静态信息保存与逐文件物化；独立目标由同次物化调用完成自动受理；已知源码缺口不伪装成任务异常。"""
        stage = state.g_file_graph.get_stage(stage_id)
        file_path = stage["relative_path"]
        family = stage["family"]
        file_view = stage["file_view"]
        workspace_dir = ensure_preparation_workspace_dir(state.g_analysis_dir,
                                                        state.g_file_graph.get_node_of_stage(stage_id)["node_id"])
        observations = []
        if family in (FAMILY_JVM_CLASS, FAMILY_DEX):
            if "classes" not in file_view:
                observations.append("bytecode class declarations not obtained; main class source not selected")
        elif "directory_entries" not in file_view:
            observations.append("ZIP package directory, Manifest and entry declarations not obtained")
        else:
            member_names = {member["name"] for member in file_view["directory_entries"]}
            manifest = file_view.get("manifest", {})
            if _MANIFEST_MEMBER_NAMES[family] in member_names and "main" not in manifest and "package" not in manifest:
                observations.append("Manifest project and entry declarations not obtained")
            if family == FAMILY_APK:
                confirmed = {dex_file["member_name"] for dex_file in file_view["dex_files"] if "infos" in dex_file}
                missing = [name for name in member_names if "/" not in name and name.endswith(".dex") and name not in confirmed]
                if missing:
                    observations.append(f"DEX members {', '.join(sorted(missing))} have no valid class declarations obtained; "
                                        "class scale covers only what was obtained")
        # class / dex 没有包成员；archive_start 只在实际读出 ZIP 目录时出现。
        extraction = {"members": []}
        if family in JVM_PACKAGE_FAMILIES:
            extraction = await _extract_members(source_task_id, stage, workspace_dir)
            observations.extend(extraction["observations"])
        tool_input_path = workspace_dir / f"input.{_TOOL_INPUT_SUFFIXES[family]}"
        await asyncio.to_thread(_prepare_tool_input, state.g_content_dir / file_path, tool_input_path,
                                extraction["archive_start"] if "archive_start" in extraction else None)
        readable_members = [member for member in extraction["members"] if "path" in member]
        backend_runs = [
            _run_jadx(source_task_id, file_path, tool_input_path, workspace_dir),
            identify_files([member["path"] for member in readable_members], state.g_settings["format_parse_wall_s"],
                           state.g_process_pool),
        ]
        if family == FAMILY_APK:
            backend_runs.append(_verify_apk(source_task_id, file_path, tool_input_path, workspace_dir))
        jadx_run, readable_identifications, *verification = await asyncio.gather(*backend_runs)
        for identification in readable_identifications:
            state.add_diagnostic_lines(source_task_id, identification["diagnostics"], file_path)
        identification_by_path = dict(zip((member["path"] for member in readable_members), readable_identifications, strict=True))
        java_files = jadx_run["java_files"]
        observations.extend(jadx_run["observations"])

        # 入口声明未取得时 entries 为 None；取得时每项配上唯一对应的 JADX 输出路径或 None。
        declared_entries = None
        if family == FAMILY_JVM_CLASS:
            if "classes" in file_view:
                declared_entries = [{"kind": _ENTRY_KIND_CLASS, "class_name": jvm_class["name"].replace("/", ".")}
                                    for jvm_class in file_view["classes"]]
        elif family != FAMILY_DEX:
            if "manifest" in file_view:
                declared_entries = (_list_jar_entries(file_view["manifest"]) if family == FAMILY_JAR
                                    else _list_apk_entries(file_view["manifest"]))
            elif "directory_entries" in file_view and _MANIFEST_MEMBER_NAMES[family] not in {
                    member["name"] for member in file_view["directory_entries"]}:
                declared_entries = []
        output_paths = {java_file["output_path"] for java_file in java_files}
        entries = None if declared_entries is None else [
            (entry, _find_source_output(entry["class_name"], output_paths) if "class_name" in entry else None)
            for entry in declared_entries]
        entry_labels_by_output = {}
        for entry, output_path in entries or ():
            if output_path is not None:
                entry_labels_by_output.setdefault(output_path, []).append(f"{entry['kind']} {entry['class_name']}")
        requests = [_build_request(source_task_id, file_path, f"{file_path}.decompiled/{output_path}",
                                   workspace_dir / "jadx" / "sources" / output_path,
                                   {"kind": IDENTIFICATION_KIND_DECLARED, "family": FAMILY_JAVA_SOURCE},
                                   "Java source decompiled by JADX" + "".join(
                                       f"; uniquely matches declared entry {label}" for label in entry_labels_by_output.get(output_path, ())))
                    for output_path in (java_file["output_path"] for java_file in java_files)]
        derived_results = [{"origin": _ORIGIN_JAVA_SOURCE, "output_path": java_file["output_path"]} for java_file in java_files]
        # 资源按 JADX 的输出路径登记：它依资源表命名，资源名被混淆时与原包成员名不对应，不当作成员名。
        for resource_file in jadx_run["resource_files"]:
            requests.append(_build_request(source_task_id, file_path, f"{file_path}.decompiled/{resource_file['output_path']}",
                                           workspace_dir / "jadx" / "resources" / resource_file["output_path"],
                                           {"kind": IDENTIFICATION_KIND_CONTENT}, "Android binary XML decoded by JADX"))
            derived_results.append({"origin": _ORIGIN_DECODED_RESOURCE, "output_path": resource_file["output_path"]})
        # 按 lib/<abi>/*.so 名称或分类 family 选出独立目标；选中成员都有结果行，未发布项带 detail。
        selected_members = []
        unread_names = []
        unclassified_names = []
        for member in extraction["members"]:
            is_native_library = _NATIVE_LIBRARY_PATTERN.fullmatch(member["member_name"]) is not None
            if "path" not in member:
                if is_native_library:
                    selected_members.append(({"origin": _ORIGIN_PACKAGE_MEMBER, "member_name": member["member_name"],
                                              "detail": f"selected native library content not read: {member['detail']}"}, None))
                else:
                    unread_names.append(member["member_name"])
                continue
            identification = identification_by_path[member["path"]]
            if identification["status"] == TOOL_STATUS_FAILED:
                unclassified_names.append(member["member_name"])
            if is_native_library or identification.get("family") in _MEMBER_TARGET_FAMILIES:
                selected_members.append(({"origin": _ORIGIN_PACKAGE_MEMBER, "member_name": member["member_name"]},
                                         {**member, "identification": identification}))
        if unread_names:
            observations.append(f"{len(unread_names)} package member contents not read; not judged as independent targets")
        if unclassified_names:
            observations.append(f"{len(unclassified_names)} package members could not be classified; not judged as independent targets")
            driver.record_problem(source_task_id, file_path, "JVM package member classification did not complete",
                                  f"unclassified members: {', '.join(unclassified_names)}")
        # 原名直接作为 .extracted/ 下的路径：不能成为合法相对路径、与先出现的同名或父目录冲突的成员不改名，只说明未物化。
        target_paths = [f"{file_path}.extracted/{result['member_name']}" for result, candidate in selected_members if candidate]
        parent_paths = {path.rsplit("/", depth)[0] for path in target_paths for depth in range(1, path.count("/") + 1)}
        used_paths = set()
        for member_result, candidate in selected_members:
            derived_results.append(member_result)
            if candidate is None:
                continue
            target_path = f"{file_path}.extracted/{member_result['member_name']}"
            name_parts = member_result["member_name"].split("/")
            if "\\" in target_path or "\0" in target_path or any(part in ("", ".", "..") for part in name_parts):
                member_result["detail"] = "the original member name cannot form a valid file path; not registered"
            elif target_path in used_paths or target_path in parent_paths:
                member_result["detail"] = ("the original member name conflicts with an earlier member of the same name "
                                           "or a directory path; not registered")
            else:
                used_paths.add(target_path)
                requests.append({**_build_request(source_task_id, file_path, target_path, Path(candidate["path"]),
                                                  {"kind": IDENTIFICATION_KIND_CONTENT}, "member extracted from the package"),
                                 "file_identification": candidate["identification"]})
        materialized = await driver.materialize_outputs(tuple(requests))
        stage_results = materialized["stage_results"]

        published_paths = {}
        for derived_result, stage_result in zip((result for result in derived_results if "detail" not in result),
                                               stage_results, strict=True):
            if stage_result["disposition"] == STAGE_WRITE_DISPOSITION_EDGE:
                edge_id = stage_result["edge"]["edge_id"]
                derived_result["file_path"] = state.g_file_graph.get_stage(
                    build_id(STAGE_ID_PREFIX, split_edge_id(edge_id)["target_number"]))["relative_path"]
                if derived_result["origin"] == _ORIGIN_JAVA_SOURCE:
                    published_paths[derived_result["output_path"]] = derived_result["file_path"]
                continue
            # branch 写入只有 edge 与 conflict 两种结局。
            derived_result["detail"] = f"registration not confirmed: {stage_result['detail']}"
            driver.record_problem(source_task_id, file_path, "JVM decompilation output registration path conflict; not registered",
                                  f"{stage_result['relative_path']}: {derived_result['detail']}")
        has_usable_source = any(java_file["size"] > 0 and java_file["output_path"] in published_paths for java_file in java_files)
        if not has_usable_source:
            observations.append("No usable Java source obtained")

        fields = {"decompile_observations": observations}
        if derived_results:
            fields["derived_results"] = derived_results
        if entries is not None:
            fields["entry_results"] = [_settle_entry(entry, output_path, published_paths) for entry, output_path in entries]
        if verification:
            signatures = dict(verification[0])
            if signatures.get("valid") is True:
                # 验签通过证明存在签名；未通过不能推出未签名。
                signatures["signed"] = True
            fields["signatures"] = signatures
        await state.g_file_graph.replace_stage_file_view(stage_id, tuple(fields), fields)

    @staticmethod
    async def parse_jvm_class_file_info(stage_id: StageId) -> list[Diagnostic]:
        return await parse_file_info(stage_id, f"{_FORMATS_MODULE}:parse_jvm_class_infos", frozenset({"classes"}))

    @staticmethod
    async def parse_jar_file_info(stage_id: StageId) -> list[Diagnostic]:
        return await parse_file_info(stage_id, f"{_FORMATS_MODULE}:parse_jar_infos", frozenset({"directory_entries"}))

    @staticmethod
    async def parse_dex_file_info(stage_id: StageId) -> list[Diagnostic]:
        return await parse_file_info(stage_id, f"{_FORMATS_MODULE}:parse_dex_infos", frozenset({"classes"}))

    @staticmethod
    async def parse_apk_file_info(stage_id: StageId) -> list[Diagnostic]:
        return await parse_file_info(stage_id, f"{_FORMATS_MODULE}:parse_apk_infos", frozenset({"directory_entries"}))

    @staticmethod
    async def preview_member(file_path: str) -> dict:  # {facts, diagnostics}
        stage = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(file_path))
        family = stage["family"]
        file_view = stage["file_view"]
        facts = build_file_information(stage, [])
        manifest = file_view.get("manifest", {})
        if family == FAMILY_APK:
            version = manifest.get("version", {})
            application = manifest.get("application", {})
            project = {}
            if "package" in manifest:
                project["Package name"] = manifest["package"]
            if "label" in application:
                label = application["label"]
                project["Declared application label"] = (f"{_render_declaration(label)}, label text not yet resolved"
                                                         if "resource_id" in label else label["value"])
            if "name" in version:
                project["Version name"] = _render_declaration(version["name"])
            project |= {label: version[key] for label, key in (("Version code", "code"), ("Version code major", "code_major"))
                        if key in version}
            project |= {label: manifest["sdk"][key] for label, key in (("Min SDK", "min"), ("Target SDK", "target"), ("Max SDK", "max"))
                        if key in manifest.get("sdk", {})}
            if project:
                facts["APK project"] = project
            permissions = {}
            if "permissions" in manifest:
                permissions["Permissions"] = [permission["name"] for permission in manifest["permissions"]] or "none"
            if "debuggable" in application:
                permissions["Debuggable declaration"] = _render_declaration(application["debuggable"])
            if permissions:
                facts["APK permissions and debuggable declaration"] = permissions
        if "encrypted" in file_view:
            facts["Outer encryption declaration"] = file_view["encrypted"]
        if family == FAMILY_APK and "directory_entries" in file_view:
            native_abis = []
            native_library_count = 0
            for member in file_view["directory_entries"]:
                library_match = _NATIVE_LIBRARY_PATTERN.fullmatch(member["name"])
                if member["kind"] == "file" and library_match is not None:
                    native_library_count += 1
                    native_abis += [] if library_match[1] in native_abis else [library_match[1]]
            dex_files = file_view["dex_files"]
            scale = {"Confirmed DEX count": len(dex_files),
                     "Classes obtained": sum(len(dex_file["infos"]["classes"]) for dex_file in dex_files if "infos" in dex_file),
                     "Native library entries": native_library_count, "Declared ABI directories": native_abis or "none"}
            if "decompile_observations" in file_view:
                scale["Recovered asset members"] = sum(
                    1 for result in file_view.get("derived_results", ())
                    if result["origin"] == _ORIGIN_PACKAGE_MEMBER and result["member_name"].startswith("assets/")
                    and "file_path" in result)
            basis = "DEX and class counts come from confirmed DEX structures; native libraries and ABIs come only from directory names and do not prove the content format"
            if any("infos" not in dex_file for dex_file in dex_files):
                basis += "; some DEX files have no class declarations obtained, so the class count covers what was obtained"
            scale["Counting basis"] = basis
            facts["Package scale"] = scale
        if "signatures" in file_view:
            signatures = file_view["signatures"]
            projection = {"Signed": signatures["signed"]} if "signed" in signatures else {}
            projection["Signature valid"] = signatures.get("valid", "not yet verified." if family == FAMILY_JAR else "verification verdict not obtained")
            if "subjects" in signatures:
                projection["Signer subjects"] = signatures["subjects"] or "none"
            if "detail" in signatures:
                projection["Note"] = signatures["detail"]
            facts["Package signature"] = projection
        entry_names = _list_entry_class_names(family, file_view)
        app_roots = _list_app_roots(family, file_view, entry_names)

        # 入口树：声明角色组 → 入口行；行内是该入口的声明条件与源码对应。
        entry_results = file_view.get("entry_results")
        entry_notes = []
        if family == FAMILY_APK:
            entries_key = "APK initialization and trigger entries"
            entry_columns = ("class_name", "trigger", "enabled", "exported", "source_path", "note")
            declarations = ([{"source": "application", **manifest["application"]}]
                            if "name" in manifest.get("application", {}) else []) + manifest.get("components", [])
            # 入口结果由准备阶段按声明逐项生成，以角色与原声明名对应回声明；同名重复声明按出现顺序各取一项。
            pending: dict[tuple[str, str], list[dict]] = {}
            for entry in entry_results or ():
                pending.setdefault((entry["kind"], entry.get("declared_name", entry.get("class_name"))), []).append(entry)
            entry_items = []
            for declaration in declarations:
                matched_entries = pending.get((declaration["source"], declaration["name"]), [])
                entry = matched_entries.pop(0) if matched_entries else {}
                entry_items.append((declaration["source"], entry.get("class_name", declaration["name"]),
                                    {**_project_apk_declaration(declaration), **_project_entry_source(entry)}))
            decoded_manifests = [result["file_path"] for result in file_view.get("derived_results", ())
                                 if result["origin"] == _ORIGIN_DECODED_RESOURCE and "file_path" in result
                                 and result["output_path"] == _MANIFEST_MEMBER_NAMES[FAMILY_APK]]
            entry_notes.append(f"read entry declarations not shown, including meta-data and the XML resources they reference, from the decoded manifest {escape_line_value(decoded_manifests[0])}"
                               if decoded_manifests else "read entry declarations not shown from AndroidManifest.xml with runtime__run_script")
        elif family == FAMILY_JAR:
            entries_key = "JAR declared entries"
            entry_columns = ("class_name", "source_path", "note")
            attribute_by_kind = {kind: attribute for attribute, kind in _JAR_ENTRY_ATTRIBUTES.items()}
            if entry_results is not None:
                entry_items = [(attribute_by_kind[entry["kind"]], entry["class_name"], {"class_name": entry["class_name"], **_project_entry_source(entry)})
                               for entry in entry_results]
            else:
                entry_items = [(attribute["name"], attribute["value"].strip(), {"class_name": attribute["value"].strip()})
                               for attribute in manifest.get("main", []) if attribute["name"] in _JAR_ENTRY_ATTRIBUTES]
            entry_items.sort(key=lambda item: list(_JAR_ENTRY_ATTRIBUTES).index(item[0]))
            entry_notes.append("read entry declarations not shown from META-INF/MANIFEST.MF with runtime__run_script")
        else:
            entries_key = "Entry-to-source matching"
            entry_columns = ("class_name", "source_path", "note")
            entry_items = [(entry["kind"], entry.get("class_name", ""), {"class_name": entry.get("class_name", entry.get("declared_name", "")),
                                                                         **_project_entry_source(entry)})
                           for entry in entry_results or ()]
        if entry_items:
            if entry_results is None:
                entry_notes.append("entry-to-source matching not yet obtained")
            entry_notes.append("locate entry sources by class name with the path_pattern of runtime__list_files")
            entry_root = build_tree_root()
            role_groups = {}
            for entry_index, (role, class_name, record) in enumerate(entry_items):
                if role not in role_groups:
                    role_groups[role] = build_tree_node(f"# Declared role: {role}", entry_root)
                    entry_root["children"].append(role_groups[role])
                attach_tree_row(role_groups[role], record["class_name"], "", "\t" + render_tsv([record], entry_columns[1:]).split("\n")[1],
                                (_rank_package(_read_package(class_name), app_roots), entry_index))
            facts[entries_key] = _render_symbol_tree(_finish_tree(entry_root, "\t".join(entry_columns), entry_notes),
                                                     _APK_ENTRIES_MAX_BYTES if family == FAMILY_APK else _ENTRIES_MAX_BYTES)

        if "directory_entries" in file_view:
            directory_leaves = []
            for member in file_view["directory_entries"]:
                if member["kind"] == "directory":
                    continue
                *directories, name = member["name"].split("/")
                directory_row = {"name": name, "size": member["size"], **({"kind": member["kind"]} if member["kind"] != "file" else {}),
                                 **({"encrypted": True} if member.get("encrypted") is True else {})}
                directory_leaves.append({"directories": tuple(directories), "row": directory_row,
                                         "key": (_rank_directory_member(family, member["name"]),),
                                         "notes": [], "shared_note": None, "pinned": False})
            facts["Package directory preview"] = _render_container_tree(
                directory_leaves, _DIRECTORY_COLUMNS, _DIRECTORY_MAX_BYTES,
                "read them from the current package's ZIP directory with runtime__run_script")

        # 声明树：[dex 成员 →] 包 → 类 [→ 方法]；只有入口类在类下展开方法，混淆包按前两段只计类数。
        declaration_root = build_tree_root()
        declaration_notes = []
        owners = None
        if family == FAMILY_APK:
            if "dex_files" in file_view:
                owners = []
                for dex_file in file_view["dex_files"]:
                    owner = build_tree_node(dex_file["member_name"], declaration_root)
                    declaration_root["children"].append(owner)
                    if "infos" not in dex_file:
                        attach_tree_row(owner, "class declarations not obtained", "", "", (0,))
                    elif not dex_file["infos"]["classes"]:
                        attach_tree_row(owner, "none", "", "", (0,))
                    else:
                        owners.append((owner, dex_file["infos"]["classes"]))
                declaration_head = "dex member → package → class → method (name+descriptor)"
        elif family == FAMILY_JAR:
            if "class_files" in file_view:
                owners = [(declaration_root, [item for class_file in file_view["class_files"] if "infos" in class_file
                                              for item in class_file["infos"]["classes"]])]
                missing = sum(1 for class_file in file_view["class_files"] if "infos" not in class_file)
                if missing:
                    declaration_notes.append(f"{missing} .class members have no class declarations obtained")
                declaration_head = "package → class → method (name+descriptor)"
        elif "classes" in file_view:
            owners = [(declaration_root, file_view["classes"])]
            declaration_head = "package → class → method (name+descriptor)"
        if owners is not None:
            display_name = _display_class_name if family in (FAMILY_JAR, FAMILY_JVM_CLASS) else _display_dex_name
            library_count = 0
            for owner, classes in owners:
                named = [(display_name(item["name"]), item) for item in classes]
                package_sizes: dict[str, int] = {}
                for name, _ in named:
                    package_sizes[_read_package(name)] = package_sizes.get(_read_package(name), 0) + 1
                package_nodes: dict[str, dict] = {}
                group_counts: dict[str, int] = {}
                for class_index, (name, item) in enumerate(named):
                    package = _read_package(name)
                    if name not in entry_names and _is_library_package(package):
                        library_count += 1
                        continue
                    is_entry = name in entry_names
                    rank = _rank_package(package, app_roots)
                    if not is_entry and rank == 3:
                        group_counts[_read_group_key(package)] = group_counts.get(_read_group_key(package), 0) + 1
                        continue
                    if package not in package_nodes:
                        package_nodes[package] = owner if not package else build_tree_node(package, owner)
                        if package:
                            owner["children"].append(package_nodes[package])
                    node = package_nodes[package]
                    # 额度先保住入口类与应用自身包的全部类名，再给入口方法；其余非库包按类数从多到少（独立 dex 的主体代码通常最大）。
                    if is_entry:
                        priority = (0, 0, class_index)
                    else:
                        priority = (1, 0, class_index) if rank == 1 else (3, -package_sizes[package], class_index)
                    attach_tree_row(node, name, "", "", priority)
                    if not is_entry:
                        continue
                    methods = ([method["name"] + method["descriptor"] for method in item["methods"]] if "methods" in item
                               else ["method declarations not obtained"])
                    if methods:
                        class_node = build_tree_node(node["rows"][-1]["name"], node)
                        node["children"].append(class_node)
                        # 平台与 SDK 包根下的入口类（推送、统计组件）的方法排在其它入口之后。
                        for method in methods:
                            attach_tree_row(class_node, method, "", "", (2, _is_library_package(package), class_index))
                for group_index, (group_key, count) in enumerate(sorted(group_counts.items(), key=lambda group: -group[1])):
                    attach_tree_row(owner, f"{group_key}.*", "", f"  {count} classes", (4, 0, group_index))
            if library_count:
                declaration_notes.append(f"{library_count} non-entry classes under platform or common SDK package roots are not listed")
            declaration_notes.append("\"package.*  N classes\" lines are obfuscated package groups with only a class count; read classes and methods not shown from the decompiled source, "
                                     "locating them by package path with the path_pattern of runtime__list_files (e.g. \\.decompiled/com/example/)")
            facts["Type and method declarations"] = _render_symbol_tree(
                _finish_tree(declaration_root, declaration_head, declaration_notes),
                _APK_DECLARATIONS_MAX_BYTES if family == FAMILY_APK else _DECLARATIONS_MAX_BYTES)

        if "derived_results" in file_view:
            # 派生文件树：包内成员按发布路径、反编译源码与解码资源按输出目录挂树；有说明的与资源在前，源码按包的档位（应用自身包优先）。
            output_root = f"{stage['relative_path']}.decompiled"
            derived_leaves = []
            for result in file_view["derived_results"]:
                derived_row = {"detail": result["detail"]} if "detail" in result else {}
                if result["origin"] == _ORIGIN_PACKAGE_MEMBER and "file_path" not in result:
                    directories, derived_row["name"], sort_key = (), f"original member {result['member_name']}", (0, 0)
                elif result["origin"] == _ORIGIN_PACKAGE_MEMBER:
                    *directories, derived_row["name"] = result["file_path"].split("/")
                    derived_row["family"] = state.g_file_graph.get_stage(state.g_file_graph.get_stage_id_by_relative_path(result["file_path"]))["family"]
                    sort_key = (0, 0)
                else:
                    *package_directories, derived_row["name"] = result["output_path"].split("/")
                    directories = [output_root, *package_directories]
                    # 同内容输出被全局去重成 link 时 file_path 是先发布的路径，与树上拼出的路径不同，单独写出。
                    if result.get("file_path", f"{output_root}/{result['output_path']}") != f"{output_root}/{result['output_path']}":
                        derived_row["file_path"] = result["file_path"]
                    # 解码资源与包内成员同列在前；源码按包的档位排。
                    sort_key = ((0, 0) if result["origin"] == _ORIGIN_DECODED_RESOURCE
                                else (0 if "detail" in result else 1, _rank_package(".".join(package_directories), app_roots)))
                derived_leaves.append({"directories": tuple(directories), "row": derived_row, "key": sort_key,
                                       "notes": [], "shared_note": None, "pinned": False})
            facts["Existing derived files"] = _render_container_tree(
                derived_leaves, _DERIVED_COLUMNS, _DERIVED_MAX_BYTES,
                "list them by directory with the path_pattern of runtime__list_files (e.g. \\.decompiled/com/example/)")
        if "decompile_observations" in file_view:
            details = file_view["decompile_observations"]
        else:
            details = ["Decompilation, member selection and entry-to-source matching results not obtained; only the existing basic declarations are shown"]
            if "classes" not in file_view and "directory_entries" not in file_view:
                details.append("Basic format declarations not obtained")
        if details:
            facts[PREVIEW_DETAILS_KEY] = "\n".join(details)
        return {"facts": facts, "diagnostics": []}


# ═══════════════════ preprocess steps ═══════════════════

async def _extract_members(source_task_id: TaskId | None, stage: dict, workspace_dir: Path
                           ) -> dict:  # {archive_start, members, observations}
    file_path = stage["relative_path"]
    result = await state.g_process_pool.run_function(
        f"{_FORMATS_MODULE}:extract_package_members",
        [str(state.g_content_dir / file_path), str(workspace_dir / "members")], state.g_settings["format_parse_wall_s"])
    state.add_diagnostic_lines(source_task_id, result["diagnostics"], file_path)
    if result["status"] and result["value"]["status"]:
        return {"archive_start": result["value"]["archive_start"], "members": result["value"]["members"], "observations": []}
    detail = result["value"]["detail"] if result["status"] else "the member reading function returned no result"
    if not result["status"]:
        driver.record_problem(source_task_id, file_path, "JVM package member reading did not complete; non-code independent targets not selected", detail)
    return {"members": [], "observations": [
        f"ZIP directory unreadable; package members not read; non-code independent targets not selected ({detail})"]}


def _prepare_tool_input(content_path: Path, tool_input_path: Path, archive_start: int | None) -> None:
    # None 是 ZIP 目录未读出：后端拿原字节自行判断。
    if archive_start is None or archive_start == 0:
        tool_input_path.symlink_to(content_path)
        return
    # 可执行外壳包：后端只拿最后一段 EOCD 对应的 ZIP 本体；原字节与加密位不改写。
    with content_path.open("rb") as source_file, tool_input_path.open("xb") as input_file:
        source_file.seek(archive_start)
        shutil.copyfileobj(source_file, input_file)


async def _run_backend(source_task_id: TaskId | None, file_path: str, argv: list[str], limits: dict,
                       workspace_dir: Path, impact: str) -> dict:
    # JVM 工具往 HOME 写缓存；LC_ALL=C 让逐行解析锚定的英文输出不随宿主 locale 变化。
    result = await state.g_process_pool.run_child({
        "argv": argv, "limits": limits, "cwd": str(workspace_dir),
        "env": {"LC_ALL": "C", "HOME": str(workspace_dir)}})
    state.add_diagnostic_lines(source_task_id, result["diagnostics"], file_path)
    if not result["status"]:
        driver.record_problem(source_task_id, file_path, f"{Path(argv[0]).name} child process did not finish cleanly", impact)
    return result


async def _run_jadx(source_task_id: TaskId | None, file_path: str, tool_input_path: Path,
                    workspace_dir: Path) -> dict:  # {java_files, resource_files, observations}
    """同一次运行交出源码与解码后的资源；`--show-bad-code` 让部分损坏的类仍交出可读骨架。"""
    output_dir = workspace_dir / "jadx"
    argv = [JADX_PATH, "--log-level", "error", "--show-bad-code", "--output-dir", str(output_dir), str(tool_input_path)]
    result = await _run_backend(source_task_id, file_path, argv, _JADX_LIMITS, workspace_dir,
                                "JADX decompilation did not finish cleanly; the Java source and decoded resources written are only a partial result")
    observations = []
    if not result["status"]:
        observations.append("JADX did not finish cleanly; Java source and decoded resources only partially obtained")
    elif result["exit_code"] != 0 or _JADX_ERROR_MARKER in result["stdout"]:
        observations.append("JADX reported failures for some classes or resources; the corresponding output was not obtained")
        state.add_diagnostic_lines(source_task_id, ({
            "source": "units.jvm:jadx", "message": f"{file_path} 的 JADX 报告部分类或资源输出失败",
            "detail": f"argv: {argv}\nexit_code: {result['exit_code']}\nstdout: {result['stdout']!r}\n"
                      f"stderr: {result['stderr']!r}"},), file_path)
    return {"java_files": await asyncio.to_thread(_list_output_files, output_dir / "sources", _is_java_output),
            "resource_files": await asyncio.to_thread(_list_output_files, output_dir / "resources", _is_selected_resource),
            "observations": observations}


def _is_java_output(output_path: str) -> bool:
    return output_path.endswith(".java")


def _is_selected_resource(output_path: str) -> bool:
    # 解码后的 Manifest 与 res/xml（含 xml-v21 一类限定目录）：无障碍、设备管理、网络安全等配置都在这里；
    # 图片、布局与 values 不登记。
    parts = output_path.split("/")
    return output_path == _MANIFEST_MEMBER_NAMES[FAMILY_APK] or (
        len(parts) > 2 and parts[0] == "res" and (parts[1] == "xml" or parts[1].startswith("xml-")))


def _list_output_files(output_dir: Path, is_selected: Callable[[str], bool]) -> list[dict]:  # [{output_path, size}]
    """输出目录内选中的普通文件，按相对路径排序；os.walk 不跟随目录链接，符号链接与非普通文件不收。"""
    output_files = []
    for directory, _subdirectories, file_names in os.walk(output_dir):
        for file_name in file_names:
            file_status = Path(directory, file_name).lstat()
            output_path = Path(directory, file_name).relative_to(output_dir).as_posix()
            if is_selected(output_path) and stat.S_ISREG(file_status.st_mode):
                output_files.append({"output_path": output_path, "size": file_status.st_size})
    return sorted(output_files, key=lambda output_file: output_file["output_path"])


async def _verify_apk(source_task_id: TaskId | None, file_path: str, tool_input_path: Path,
                      workspace_dir: Path) -> dict:
    """{valid?, subjects?, detail?}：只取整体验签结论与签名者 DN；Source Stamp 行不匹配签名者模式。"""
    # -JXmx256M 由 apksigner 壳脚本译成 java 的 -Xmx，堆不钉小会按宿主内存自选。
    result = await _run_backend(source_task_id, file_path,
                                [APKSIGNER_PATH, "-JXmx256M", "verify", "--verbose", "--print-certs", str(tool_input_path)],
                                _APKSIGNER_LIMITS, workspace_dir, "APK verification verdict not obtained")
    if not result["status"]:
        return {"detail": "apksigner did not finish cleanly; verification verdict not obtained"}
    lines = [line.strip() for line in (result["stdout"] + b"\n" + result["stderr"]).decode("utf-8", "replace").splitlines()]
    verification = {}
    subjects = [matched[1] for matched in map(_APKSIGNER_SIGNER_PATTERN.fullmatch, lines) if matched is not None]
    if subjects:
        verification["subjects"] = subjects
    if "Verifies" in lines:
        verification["valid"] = True
    elif "DOES NOT VERIFY" in lines:
        verification["valid"] = False
        errors = [line for line in lines if line.startswith("ERROR")]
        verification["detail"] = "; ".join(errors) or "apksigner judged verification failed"
    else:
        verification["detail"] = "apksigner gave no verification verdict"
    return verification


def _build_request(source_task_id: TaskId | None, source_file_path: str, file_path: str, content_path: Path,
                   identification: dict, description: str) -> dict:
    return {"content_path": content_path, "file_path": file_path, "producer": JvmDecompileUnit.unit_id,
            "source_file_path": source_file_path, "source_task_id": source_task_id, "edge_kind": EDGE_KIND_BRANCH,
            "edge_attributes": {"request_analysis": False, "description": description},
            "identification": identification}


def _list_jar_entries(manifest: dict) -> list[dict]:
    return [{"kind": _JAR_ENTRY_ATTRIBUTES[attribute["name"]], "class_name": attribute["value"].strip()}
            for attribute in manifest.get("main", []) if attribute["name"] in _JAR_ENTRY_ATTRIBUTES]


def _list_apk_entries(manifest: dict) -> list[dict]:
    if "application" not in manifest:
        return []
    package = manifest.get("package")
    declarations = [{"source": "application", **manifest["application"]}] if "name" in manifest["application"] else []
    entries = []
    for declaration in declarations + manifest["components"]:
        entry = {"kind": declaration["source"]}
        declared_name = declaration["name"]
        if declaration["source"] == "activity-alias":
            entry["declared_name"] = declared_name
            if "target_activity" not in declaration:
                entry["detail"] = "activity-alias declares no targetActivity; target class not obtained"
                entries.append(entry)
                continue
            declared_name = declaration["target_activity"]
        class_name = _complete_class_name(declared_name, package)
        if class_name is None:
            entry.setdefault("declared_name", declared_name)
            entry["detail"] = "relative class name lacks a package declaration; not completed"
            entries.append(entry)
            continue
        entry["class_name"] = class_name
        if class_name != declared_name and "declared_name" not in entry:
            entry["declared_name"] = declared_name
        condition_details = []
        for condition in ("enabled", "exported"):
            if condition not in declaration:
                continue
            value = declaration[condition]
            if "resource_id" in value:
                condition_details.append(f"{condition} is resource reference {value['resource_id']:#x}; condition not resolved")
            elif condition == "enabled" and value["value"] is False:
                condition_details.append("declares enabled=false; declaration not enabled")
        if condition_details:
            entry["detail"] = "; ".join(condition_details)
        entries.append(entry)
    return entries


def _complete_class_name(name: str, package: str | None) -> str | None:
    if not name.startswith(".") and "." in name:
        return name
    if package is None:
        return None
    return f"{package}{name}" if name.startswith(".") else f"{package}.{name}"


def _find_source_output(class_name: str, output_paths: set[str]) -> str | None:
    """完整类名转包路径匹配 `<类名>.java`；内部类退回同路径外层类源码。"""
    class_path = class_name.replace(".", "/")
    return next((candidate for candidate in (f"{class_path}.java", f"{class_path.split('$')[0]}.java")
                 if candidate in output_paths), None)


def _settle_entry(entry: dict, output_path: str | None, published_paths: dict[str | None, str]) -> dict:
    entry = dict(entry)
    if output_path in published_paths:
        entry["source_path"] = published_paths[output_path]
    elif "class_name" in entry:
        text = ("no uniquely matching registered JADX source output found" if output_path is None
                else f"matching source output {output_path} registration not confirmed")
        entry["detail"] = f"{entry['detail']}; {text}" if "detail" in entry else text
    return entry


# ═══════════════════ object projection ═══════════════════

def _render_symbol_tree(tree: dict, cap_bytes: int) -> str:
    """符号树（入口、类型与方法）在本节上限内按优先级选完整行。"""
    return render_tree(tree["root"], cap_bytes, tree["head"], tree["notes"])["text"]


def _render_container_tree(leaves: list[dict], columns: tuple[str, ...], cap_bytes: int, read_back: str) -> str:
    """包目录与派生文件是容器文件树，交共享渲染；尾行给出未显示数与回读入口，其字节先从上限中扣除。"""
    if not leaves:
        return "none"
    tail = f"# {len(leaves)} more entries not shown; {read_back}"
    file_tree = render_file_tree(leaves, columns, {}, cap_bytes - len(tail.encode("utf-8")) - 1)
    lines = file_tree["lines"]
    hidden = file_tree["hidden"]
    if hidden:
        lines.append(f"# {hidden} more entries not shown; {read_back}")
    return "\n".join(lines)


def _read_package(class_name: str) -> str:
    return class_name.rpartition(".")[0]


def _is_library_package(package: str) -> bool:
    return f"{package}.".startswith(_LIBRARY_PACKAGE_ROOTS)


def _list_app_roots(family: str, file_view: dict, entry_names: set[str]) -> tuple[str, ...]:
    """应用自身包：APK Manifest package 与入口类所在包；平台与通用 SDK 包根下的入口类不使所在包成为应用包。"""
    packages = {_read_package(name) for name in entry_names}
    if family == FAMILY_APK and "package" in file_view.get("manifest", {}):
        packages.add(file_view["manifest"]["package"])
    return tuple(package for package in packages if package and not _is_library_package(package))


def _rank_package(package: str, app_roots: tuple[str, ...]) -> int:
    """1 应用自身包，2 其余非库包，3 平台与通用 SDK 包根或混淆包（根之后有不超过两个字符的段，如 com.a.a）。"""
    if any(package == app_root or package.startswith(f"{app_root}.") for app_root in app_roots):
        return 1
    if _is_library_package(package) or any(len(part) <= 2 for part in package.split(".")[1:]):
        return 3
    return 2


def _read_group_key(package: str) -> str:
    """只计数的库组取包名前两段：com.a.a.d 与 com.a.b 同属 com.a。"""
    return ".".join(package.split(".")[:2])


def _finish_tree(root: dict, head: str, notes: list[str]) -> dict:  # {root, head, notes}
    merge_tree_headers(root)
    if not prune_tree(root):
        attach_tree_row(root, "none", "", "", (0,))
        prune_tree(root)
    return {"root": root, "head": head, "notes": ["; ".join(notes) + "."]}


def _project_entry_source(entry: dict) -> dict:
    return {**({"source_path": entry["source_path"]} if "source_path" in entry else {}),
            **({"note": entry["detail"]} if "detail" in entry else {})}


def _rank_directory_member(family: str, name: str) -> int:
    # 只认本包类型自己的清单：APK 里的 META-INF/MANIFEST.MF 只是签名清单，按 META-INF 排。
    if (name == _MANIFEST_MEMBER_NAMES[family] or ("/" not in name and name.endswith(".dex"))
            or _NATIVE_LIBRARY_PATTERN.fullmatch(name)):
        return 0
    if name.endswith(".class"):
        return 4
    return 3 if name.startswith("META-INF/") else 1


def rank_derived_sources(stage: dict) -> dict[str, int]:
    """反编译源码的已发布 file_path → 包档位（1 应用自身包，2 其余非库包，3 平台与通用 SDK 或混淆包）；全图文件树按它在同档内排序。"""
    file_view = stage["file_view"]
    app_roots = _list_app_roots(stage["family"], file_view, _list_entry_class_names(stage["family"], file_view))
    return {result["file_path"]: _rank_package(result["output_path"].rpartition("/")[0].replace("/", "."), app_roots)
            for result in file_view.get("derived_results", ())
            if result["origin"] == _ORIGIN_JAVA_SOURCE and "file_path" in result}


def _render_declaration(declared: dict) -> str | bool:  # ApkDeclaredValue
    """引用写成说明文字；字面值原样交给展示层按类型渲染。"""
    return f"resource reference {declared['resource_id']:#x}" if "resource_id" in declared else declared["value"]


def _project_apk_declaration(declaration: dict) -> dict:
    source = declaration["source"]
    if source in ("application", "provider"):
        trigger = "process initialization declaration" + (f"; authorities: {declaration['authorities']}" if "authorities" in declaration else "")
    else:
        trigger = " | ".join("; ".join([*intent_filter["actions"], *intent_filter["categories"], *(
            " ".join(f"{key}={value}" for key, value in data.items() if key != "element_index")
            for data in intent_filter["data"])]) for intent_filter in declaration["intent_filters"]) or "no intent-filter declared"
    row = {"class_name": declaration["name"] + (f" (targetActivity: {declaration['target_activity']})"
                                        if "target_activity" in declaration else ""), "trigger": trigger}
    for label, key in (("enabled", "enabled"), ("exported", "exported")):
        if key in declaration:
            row[label] = _render_declaration(declaration[key])
    return row


def _list_entry_class_names(family: str, file_view: dict) -> set[str]:
    """入口声明的规范类名：已有入口结果时取 entry_results，否则按当前 Manifest 声明；class / dex 没有入口声明。"""
    if "entry_results" in file_view:
        entries = file_view["entry_results"]
    elif family == FAMILY_JAR and "manifest" in file_view:
        entries = _list_jar_entries(file_view["manifest"])
    elif family == FAMILY_APK and "manifest" in file_view:
        entries = _list_apk_entries(file_view["manifest"])
    else:
        entries = []
    return {entry["class_name"] for entry in entries if "class_name" in entry}


def _display_class_name(name: str) -> str:
    return name.replace("/", ".")


def _display_dex_name(name: str) -> str:
    return (name[1:-1] if name.startswith("L") and name.endswith(";") else name).replace("/", ".")
