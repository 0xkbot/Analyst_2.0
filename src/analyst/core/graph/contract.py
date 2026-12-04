# 单次分析图记录与跨分析 SQLite 记录的低依赖共享契约；键表只在各 owner 文档维护，这里只留定位行与闭集。

from typing import Annotated, Literal, TypedDict

from pydantic import ConfigDict, Field

# Stage、Node、Edge 记录形状见 file_graph.md。

EDGE_KIND_ADVANCE = "advance"
EDGE_KIND_BRANCH = "branch"
EDGE_KIND_LINK = "link"

# Task、TaskEdge、TaskSubmission 记录形状见 task_graph.md。
TASK_STATUS_QUEUED = "queued"
TASK_STATUS_RUNNING = "running"
TASK_STATUS_COMPLETED = "completed"
TASK_STATUS_FAILED = "failed"
TASK_STATUS_CANCEL = "cancel"
TASK_TERMINAL_STATUSES = frozenset({
    TASK_STATUS_COMPLETED, TASK_STATUS_FAILED, TASK_STATUS_CANCEL,
})

TASK_EDGE_KIND_BRANCH = "branch"
TASK_EDGE_KIND_LINK = "link"

# Analysis 记录形状见 analysis_row.md。
ANALYSIS_STATUS_QUEUED = "queued"
ANALYSIS_STATUS_RUNNING = "running"
ANALYSIS_STATUS_COMPLETED = "completed"
ANALYSIS_STATUS_FAILED = "failed"
ANALYSIS_STATUS_CANCELLED = "cancelled"
_ACTIVE_ANALYSIS_STATUSES = frozenset({ANALYSIS_STATUS_QUEUED, ANALYSIS_STATUS_RUNNING})
ANALYSIS_STATUSES = _ACTIVE_ANALYSIS_STATUSES | frozenset({ANALYSIS_STATUS_COMPLETED,
                                                          ANALYSIS_STATUS_FAILED, ANALYSIS_STATUS_CANCELLED})
TERMINAL_ANALYSIS_STATUSES = frozenset({ANALYSIS_STATUS_COMPLETED, ANALYSIS_STATUS_FAILED, ANALYSIS_STATUS_CANCELLED})

# Verdict 记录形状见 verdict.md。
VERDICT_MALICIOUS = "malicious"
VERDICT_SUSPICIOUS = "suspicious"
VERDICT_BENIGN = "benign"
VERDICTS = frozenset({VERDICT_MALICIOUS, VERDICT_SUSPICIOUS, VERDICT_BENIGN})
# 中文译文：当前对象的性质。
# malicious：证据支持当前对象具有恶意行为或明确的恶意目的。
# suspicious：存在值得调查的异常或风险，但证据尚不足以确认恶意。
# benign：已检查范围内的行为具有正当目的，且证据支持非恶意判定。
VERDICT_LABEL_DESCRIPTION = (
    "What the current object is. malicious: the evidence supports that the current object has malicious behavior or a clear malicious purpose; "
    "suspicious: there are anomalies or risks worth investigating, but the evidence is not yet enough to confirm malice; "
    "benign: the behavior within the examined scope has a legitimate purpose, and the evidence supports a non-malicious verdict."
)

# 只用于结果读取：分析没有判定标签时派生。它不属于 VERDICTS，也不写入 TaskGraph 或 Analysis.verdict_label。
VERDICT_UNJUDGED = "unjudged"

CONFIDENCE_CONFIRMED = "confirmed"
CONFIDENCE_LIKELY = "likely"
CONFIDENCE_POSSIBLE = "possible"
CONFIDENCES = frozenset({CONFIDENCE_CONFIRMED, CONFIDENCE_LIKELY, CONFIDENCE_POSSIBLE})
# 中文译文：支撑 label 的证据强度。
# confirmed：证据足以确认结论。
# likely：证据较强，但仍有影响结论的未决问题。
# possible：存在支持线索，但仍有相当大的不确定性。
CONFIDENCE_DESCRIPTION = (
    "How strong the evidence behind label is. "
    "confirmed: the evidence is enough to confirm the conclusion; "
    "likely: the evidence is strong but open questions that affect the conclusion remain; "
    "possible: there are supporting clues but considerable uncertainty remains."
)

_IOC_TYPE_NETWORK = "network"
_IOC_TYPE_REGISTRY = "registry"
_IOC_TYPE_PATH = "path"
IOC_TYPES = (_IOC_TYPE_NETWORK, _IOC_TYPE_REGISTRY, _IOC_TYPE_PATH)


# type 由模型声明，结果页按它分组并映射成中文标题
class Ioc(TypedDict):
    __pydantic_config__ = ConfigDict(extra="forbid")

    # 中文译文：network（IP、域名、URL、电子邮件地址）、registry（注册表键）或 path（文件路径与文件名）。
    type: Annotated[Literal[_IOC_TYPE_NETWORK, _IOC_TYPE_REGISTRY, _IOC_TYPE_PATH],
                    Field(description="network (IPs, domains, URLs, email addresses), registry (registry keys) or path (file paths and file names)")]
    # 中文译文：按样本实际使用的形式填写指标原值，不带引号、注释或括号说明。
    # network：与恶意活动关联的主机、host:port 或完整 URL，保留样本使用的端口。
    # registry：从 HKLM 或 HKCU 等根键开始的完整注册表路径；写入值时在其后给出值名。
    # path：恶意文件实际使用的完整形式，允许空格；目录来自 CSIDL、环境变量或系统目录时，
    # 写成未展开的形式，如 %APPDATA%\… 或 %WINDIR%\System32\…。
    value: Annotated[str, Field(description=(
        "Original indicator value as the sample uses it, without quotes, comments or parenthetical notes. network: the host, host:port or full URL tied to the malicious activity, keeping the port the sample uses; "
        "registry: the full key path starting from a root key such as HKLM or HKCU, followed by the value name when a value is written; "
        "path: the full form the malicious file actually uses, spaces allowed; when the directory comes from a CSIDL, environment variable or system directory write the unexpanded form such as %APPDATA%\\… or %WINDIR%\\System32\\…"))]
    # 中文译文：用一句简短中文说明指标在本样本中的作用，例如 C2 服务器、Run 键持久化或释放的加载器；证据保留在 report 中。
    description: Annotated[str, Field(description=(
        "One short Chinese phrase stating the indicator's role in this sample, such as C2 server, Run-key persistence or dropped loader; the evidence stays in report"))]


# 中文译文：核心能力对应的 ATT&CK 技术 ID，属于 Enterprise 或 Mobile；没有适用项时用 []；ID 不在目录中会导致本次写入被拒绝。
TECHNIQUE_IDS_DESCRIPTION = "ATT&CK technique IDs for the core capabilities, Enterprise or Mobile; use [] when none apply; an ID outside the catalog rejects this write"
# 中文译文：当前任务的失陷指标，每项一个。
# 指标是本样本或其操作者创建、控制或独占使用的对象：连接的远程主机和 URL、写入或释放的文件路径、创建或写入的注册表键。
# 这些对象属于操作者，因此在其它主机或流量中出现时能检测到同一活动。
# 仅被读取、枚举、访问或作为目标的系统及第三方对象不属于操作者；公共服务中只有操作者自己的资源（完整 URL）属于操作者。
# 与正常软件重合的通用名称无法检测此活动。
# 指标值必须在已读代码或执行中被实际使用（连接、写入或创建）；作用写入 description，依据写入 report；没有符合条件的指标时用 []。
IOCS_DESCRIPTION = (
    "Indicators of compromise for the current task, one per item. An indicator is an object this sample or its operator created, controls or uses exclusively: remote hosts and URLs connected to, file paths written or dropped, "
    "registry keys created or written; it belongs to the operator, so its appearance on another host or in traffic detects the same activity. Hence system and third-party objects that are only read, enumerated, accessed or targeted "
    "do not belong to the operator; for things hosted on a public service, only the operator's own resource (the full URL) belongs to them; a generic name that overlaps with normal software cannot detect this activity. "
    "The value must actually be used (connected to, written, created) in code read or in execution, with its role in description and its basis in report; use [] when nothing qualifies"
)


# User · dict：{user_id: UserId, username: str, created_at: str, password_hash: str, session_generation: int}（account.md）
