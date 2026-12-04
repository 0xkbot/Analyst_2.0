import re
from ipaddress import IPv4Address
from urllib.parse import urlsplit

import tldextract

TEXT_CATEGORY_NETWORK = "network"
TEXT_CATEGORY_COMMAND = "command"
TEXT_CATEGORY_PATH = "path"
TEXT_CATEGORY_REGISTRY = "registry"
TEXT_CATEGORY_OTHER = "other"
# 列举顺序即分类优先级；other 只在没有任何语法锚点时出现。
_TEXT_CATEGORIES = (TEXT_CATEGORY_NETWORK, TEXT_CATEGORY_COMMAND, TEXT_CATEGORY_PATH, TEXT_CATEGORY_REGISTRY,
                   TEXT_CATEGORY_OTHER)

# 随库发布的 PSL 快照：suffix_list_urls=() 关掉联网刷新，cache_dir=None 关掉磁盘缓存；只读资源，构造一次。
_SUFFIX_INDEX = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# 裸写主机的注册标签下限：PSL 里有大量本身就是英文词的后缀（name / data / app / zip），光凭「后缀合法」
# 会把编译产物里任何 `xx.yy` 切片认成域名。
_MIN_BARE_LABEL_CHARS = 3
_MIN_BARE_LABEL_CHARS_SHORT_SUFFIX = 5
_SHORT_SUFFIX_CHARS = 2
# 既是公共后缀又是常见文件扩展名的 gTLD：`dev.data`、`setup.zip` 裸写时是文件名，带子域才当主机。
_FILE_LIKE_SUFFIXES = frozenset({"data", "zip", "app", "mov", "new", "ico", "dev"})
_HOST_LABEL = r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*")
# 先取得完整候选再解析，不从非法 authority 中截取一个合法主机前缀。保留控制字符供校验拒绝。
_SCHEME_URL_RE = re.compile(
    r"(?<![A-Za-z0-9+.\-])[A-Za-z][A-Za-z0-9+.\-]*://"
    r"(?:(?!,[A-Za-z][A-Za-z0-9+.\-]*://)[^ \"'<>])+"
)
_URL_INVALID_RE = re.compile(r'[\x00-\x20\x7f-\x9f<>"\\^`{|}]')
_INVALID_PERCENT_RE = re.compile(r"%(?![A-Fa-f0-9]{2})")
_URL_USERINFO_RE = re.compile(r"[A-Za-z0-9\-._~!$&()*+,;=:%]*")
_SCHEME_URL_SPAN_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://\S*")
# 小写字母类 + 左侧禁掉标识符/路径/邮箱字符：`System.IO` 的 `ystem.io` 起不了头，`/usr/lib/foo.so` 的 `foo.so` 左边是 `/`。
_BARE_HOST_RE = re.compile(rf"(?<![A-Za-z0-9._\-\\/@:]){_HOST_LABEL}(?:\.{_HOST_LABEL})+\.?(?![A-Za-z0-9._\-@])")
_EMAIL_RE = re.compile(
    r"(?<![\w._%+\-])(?P<local>[A-Za-z0-9._%+\-]+)@"
    r"(?P<host>[A-Za-z0-9._\-]+)(?![\w.@/\\\-])"
)
# 两侧还禁掉字母和连字符：`1.3.0.1-motley`、`v1.2.0.4` 是版本串。
_IPV4_RE = re.compile(r"(?<![\w.\-])(?:\d{1,3}\.){3}\d{1,3}(?![\w.\-])")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# 扩展名整段小写或整段大写：`printer.There` / `Vcl.Themes` 这类被句号切开的英文词恰恰首字母大写。
# 无根相对路径 = 分隔符后紧跟文件名 token；`result.g = sat * (x - y)` 这类代码文本有分隔符也有 `名.扩展`，但两者不相邻。
_RELATIVE_PATH_RE = re.compile(
    r"[\\/][A-Za-z0-9_\-]{3,}\.(?:[a-z][a-z0-9]{0,7}|[A-Z][A-Z0-9]{0,7})(?![A-Za-z0-9])"
)
_REGISTRY_ROOTS = (
    r"HKEY_(?:CLASSES_ROOT|CURRENT_USER_LOCAL_SETTINGS|CURRENT_USER|LOCAL_MACHINE|USERS|CURRENT_CONFIG"
    r"|PERFORMANCE_DATA|PERFORMANCE_NLSTEXT|PERFORMANCE_TEXT)|HK(?:LM|CU|CR|CC|U)"
)
_REGISTRY_ROOT_RE = re.compile(rf"(?i:{_REGISTRY_ROOTS})")
_REGISTRY_RE = re.compile(
    rf"(?i:(?<![A-Za-z0-9_])(?:{_REGISTRY_ROOTS})\\)"
    r"|(?i:\bSOFTWARE\\(?:Microsoft|Classes|Policies|Wow6432Node|Clients)\\)"
    r"|(?i:\bCurrentVersion\\(?:RunOnce|Run|Explorer|Winlogon|Policies|Uninstall|App Paths|Image File Execution Options)(?![A-Za-z0-9_]))"
    r"|(?i:\bCurrentControlSet\\(?:Services|Control)\\)"
    r"|(?i:\\(?:Inproc|Local)Server32\b)|(?i:\bCLSID\\\{)|(?i:\bSYSTEM\\Setup\\)"
)
_IPC_RE = re.compile(
    r"(?P<pipe>(?i:(?<![\w\\/:])\\\\(?:[.?]|[A-Za-z0-9][A-Za-z0-9._\-]*)\\(?:pipe|mailslot)\\))"
    r"|(?P<namespace>(?i:(?<![\w\\/:])\\(?:Device|BaseNamedObjects|KnownDlls|Sessions|RPC Control)\\))"
    r"|(?P<object>(?<![\w\\/:])(?:Global|Local)\\)"
)
# 程序 token + 空白 + 旗标两段一起才是命令行：单个 `net` / `sc` 在文案里遍地都是。
_COMMAND_LINE_RE = re.compile(
    r"(?i:(?<![A-Za-z0-9._\-])(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin"
    r"|schtasks|wmic|vssadmin|bcdedit|netsh|taskkill|reg|msiexec|forfiles|installutil|attrib|icacls|curl|wget|net"
    r"|sc|sh|bash|chmod|nohup|crontab)(?:\.exe)?[ \t]+[-/][A-Za-z?])"
)
# 未知程序只在两种命令形态下认领：usage: 引导的程序名，或正文首个 token 是程序名且紧随选项语法（-x / --word / /x，可带方括号）。
# 不放宽到正文中间：`of -the- manual` 这类文案会把普通词当成程序。
_USAGE_RE = re.compile(r"(?i:\busage:[ \t]+([A-Za-z][\w.\-]*))")
_OPTION_COMMAND_RE = re.compile(r"^[ \t]*([A-Za-z][\w.\-]+)[ \t]+\[?(?:--?[A-Za-z][\w\-]*|/[A-Za-z?])(?![\w\-])")
_SCRIPT_CALL_RE = re.compile(
    r"(?i:\b(iex|invoke-expression|invoke-webrequest|start-process)\b(?:[ \t]+(?=[^\s])|[ \t]*\())"
    r"|(?i:\b(downloadstring|downloadfile|frombase64string)[ \t]*\()"
    r"|(?i:\b(new-object)[ \t]+net\.webclient\b)"
)
_PATH_ANCHOR_RE = re.compile(
    # 盘符只从正文边界或明确的文件 URI 起始，不能跳过乱码前缀截取合法根目录。
    r"(?:(?:(?<![^\s\"'=])|(?i:(?<=file://)|(?<=file:///)))[A-Za-z]:[\\/]"
    r"|\\\\[?.]\\[A-Za-z]:[\\/]|(?i:%[A-Za-z_]{3,}%[\\/]))"
    r"|\\\\[A-Za-z0-9._$\-]{2,}\\|\\\\[?.]\\(?i:UNC)\\"
    r"|\$(?:HOME|TMPDIR|PWD)/"
    r"|(?<![A-Za-z0-9])/(?:usr|etc|var|tmp|opt|home|root|proc|sys|dev|bin|sbin|lib|lib64|mnt|media|srv"
    r"|Applications|Library|System|Users)/"
)
_PATH_SEPARATOR_RE = re.compile(r"[\\/]")
_WINDOWS_PATH_FORM_RE = re.compile(r"^[^\\/]*[A-Za-z]:[\\/]|^\\\\|^%[A-Za-z_]{3,}%[\\/]")
_WINDOWS_PATH_INVALID_RE = re.compile(r'[<>"|?*]')
# 组件校验：根之后至少三个字符；每个组件以字母、数字或 _ . $ ~ % @ { 开头、至少含一个字母或数字、首尾无空白，
# Windows 组件不以句号结尾；. 与 .. 原样放行。机器码里 `H:\]9b`、`x:/.`、`c:\#` 这类盘符乱码由此拒绝。
_PATH_ROOT_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/]|%[A-Za-z_]{3,}%[\\/]|\$(?:HOME|TMPDIR|PWD)/|/)")
_PATH_COMPONENT_START_RE = re.compile(r"[^\W_]|[_.$~%@{]")
_PATH_COMPONENT_ALNUM_RE = re.compile(r"[^\W_]")
_MIN_ROOTED_PATH_CHARS = 3
# 空白隔开的 shell 管道、重定向或参数不属于前一个未加引号的路径。
_PATH_FRAGMENT_END_RE = re.compile(r"[ \t]+(?=[|<>]|[-/][A-Za-z])")
_DIGIT_RUN_RE = re.compile(r"[0-9]+")
# 路径/注册表分支只取前两层：更深的分支不再给独立的覆盖收益。
_BRANCH_DEPTH = 2


def list_text_matches(value: str) -> dict[str, set[str]]:
    """全部已核验的类型（按闭集优先级排列）及各自的覆盖分支；没有语法锚点时只有 other。只供本次排序与覆盖使用。"""
    found: list[tuple[str, str]] = []
    for host, path in _list_urls(value):
        domain = _compute_registrable_domain(host) if _is_registrable_host(host) else host
        found.append((TEXT_CATEGORY_NETWORK, domain))
        # 注册域与首段路径各是一个分支：同域下 `/login` 与 `/upload` 是不同线索，`cdn1` 与 `cdn2` 不是。
        segments = [part for part in path.split("/") if part]
        if segments:
            found.append((TEXT_CATEGORY_NETWORK, f"{domain}/{_DIGIT_RUN_RE.sub('#', segments[0]).lower()}"))
    found.extend((TEXT_CATEGORY_NETWORK, _compute_registrable_domain(host)) for host in _list_hosts(value))
    found.extend((TEXT_CATEGORY_NETWORK, address) for address in _list_ip_addresses(value))
    found.extend((TEXT_CATEGORY_NETWORK, _compute_registrable_domain(host)) for host in _list_email_hosts(value))
    found.extend((TEXT_CATEGORY_COMMAND, match.group(1).lower()) for match in _COMMAND_LINE_RE.finditer(value))
    found.extend((TEXT_CATEGORY_COMMAND, match.group(1).lower())
                 for pattern in (_USAGE_RE, _OPTION_COMMAND_RE) for match in pattern.finditer(value))
    found.extend((TEXT_CATEGORY_COMMAND, match.group(match.lastindex).lower())
                 for match in _SCRIPT_CALL_RE.finditer(value))
    registry_keys = _list_registry_keys(value)
    # 管道与对象命名空间名是对象路径：与文件路径同类，先于文件路径扫描以免被截成文件片段。
    ipc_names = _list_ipc_names(value)
    found.extend((TEXT_CATEGORY_PATH, _compute_path_branch(fragment))
                 for fragment in _list_paths(value, registry_keys + ipc_names) + ipc_names)
    found.extend((TEXT_CATEGORY_REGISTRY, _compute_path_branch(key)) for key in registry_keys)
    matches: dict[str, set[str]] = {}
    for category, branch in found:
        matches.setdefault(category, set()).add(branch)
    if not matches:
        matches[TEXT_CATEGORY_OTHER] = set()
    return {category: matches[category] for category in _TEXT_CATEGORIES if category in matches}


def _compute_path_branch(fragment: str) -> str:
    parts = [_DIGIT_RUN_RE.sub("#", part).lower() for part in _PATH_SEPARATOR_RE.split(fragment) if part.strip()]
    return "\\".join(parts[:_BRANCH_DEPTH])


def _list_hosts(value: str) -> list[str]:
    hosts: list[str] = []
    for host, _ in _list_urls(value):
        if _is_registrable_host(host) and host not in hosts:
            hosts.append(host)
    for match in _BARE_HOST_RE.finditer(value):
        host = match.group(0).removesuffix(".")
        if _is_registrable_host(host) and _passes_bare_host_shape(host, value) and host not in hosts:
            hosts.append(host)
    return hosts


def read_public_suffix(value: str) -> str | None:
    """整条正文就是一个可注册的裸主机名时交回其公共后缀（原文大小写），否则 None；供分组按标签边界折叠。"""
    host = value.lower()
    if not _is_registrable_host(host):
        return None
    suffix = _SUFFIX_INDEX(host).suffix
    return value[len(value) - len(suffix):]


def _is_registrable_host(host: str) -> bool:
    if len(host) > 253 or _HOST_RE.fullmatch(host) is None:
        return False
    parsed = _SUFFIX_INDEX(host)
    return bool(parsed.domain and parsed.suffix)


def _compute_registrable_domain(host: str) -> str:
    parsed = _SUFFIX_INDEX(host)
    return f"{parsed.domain}.{parsed.suffix}"


def _passes_bare_host_shape(host: str, value: str) -> bool:
    # 反写域名的包名（`io.netty.buffer`）把后缀写在最前面，主机名永远写在最后：三段以上且首标签本身是公共后缀时是标识符。
    # 两段的不查：`baidu.cn`、`google.com` 的首标签恰好也是品牌顶级域。
    if host.count(".") >= 2 and _is_registrable_host(f"placeholder.{host.partition('.')[0]}"):
        return False
    parsed = _SUFFIX_INDEX(host)
    if parsed.suffix in _FILE_LIKE_SUFFIXES:
        return bool(parsed.subdomain)
    if len(parsed.suffix) > _SHORT_SUFFIX_CHARS:
        return len(parsed.domain) >= _MIN_BARE_LABEL_CHARS
    # 两字母国家域撞着色器 swizzle、成员访问和英文词（`outside.zw`、`item.at`）：裸写时要么整串就是主机，要么带子域。
    return len(parsed.domain) >= _MIN_BARE_LABEL_CHARS_SHORT_SUFFIX and (host == value.strip().lower() or bool(parsed.subdomain))


def _list_ip_addresses(value: str) -> list[str]:
    addresses: list[str] = []
    for match in _IPV4_RE.finditer(value):
        address = _parse_ip_address(match.group(0))
        if address is not None and address not in addresses:
            addresses.append(address)
    return addresses


def _parse_ip_address(address: str) -> str | None:
    try:
        return str(IPv4Address(address))
    except ValueError:
        # 样本中的候选不是合法地址；不吞掉解析器的其它错误。
        return None


def _list_urls(value: str) -> list[tuple[str, str]]:
    urls: list[tuple[str, str]] = []
    for match in _SCHEME_URL_RE.finditer(value):
        candidate = match.group(0)
        if _URL_INVALID_RE.search(candidate) is not None or _INVALID_PERCENT_RE.search(candidate) is not None:
            continue
        # urlsplit 不执行完整校验，并会删除部分控制字符；上面的原文检查必须先发生。
        try:
            parsed = urlsplit(candidate)
            port = parsed.port
            host = parsed.hostname
        except ValueError:
            continue
        if host is None or parsed.netloc.count("@") > 1:
            continue
        if "@" in parsed.netloc and _URL_USERINFO_RE.fullmatch(parsed.netloc.rsplit("@", 1)[0]) is None:
            continue
        authority = parsed.netloc.rsplit("@", 1)[-1]
        if authority.startswith("["):
            closing = authority.find("]")
            tail = authority[closing + 1:]
            if closing < 0 or (tail and (not tail.startswith(":") or port is None)):
                continue
        elif authority.count(":") > 1:
            continue
        if authority.endswith(":"):
            continue
        host = host.lower().removesuffix(".")
        address = _parse_ip_address(host)
        if host != "localhost" and not _is_registrable_host(host) and address is None:
            continue
        # 方括号只表达 IPv6，不能借解析器的宽容语法包住普通域名或 IPv4。
        if authority.startswith("[") and (address is None or ":" not in address):
            continue
        urls.append((address or host, parsed.path))
    return urls


def _list_email_hosts(value: str) -> list[str]:
    hosts = []
    for match in _EMAIL_RE.finditer(value):
        local = match.group("local")
        host = match.group("host").lower().removesuffix(".")
        if len(local) <= 64 and all(local.split(".")) and _is_registrable_host(host):
            hosts.append(host)
    return hosts


def _extract_named_fragment(value: str, start: int, end: int) -> str:
    # 注册表与 IPC 名称允许文件路径禁用的标点；只解释外部引号和内嵌片段的词边界。
    if start > 0 and value[start - 1] in "\"'":
        closing = value.find(value[start - 1], end)
        if closing >= 0:
            return value[start:closing]
    if value[:start].strip():
        stop = next((index for index in range(end, len(value)) if value[index] in " \t\"'"), len(value))
        return value[start:stop]
    return value[start:]


def _list_registry_keys(value: str) -> list[str]:
    keys: list[str] = []
    for match in _REGISTRY_RE.finditer(value):
        start = match.start()
        while start > 0 and not value[start - 1].isspace() and value[start - 1] not in "\"'":
            start -= 1
        key = _extract_named_fragment(value, start, match.end())
        if _CONTROL_RE.search(key) is not None:
            continue
        parts = key.removeprefix("\\").removesuffix("\\").split("\\")
        if not all(part.strip() and len(part) <= 255 for part in parts):
            continue
        absolute = _REGISTRY_ROOT_RE.fullmatch(parts[0]) is not None
        # HKEY_* 必须命中已知根键，不能用其后的相对键线索挽救一个伪造根键；只有根键没有子键不算注册表锚点。
        if (parts[0].upper().startswith("HKEY_") and not absolute) or (absolute and len(parts) < 2):
            continue
        if key not in keys:
            keys.append(key)
    return keys


def _list_ipc_names(value: str) -> list[str]:
    names: list[str] = []
    for match in _IPC_RE.finditer(value):
        name = _extract_named_fragment(value, match.start(), match.end())
        tail = name[match.end() - match.start():]
        if not tail.strip() or _CONTROL_RE.search(name) is not None:
            continue
        if match.group("object") is not None:
            if "\\" in tail or len(name) > 260:
                continue
        elif match.group("pipe") is not None:
            server = match.group("pipe").split("\\")[2].lower()
            if server not in (".", "?") and (len(server) > 253 or _HOST_RE.fullmatch(server) is None):
                continue
            if len(name) > 256 or ("\\pipe\\" in name.lower() and "\\" in tail):
                continue
            if any(not part.strip() for part in tail.split("\\")):
                continue
        elif any(not part.strip() for part in tail.split("\\")):
            continue
        if name not in names:
            names.append(name)
    return names


def _list_paths(value: str, named_fragments: list[str]) -> list[str]:
    # 已确认的注册表与 IPC 名称、非文件 URL 先按原长度涂成空白，偏移不变，路径扫描不再从中取得片段。
    masked = value
    for fragment in named_fragments:
        masked = masked.replace(fragment, " " * len(fragment))
    masked = _SCHEME_URL_SPAN_RE.sub(
        lambda url: url.group(0) if url.group(0).lower().startswith("file://") else " " * len(url.group(0)), masked)
    paths: list[str] = []
    for match in _PATH_ANCHOR_RE.finditer(masked):
        fragment = _extract_path_fragment(masked, match.start(), match.end())
        if _is_valid_path_fragment(fragment):
            paths.append(fragment)
    for match in _RELATIVE_PATH_RE.finditer(_SCHEME_URL_SPAN_RE.sub(lambda url: " " * len(url.group(0)), masked)):
        start = match.start()
        # 连同前面的目录组件检查，不能从非法路径中截一个合法文件名绕过校验。
        while start > 0 and not masked[start - 1].isspace() and masked[start - 1] not in "\"'":
            start -= 1
        fragment = _extract_path_fragment(masked, start, match.end())
        if _PATH_ANCHOR_RE.match(fragment) is None and _is_valid_path_fragment(fragment):
            paths.append(fragment)
    return paths


def _extract_path_fragment(value: str, start: int, end: int) -> str:
    if start > 0 and value[start - 1] in "\"'":
        closing = value.find(value[start - 1], end)
        # 原始扫描可能只取得单侧引号；不把外部引号当作路径组件，也不要求还原完整命令。
        if closing >= 0:
            return value[start:closing]
    boundary = _PATH_FRAGMENT_END_RE.search(value, end)
    stop = boundary.start() if boundary is not None else len(value)
    if value[:start].strip():
        # 内嵌的未加引号路径按词边界提取；独立路径允许组件内有空格。
        stop = next((index for index in range(end, stop) if value[index].isspace()), stop)
    return value[start:stop].rstrip()


def _is_valid_path_fragment(value: str) -> bool:
    if not value or _CONTROL_RE.search(value) is not None:
        return False
    windows = _WINDOWS_PATH_FORM_RE.search(value) is not None or "\\" in value
    # 命名空间前缀中的问号不是文件名字符；其后的各组件仍须检查。
    path = value[4:] if value.startswith(("\\\\?\\", "\\\\.\\")) else value
    if windows and _WINDOWS_PATH_INVALID_RE.search(path) is not None:
        return False
    root = _PATH_ROOT_RE.match(path)
    rest = path[root.end():] if root is not None else path
    if root is not None and len(rest) < _MIN_ROOTED_PATH_CHARS:
        return False
    components = [component for component in _PATH_SEPARATOR_RE.split(rest) if component]
    if not components:
        return False
    for index, component in enumerate(components):
        if component in (".", ".."):
            continue
        name = component
        if windows and index == len(components) - 1:
            # 冒号只允许在最后一个组件描述命名流：file:stream 或 file:stream:type（含 file::$DATA）。
            stream = component.split(":")
            if not (len(stream) == 1 or (len(stream) in (2, 3) and stream[0] and stream[-1])):
                return False
            name = stream[0]
        elif windows and ":" in component:
            return False
        if (_PATH_COMPONENT_START_RE.match(name) is None or _PATH_COMPONENT_ALNUM_RE.search(name) is None
                or name != name.strip() or (windows and name.endswith("."))):
            return False
    return True
