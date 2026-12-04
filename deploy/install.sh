#!/usr/bin/env bash
# 以服务账号在目标机运行：解开部署包，安装 bubblewrap 与 AppArmor 策略，建项目解释器，放 IDA 许可证与注册表，写 user 单元，过装配闸。
# bubblewrap 的宿主安装与策略加载通过 sudo 执行；后端仍由普通用户运行。
# 项目根与数据根只在这里以参数定下；项目内所有路径都从包位置相对推出，单元文本也只由本脚本持有。
# 退出码：2 参数或目标目录不符合要求；3 宿主 apt 包缺失或装配闸未通过（与服务本身的退出码 3 同义：运维修复后再来）。

set -Eeuo pipefail

if [ $# -lt 3 ] || [ $# -gt 5 ]; then
  echo "用法: install.sh <部署包.tar> <project-root> <data-root> [host] [port]" >&2
  exit 2
fi
PACKAGE="$(realpath -e -- "$1")"
PROJECT_ROOT="$(realpath -m -- "$2")"
DATA_ROOT="$(realpath -m -- "$3")"
HOST="${4:-0.0.0.0}"
PORT="${5:-8080}"

# ── 宿主前置：目标机只需这些共享库与解释器，编译工具链、JDK、dotnet SDK、Node 都不需要 ──
# diec 依赖 Qt5Core / Qt5Script / ICU 74；osslsigncode 依赖 libssl3 / libcurl4；cxxfilt 经 ctypes 调 libstdc++。
REQUIRED_PACKAGES=(python3.12 python3.12-venv libqt5script5 libqt5core5t64 libicu74 libdouble-conversion3
                   libpcre2-16-0 libglib2.0-0t64 libssl3t64 libcurl4t64 libstdc++6)
missing_packages=()
for package in "${REQUIRED_PACKAGES[@]}"; do
  if [ "$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null)" != "installed" ]; then
    missing_packages+=("$package")
  fi
done
if [ ${#missing_packages[@]} -gt 0 ]; then
  echo "缺少宿主包: ${missing_packages[*]}" >&2
  echo "先执行: sudo apt install ${missing_packages[*]}" >&2
  exit 3
fi

# ── 解包：全量安装只进空目录，不覆盖旧部署 ──
if [ -e "$PROJECT_ROOT" ] && [ -n "$(ls -A -- "$PROJECT_ROOT")" ]; then
  echo "项目根 $PROJECT_ROOT 已存在且非空；全量安装不覆盖旧部署，请换目录或先清空" >&2
  exit 2
fi
mkdir -p -- "$PROJECT_ROOT" "$HOME/.idapro" "$HOME/.config/systemd/user"
tar -xf "$PACKAGE" -C "$PROJECT_ROOT" --strip-components=1 project
tar -xf "$PACKAGE" -C "$HOME/.idapro" --strip-components=1 idapro

# ── 每轮 engine 的 /tmp 与 PID 命名空间：只给系统 bwrap 放行 userns，保留宿主全局限制 ──
sudo apt-get install --yes bubblewrap apparmor
sudo install -m 0644 "$PROJECT_ROOT/deploy/bwrap-userns-restrict" /etc/apparmor.d/bwrap-userns-restrict
sudo rm -f /etc/apparmor.d/disable/bwrap-userns-restrict
sudo /usr/sbin/apparmor_parser --replace /etc/apparmor.d/bwrap-userns-restrict

# ── 项目解释器：editable 安装登记 src/ 与 src/third-party 的全部包；idapro wheel 取包内 IDA 自带的那份 ──
PROJECT_PYTHON="$PROJECT_ROOT/.venv/bin/python"
python3.12 -m venv "$PROJECT_ROOT/.venv"
"$PROJECT_PYTHON" -m pip install --quiet --upgrade pip
"$PROJECT_PYTHON" -m pip install --quiet -e "$PROJECT_ROOT"
"$PROJECT_PYTHON" -m pip install --quiet "$PROJECT_ROOT"/runtime-deps/tools/ida/idalib/python/idapro-*.whl

# ── user 单元：围栏各项的取舍见 OPS.md「systemd user 单元」 ──
cat > "$HOME/.config/systemd/user/analyst-2.service" <<UNIT
[Unit]
Description=Analyst 2.0 web service
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$PROJECT_ROOT
ExecStart=$PROJECT_PYTHON -m analyst.web --serve --data-root $DATA_ROOT --host $HOST --port $PORT
UMask=0077
Restart=on-failure
RestartSec=3
RestartPreventExitStatus=3
KillSignal=SIGTERM
TimeoutStopSec=infinity
NoNewPrivileges=yes
RestrictSUIDSGID=yes
RestrictNamespaces=user mnt pid
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
MemoryMax=80%
TasksMax=4096

[Install]
WantedBy=default.target
UNIT
systemctl --user daemon-reload

# ── 装配闸：外部二进制、DIEC 自定义规则与 idapro 逐件确认；缺件写入 $DATA_ROOT/logs/<日期>.jsonl ──
if ! "$PROJECT_PYTHON" -m analyst.web --check --data-root "$DATA_ROOT"; then
  echo "装配闸未通过，缺件见 $DATA_ROOT/logs/ 当日系统日志" >&2
  exit 3
fi

# ── 默认账号 admin / admin123；已存在时 CLI 返回 2，保持原口令，安装继续 ──
DEFAULT_USERNAME="admin"
DEFAULT_PASSWORD="admin123"
account_status=0
"$PROJECT_PYTHON" -m analyst.web.cli create-user --data-root "$DATA_ROOT" \
  --username "$DEFAULT_USERNAME" --password "$DEFAULT_PASSWORD" || account_status=$?
if [ "$account_status" -ne 0 ] && [ "$account_status" -ne 2 ]; then
  echo "默认账号创建失败，退出码 $account_status，现场见 $DATA_ROOT/logs/ 当日系统日志" >&2
  exit "$account_status"
fi

cat <<NEXT
安装完成。默认账号 $DEFAULT_USERNAME / $DEFAULT_PASSWORD 已就绪（已存在则保持原口令）；登录后请立即修改口令，
或用 $PROJECT_PYTHON -m analyst.web.cli reset-user-password --data-root $DATA_ROOT --username $DEFAULT_USERNAME 重置。
接下来由操作者执行：
  1. 让服务账号的 user 单元在未登录时也运行（需要 root 一次）：
     sudo loginctl enable-linger $USER
  2. 启动并开机自启：
     systemctl --user enable --now analyst-2.service
NEXT
