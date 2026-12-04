# Analyst 2.0 部署指南

本文说明如何在 Ubuntu 24.04 x86_64 上安装、启动和维护 Analyst 2.0。功能介绍与界面预览见 [README](readme.md)。

## 选择安装方式

| 方式 | 适用场景 | 入口 |
|---|---|---|
| 源码安装 | 在运行机器安装 Python 依赖并构建前端 | [源码安装](#源码安装) |
| 部署包安装 | 在准备机器构建前端，将源码与运行组件一起搬到目标机 | [部署包安装](#部署包安装) |

后端使用普通用户运行。源码安装需要 Python 3.12、Node.js 和 npm；部署包的目标机不需要 Node.js、JDK、.NET SDK 或组件编译工具链。Python 依赖安装需要访问 PyPI。

## 运行组件与 IDA

配套组件放在项目内的 `runtime-deps/tools/`。程序按项目位置读取它们，移动项目时应保留目录结构。

| 组件 | 用途与配套资源 |
|---|---|
| `diec`、`die-data/` | 文件类型、编译器、壳及库识别；规则库随工具一起使用 |
| `7zz`、`unrar`、`unpack200` | 归档、安装器及 Pack200 内容提取 |
| `upx`、`upx-elf-recovery` | UPX 解包与适用 ELF 的恢复 |
| `osslsigncode`、`osslsigncode-data/` | Authenticode 验签与证书信任库 |
| `jadx`、`jadx-data/`、`apksigner`、`android-data/` | Android 反编译与 APK 签名处理 |
| `ilspycmd`、`ilspy-data/`、`de4dotEx`、`de4dot-data/` | .NET 反编译与去混淆 |
| `java-runtime/`、`dotnet-runtime/` | 随组件使用的 Java 与 .NET 运行时 |
| `emulate-counter.so`、`emulate-entropy.bin`、`emulate-environments/` | Windows 代码仿真的原生组件与环境资源 |
| `ida/plugins/analyst_funcsig.so`、`ida/funcsig/` | IDA 自定义函数签名插件及签名库 |

使用基线系统 DLL 的仿真方式时，将所需映像放到 `runtime-deps/tools/emulate-dlls/x86/` 与 `x64/`；映像版本和架构对应关系见 [系统 DLL 配置](src/third-party/emulate/tools/system_dlls.json)。目录需要包含实际文件，不能指向准备机器上的绝对路径。选择环境映像时，配套数据位于 `emulate-environments/`。

IDA Pro / IDALib 需要自行安装并提供有效许可证：

1. 将与配套插件匹配的 IDA Pro 9.3 安装内容放入 `runtime-deps/tools/ida/`，保留其中已有的 `plugins/analyst_funcsig.so` 与 `funcsig/`。
2. 使用后续运行服务的账号接受 IDA EULA，并在该账号的 `~/.idapro/` 保留 `ida.reg` 和 `idapro.hexlic`。注册表中的许可证路径应对应当前机器。
3. 安装该 IDA 发行包 `idalib/python/` 下的 Python wheel，命令见下文。

组件的许可证说明随组件目录提供。个人 IDA 许可证在部署机器上配置。

## 源码安装

安装宿主依赖并获取源码：

```bash
sudo apt-get update
sudo apt-get install --yes python3.12 python3.12-venv libqt5script5 libqt5core5t64 \
  libicu74 libdouble-conversion3 libpcre2-16-0 libglib2.0-0t64 libssl3t64 \
  libcurl4t64 libstdc++6 bubblewrap apparmor

git clone https://github.com/0xkbot/Analyst_2.0.git
cd Analyst_2.0
```

准备好上述 IDA 安装与用户配置后，安装 Python 依赖并构建前端。构建机器需要已安装 Node.js 和 npm。

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e .
.venv/bin/python -m pip install runtime-deps/tools/ida/idalib/python/idapro-*.whl
npm --prefix src/analyst/frontend ci
npm --prefix src/analyst/frontend run build
```

每轮分析通过系统 `/usr/bin/bwrap` 创建独立的临时目录视图和 PID 命名空间。在 Ubuntu 24.04 上安装配套 AppArmor 策略：

```bash
sudo install -m 0644 deploy/bwrap-userns-restrict /etc/apparmor.d/bwrap-userns-restrict
sudo rm -f /etc/apparmor.d/disable/bwrap-userns-restrict
sudo /usr/sbin/apparmor_parser --replace /etc/apparmor.d/bwrap-userns-restrict
```

创建账号并启动服务。创建账号时在终端输入口令：

```bash
.venv/bin/python -m analyst.web.cli create-user --data-root "$PWD/data" --username admin
.venv/bin/python -m analyst.web --serve --data-root "$PWD/data" --host 127.0.0.1 --port 8080
```

浏览器打开 <http://127.0.0.1:8080>。登录后在“设置 → LLM 接入配置”保存模型地址、名称、密钥和协议方言，并设置模型上下文与计价参数，然后上传样本开始分析。

## 部署包安装

### 准备机器

准备机器与目标机均使用 Ubuntu 24.04 x86_64。准备机器上需要完整的运行组件、IDA 安装，以及服务账号 `~/.idapro/` 下的注册表和许可证。

```bash
bash deploy/pack.sh /tmp/analyst-2.tar
```

脚本构建前端，并将源码、前端产物与运行组件打入 `project/`；将当前账号的 IDA 注册表和许可证放入包内的 `idapro/`，包根另附 `install.sh`。部署包包含个人许可证，应直接传给自己的目标机器。

### 目标机器

以运行服务的普通用户操作，该账号需要 sudo 权限。先安装“源码安装”中列出的宿主 apt 依赖，再将部署包放到目标机，例如 `$HOME/analyst-2.tar`。

```bash
cd "$HOME"
tar -xf analyst-2.tar install.sh
bash install.sh "$HOME/analyst-2.tar" "$HOME/analyst-2" "$HOME/analyst-data" 0.0.0.0 8080
sudo loginctl enable-linger "$USER"
systemctl --user enable --now analyst-2.service
```

项目根使用空目录。安装脚本解包、安装 Python 依赖和 IDA Python 绑定，加载 AppArmor 策略，并生成 user-systemd 单元。账号信息会显示在安装输出中，首次登录后修改口令；已有同名账号的口令保持原值。

省略监听参数时，安装脚本使用 `0.0.0.0:8080`；只供本机访问时传入 `127.0.0.1 8080`。

## 服务与账号管理

```bash
systemctl --user status analyst-2.service
systemctl --user restart analyst-2.service
systemctl --user stop analyst-2.service
journalctl --user -u analyst-2.service -n 100 --no-pager
```

账号命令使用与服务相同的数据根：

```bash
.venv/bin/python -m analyst.web.cli create-user --data-root /path/to/data --username analyst
.venv/bin/python -m analyst.web.cli reset-user-password --data-root /path/to/data --username analyst
.venv/bin/python -m analyst.web.cli delete-user --data-root /path/to/data --username analyst
```

删除账号同时删除其分析记录和对应文件。

| 服务参数 | 含义 |
|---|---|
| `--data-root` | 账号、数据库、样本、分析归档和日志的位置；必填 |
| `--host`、`--port` | 监听地址与端口，默认 `0.0.0.0:8080` |
| `--max-concurrent-analyses` | 同时运行的分析任务数，默认 5 |

systemd 单元位于 `~/.config/systemd/user/analyst-2.service`，使用普通用户、`UMask=0077`，整棵服务进程树的内存上限为 80%、任务数上限为 4096。修改单元参数后执行 `systemctl --user daemon-reload`，再重启服务。

## 更新与运行问题

部署更新继续使用原服务账号和数据根，将新包安装到新的空项目目录。安装脚本会更新 systemd 单元中的项目路径，完成后重启 `analyst-2.service`。数据根中的 `analyst.sqlite3`、`analyses/` 与 `logs/` 分别保存数据库、分析材料和系统日志，迁移部署时一起保留。

启动时缺少外部工具、签名资源或 IDA Python 绑定，服务会以状态码 3 退出。查看 `<data-root>/logs/` 当日 JSONL 日志中的具体缺项；systemd 日志可查看解释器和进程启动错误。IDA 的许可证与 EULA 问题由 IDA worker 返回，使用运行服务的账号处理其 `~/.idapro/` 配置。

样本与分析归档保存在部署机器上；调查所需的材料和工具结果会发送到所配置的模型服务。使用问题可提交到 [GitHub Issues](https://github.com/0xkbot/Analyst_2.0/issues)。
