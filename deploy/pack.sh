#!/usr/bin/env bash
# 在本机打出一份全量部署包，目标机用 deploy/install.sh 安装。
# 包内 project/ 是源码树、现场构建的前端 dist 与整份 runtime-deps（可执行件全部取本机编译好的成品，目标机不重建）；
# idapro/ 是服务账号 ~/.idapro 要放的两个文件：本机已接受 EULA 的 ida.reg 与许可证。许可证只走用户目录，不随 runtime-deps 分发。
# 包根另放一份 install.sh，目标机不必先解开 project/ 就能取到安装脚本。

set -Eeuo pipefail

SOURCE_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
OUTPUT="${1:?用法: pack.sh <输出 tar 路径>}"

npm --prefix "$SOURCE_ROOT/src/analyst/frontend" ci
npm --prefix "$SOURCE_ROOT/src/analyst/frontend" run build

stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/analyst-pack.XXXXXX")"
trap 'rm -rf -- "$stage_dir"' EXIT
mkdir -p "$stage_dir/idapro"
cp "$HOME/.idapro/ida.reg" "$stage_dir/idapro/ida.reg"
cp "$HOME/.idapro/idapro.hexlic" "$stage_dir/idapro/idapro.hexlic"
cp "$SOURCE_ROOT/deploy/install.sh" "$stage_dir/install.sh"

# 排除项按根锚定；__pycache__ 不锚定。S 标志让 transform 不碰符号链接目标。
tar -cf "$OUTPUT" \
  --transform='s,^\./,project/,S' \
  --anchored \
  --exclude=./.git --exclude=./.venv --exclude=./build --exclude=./analyst.egg-info \
  --exclude=./.mypy_cache --exclude=./.ruff_cache --exclude=./.runtime --exclude=./data --exclude=./ida-home \
  --exclude=./third-party \
  --exclude=./src/analyst/frontend/node_modules \
  --exclude=./runtime-deps/tools/osslsigncode-data/trust-store/downloads \
  --exclude=./runtime-deps/tools/osslsigncode-data/trust-store/cache \
  --exclude=./runtime-deps/tools/osslsigncode-data/trust-store/.sync.lock \
  --exclude=./runtime-deps/tools/ida/idapro.hexlic \
  --no-anchored --exclude=__pycache__ \
  -C "$SOURCE_ROOT" . \
  -C "$stage_dir" idapro install.sh

echo "已写出 $OUTPUT"
