#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CLI_PATH="$REPO_ROOT/bin/remote-assist.mjs"

OS_NAME="$(uname -s 2>/dev/null || echo Unknown)"

print_node_install_hint() {
  if [ "$OS_NAME" = "Darwin" ]; then
    echo "  安装命令 (macOS): brew install node"
  elif command -v apt-get >/dev/null 2>&1; then
    echo "  安装命令 (Debian/Ubuntu): curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash - && sudo apt-get install -y nodejs"
  elif command -v dnf >/dev/null 2>&1; then
    echo "  安装命令 (RHEL/Fedora/Rocky): sudo dnf install -y nodejs"
  elif command -v pacman >/dev/null 2>&1; then
    echo "  安装命令 (Arch): sudo pacman -S --noconfirm nodejs"
  else
    echo "  请前往 https://nodejs.org/ 安装 Node.js 20 LTS 或更高版本"
  fi
}

print_python_install_hint() {
  if [ "$OS_NAME" = "Darwin" ]; then
    echo "  安装命令 (macOS): brew install python@3.12"
  elif command -v apt-get >/dev/null 2>&1; then
    echo "  安装命令 (Debian/Ubuntu): sudo apt-get update && sudo apt-get install -y python3"
  elif command -v dnf >/dev/null 2>&1; then
    echo "  安装命令 (RHEL/Fedora/Rocky): sudo dnf install -y python3"
  elif command -v pacman >/dev/null 2>&1; then
    echo "  安装命令 (Arch): sudo pacman -S --noconfirm python"
  else
    echo "  请安装 Python 3.10 或更高版本 (https://www.python.org/downloads/)"
  fi
}

echo "=============================================="
echo "  Remote MCP Assist v3.0 安装检测 (macOS/Linux)"
echo "  Antigravity 专属 · 按需启动 · 绝不开机自启"
echo "=============================================="
echo ""

# 1. Check Node.js >= 20
NODE_BIN="$(command -v node || true)"
NODE_OK=0
NODE_VER=""
if [ -n "$NODE_BIN" ]; then
  NODE_VER="$("$NODE_BIN" -v 2>/dev/null || true)"
  NODE_MAJOR="$(printf '%s' "$NODE_VER" | sed -E 's/^v?([0-9]+).*/\1/')"
  if [ -n "$NODE_MAJOR" ] && [ "$NODE_MAJOR" -ge 20 ] 2>/dev/null; then
    NODE_OK=1
  fi
fi

if [ "$NODE_OK" -ne 1 ]; then
  echo "[ERR] 未检测到 Node.js >= 20（当前: ${NODE_VER:-未安装}）"
  print_node_install_hint
  exit 1
fi
echo "[OK] Node.js: $NODE_VER ($NODE_BIN)"

# 2. Check Python >= 3.10 (required for local LAN relay; optional for self-hosted server mode)
PY_BIN=""
PY_VER=""
for candidate in "${REMOTE_ASSIST_PYTHON:-}" python3 python; do
  [ -z "$candidate" ] && continue
  resolved="$(command -v "$candidate" 2>/dev/null || true)"
  [ -z "$resolved" ] && continue
  ver="$("$resolved" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}") if sys.version_info >= (3, 10) else sys.exit(1)' 2>/dev/null || true)"
  if [ -n "$ver" ]; then
    PY_BIN="$resolved"
    PY_VER="$ver"
    break
  fi
done

if [ -n "$PY_BIN" ]; then
  echo "[OK] Python:  $PY_VER ($PY_BIN)"
else
  echo "[WARN] 未检测到 Python >= 3.10（本地局域网直连需要 Python；仅连接自备服务器可继续）"
  print_python_install_hint
fi

echo ""

if [ "${1:-}" = "--check-only" ]; then
  echo "环境检测完成（--check-only 模式，未启动交互向导）。"
  exit 0
fi

if [ ! -f "$CLI_PATH" ]; then
  echo "[ERR] 找不到 CLI 入口文件: $CLI_PATH" >&2
  exit 1
fi

exec "$NODE_BIN" "$CLI_PATH" setup "$@"
