#!/usr/bin/env bash
#==============================================================
# 磐盾（Bulwark）一键安装脚本
# 用法：curl -fsSL https://raw.githubusercontent.com/derkechen/bulwark/main/install/install.sh | sudo bash
# 职责：检测架构 → 下载发布二进制 → 安装到 /usr/local/bin → 执行 bulwark install
#==============================================================
set -euo pipefail

REPO="derkechen/bulwark"
BIN_NAME="bulwark"
INSTALL_DIR="/usr/local/bin"
FALLBACK_VERSION="v2.0.0"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log()  { echo -e "${GREEN}[磐盾]${NC} $*"; }
warn() { echo -e "${YELLOW}[警告]${NC} $*"; }
err()  { echo -e "${RED}[错误]${NC} $*" >&2; }

# --- 权限检查 ---
if [ "$(id -u)" -ne 0 ]; then
    err "请以 root 运行：curl -fsSL <url> | sudo bash"
    exit 1
fi

# --- 平台检测 ---
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
if [ "$OS" != "linux" ]; then
    err "磐盾仅支持 Linux（当前: $OS）"
    exit 1
fi
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64)  GOARCH="amd64" ;;
    aarch64|arm64) GOARCH="arm64" ;;
    *) err "不支持的架构: $ARCH"; exit 1 ;;
esac

# --- 下载工具检测 ---
if command -v curl >/dev/null 2>&1; then
    fetch()     { curl -fsSL "$1" -o "$2"; }
    fetch_url() { curl -fsSL "$1"; }
elif command -v wget >/dev/null 2>&1; then
    fetch()     { wget -qO "$2" "$1"; }
    fetch_url() { wget -qO- "$1"; }
else
    err "需要 curl 或 wget，请先安装"
    exit 1
fi

# --- 获取最新版本号 ---
log "检测最新版本..."
VERSION="$(fetch_url "https://api.github.com/repos/${REPO}/releases/latest" \
    | grep '"tag_name"' | head -n1 | sed -E 's/.*"tag_name":[[:space:]]*"([^"]+)".*/\1/' || true)"
if [ -z "${VERSION:-}" ]; then
    warn "无法获取最新版本，回退到 ${FALLBACK_VERSION}"
    VERSION="$FALLBACK_VERSION"
fi
log "目标版本: $VERSION ($OS/$GOARCH)"

# --- 下载二进制 ---
ASSET="${BIN_NAME}-${OS}-${GOARCH}"
URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

log "下载: $URL"
if ! fetch "$URL" "${TMP}/${BIN_NAME}"; then
    err "下载失败，请检查网络连接或版本 ${VERSION} 是否存在该产物"
    exit 1
fi

# --- 安装到 /usr/local/bin ---
install -m 0755 "${TMP}/${BIN_NAME}" "${INSTALL_DIR}/${BIN_NAME}"
log "已安装到 ${INSTALL_DIR}/${BIN_NAME}"

# --- 执行内置安装（目录/配置/systemd/xdb/启动） ---
log "执行安装配置..."
"${INSTALL_DIR}/${BIN_NAME}" install

log "安装完成！访问 Web 面板：http://<服务器IP>:9090（登录密码见上方输出或 journalctl -u bulwark）"
