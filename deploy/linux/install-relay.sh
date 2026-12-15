#!/usr/bin/env bash
# Remote MCP Assist v3.0 — Linux 裸机 systemd 一键部署脚本
# 支持双路径：
#   1) 有域名反代模式：--domain assist.example.com（仅监听 127.0.0.1:<port>，RELAY_TRUST_PROXY=true）
#   2) 无域名纯 IP 模式：不传 --domain（或传 --ip <公网IP>，监听 0.0.0.0:<port>，RELAY_TRUST_PROXY=false）

set -euo pipefail

INSTALL_DIR="/opt/remote-mcp-assist"
TEMPLATE_DIR="${INSTALL_DIR}/templates"
ENV_FILE="${INSTALL_DIR}/relay.env"
SERVICE_NAME="remote-mcp-assist.service"
SERVICE_DEST="/etc/systemd/system/${SERVICE_NAME}"
SERVICE_USER="remote-assist"

DOMAIN=""
PUBLIC_IP=""
PORT="19443"
CUSTOM_TOKEN=""
NON_INTERACTIVE="false"

usage() {
    cat <<'EOF'
Remote MCP Assist v3.0 — Linux 中转服务端一键安装脚本

用法：
  sudo bash deploy/linux/install-relay.sh [选项]

选项：
  --domain <域名>      启用域名反代模式（例：--domain assist.example.com）
                       监听 127.0.0.1:<port>，启用 RELAY_TRUST_PROXY=true
  --ip <公网IP>        启用纯 IP 直连模式并指定公网 IP（例：--ip 203.0.113.10）
                       监听 0.0.0.0:<port>，启用 RELAY_TRUST_PROXY=false
  --port <端口>        监听端口，默认 19443（范围 1-65535）
  --token <密钥>       自定义管理员密钥（至少 16 位；不填则自动生成 64 位随机十六进制）
  -y, --non-interactive  非交互模式（未传 --domain 时自动探测公网 IP 走纯 IP 模式）
  -h, --help           显示本帮助信息

示例：
  # 交互式安装（按提示输入域名或直接回车走纯 IP）
  sudo bash deploy/linux/install-relay.sh

  # 无域名纯 IP 一行部署（自动探测公网 IP）
  sudo bash deploy/linux/install-relay.sh -y

  # 指定公网 IP 与端口
  sudo bash deploy/linux/install-relay.sh --ip 203.0.113.10 --port 19443

  # 有域名反代部署（配合 Nginx / Caddy / 宝塔 / 1Panel / Cloudflare）
  sudo bash deploy/linux/install-relay.sh --domain assist.example.com
EOF
}

log_info() {
    printf '[INFO] %s\n' "$*"
}

log_warn() {
    printf '[WARN] %s\n' "$*" >&2
}

log_err() {
    printf '[ERROR] %s\n' "$*" >&2
}

normalize_domain() {
    local raw="$1"
    raw="${raw#https://}"
    raw="${raw#http://}"
    raw="${raw%%/*}"
    printf '%s' "$raw"
}

validate_port() {
    local p="$1"
    if ! [[ "$p" =~ ^[0-9]+$ ]] || (( p < 1 || p > 65535 )); then
        log_err "无效端口：${p}（必须为 1-65535 之间的整数）"
        exit 1
    fi
}

find_python() {
    local candidate
    for candidate in python3 python3.13 python3.12 python3.11 python3.10; do
        if command -v "$candidate" >/dev/null 2>&1; then
            local bin_path
            bin_path="$(command -v "$candidate")"
            if "$bin_path" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
                printf '%s' "$bin_path"
                return 0
            fi
        fi
    done
    return 1
}

detect_public_ip() {
    local ip=""
    local url
    if command -v curl >/dev/null 2>&1; then
        for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://ipv4.icanhazip.com"; do
            ip="$(curl -4fsS --max-time 4 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
            if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
                printf '%s' "$ip"
                return 0
            fi
        done
    elif command -v wget >/dev/null 2>&1; then
        for url in "https://api.ipify.org" "https://ipv4.icanhazip.com"; do
            ip="$(wget -4qO- --timeout=4 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
            if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
                printf '%s' "$ip"
                return 0
            fi
        done
    fi

    if command -v ip >/dev/null 2>&1; then
        ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
        if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            printf '%s' "$ip"
            return 0
        fi
    fi

    if command -v hostname >/dev/null 2>&1; then
        ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
        if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            printf '%s' "$ip"
            return 0
        fi
    fi

    return 1
}

read_existing_token() {
    if [[ -f "$ENV_FILE" ]]; then
        local existing
        existing="$(grep -E '^RELAY_ADMIN_TOKEN=' "$ENV_FILE" 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d '\r\n' || true)"
        if [[ "${#existing}" -ge 16 ]]; then
            printf '%s' "$existing"
            return 0
        fi
    fi
    return 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain)
            [[ $# -ge 2 ]] || { log_err "--domain 缺少参数"; exit 1; }
            DOMAIN="$(normalize_domain "$2")"
            shift 2
            ;;
        --ip)
            [[ $# -ge 2 ]] || { log_err "--ip 缺少参数"; exit 1; }
            PUBLIC_IP="$2"
            shift 2
            ;;
        --port)
            [[ $# -ge 2 ]] || { log_err "--port 缺少参数"; exit 1; }
            PORT="$2"
            shift 2
            ;;
        --token)
            [[ $# -ge 2 ]] || { log_err "--token 缺少参数"; exit 1; }
            CUSTOM_TOKEN="$2"
            shift 2
            ;;
        -y|--non-interactive)
            NON_INTERACTIVE="true"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            log_err "未知参数：$1"
            usage >&2
            exit 1
            ;;
    esac
done

validate_port "$PORT"

if [[ -n "$DOMAIN" && -n "$PUBLIC_IP" ]]; then
    log_err "--domain 与 --ip 不能同时指定，请二选一。"
    exit 1
fi

if [[ -n "$CUSTOM_TOKEN" && "${#CUSTOM_TOKEN}" -lt 16 ]]; then
    log_err "--token 长度不能少于 16 个字符。"
    exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
    log_err "请使用 root 权限运行，例如：sudo bash deploy/linux/install-relay.sh"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

for req_file in \
    "${REPO_ROOT}/relay/relay_server.py" \
    "${REPO_ROOT}/probe/helper.ps1" \
    "${REPO_ROOT}/probe/helper.py" \
    "${SCRIPT_DIR}/${SERVICE_NAME}"; do
    if [[ ! -f "$req_file" ]]; then
        log_err "缺少必需文件：${req_file}（请在完整仓库目录中执行本脚本）"
        exit 1
    fi
done

if ! PYTHON_BIN="$(find_python)"; then
    log_err "未找到 Python 3.10 及以上版本。"
    cat >&2 <<'EOF'
请先安装 Python 3.10+ 后重试：
  Debian / Ubuntu: sudo apt update && sudo apt install -y python3
  Rocky / Alma:    sudo dnf install -y python3.11
  Arch Linux:      sudo pacman -S --noconfirm python
EOF
    exit 1
fi

PY_VER="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
log_info "检测到 Python ${PY_VER}：${PYTHON_BIN}"

if [[ -z "$DOMAIN" && -z "$PUBLIC_IP" && "$NON_INTERACTIVE" != "true" && -t 0 ]]; then
    printf '\n'
    printf '请选择部署方式：\n'
    printf '  - 有域名（配合 Nginx / Caddy / 宝塔 / 1Panel / Cloudflare HTTPS）：请输入域名（如 assist.example.com）\n'
    printf '  - 无域名纯 IP 直连（最快捷，30 秒上线）：直接按回车留空\n'
    read -r -p "域名 [留空走纯 IP 模式]: " input_domain
    DOMAIN="$(normalize_domain "${input_domain:-}")"
fi

if [[ -n "$DOMAIN" ]]; then
    DEPLOY_MODE="domain"
    RELAY_HOST="127.0.0.1"
    RELAY_PUBLIC_URL="https://${DOMAIN}"
    RELAY_TRUST_PROXY="true"
    log_info "部署模式：域名反代模式（${RELAY_PUBLIC_URL}，仅监听 ${RELAY_HOST}:${PORT}）"
else
    DEPLOY_MODE="ip"
    RELAY_HOST="0.0.0.0"
    RELAY_TRUST_PROXY="false"

    if [[ -z "$PUBLIC_IP" ]]; then
        detected_ip="$(detect_public_ip || true)"
        if [[ "$NON_INTERACTIVE" != "true" && -t 0 ]]; then
            if [[ -n "$detected_ip" ]]; then
                read -r -p "检测到公网/本机 IP 为 [${detected_ip}]，回车确认或输入其他 IP: " input_ip
                PUBLIC_IP="${input_ip:-$detected_ip}"
            else
                read -r -p "未能自动探测公网 IP，请输入服务器公网 IP（留空则按请求 Host 自动拼装）: " input_ip
                PUBLIC_IP="${input_ip:-}"
            fi
        else
            PUBLIC_IP="$detected_ip"
        fi
    fi

    if [[ -n "$PUBLIC_IP" ]]; then
        if [[ "$PUBLIC_IP" == *:* && "$PUBLIC_IP" != \[*\] ]]; then
            RELAY_PUBLIC_URL="http://[${PUBLIC_IP}]:${PORT}"
        else
            RELAY_PUBLIC_URL="http://${PUBLIC_IP}:${PORT}"
        fi
        log_info "部署模式：无域名纯 IP 直连（${RELAY_PUBLIC_URL}，监听 ${RELAY_HOST}:${PORT}）"
    else
        RELAY_PUBLIC_URL=""
        log_warn "未能探测公网 IP，将留空 RELAY_PUBLIC_URL（服务端会自动按请求 Host 拼装邀请链接）。"
    fi
fi

if [[ -n "$CUSTOM_TOKEN" ]]; then
    ADMIN_TOKEN="$CUSTOM_TOKEN"
    log_info "已使用自定义的 RELAY_ADMIN_TOKEN。"
elif existing_token="$(read_existing_token)"; then
    ADMIN_TOKEN="$existing_token"
    log_info "检测到已有配置，保留原 RELAY_ADMIN_TOKEN（如需更换请传入 --token）。"
else
    ADMIN_TOKEN="$("$PYTHON_BIN" -c 'import secrets; print(secrets.token_hex(32))')"
    log_info "已自动生成 64 位随机 RELAY_ADMIN_TOKEN。"
fi

if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    nologin_shell="/usr/sbin/nologin"
    [[ -x "$nologin_shell" ]] || nologin_shell="/sbin/nologin"
    [[ -x "$nologin_shell" ]] || nologin_shell="/bin/false"
    useradd --system --no-create-home --shell "$nologin_shell" "$SERVICE_USER"
    log_info "已创建专用无登录系统账号：${SERVICE_USER}"
fi

log_info "正在安装程序文件至 ${INSTALL_DIR}..."
install -d -m 0755 -o root -g root "$INSTALL_DIR" "$TEMPLATE_DIR"
install -m 0644 -o root -g root "${REPO_ROOT}/relay/relay_server.py" "${INSTALL_DIR}/relay_server.py"
install -m 0644 -o root -g root "${REPO_ROOT}/probe/helper.ps1" "${TEMPLATE_DIR}/helper.ps1"
install -m 0644 -o root -g root "${REPO_ROOT}/probe/helper.py" "${TEMPLATE_DIR}/helper.py"

umask 077
cat >"$ENV_FILE" <<EOF
# Remote MCP Assist v3.0 服务端配置（由 install-relay.sh 生成，权限 0600）
RELAY_HOST=${RELAY_HOST}
RELAY_PORT=${PORT}
RELAY_ADMIN_TOKEN=${ADMIN_TOKEN}
RELAY_PUBLIC_URL=${RELAY_PUBLIC_URL}
RELAY_TRUST_PROXY=${RELAY_TRUST_PROXY}
RELAY_TEMPLATE_DIR=${TEMPLATE_DIR}
RELAY_INVITE_TTL_SEC=900
RELAY_LEASE_GRACE_SEC=300
RELAY_LOG_LEVEL=INFO
EOF
chown root:root "$ENV_FILE"
chmod 600 "$ENV_FILE"
umask 022

log_info "正在写入并启用 systemd 服务 ${SERVICE_NAME}..."
"$PYTHON_BIN" - "${SCRIPT_DIR}/${SERVICE_NAME}" "$SERVICE_DEST" "$PYTHON_BIN" <<'PY'
import sys
src, dst, py_bin = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src, "r", encoding="utf-8") as f:
    content = f.read()
content = content.replace("ExecStart=/usr/bin/python3 ", f"ExecStart={py_bin} ", 1)
with open(dst, "w", encoding="utf-8", newline="\n") as f:
    f.write(content)
PY
chown root:root "$SERVICE_DEST"
chmod 0644 "$SERVICE_DEST"

if ! command -v systemctl >/dev/null 2>&1; then
    log_warn "未检测到 systemctl，文件与配置已写入 ${INSTALL_DIR}，请手动启动：${PYTHON_BIN} ${INSTALL_DIR}/relay_server.py"
    exit 0
fi

systemctl daemon-reload
systemctl enable "$SERVICE_NAME" >/dev/null
systemctl restart "$SERVICE_NAME"

health_ok="false"
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if "$PYTHON_BIN" - "$PORT" <<'PY' >/dev/null 2>&1
import sys, urllib.request
port = sys.argv[1]
with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as resp:
    sys.exit(0 if resp.status == 200 else 1)
PY
    then
        health_ok="true"
        break
    fi
    sleep 0.5
done

if [[ "$health_ok" != "true" ]]; then
    log_err "服务启动后健康检查未通过，请排查日志：journalctl -u ${SERVICE_NAME} -n 50 --no-pager"
    exit 1
fi

CLIENT_URL="${RELAY_PUBLIC_URL:-http://<你的公网IP>:${PORT}}"

printf '\n'
printf '====================================================================\n'
printf '  Remote MCP Assist v3.0 服务端部署完成！\n'
printf '====================================================================\n'
printf '  服务状态：systemctl status %s\n' "$SERVICE_NAME"
printf '  实时日志：journalctl -u %s -f\n' "$SERVICE_NAME"
printf '  配置文件：%s（权限 600）\n' "$ENV_FILE"
printf '  监听地址：%s:%s\n' "$RELAY_HOST" "$PORT"
printf '  访问地址：%s\n' "$CLIENT_URL"
printf '\n'

if [[ "$DEPLOY_MODE" == "domain" ]]; then
    cat <<EOF
【下一步：配置 HTTPS 反向代理】
服务当前仅监听本机 127.0.0.1:${PORT}，请任选一种方式完成反代：
  1) Nginx / 宝塔 / 1Panel：参考仓库内 deploy/linux/nginx-vhost.conf
     - 反向代理目标：http://127.0.0.1:${PORT}
     - 务必为 /ws/ 开启 WebSocket 升级头（Upgrade / Connection "upgrade"）
     - 建议设置 client_max_body_size 8m; 并传递 X-Forwarded-For / X-Forwarded-Proto
  2) Caddy 2：参考仓库内 deploy/linux/caddy.Caddyfile
     ${DOMAIN} {
         request_body { max_size 8MB }
         reverse_proxy 127.0.0.1:${PORT}
     }
  3) Cloudflare 代理（橙云）：在 Cloudflare 控制台开启 WebSockets，
     SSL/TLS 设为 Full (strict)（源站已配 HTTPS 证书），或使用 Origin Rule 回源。
EOF
else
    cat <<EOF
【下一步：放行服务器防火墙端口】
请确保云服务器安全组及系统防火墙已放行 TCP ${PORT}：
  - Ubuntu / Debian (UFW):  sudo ufw allow ${PORT}/tcp
  - Rocky / Alma (firewalld): sudo firewall-cmd --permanent --add-port=${PORT}/tcp && sudo firewall-cmd --reload
EOF
fi

cat <<EOF

【在你的本机电脑一键导入此服务器】
在 Remote MCP Assist 仓库目录执行以下命令即可立即启用：

  node bin/remote-assist.mjs profile add my-vps --url ${CLIENT_URL} --token ${ADMIN_TOKEN} --activate

也可以在运行 node bin/remote-assist.mjs ui 后，直接在本地 Web 控制台界面中添加服务器。
====================================================================
EOF
