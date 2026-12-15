# 自备服务器部署指南（Self-Hosting）

当你需要经常跨公网帮别人修电脑，且不想让对方安装任何组网软件时，可以在自己的 Linux 服务器（VPS）上部署零依赖中转服务端。

设计原则是**方便能连上为主**：
- **纯 Python 3.10+ 标准库**：零第三方依赖，常驻内存仅 **25–35 MB**，任意 512 MB 入门 VPS 轻松运行；
- **纯 IP（HTTP）与有域名（HTTPS）同为一等公民**：没买域名也能 30 秒直接用 IP 上线；有域名可用 Caddy 全自动 HTTPS，也可无缝接入已有 Nginx / 宝塔 / 1Panel / Cloudflare；
- **客户端原生兼容**：`http://IP:端口` 与 `https://域名` 在 CLI、Web 控制台与 Antigravity MCP 中体验完全一致。

---

## 方案速选

| 你的服务器现状 | 推荐方案 | 预计耗时 | 需放行端口 |
|---|---|---|---|
| **没有域名**，想最快连上用起来 | [方案 A：纯 IP 一键部署（Docker 或 Linux 裸机）](#一方案-a30-秒纯-ip-服务器上线无域名) | 30 秒 | TCP `19443` |
| **有域名**，全新 VPS（未装 Nginx / 面板） | [方案 B：Docker + Caddy 2 自动 HTTPS](#二方案-b有域名全新服务器docker--caddy-自动-https) | 1 分钟 | TCP `80`, `443` |
| **有域名**，已有 Nginx / 宝塔 / 1Panel / Cloudflare | [方案 C：仅监听本机回环 + 接现有反代](#三方案-c接入已有-nginx--宝塔--1panel--cloudflare) | 2 分钟 | 沿用现有 `443` |

---

## 一、方案 A：30 秒纯 IP 服务器上线（无域名）

在纯 IP 模式下，服务端监听 `0.0.0.0:19443` 且自动设置 `RELAY_TRUST_PROXY=false`（直接读取真实 TCP 来源 IP，防止外部伪造请求头绕过防扫描限流）。

### 方式 A1：Docker 一行启动（`docker-compose.ip.yml`）

```bash
# 1. 拉取仓库并进入 Docker 部署目录
git clone <仓库地址> remote-mcp-assist
cd remote-mcp-assist/deploy/docker

# 2. 复制环境变量模板
cp .env.example .env

# 3. 生成一个 64 位随机管理员密钥
openssl rand -hex 32
# （没有 openssl 时可用：python3 -c "import secrets; print(secrets.token_hex(32))"）
```

编辑 `.env`，至少填入刚生成的 `RELAY_ADMIN_TOKEN`（`RELAY_PUBLIC_URL` 可填 `http://203.0.113.10:19443`，也可直接留空让服务端自动按请求 `Host` 头拼装）：

```dotenv
RELAY_ADMIN_TOKEN=把这里替换成刚才生成的64位随机密钥
RELAY_PORT=19443
RELAY_PUBLIC_URL=http://203.0.113.10:19443
```

启动并检查健康状态：

```bash
docker compose -f docker-compose.ip.yml up -d --build
curl -fsS http://127.0.0.1:19443/health
```

看到 `{"ok": true, ...}` 后，放行云服务器安全组与系统防火墙的 **TCP 19443** 端口，然后跳至 [第四节：本机客户端导入](#四本机客户端一键导入) 即可使用！

### 方式 A2：Linux 裸机 `systemd` 一键安装（`install-relay.sh`）

无需安装 Docker，适用于 Debian / Ubuntu / Rocky / Alma / Arch 等常见 Linux 发行版（要求 Python 3.10+）：

```bash
git clone <仓库地址> remote-mcp-assist
cd remote-mcp-assist

# 交互式安装（提示输入域名时直接按回车留空，自动探测公网 IP 并走纯 IP 模式）
sudo bash deploy/linux/install-relay.sh

# 或直接非交互一行部署：
sudo bash deploy/linux/install-relay.sh -y
# 也可手动指定公网 IP / 端口 / 密钥：
# sudo bash deploy/linux/install-relay.sh --ip 203.0.113.10 --port 19443
```

脚本会自动完成：
1. 检查 Python 3.10+，创建无登录权限的专用系统账号 `remote-assist`；
2. 安装程序与双端探针模板至 `/opt/remote-mcp-assist/`；
3. 自动生成 64 位随机 `RELAY_ADMIN_TOKEN` 写入 `/opt/remote-mcp-assist/relay.env`（权限严格 `600`）；
4. 安装并启动带资源与安全隔离的 `remote-mcp-assist.service`（`MemoryMax=128M`、`NoNewPrivileges=true`）；
5. 探活通过后，**直接在终端打印一条可复制粘贴的客户端导入命令**。

> **关于纯 IP HTTP 的安全提示**：纯 IP 模式同样具备 64 位管理员 Bearer Token 鉴权、一次性 15 分钟邀请令牌与防扫描限流机制，日常临时远程排障非常方便；如果你已有域名并打算长期高频跨公网使用，建议采用下方方案 B 或方案 C 启用 HTTPS/WSS 传输加密。

---

## 二、方案 B：有域名全新服务器（Docker + Caddy 自动 HTTPS）

适合还没有跑 Web 服务的干净 VPS，Caddy 2 会自动申请与续期 Let's Encrypt HTTPS 证书并原生透传 WebSocket。

### 1. 准备域名解析与端口

- 将域名（如 `assist.example.com`）的 `A`（及可选 `AAAA`）记录解析到你的 VPS 公网 IP；
- 确保云服务器安全组与系统防火墙已放行 **TCP 80** 与 **TCP 443**（Caddy 申请证书需要 80/443）。

### 2. 配置 `.env` 并启动

```bash
git clone <仓库地址> remote-mcp-assist
cd remote-mcp-assist/deploy/docker
cp .env.example .env
```

编辑 `.env`，填入 `DOMAIN` 和随机生成的 `RELAY_ADMIN_TOKEN`：

```dotenv
DOMAIN=assist.example.com
RELAY_ADMIN_TOKEN=把这里替换成64位随机十六进制密钥
```

一行启动：

```bash
docker compose -f docker-compose.caddy.yml up -d --build
```

此编排中，`relay` 容器仅运行在隔离的 Docker 内部网络中，不直接对外暴露端口；Caddy 负责终止 TLS 并反代至 `relay:19443`。

### 3. 验证 HTTPS 生效

等待约 10–30 秒证书签发完成后测试：

```bash
curl -fsS https://assist.example.com/health
```

返回 `{"ok": true, ...}` 即部署成功！

---

## 三、方案 C：接入已有 Nginx / 宝塔 / 1Panel / Cloudflare

如果你的服务器已经部署了网站、Nginx、宝塔面板、1Panel 或 Caddy，只需让中转服务**仅监听本机回环 `127.0.0.1:19443`**（并启用 `RELAY_TRUST_PROXY=true`），再从现有反代转发过来即可。

### 第 1 步：以回环模式启动中转服务（任选一种）

**方式 1：Docker（`deploy/docker/docker-compose.yml`）**

```bash
cd remote-mcp-assist/deploy/docker
cp .env.example .env
```

编辑 `.env`：

```dotenv
RELAY_ADMIN_TOKEN=把这里替换成64位随机十六进制密钥
RELAY_PORT=19443
RELAY_PUBLIC_URL=https://assist.example.com
```

启动（仅映射宿主机 `127.0.0.1:19443`，公网不可直连）：

```bash
docker compose up -d --build
```

**方式 2：Linux 裸机 `systemd`（`deploy/linux/install-relay.sh`）**

```bash
sudo bash deploy/linux/install-relay.sh --domain assist.example.com
```

脚本会自动将监听地址设为 `127.0.0.1:19443`、`RELAY_PUBLIC_URL=https://assist.example.com`、`RELAY_TRUST_PROXY=true`。

---

### 第 2 步：配置现有反向代理（按你的环境任选一项）

#### 1. 原生 Nginx

仓库已提供开箱即用的完整配置模板 `deploy/linux/nginx-vhost.conf`。将其中的 `assist.example.com` 和 SSL 证书路径替换为你的实际配置后放入站点目录并重载 Nginx：

```bash
sudo cp deploy/linux/nginx-vhost.conf /etc/nginx/conf.d/remote-mcp-assist.conf
# 编辑替换域名与证书路径后测试并重载：
sudo nginx -t && sudo systemctl reload nginx
```

配置中的 3 个关键要点缺一不可：
1. `/ws/` 路径必须透传 WebSocket 升级头（`proxy_http_version 1.1`、`Upgrade $http_upgrade`、`Connection "upgrade"`）并拉长超时（`proxy_read_timeout 3600s`）；
2. `client_max_body_size 8m;`（保证 1 MiB 分块文件传输与 Base64 开销不触发 413 报错）；
3. 传递 `X-Forwarded-For` 与 `X-Forwarded-Proto`，便于防扫描限流识别真实客户端 IP。

#### 2. 宝塔面板 / 1Panel

1. 在面板中新建站点 `assist.example.com` 并申请好 SSL 证书（开启强制 HTTPS）；
2. 在该站点配置中设置反向代理，目标地址填 `http://127.0.0.1:19443`；
3. 打开该站点的 Nginx 配置文件，确认包含以下 `/ws/` 升级块与请求体大小限制（没有则补上并重载 Nginx）：

```nginx
client_max_body_size 8m;

location /ws/ {
    proxy_pass http://127.0.0.1:19443;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_buffering off;
}

location / {
    proxy_pass http://127.0.0.1:19443;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 120s;
    proxy_send_timeout 120s;
    proxy_buffering off;
}
```

#### 3. 已有 Caddy 2

参考 `deploy/linux/caddy.Caddyfile`，将以下块追加到 `/etc/caddy/Caddyfile` 后执行 `sudo systemctl reload caddy`：

```caddyfile
assist.example.com {
    request_body {
        max_size 8MB
    }

    reverse_proxy 127.0.0.1:19443 {
        header_up X-Real-IP {remote_host}
    }
}
```

#### 4. Cloudflare 代理（橙云 CDN）

如果你的域名托管在 Cloudflare 且开启了小黄云/橙云代理：

1. **开启 WebSockets**：进入 Cloudflare 控制台 -> **Network** -> 确认 **WebSockets** 为开启状态；
2. **SSL/TLS 模式**：
   - 源站已用 Nginx / Caddy 配置有效证书时，选择 **Full (strict)**；
   - 源站使用 Cloudflare Origin CA 自签证书时，同样可选择 **Full (strict)**；
3. **可选：Origin Rule 回源指定端口**：
   - 如果源站没有占用 80/443，想让 Cloudflare 把 `https://assist.example.com` 直接回源到 VPS 的非标端口（如 `19443`）：
     - 在 Cloudflare 控制台进入 **Rules -> Origin Rules**，新增规则匹配 `Hostname equals assist.example.com`，将 **Destination Port** 重写为 `19443`；
     - 源站中转服务启用 `RELAY_TRUST_PROXY=true` 与 `RELAY_PUBLIC_URL=https://assist.example.com`；
     - **安全建议**：在源站防火墙中仅允许 Cloudflare 官方回源 IP 段访问 `19443`，防止外部绕过 CDN 直连端口并伪造请求头；
4. 服务端在 `RELAY_TRUST_PROXY=true` 下会原生优先读取 `CF-Connecting-IP` 请求头，确保防扫描限流精准落到真实来源 IP。

---

## 四、本机客户端一键导入

服务端部署并确认 `/health` 返回 `200` 后，在你的帮助者电脑（仓库根目录）将服务器添加到本地配置：

**方式 1：一行 CLI 命令导入并设为默认激活**

```bash
# 有域名 HTTPS 示例：
node bin/remote-assist.mjs profile add my-vps \
  --url https://assist.example.com \
  --token <你的RELAY_ADMIN_TOKEN> \
  --activate

# 无域名纯 IP 示例：
node bin/remote-assist.mjs profile add my-ip-vps \
  --url http://203.0.113.10:19443 \
  --token <你的RELAY_ADMIN_TOKEN> \
  --activate
```

> 若帮助者电脑位于企业代理网络内，需要通过本机代理访问自备服务器，可追加 `--proxy http://127.0.0.1:7890`。

**方式 2：在本地 Web 控制台图形化添加**

运行 `node bin/remote-assist.mjs ui`，在页面中选择「自备服务器」->「新增服务器」，粘贴 URL 与 Token 保存并切换激活即可。

**验证连通性：**

```bash
node bin/remote-assist.mjs status
node bin/remote-assist.mjs invite --mode server
```

成功输出一次性协助链接即表示端到端打通！以后在 Antigravity 对话里也可以随时按需在局域网与自备服务器之间热切换，无需重启插件。

---

## 五、防火墙端口清单与日常运维

### 防火墙端口速查

| 部署方式 | 需放行公网入站端口 | 防火墙命令示例 |
|---|---|---|
| 纯 IP 模式（Docker 或裸机） | TCP `19443`（或自定义 `RELAY_PORT`） | UFW：`sudo ufw allow 19443/tcp`<br>firewalld：`sudo firewall-cmd --permanent --add-port=19443/tcp && sudo firewall-cmd --reload` |
| Docker + Caddy 全自动 HTTPS | TCP `80`, `443` | UFW：`sudo ufw allow 80/tcp && sudo ufw allow 443/tcp` |
| 已有 Nginx / 宝塔 / 1Panel 反代 | 仅沿用已有 `80` / `443`（**不要**对公网放行 `19443`） | 无需新增放行端口 |

> 云服务器（阿里云、腾讯云、AWS、Oracle Cloud、Vultr 等）除系统防火墙外，请记得同步在云厂商控制台的**安全组 / 防火墙规则**中放行对应端口。

### 日常运维命令

**Docker 部署：**

```bash
cd remote-mcp-assist/deploy/docker

# 查看实时日志（按实际使用的 compose 文件替换 -f 参数）
docker compose -f docker-compose.caddy.yml logs -f relay

# 拉取代码更新并重建
git pull
docker compose -f docker-compose.caddy.yml up -d --build

# 轮换 RELAY_ADMIN_TOKEN：修改 .env 后重启容器，再更新本机 profile
docker compose -f docker-compose.caddy.yml up -d --force-recreate relay
```

**Linux 裸机 `systemd` 部署：**

```bash
# 查看运行状态与实时日志
sudo systemctl status remote-mcp-assist
sudo journalctl -u remote-mcp-assist -f

# 升级代码（重跑安装脚本，默认保留原 RELAY_ADMIN_TOKEN）
cd remote-mcp-assist && git pull
sudo bash deploy/linux/install-relay.sh --domain assist.example.com   # 或纯 IP 模式 -y

# 轮换密钥（传入 --token 或编辑 /opt/remote-mcp-assist/relay.env 后重启）
sudo systemctl restart remote-mcp-assist
```

### 服务端环境变量完整参考

| 变量名 | 默认值 | 说明 |
|---|---|---|
| `RELAY_ADMIN_TOKEN` | （必填，>=16 位） | 管理员 Bearer Token，推荐 64 位随机十六进制 |
| `RELAY_HOST` | `127.0.0.1` | 监听地址（Docker 内或纯 IP 模式设为 `0.0.0.0`，反代模式设为 `127.0.0.1`） |
| `RELAY_PORT` | `19443` | 监听端口（1–65535） |
| `RELAY_PUBLIC_URL` | 自动推断 | 对外访问完整根地址（如 `https://assist.example.com` 或 `http://203.0.113.10:19443`）；留空时按请求 `Host` 头自动拼装 |
| `RELAY_TRUST_PROXY` | `auto` | `auto`（回环信任/公网直连不信任）、`true`（在反代/Cloudflare 后启用）或 `false`（纯 IP 公网直连启用） |
| `RELAY_TEMPLATE_DIR` | 自动探测 `probe/` | 探针模板目录，需包含 `helper.ps1` 与 `helper.py` |
| `RELAY_INVITE_TTL_SEC` | `900` | 未使用的一次性邀请链接有效期（秒，默认 15 分钟） |
| `RELAY_LEASE_GRACE_SEC` | `300` | 对方已连上后断网自动重连的宽限时间（秒，默认 5 分钟） |
| `RELAY_SCAN_LIMIT` | `20` | 单 IP 在窗口期内触发无效链接/认证失败的封禁阈值 |
| `RELAY_SCAN_WINDOW_SEC` | `60` | 防扫描限流统计窗口（秒） |
| `RELAY_SCAN_BAN_SEC` | `300` | 触发限流后的封禁时长（秒，返回 `429` + `Retry-After`） |
| `RELAY_LOG_LEVEL` | `INFO` | 日志级别：`DEBUG` / `INFO` / `WARNING` / `ERROR` |
