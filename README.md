# Remote MCP Assist v3.0

面向 **Antigravity** 的零依赖、纯 1 对 1 远程电脑排障插件。
把一条一次性链接发给对方，对方零安装打开单个彩色终端窗口后，即可在 Antigravity 对话中完成体检、排障、安全改配置与文件互传。

---

## 核心特性

- **极简二合一联网**：
  1. **局域网 / 虚拟局域网直连（`lan`）**：同 Wi-Fi / 办公内网开箱即用；无服务器跨公网时可配合 **Tailscale / ZeroTier** 虚拟局域网直连（原生自动识别物理网卡与 Tailscale / ZeroTier 网段 IP，自动绕过对方系统脏代理）。
  2. **自备服务器一键部署（`server`）**：方便能连上为主，**无域名纯 IP（HTTP）** 与 **有域名（HTTPS）** 同为一等公民，提供 Docker 与 Linux `systemd` 一键部署套件，客户端自动兼容 `http://` 与 `https://`。
- **Antigravity 专属体验**：一键安装为标准 Antigravity 插件（`~/.gemini/config/plugins/remote-mcp-assist/`），不污染全局配置；支持热读配置，切模式、换服务器免重启。
- **对话全闭环 + 跨平台本地 Web 控制台**：
  - 对话内集成 **17 个 MCP 工具**（含建链、实时等待上线、状态查询、断开与停止本地中转）；
  - 自带跨平台 `127.0.0.1` **本地 Web 控制台**（实时 ⚪/🟡/🟢/🟠 状态灯 + 动态标签页 Favicon + 浏览器桌面通知 + 一键复制链接 + 图形化切换模式与服务器 Profile），Windows / macOS / Linux 三端体验一致，按需启动绝不开机自启。
- **纯 1 对 1 防串台与零第三方依赖**：
  - 同一实例严格保证最多 1 台远程电脑在线，新连接自动替换旧会话，无需记忆配对口令；
  - 服务端纯 Python 3.10+ 标准库（常驻内存约 25–35 MB），本机 MCP / CLI / Web 控制台纯 Node.js 20+ 原生 ESM，**0 个第三方依赖包**。
- **对方端 4 条隐私与零打扰铁律**：
  1. 仅保留单个紧凑彩色终端窗口，**零 `.exe`、零安装、零后台驻留**，对方关闭窗口即刻彻底断开；
  2. **无远程截屏**，不偷窥对方桌面画面；
  3. **无对方高危确认弹窗打扰**，所有高风险操作由帮助者在 Antigravity 对话中逐项确认把关；
  4. **无 UAC 自动提权代码**，确实需要管理员权限时透明提示对方手动以管理员身份打开终端。

---

## 两种联网模式对比

| 维度 | 模式 1：局域网 / 虚拟局域网直连（`lan`） | 模式 2：自备服务器（`server`） |
|---|---|---|
| **适用场景** | 同 Wi-Fi / 办公内网；或双方安装 Tailscale / ZeroTier 跨公网直连 | 帮任意跨公网的对方修电脑（对方无需装任何组网软件） |
| **需要服务器** | 不需要（按需在本机临时启停中转） | 需要一台轻量 Linux VPS（512 MB 内存即可） |
| **需要域名** | 不需要 | 可选（**纯 IP HTTP** 30 秒上线；**有域名**支持 Caddy 自动 HTTPS 或对接 Nginx / 宝塔 / 1Panel / Cloudflare） |
| **对方接入方式** | 网页短链 / 一行 PowerShell 或终端命令 | 网页短链 / 一行 PowerShell 或终端命令 |
| **推荐起步** | 默认内置，零配置开箱即用 | 参见 [自备服务器部署指南](docs/SELF_HOSTING.md) |

---

## 60 秒快速上手

### 环境要求

- **帮助者电脑**（Windows / macOS / Linux）：Node.js **20+** 与 Python **3.10+**
- **对方电脑**：Windows 10/11（自带 PowerShell 5.1，零依赖）或 macOS / Linux（需 Python 3）

### 1. 运行一键安装向导

在仓库根目录执行对应平台的安装脚本（自动检查 Node/Python、配置默认模式并安装 Antigravity 专属插件）：

**Windows（PowerShell）：**

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

**macOS / Linux：**

```bash
bash ./scripts/install.sh
```

> 也可以直接运行 `node bin/remote-assist.mjs setup` 启动交互式向导，或运行 `node bin/remote-assist.mjs install-plugin` 单独安装/更新 Antigravity 插件。安装完成后重启或刷新 Antigravity 即可在插件列表中看到 **Remote MCP Assist**。

### 2. 开始一次远程协助

#### 方式 A：在 Antigravity 对话里一句话全闭环

直接对 Antigravity 说：

> 「帮对方修电脑，生成局域网远程协助链接，等对方连上后先一键体检」

Antigravity 会依次自动调用：
1. `remote_start_assist`：按需启动本地中转（或调用已激活的自备服务器），生成一次性协助链接与可直接转发的微信/QQ 话术；
2. `remote_wait_for_connection`：基于 `/ws/admin` 实时事件流等待对方上线（免轮询，连上即秒级返回主机名与是否管理员）；
3. `remote_quick_diagnose`：一步收集系统版本、CPU/内存/磁盘、网络代理连通性与近期报错；
4. 排障完成后，直接说「结束协助」，调用 `remote_stop_local_assist`（或 `remote_disconnect_session`）立即断开并关闭本地中转。

#### 方式 B：打开跨平台本地 Web 控制台

```bash
node bin/remote-assist.mjs ui
```

浏览器会自动打开 `http://127.0.0.1:19440`（仅本机回环可访问，浏览器永不接触裸 Token）：
- 顶部实时显示 ⚪/🟡/🟢/🟠 连接状态灯，标签页 Favicon 同步变色；
- 可开启浏览器桌面通知，对方上线或断开第一时间提醒；
- 支持一键生成并复制协助链接、图形化切换局域网/虚拟局域网 IP 或自备服务器 Profile、实时查看今日脱敏操作记录、一键断开与停止本地中转。

### 常用 CLI 命令速查

```bash
node bin/remote-assist.mjs setup             # 交互式初始化配置与安装 Antigravity 插件
node bin/remote-assist.mjs ui                # 启动 127.0.0.1 本地 Web 控制台
node bin/remote-assist.mjs start             # 启动本地局域网中转、生成首条链接并实时监听上线
node bin/remote-assist.mjs invite            # 生成一条一次性协助链接
node bin/remote-assist.mjs status            # 查看当前模式、本地中转与在线会话
node bin/remote-assist.mjs doctor            # 全面体检环境依赖、网卡 IP 与插件安装状态
node bin/remote-assist.mjs disconnect        # 断开当前在线的远程会话
node bin/remote-assist.mjs stop              # 停止本机启动的局域网中转服务
node bin/remote-assist.mjs profile list      # 管理多个自备服务器 Profile（list / add / use / remove）
node bin/remote-assist.mjs install-plugin    # 安装或更新 Antigravity 专属插件
```

---

## 系统架构

```mermaid
flowchart LR
  subgraph Helper["帮助者电脑 (Windows / macOS / Linux)"]
    AGY["Antigravity (专属 Plugin)"]
    MCP["local-mcp/index.mjs (17 MCP Tools)"]
    WEB["local-mcp/web-console.mjs (127.0.0.1 Web 控制台 + SSE)"]
    RM["local-mcp/runtime-manager.mjs (本地 LAN 中转启停)"]
    LocalRelay["本地 relay_server.py (仅 LAN 模式按需启动)"]

    AGY <-->|"stdio JSON-RPC"| MCP
    MCP --> RM
    WEB --> RM
    WEB -.->|"SSE 实时状态灯 / 桌面通知"| Browser["本机浏览器"]
  end

  subgraph Peer["对方电脑 (Windows / macOS / Linux, 零 .exe)"]
    Probe["单黑框彩色终端 helper.ps1 / helper.py"]
  end

  subgraph VPS["用户自备服务器 (可选)"]
    VPSRelay["Docker (纯 IP / Caddy) 或 Linux systemd relay_server.py"]
  end

  RM -->|"Mode 1: lan (0.0.0.0:19443)"| LocalRelay
  LocalRelay <-->|"ws://局域网或虚拟局域网 IP:19443"| Probe
  MCP <-->|"Mode 2: server (域名 HTTPS / 纯 IP HTTP)"| VPSRelay
  VPSRelay <-->|"wss://域名 或 ws://VPS_IP:19443"| Probe
```

本机配置与运行时数据统一存放在 `~/.remote-mcp-assist/`（可通过环境变量 `REMOTE_ASSIST_HOME` 重定向）：
- `config.json`：模式与多服务器 Profile 配置（`0600` 权限，绝不进入 Git）
- `runtime.json`：本地按需运行的局域网中转进程状态（停止后自动清理）
- `logs/audit-YYYY-MM-DD.jsonl`：每日静默脱敏操作审计日志（自动抹除 Token 与敏感参数）
- `downloads/`：`remote_download_file` 默认下载落盘目录

---

## 17 个 MCP 工具总览

所有工具在省略 `code` 时均自动锁定当前唯一在线的远程电脑：

| 分类 | 工具名 | 说明 |
|---|---|---|
| **会话生命周期（5）** | `remote_start_assist` | 按 `auto` / `lan` / `server` 一键生成一次性协助链接（LAN 模式按需自动启动本地中转） |
| | `remote_wait_for_connection` | 监听 `/ws/admin` 事件流，实时等待对方连上并返回系统与权限摘要 |
| | `remote_assist_status` | 查看当前模式、全部 Profile、局域网/虚拟局域网候选 IP、中转与在线状态 |
| | `remote_disconnect_session` | 主动断开当前在线的远程会话 |
| | `remote_stop_local_assist` | 断开当前会话并彻底停止本机按需启动的局域网中转进程 |
| **体检与信息（3）** | `remote_quick_diagnose` | 一键综合体检（系统、管理员权限、CPU/内存/磁盘、网络代理、中转/DNS 连通性、近期报错） |
| | `remote_system_info` | 获取远程主机名、系统、架构、用户、`is_admin`、工作目录与 Shell |
| | `remote_list_sessions` | 查看当前在线或重连中的远程会话 |
| **命令与长任务（3）** | `remote_run_command` | 执行 PowerShell / `/bin/sh` 命令，支持智能同步转异步不超时 |
| | `remote_job_status` | 查询后台长命令运行状态与最新输出 |
| | `remote_job_cancel` | 强制终止后台长命令及其子进程树 |
| **文本与配置（4）** | `remote_read_file` | 读取 UTF-8 文本文件 |
| | `remote_edit_file` | 精确字符串替换修改配置文件，保留原始 BOM 并默认自动生成 `.bak` 备份 |
| | `remote_write_file` | 写入或新建 UTF-8 文本文件 |
| | `remote_list_dir` | 浏览远程目录内容 |
| **文件传输（2）** | `remote_upload_file` | 本机上传文件到远程电脑（最大 20 MiB，1 MiB 分块 + SHA-256 校验） |
| | `remote_download_file` | 远程下载文件到本机 `~/.remote-mcp-assist/downloads/`（1 MiB 分块 + SHA-256 校验） |

---

## 文档导航

- [小白 3 步上手指南（局域网 / Tailscale·ZeroTier / Web 控制台 / Antigravity 对话流 / FAQ）](docs/QUICKSTART.md)
- [自备服务器部署指南（30 秒纯 IP / Docker + Caddy 自动 HTTPS / Nginx·宝塔·1Panel·Cloudflare）](docs/SELF_HOSTING.md)

---

## 本地自动化测试

所有测试均在隔离临时目录中运行，不会修改你本机的配置或插件目录：

```bash
# 1. 中转服务端全量测试（安全限流、1 对 1 防串台、LAN 代理绕过、纯 IP 与域名）
python3 relay/test_relay.py

# 2. 双端探针全量测试（Windows PowerShell / macOS & Linux Python 探针）
python3 probe/test_probe.py

# 3. 本机 MCP 17 工具 + 配置热切换 + WS 客户端 + LAN 端到端闭环 + Web 控制台测试
node local-mcp/test_mcp.mjs

# 4. CLI 环境诊断检查
node bin/remote-assist.mjs doctor --json
```

> Windows PowerShell 下可将 `python3` 替换为 `python`。

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
