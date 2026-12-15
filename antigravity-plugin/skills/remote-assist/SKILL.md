---
name: remote-assist
description: Control and troubleshoot a remote computer via the `remote-mcp-assist` MCP server. Use whenever the user asks to help someone fix their PC, generate a remote assist link, debug a remote machine, or mentions triggers like "帮对方修电脑", "帮朋友修电脑", "帮人修电脑", "远程排障", "远程协助", "连对方电脑", "生成协助链接", "结束协助", "remote assist", or "remote debug".
---

# 远程协助 (`remote-mcp-assist` MCP v3.0 · 纯 1 对 1 免口令通用版)

使用 Antigravity 专属插件 `remote-mcp-assist` 提供的本地 MCP 服务，以**纯 1 对 1、零口令**模式开展远程电脑诊断与修复（中转服务严格保证同一时刻最多 1 台在线，新连接自动替换旧会话，防止串台）。

支持两种联网方式（热读配置，切模式免重启）：
- **局域网 / 虚拟局域网直连（`lan`）**：同 Wi-Fi / 办公内网开箱即用；无服务器跨公网时可配合 Tailscale / ZeroTier 虚拟局域网直连。
- **自备服务器（`server`）**：支持域名 HTTPS 与纯 IP HTTP，按需通过多 Profile 切换。

## 可用工具（共 17 个，省略 `code` 时自动锁定最新在线的远程电脑）

### 1. 会话生命周期与状态感知（5 个）
- `remote_start_assist`：一键发起远程协助。支持 `mode`（`"auto"` / `"lan"` / `"server"`）及可选 `profile`、`host`、`port`、`ttl_sec`。局域网模式会自动按需启动本地中转服务，签发一次性协助链接并返回可直接发给对方的网页短链与命令行文案。
- `remote_wait_for_connection`：基于 `/ws/admin` 实时事件流等待对方连上（参数 `timeout_sec` 默认 120 秒、可选 `profile`）。若对方已在线立即返回；未在线则秒级感知上线并返回主机名、系统、架构、用户和 `is_admin` 等信息。
- `remote_assist_status`：查看当前激活模式、全部服务器 Profile、检测到的局域网/虚拟局域网 IP、本地中转运行状态、当前在线会话及 Node/Python 依赖状态。
- `remote_disconnect_session`：主动断开当前远程会话（可省略 `code`，或指定 `code` / `profile`）。
- `remote_stop_local_assist`：先断开在线会话（如有），再彻底停止本机按需启动的局域网中转进程，释放端口与内存。

### 2. 体检与系统信息（3 个）
- `remote_quick_diagnose`：一键体检（OS 版本、`is_admin` 权限、运行时长、CPU/内存/磁盘、IP/DNS/系统代理/中转与公共 DNS 连通性、近期系统与应用报错）——**遇到泛化故障（卡顿、断网、软件打不开、代理异常）优先调用此工具！**
- `remote_system_info`：查看主机名、系统、架构、当前用户、`is_admin`、工作目录与 Shell。
- `remote_list_sessions`：查看当前在线或重连中的远程会话。

### 3. 命令执行与后台长任务（3 个）
- `remote_run_command`：在远程电脑执行命令（Windows 为 PowerShell，macOS/Linux 为 `/bin/sh`），支持智能同步转异步（`wait_sec` 默认 25 秒、上限 55 秒；`max_duration_sec` 默认 1800 秒）。
- `remote_job_status`：轮询后台长命令的执行状态和最新输出（`job_id`）。
- `remote_job_cancel`：强行结束后台长命令及其子进程树（`job_id`）。

### 4. 文本与配置安全编辑（4 个）
- `remote_read_file`：读取 UTF-8 文本文件。
- `remote_edit_file`：**修改现有配置文件优先用此工具**——精确字符串替换，保留原始 BOM，默认自动备份 `.bak`（不覆盖已有备份），0 匹配或非唯一匹配时安全报错，避免误改文件。
- `remote_write_file`：写入或新建 UTF-8 文本文件。
- `remote_list_dir`：浏览远程目录。

### 5. 文件分块传输（2 个，支持任意二进制/日志/脚本，最大 20 MiB，1 MiB 分块 + SHA-256 校验）
- `remote_upload_file`：将本机文件上传到远程电脑。
- `remote_download_file`：将远程文件拉取到本机（默认保存至 `~/.remote-mcp-assist/downloads/<文件名>`，校验 SHA-256 通过后原子落盘）。

## 工作流程

1. **免口令直接开始 & 对话内一键建链**
   - **绝不向用户索要配对码**，也无需让用户手动解释 MCP 配置。
   - 若用户要求发起协助，或查询发现**当前无在线会话（0 active sessions）**：
     - 直接调用 `remote_start_assist`（默认 `mode="auto"`；若用户指定了局域网、Tailscale 或特定自备服务器 Profile，则按要求传入 `mode` / `profile` / `host`）生成一次性协助链接。
     - 将返回的网页短链和转发话术清晰展示给用户，并按需提示：局域网模式需双方在同一局域网或同一 Tailscale / ZeroTier 虚拟局域网内（Windows 首次使用若对方打不开链接，可手动右键以管理员运行 `scripts/lan-firewall.ps1` 放行入站端口）。
     - 若用户希望立即等对方上线继续排查，调用 `remote_wait_for_connection` 实时等待对方连入；一旦对方上线，立刻接着执行 `remote_quick_diagnose` 开始诊断。
     - 如用户想要图形化状态灯（⚪/🟡/🟢）与浏览器桌面通知，可告知其运行 `node bin/remote-assist.mjs ui` 打开本机 `127.0.0.1` 本地 Web 控制台。
   - 若会话处于 `reconnecting`：告知用户对方网络短暂波动正在自动重连，等待几秒后重试即可。

2. **先只读体检与权限把关（`is_admin`）**
   - 遇到一般性电脑故障时，优先直接调用 `remote_quick_diagnose`（省略 `code`），一步看清系统、权限、代理、磁盘与报错；明确只需单一操作时可直接调用对应工具。
   - **检查 `is_admin` 权限**：若排查发现需要管理员权限（如改 `hosts`、重启系统服务、修防火墙/网络栈、装驱动）而当前 `is_admin` 为 `false`，明确告知用户当前是标准用户权限，建议对方手动以「管理员身份运行」终端重新粘贴协助命令后再操作，绝不使用自动提权手段。

3. **长命令智能异步轮询（不超时）**
   - 快命令在 `wait_sec`（默认 25 秒）内直接返回 `status: done` 与完整输出。
   - 若 `remote_run_command` 返回 `status: running` 与 `job_id`（如 `npm`/`pip`/`winget`、编译、杀毒或磁盘扫描）：
     - 间隔几秒调用 `remote_job_status(job_id)` 持续跟踪，直到 `status: done`。
     - 若命令卡死或不再需要，调用 `remote_job_cancel(job_id)` 清理整个进程树。

4. **安全修改与文件传输**
   - 修改现有配置（如 `hosts`、`.ini`、`.json`、`.yaml`、`.env`）时，优先用 `remote_read_file` 查看原文，再用 `remote_edit_file`（默认 `backup=true` 自动留 `.bak` 备份），避免整文件覆写出错。
   - 传输日志压缩包、补丁、脚本或工具（<= 20 MiB）时，直接用 `remote_upload_file` / `remote_download_file`，切勿用命令行手动 base64 拼接。

5. **对方端免打扰——安全把关在本机确认**
   - 对方电脑上只保留一个紧凑的彩色终端窗口，零 `.exe`、无远程截屏、不弹任何高危确认弹窗、无自动提权代码。
   - 所有高风险操作必须由当前对话里的用户确认把关：
     - 优先执行只读诊断（`remote_quick_diagnose`、`remote_system_info`、`remote_list_dir`、`remote_read_file`）。
     - **执行破坏性或高影响操作前务必先向用户确认**（删除文件/目录、覆盖关键配置或数据、强杀常用应用、重启/关机、修改系统服务/防火墙/注册表/网络配置、安装或卸载软件）。
     - **严禁在对话输出或远程电脑上暴露 `admin_token` / `RELAY_ADMIN_TOKEN` 等本机密钥**。所有操作会自动静默脱敏记录至 `~/.remote-mcp-assist/logs/audit-YYYY-MM-DD.jsonl`。

6. **简洁收尾与关闭本地中转**
   - 简明总结检查了什么、修改了什么（含 `.bak` 备份路径或本机下载路径）以及验证结果。
   - 提醒用户：结束协助时可直接说「结束协助」，调用 `remote_disconnect_session` 断开会话，或在使用本地局域网模式时调用 `remote_stop_local_assist` 一键断开并关闭本地中转服务（对方直接关闭终端窗口也会立刻断开）。
