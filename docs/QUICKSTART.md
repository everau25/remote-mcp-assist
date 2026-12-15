# 小白上手指南（Quick Start）

本指南带你从零完成安装，并分别演示 **同 Wi-Fi / 办公局域网直连**、**无服务器通过 Tailscale / ZeroTier 跨公网直连**、**本地 Web 控制台** 以及 **Antigravity 对话全闭环** 的完整操作步骤。

> 如果你有自己的云服务器（VPS），想让任意公网环境的对方免装任何软件直接接入，请直接查阅 [自备服务器部署指南](SELF_HOSTING.md)。

---

## 零、安装准备（只需做一次）

1. **帮助者电脑（你的电脑）**：
   - 安装 **Node.js 20+** 与 **Python 3.10+**；
   - 在本仓库根目录运行一键安装脚本：
     - **Windows（PowerShell）**：
       ```powershell
       powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
       ```
     - **macOS / Linux**：
       ```bash
       bash ./scripts/install.sh
       ```
   - 向导会自动检测环境依赖、保存默认配置（默认 `lan` 局域网直连模式），并将专属插件安装到 `~/.gemini/config/plugins/remote-mcp-assist/`。
   - 重启或刷新 Antigravity 后，即可在对话中直接使用。

2. **对方电脑（被协助方）**：
   - **无需预先安装任何软件**，也不下载任何 `.exe`；
   - Windows 10/11 自带 PowerShell 5.1 开箱可用；macOS / Linux 需具备系统自带的 `python3`。

---

## 一、同 Wi-Fi / 办公局域网直连（零服务器，30 秒开用）

适合你和对方连在同一个路由器 Wi-Fi 或公司局域网内。

### 第 1 步：生成局域网协助链接

任选以下两种方式之一：
- **在 Antigravity 对话中直接说**：`帮对方修电脑，生成局域网远程协助链接`
- **或运行本地 Web 控制台 / CLI**：
  ```bash
  node bin/remote-assist.mjs ui
  # 或纯命令行：
  node bin/remote-assist.mjs start
  ```

系统会自动：
1. 识别你的物理局域网 IP（自动避开 WSL / Docker / VMware 等虚拟网卡）；
2. 在本机临时启动零依赖中转服务（默认端口 `19443`）；
3. 签发一条一次性协助网页短链（例如 `http://192.168.1.20:19443/s/<token>`，默认 15 分钟未使用自动过期）及可直接复制的转发话术。

### 第 2 步：发给对方并等待连入

把链接发给对方（微信 / QQ 等聊天工具的链接预览不会消耗一次性令牌）：
- **Windows 对方**：打开网页链接点击下载运行引导脚本，或直接打开 PowerShell 粘贴页面中的一行 `irm ... | iex` 命令；
- **macOS / Linux 对方**：打开终端粘贴页面中的一行 `curl -fsSL --noproxy '*' ... | python3 -` 命令。

> 内置**脏代理自动绕过**：即使对方电脑开着代理软件，局域网与虚拟局域网地址也会优先直连，不会因系统代理卡死。

对方电脑只会出现一个紧凑的彩色终端窗口，显示「已连接」后，你的 Antigravity 或 Web 控制台会立刻感知对方上线。协助结束后，对方直接关闭窗口或你点击断开，连接即彻底终止。

### Windows 防火墙一次性放行提示

如果帮助者电脑是 **Windows**，首次使用局域网模式时，Windows Defender 防火墙可能会拦截来自局域网其他电脑对 `19443` 端口的访问（表现为对方浏览器打不开链接或连接超时）。

你可以**手动以管理员身份打开 PowerShell**，在仓库根目录运行随附的防火墙辅助脚本（本工具绝不静默提权，且仅针对“专用网络”放行）：

```powershell
# 放行 TCP 19443 专用网络入站（规则名：Remote MCP Assist LAN）
powershell -ExecutionPolicy Bypass -File .\scripts\lan-firewall.ps1 -Action Allow -Port 19443

# 查看当前放行状态
powershell -ExecutionPolicy Bypass -File .\scripts\lan-firewall.ps1 -Action Status -Port 19443

# 以后不再需要时一键撤销规则
powershell -ExecutionPolicy Bypass -File .\scripts\lan-firewall.ps1 -Action Remove -Port 19443
```

### 关于 Wi-Fi 客户端隔离（AP Isolation）

部分公司访客 Wi-Fi、酒店、学校或公共咖啡厅路由器开启了 **AP 隔离（客户端隔离）**——表现为两台电脑连了同一个 Wi-Fi，却互相 `ping` 不通。
遇到这种情况时，可任选其一解决：
1. 双方临时连到同一个手机热点（手机热点通常允许设备互通）；
2. 使用下一节的 **Tailscale / ZeroTier 虚拟局域网** 穿透直连；
3. 使用 [自备服务器](SELF_HOSTING.md) 中转。

---

## 二、无服务器跨公网：Tailscale / ZeroTier 虚拟局域网直连

当你和对方**不在同一个局域网**，又不想买服务器、不想折腾域名时，推荐直接用 **Tailscale** 或 **ZeroTier** 组虚拟局域网——免配置端口映射、全程点对点加密直连，复用本工具内置的 `lan` 模式即可。

### 操作步骤

1. **双方加入同一虚拟局域网**：
   - **Tailscale**：双方安装 Tailscale 客户端并登录同一账号（或通过节点分享互见），各自获得一个 `100.64.x.x` – `100.127.x.x` 网段地址（例如 `100.64.10.5`）；
   - **ZeroTier**：双方安装 ZeroTier 并加入同一个 Network ID，在控制台勾选放行两台设备。
2. **在本机选择虚拟局域网 IP 发起协助**：
   - 本工具内置网络探测会自动将 Tailscale / ZeroTier 网卡归类为 **虚拟局域网（`vpn`）** 候选地址；
   - **Web 控制台**：运行 `node bin/remote-assist.mjs ui`，在「局域网 / 虚拟局域网」下拉框中直接选择你的 Tailscale / ZeroTier IP（如 `100.64.10.5`），点击「启动并复制协助链接」；
   - **Antigravity 对话**：直接说 `用我的 Tailscale IP 100.64.10.5 生成远程协助链接`（AI 会调用 `remote_start_assist(mode="lan", host="100.64.10.5")`）；
   - **CLI**：`node bin/remote-assist.mjs start --host 100.64.10.5`。
3. **把链接发给对方**：
   - 生成的链接形如 `http://100.64.10.5:19443/s/<token>`；
   - 对方打开并运行后即可跨公网直连排障（同样免服务器、免域名，Windows 帮助者同样记得放行 `19443` 防火墙入站）。

---

## 三、本地 Web 控制台（实时状态灯 & 桌面通知）

运行以下命令即可启动跨平台本地 Web 控制台（仅监听本机 `127.0.0.1:19440`，被占用时自动顺延空闲端口；**按需启动，绝不开机自启**）：

```bash
node bin/remote-assist.mjs ui
```

> 如仅启动控制台不自动拉起浏览器，可附加 `--no-open`；自定义端口可附加 `--port 19450`。

### 核心功能一览

1. **实时四色状态指示灯 + 动态标签页 Favicon**：
   后台通过 `/ws/admin` 长连接实时同步中转状态，并以 SSE 推送给页面（浏览器侧**永不接触裸 Token**）：

   | 状态灯 | 含义 | 说明 |
   |---|---|---|
   | ⚪ 灰色 | 未连接 / 待机 | 当前无在线远程会话 |
   | 🟡 黄色 | 等待对方连入 | 已生成有效协助链接，等待对方在终端运行 |
   | 🟢 绿色 | 已连上 | 实时展示对方主机名、操作系统、是否管理员及在线时长 |
   | 🟠 橙色 | 闪断重连中 | 对方网络短暂波动，正在 5 分钟宽限期内自动重连 |

2. **浏览器桌面通知**：
   打开页面上的「桌面通知」开关并授权后，把页面放后台干别的事，对方一连上或断开就会弹出系统级桌面通知。

3. **一键切换模式与图形化管理服务器 Profile**：
   - 无需手动编辑 JSON 文件；
   - 可随时在「局域网 / Tailscale IP」与多个「自备服务器（域名 HTTPS 或纯 IP HTTP）」之间一键切换；
   - 切换后 Antigravity MCP 会热读取最新配置，**无需重启 Antigravity**。

4. **一键操作区与今日审计日志**：
   - 一键「启动并复制协助链接」、一键「断开当前连接」、一键「停止本地中转」；
   - 页面底部实时展示今日脱敏操作记录（对应本地 `~/.remote-mcp-assist/logs/audit-YYYY-MM-DD.jsonl`）。

---

## 四、Antigravity 对话全闭环实操流程

下面是一次典型的 Antigravity 对话排障完整链路：

```text
你：帮对方修电脑，生成局域网远程协助链接，等他连上后帮我先体检一下。
```

1. **自动建链（`remote_start_assist`）**：
   Antigravity 自动启动本地中转并签发一次性链接，给你一段可直接粘贴发给对方的话术。
2. **实时等待上线（`remote_wait_for_connection`）**：
   你把链接发给对方后，Antigravity 在后台等待对方连入；对方一跑起来，秒级感知上线并拿到对方主机名、系统版本与 `is_admin` 权限状态。
3. **只读一键体检（`remote_quick_diagnose`）**：
   自动一次性查清系统版本、运行时长、CPU/内存/磁盘、IP/DNS/系统代理设置、中转与公共 DNS 连通性以及近期系统报错。
4. **定位与安全修复**：
   - 读日志或配置：`remote_read_file`、`remote_list_dir`；
   - 修改现有配置：优先使用 `remote_edit_file`（自动保留原始 BOM 并生成 `.bak` 备份）；
   - 执行耗时命令（如重装依赖、网络修复、扫描）：`remote_run_command` 自动转后台异步，`remote_job_status` 持续跟进不超时；
   - 涉及删文件、改系统服务/注册表、重装软件等高影响操作时，Antigravity 会**先向你确认**再执行，绝不打扰对方弹窗。
5. **一键收尾停服（`remote_stop_local_assist`）**：
   问题解决后，对 Antigravity 说：
   ```text
   你：修好了，结束本次远程协助并关掉本地中转。
   ```
   Antigravity 会先安全断开对方连接，再关闭本机临时启动的中转进程，释放端口和内存。

---

## 五、常见问题 FAQ

### 1. 对方打开网页链接提示「链接已失效（410）」怎么办？
- 一次性协助链接在未被使用时默认 **15 分钟**后过期；另外为了严格防串台，当你重新生成并有新设备连入后，旧链接也会自动作废。
- 解决方法：重新生成一条新链接发给对方即可。
- 注：微信、QQ、企业聊天工具自带的**链接卡片预览**不会消耗一次性令牌，可以放心直接发链接。

### 2. 局域网模式下对方打不开链接或一直连接超时？
按顺序排查这 3 项：
1. **Windows 防火墙**：在帮助者电脑上以管理员身份运行 `scripts/lan-firewall.ps1 -Action Allow -Port 19443`；
2. **网卡 IP 选错**：运行 `node bin/remote-assist.mjs doctor` 检查是否误选了 WSL / Docker / VMware 虚拟网卡，改选真实 Wi-Fi / 以太网 IP（或 Tailscale IP）；
3. **路由器 AP 隔离**：确认双方不在开启了“访客隔离”的公共 Wi-Fi 下，可改用手机热点、Tailscale 或自备服务器。

### 3. 排查时发现需要管理员权限（`is_admin: false`）怎么办？
- 本工具恪守「无 UAC 自动提权」原则，绝不会在对方电脑上偷偷触发提权。
- 只需让对方先关闭当前窗口，**右键以管理员身份打开 PowerShell（或 Linux/macOS 使用 `sudo`）**，再重新粘贴你发的新链接中的一行命令运行即可。

### 4. 对方 Wi-Fi 抖动断网了，需要重新发链接吗？
- 不需要。对方首次连上后，服务端会自动换发长期租约（Lease），网络闪断后探针会在 **5 分钟宽限期**内自动静默重连并恢复会话；
- 只有对方手动关掉黑色终端窗口、你主动点了断开，或断网超过 5 分钟，才需要重发新链接。

### 5. 装完插件后 Antigravity 里看不到工具或提示有旧配置冲突？
- 运行诊断命令查看精确状态：
  ```bash
  node bin/remote-assist.mjs doctor
  ```
- 确认插件目录 `~/.gemini/config/plugins/remote-mcp-assist/` 已生成 `plugin.json` 与 `mcp_config.json`，然后完全重启 Antigravity。如果提示与旧版全局技能或 MCP 名称冲突，按终端提示处理后再重启即可。

### 6. 如何完全卸载并清理本机痕迹？
1. 若本机局域网中转正在运行，先执行 `node bin/remote-assist.mjs stop`；
2. 删除 Antigravity 插件目录：`~/.gemini/config/plugins/remote-mcp-assist/`；
3. 删除本地配置与日志目录：`~/.remote-mcp-assist/`；
4. （仅 Windows 且曾放行防火墙）以管理员身份运行 `scripts/lan-firewall.ps1 -Action Remove -Port 19443`。
