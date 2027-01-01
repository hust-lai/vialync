# Vialync

> **SSH without port forwarding** —— 无需公网 IP、被控端可免登录的跨公网 SSH 远程访问工具

[![Release](https://img.shields.io/github/v/release/hust-lai/vialync?label=release)](https://github.com/hust-lai/vialync/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Vialync 让你在没有公网 IP、不做路由器端口映射的情况下，从外网直接 SSH 回自己的电脑、服务器或开发板。它结合了两类工具的长处：像 ToDesk 那样用**设备识别码**定位被控设备、被控端不必登录账号；又像 Tailscale 那样让跨公网连接接近内网直达——但它**不是完整的虚拟局域网/VPN**，而是专注于 **SSH、文件传输和 TCP 端口转发**。

**官网**：https://vialync.cn ｜ **下载与安装**：https://vialync.cn/download ｜ **在线文档**：https://vialync.cn/docs ｜ **问题反馈**：https://github.com/hust-lai/vialync/issues

> [!IMPORTANT]
> - **项目仍处于早期阶段**，正在持续迭代，**请勿直接用于生产环境**或作为关键业务的唯一应急通道。
> - **当前正式安装支持 Windows x64 和 Linux（systemd，amd64 / arm64 / armv7）**。macOS 暂未正式开放一键安装；Android 控制端源码在仓库内，官网下载页当前主要提供 Windows / Linux 客户端。
> - **客户端代码开源（Apache-2.0）**，云端 Control Plane、Relay 与 Web 管理台闭源。请先确认这一边界符合你的预期。

## 为什么做 Vialync

- **不想要完整组网，只想远程 SSH**：很多远控软件偏桌面画面，组网工具又偏“把所有设备拉进同一个网络”。Vialync 只把加密隧道接到被控机器本地的 SSH 服务上。
- **被控设备不方便绑定个人账号**：公用测试机、实验室设备、临时协作的机器，不适合登录个人组网账号。Vialync 支持仅用**识别码 + 临时密码**接入隧道。
- **无显示器 / 无公网环境也能用**：适合树莓派、开发板、家庭服务器、NAS、内网工作站等 Headless 场景。被控机无需接显示器，也不需要把 22 端口暴露到公网。
- **兼容你已有的工具链**：既能直接用命令行连接，也能作为 OpenSSH 的 `ProxyCommand`，或映射到本地端口给 MobaXterm、Xshell、Termius、VS Code / Cursor / TRAE 等工具使用。

## 核心特性

- **被控端免登录，识别码 + 临时密码直连**：临时密码默认每 **24 小时**自动轮换，也可以手动轮换或立即撤销。
- **P2P 打洞优先，Relay 中继兜底**：网络条件允许时优先建立点对点直连；无法打洞时自动回退中继。默认使用官方控制面与中继，无需先自建服务器。
- **隧道业务数据端到端加密**：基于 QUIC + Noise Protocol（XX 双向认证），设备私钥只保存在本机。即使经过中继转发，中继看到的也是密文。
- **两种准入密码分离**：短期分享用**临时密码**；长期固定连接可改用**固定密码**（在管理界面设置或授权指定账号管理，挑战-响应校验，不以明文密码作为连接证明）。
- **被控端可感知、可审计**：支持托盘提醒与桌面通知，可查看当前连接来源和历史会话；同一台设备支持多个控制端并行连接。
- **OpenSSH 原生兼容**：主机密钥校验、SSH 密钥登录、`ssh-agent`、`sftp` 等都继续交给系统 OpenSSH 处理。

## 工作原理

```mermaid
flowchart LR
    A["控制端<br/>vialync / OpenSSH"] -->|"优先：P2P 加密直连"| B["被控端<br/>vialync + 本地 sshd"]
    A -.->|"打洞失败：加密流量中转"| R["Relay 中继<br/>只转发密文"]
    R -.-> B
    C["Control Plane 控制面"] -.->|"注册 / NAT 协调 / 准入校验"| A
    C -.-> B
```

端到端加密保护的是**隧道内传输的业务数据**。设备注册、NAT 协调、账号登录、准入校验和会话审计所需的信令与必要元数据仍会经过控制面，详见 [安全模型](docs/安全模型.md)。

## 快速开始

### 0. 准备条件

- 在要连接的两台机器上安装同一个 `vialync` 客户端。它在不同连接里分别扮演“控制端”和“被控端”。
- **被控端必须运行 SSH 服务**（默认监听本机 `22` 端口）。Vialync 只负责转发加密隧道，本身不是 SSH 服务器。Linux 请确认 `sshd` 正在运行（如 `systemctl status ssh` 或 `systemctl status sshd`），并有一个允许 SSH 登录的系统用户。Windows 默认未启用 OpenSSH Server，开启方法见下方。

<details>
<summary><b>点击展开：Windows 被控端开启 OpenSSH Server（管理员 PowerShell）</b></summary>

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd
Set-Service -Name sshd -StartupType Automatic
netstat -ano | findstr :22
```

最后一条命令应看到本机 22 端口处于 `LISTENING`。**无需在路由器上做 22 端口映射，也不要把 22 端口暴露到公网。**

</details>

- 被控端需要有管理员权限运行后台服务（Windows 管理员权限 / Linux `sudo`），控制端需要有系统 `ssh` 客户端。

### 1. 安装客户端

也可以直接从 [官网下载页](https://vialync.cn/download) 或 [GitHub Releases](https://github.com/hust-lai/vialync/releases) 下载安装包。安装脚本/安装器会校验发布清单和文件哈希；手动下载时，请使用**同一发布渠道**提供的 `checksums.txt` 核对文件。

**Linux（systemd，需要 sudo）**：

```bash
curl -fsSL --compressed https://download.vialync.cn/install.sh | sudo bash
```

安装脚本会注册并启动 `vialyncd` systemd 服务，默认连接官方控制面与中继。请不要直接 `curl` 仓库源码里的 `scripts/install.sh`——源码版本未注入发布公钥，联网安装会按安全设计拒绝执行；请使用上面的官方发布地址。

**Windows（管理员 PowerShell）**：

```powershell
irm https://download.vialync.cn/install.ps1 | iex
```

安装器会注册后台服务、启动托盘程序并刷新当前会话 PATH。若命令执行后找不到 `vialync`，请完全退出并重开终端。

> **关于 Windows 安全提示**：安装包会经过哈希校验；若当前安装包未配置商业代码签名证书，Windows SmartScreen 可能显示“未知发布者”提示。不信任安装包时，建议直接从下方源码构建，或在安装前核对发布渠道提供的 SHA-256 校验值。

安装后验证：

```bash
vialync version
vialync doctor   # 检查控制面连通性、NAT/打洞条件、中继与本地 SSH 端点
```

### 2. 方式 A：不登录账号，用“识别码 + 临时密码”连接

适合临时协作、公用测试机，或不想在被控设备上登录个人账号的场景。

**在被控端查看识别码和临时密码**：

普通用户直接运行 `vialync status` 出于安全默认只显示精简状态；查看完整临时密码请使用：

```bash
vialync status --reveal
```

Windows 会弹出 UAC 授权，Linux 使用 sudo 提权；也可以在被控端托盘菜单中查看临时密码。请确认输出中的“代理”为运行中状态。

**在控制端发起交互式 SSH**：

```bash
# 把 devel 换成被控端的系统用户名，把识别码换成被控端的设备识别码
vialync ssh devel@<设备识别码>
```

连接时会提示粘贴目标的**临时密码**，随后系统 OpenSSH 还会校验该**系统用户的密码或 SSH 密钥**（这是两层独立的认证）。如果想免输系统密码，可在隧道连通后配置 SSH 公钥登录，或使用 `vialync key push --user devel <设备识别码>`（会提示输入临时密码）。

> **注意命令形式**：`vialync ssh <用户>@<设备>` 才会启动系统 `ssh` 打开交互终端；不带 `user@` 的 `vialync ssh <设备>` 是供外层 SSH 工具调用的 ProxyCommand 数据通道，单独运行不会给你一个交互 shell。

文件传输（SFTP）：

```bash
vialync sftp devel@<设备识别码>
```

临时密码需要作废时：

```bash
# 在被控本机轮换自己的临时密码（需本机管理员授权）
sudo vialync key rotate

# 若目标设备已绑定到你的登录账号，也可在主控端立即吊销当前临时密码
vialync key revoke <设备识别码>
```

### 3. 方式 B：登录账号，多设备自动发现与管理

适合连接自己的多台长期设备：

1. 在 [官网注册页](https://vialync.cn/register) 创建账号。
2. 在被控端登录并启动代理（已登录的机器在 `vialync up` 后会自动绑定到当前账号；Linux 安装脚本已通过服务启动时，登录后也会尝试完成绑定）：

   ```bash
   vialync login            # 输入邮箱和密码
   # 或免在终端输密码，在浏览器里批准：
   vialync login --device

   vialync up               # 手动二进制运行时启动代理；已由服务托管时可省略
   vialync status
   ```

3. 在主控端登录并查看设备列表：

   ```bash
   vialync login
   vialync devices
   vialync ssh devel@<设备名称或识别码>
   ```

如果主控端登录后没看到某台在线设备，也可以在**主控端**运行 `vialync bind <设备识别码>`，按提示输入该设备的临时密码完成绑定。绑定和列表同步会维护 `~/.ssh/config` 中的 Host 别名（Linux/macOS 为 `~/.ssh/config`，Windows 为 `%USERPROFILE%\.ssh\config`）。

> `vialync devices`、`vialync bind` 等账号管理命令需要登录；方式 A 的纯识别码 + 临时密码连接不依赖登录状态。

### 4. 长期固定密码连接（可选）

临时密码 24 小时轮换，不适合完全无人值守且不便取新密码的场景。需要长期固定密码时：

- 可以在被控端登录账号后在管理界面配置固定密码；或
- 在被控端运行 `vialync authorize <账号邮箱>`，把固定密码的管理权授权给指定账号，由该账号在 Web 管理台设置或轮换固定密码（此模式下被控端不应同时绑定到另一个属主账号，详见文档）。

使用固定密码连接：

```bash
# --password（或 -p）表示使用 Vialync 固定密码准入隧道，不是指定 SSH 端口
vialync ssh --password devel@<设备识别码>
```

固定密码替代的是 Vialync 隧道的准入凭据，**不会替代被控机系统用户的 SSH 密码/密钥**。撤销授权请在被控端运行 `vialync unauthorize`。详见在线文档 [访问凭证](https://vialync.cn/docs/access) 与 [设备授权](https://vialync.cn/docs/authorize)。

## 接入现有 SSH、终端与远程开发工具

### 方式一：OpenSSH `ProxyCommand` / `~/.ssh/config`（推荐）

适合使用系统 OpenSSH 的终端以及支持系统 `~/.ssh/config` 的客户端：

```ssh-config
# 写入 ~/.ssh/config（Windows 为 %USERPROFILE%\.ssh\config）
Host office-server
    HostName 123456789
    HostKeyAlias office-server
    User devel
    ProxyCommand vialync ssh 123456789
```

将示例中的 `123456789` 换成目标设备识别码、`devel` 换成被控机系统用户名后：

```bash
ssh office-server
```

如果 Windows 下 `ProxyCommand` 找不到 `vialync`，把命令写成可执行文件的完整带引号路径，例如 `ProxyCommand "C:\path\to\vialync.exe" ssh 123456789`。

- **终端与 VS Code Remote-SSH**：通过上述 Host 配置即可使用 `ProxyCommand`。VS Code 首次连接会往被控机下载 VS Code Server（数百 MB），请稍候并保证被控机可访问对应下载源。
- **Cursor、TRAE 等编辑器**：可尝试使用同一 Host 别名（输入 `ssh devel@office-server` 或直接选择 `office-server`）。是否生效取决于具体版本是否使用系统 OpenSSH 并遵守 `ProxyCommand`；若不生效，请用下方的本地端口转发。

### 方式二：本地端口转发（兼容自带 SSH 引擎的 GUI 客户端）

当 MobaXterm、Xshell、Termius 或某些编辑器不读取 `ProxyCommand` 时，把被控端的 SSH 服务映射到本机回环端口：

```bash
# 临时映射：在本机 127.0.0.1:20022 监听，转发到被控机的 127.0.0.1:22
# 该命令在前台运行，按 Ctrl+C 停止转发
vialync forward -L 20022:127.0.0.1:22 <设备识别码>
```

然后在 GUI 客户端或编辑器中填写：

- **主机**：`127.0.0.1`
- **端口**：`20022`
- **用户名**：被控机的系统用户名（如 `devel`）

如果客户端询问隧道凭据，请在 `vialync forward` 启动阶段提供临时密码（交互输入、`--key-stdin` 或环境变量）；**不要把 Vialync 临时密码填进客户端的 SSH 密码框**，SSH 密码框里填的是被控机系统用户的密码或密钥。已登录账号也可用 `vialync forward add <设备>` 让后台维护一个稳定端口，并用 `vialync forward list` 查看分配结果（详见 [forward 文档](https://vialync.cn/docs/forward) 与 [编辑器接入](https://vialync.cn/docs/editors)）。

其他转发与排障命令：

```bash
# 反向转发：被控端监听 127.0.0.1:8080，转回本机 127.0.0.1:3000
vialync forward -R 8080:127.0.0.1:3000 <设备识别码>

# 在被控端查看当前活跃连接与历史入站审计（含直连/中继等模式列）
vialync who
vialync sessions
```

## 常用命令速查

| 命令 | 作用 | 是否要求账号登录 |
| --- | --- | --- |
| `vialync version` / `vialync doctor` | 查看版本 / 运行网络与本地 SSH 诊断 | 否 |
| `vialync status` | 查看代理运行状态和设备识别码（精简视图） | 否 |
| `vialync status --reveal` | 查看完整临时密码（需管理员/UAC/sudo 提权） | 否 |
| `vialync login` / `vialync login --device` | 邮箱密码登录 / 浏览器批准免密登录 | — |
| `vialync up` / `vialync down` | 启动 / 停止本机被控代理 | 否 |
| `vialync ssh <用户>@<设备>` | 打开完整交互式 SSH 会话 | 否（用临时密码）或账号授权 |
| `vialync ssh <设备>` | 作为 ProxyCommand 传输层桥接字节流 | 否（用临时密码）或账号授权 |
| `vialync sftp <用户>@<设备>` | 通过隧道调用系统 SFTP 传输文件 | 同上 |
| `vialync devices` / `vialync bind <识别码>` | 查看账号可见设备 / 绑定设备到账号 | 是 |
| `vialync key rotate` | 轮换本机临时密码（需本机管理员权限） | 否 |
| `vialync key revoke <识别码>` | 立即吊销目标设备当前临时密码 | 是（且目标已绑定本账号） |
| `vialync forward ...` | 本地 / 反向 TCP 端口转发与持久映射 | `-L/-R` 可不登录；`add` 需登录 |
| `vialync who` / `vialync sessions` | 查看当前连接来源 / 历史会话审计 | 被控端本机查看 |
| `vialync update` / `vialync uninstall` | 更新客户端 / 卸载并清理服务（`update --check` 仅检查版本） | 安装与卸载需管理员权限；`update --check` 免提权 |

## 常见问题

### 1. Vialync 的临时密码、固定密码和 SSH 密码是什么关系？

它们属于两层认证：前两者用于准入 **Vialync 加密隧道**，后者是被控机操作系统 `sshd` 校验**系统用户**的密码（或 SSH 密钥）。隧道打通后仍然需要目标系统用户通过 SSH 认证。

### 2. 被控端一定要登录账号吗？

不一定。被控端不登录账号也可以正常接入网络，别人知道它的**设备识别码**和当前有效的**临时密码**即可连接。登录账号只是为了方便同步设备列表、使用别名、自动绑定和管理授权。

### 3. 需要把被控机的 22 端口开放到公网吗？

不需要。Vialync 默认把隧道连到被控机本地的 `localhost:22`，外部流量走打洞直连或中继隧道到达本机回环。如果 `sshd` 改在别的本机端口，可用 `vialync up --sshd 127.0.0.1:<端口>` 指定。

### 4. 为什么只有识别码，运行 `vialync devices` 却是空的或提示未登录？

`devices` 只列当前登录账号名下绑定或被授权的设备。未登录时直接用设备识别码执行 `vialync ssh <用户>@<识别码>` 即可；想加入账号列表需先 `vialync login`，再 `vialync bind <识别码>`。

### 5. 别人拿到过我的临时密码，如何取消对方的访问？

设备侧撤销或轮换临时密码后，旧临时密码立即失效（不影响已配置的 SSH 密钥；若要撤销账号授权，需在账号/授权层面解除）。临时共享优先使用默认 24 小时轮换的临时密码，并在共享结束后主动轮换。

## 安全提示与使用边界

- 仅在你本人拥有或已获得明确授权的设备上安装和接入；在公用、共享设备上安装前请征得设备所有者或管理员同意。
- 临时密码等同于隧道准入钥匙，请勿在截图、日志、公开 Issue 中泄露真实识别码对应的有效临时密码。若已泄露，请立即轮换。
- 临时密码保护隧道准入，但仍建议你为被控机系统账户设置强密码或改用 SSH 密钥认证。
- **当前早期版本请勿用于生产环境**，重要机器请保留原有的本地/带外应急访问手段。
- 项目目前有免费使用的官方服务，未来功能、配额或服务政策可能调整，以官网说明为准。

## 开源范围与许可证

本仓库开源全部**客户端**代码，采用 [Apache License 2.0](LICENSE)：

- `core/`：传输层（QUIC + Noise）、NAT/STUN、协议、配置与日志等核心库
- `agent/`：桌面/服务器客户端（被控守护进程 + 控制端 CLI + 托盘）
- `android/`：Android 控制端源码（Go gomobile 库 + Kotlin/Compose App，详见 [android/README.md](android/README.md)）
- `examples/`、`tools/`、`scripts/`：示例与构建、安装辅助工具

**云端服务闭源**：Control Plane、Relay 和 Web 管理台不在本开源仓库中（定位类似“客户端开源、控制面闭源”的服务模式）。如需了解自建或商业合作，请通过官网或 GitHub Issues 联系。

## 参与反馈与开发

### 反馈问题

欢迎直接在 [GitHub Issues](https://github.com/hust-lai/vialync/issues) 提交 bug 或建议。为了让问题更容易定位，建议附上：

- 两端操作系统、CPU 架构与 `vialync version` 输出；
- 复现步骤，以及问题发生在打洞直连还是中继模式；
- 脱敏后的报错信息（**务必抹掉临时密码、固定密码、Token、邮箱和公网 IP**）；
- 被控端 `vialync who` 或 `vialync sessions` 的连接记录。

### 本地构建

构建环境：**Go 1.26.12+**（与各模块 `go.mod` 一致）。公开仓库中的 `core`、`agent` 等是独立 Go module；`go.work` 被 `.gitignore` 忽略（仅用于作者本地多模块联调），因此在公开克隆中单独构建模块时建议显式设置 `GOWORK=off`，避免被外层目录的 workspace 文件影响。

单独构建并测试客户端 agent（bash / zsh）：

```bash
cd agent
GOWORK=off go test ./...
GOWORK=off go build -o ../bin/vialync ./cmd/vialync
```

Windows PowerShell：

```powershell
cd agent
$env:GOWORK = "off"
go test ./...
go build -o ../bin/vialync.exe ./cmd/vialync
```

在干净的公开克隆中，也可以运行仓库根目录的 `.\build.ps1 -Platform windows`（或 `linux` / `darwin`）交叉编译客户端二进制；若你本地自行维护了 `go.work`，建议先在当前 PowerShell 会话执行 `$env:GOWORK = "off"` 再运行脚本。`build.ps1` 遇到私有服务端同级仓库不存在时会跳过服务端目标，只构建公开客户端。

项目结构：

```text
vialync/
├── core/            # 核心库：QUIC + Noise 传输、STUN/NAT、协议、配置、日志
├── agent/           # 客户端 agent：被控守护 + 控制端 CLI + 托盘
├── android/         # Android 控制端（goclient Go 库 + Gradle 工程）
├── examples/        # 示例与预研代码
├── tools/           # 仓库工具模块
├── scripts/         # 安装脚本、打包与 CI 辅助脚本
├── docs/            # 本地补充文档（命令说明以官网在线文档为最新准）
└── .github/         # CI 工作流
```

### 文档入口

- [官网在线文档（最新命令与参数）](https://vialync.cn/docs)
- [两台机器快速开始](https://vialync.cn/docs/quickstart) ｜ [安装与准备](https://vialync.cn/docs/setup) ｜ [访问凭证](https://vialync.cn/docs/access) ｜ [编辑器与 GUI 客户端](https://vialync.cn/docs/editors)
- 仓库内：[安全模型](docs/安全模型.md) ｜ [本地使用说明](docs/使用说明.md)（偏进阶参数与自建选项；部分早期示例仍写旧的英文凭证名或不带 `user@` 的直连形式，交互式连接请以本文和在线文档的 `vialync ssh <用户>@<设备>` 为准）
