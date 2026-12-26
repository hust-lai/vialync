# vialync

> **SSH without port forwarding** — 零配置的个人远程 SSH 访问网络

vialync 让你不用公网 IP、不用端口映射、不用 VPN，安装 vialync 即可从任何地方 SSH 到自己的设备。

## 特性

- **识别码直连**：每台设备一个识别码，`ssh` 即可连接，无需记住 IP / 域名 / 端口
- **P2P 打洞优先，Relay 兜底**：局域网/可打洞时直连，打洞失败自动回退中继，连接始终可用
- **端到端加密**：QUIC + Noise Protocol，中继服务器只转发密文，无法解密
- **Access Key 准入**：识别码 + Key 双重校验，默认 24h 自动轮换，可一键撤销
- **多控制端并行**：同一台设备可被多个主控端同时连接，互不影响
- **被控端可见**：连接时被控端托盘图标变红闪烁 + 桌面通知，可查看来源并断开
- **会话审计**：`vialync sessions` 查看最近连接记录（时间/来源/模式/时长）
- **Web 管理台**：网页查看设备、会话审计（云端服务，闭源）

## 状态

🎉 **v0.1.0 为首个正式发布版本**，面向日常远程访问场景；后续版本将继续迭代，API 与命令行可能变化。

## 架构

```
设备A (vialync agent)  ←──P2P / Relay 隧道──→  设备B (vialync agent)
        ↕                            ↕
        └────────  Control Plane / Relay(云端) ────────┘
              (设备注册 / NAT协调 / 打洞失败时兜底转发)
```

- **agent（开源）**：每台设备安装一个，既能当被控端（`vialync up` 接入网络），也能当控制端（`vialync ssh`）
- **Control Plane / Relay（闭源）**：云端服务，负责设备注册、NAT 协调、P2P 失败时转发加密流量

核心技术栈：Go + QUIC + Noise Protocol + STUN

## 快速开始

```bash
# ① 在"被控设备"上安装 agent(让此设备可被远程);默认走官网中继,无需指定 --cp
curl -fsSL --compressed https://download.vialync.cn/install.sh | sudo bash
# 若连接自建中继,再加 --cp 指定地址即可
# curl -fsSL --compressed https://download.vialync.cn/install.sh | sudo bash -s -- --cp your-server.com:4242

# 查看本机识别码与 Access Key(连接时需要)
vialync status

# ② 在"主控端"设备上安装同样的 agent
# ③ 查看在线设备并连接
vialync devices
vialync ssh <识别码或别名>
```

也支持直接 `ssh <别名>`（在 `~/.ssh/config` 配置了 Host 之后）。

## 文档

- [使用说明](docs/使用说明.md) —— 安装、SSH/SFTP/scp/rsync/端口映射用法、常见问题排查
- [安全模型](docs/安全模型.md) —— 账号与接入控制的边界：为什么"改中继源码"绕不过端到端密钥验证

## 开源范围

本仓库开源 **全部客户端代码**（`core/` + `agent/` + `android/` + `examples/`）——桌面/服务器端 agent 与 Android 控制端 App，让被控端用户可审计代码、建立信任。

**云端服务为闭源**：Control Plane / Relay / Web 管理台（与 Tailscale 客户端开源、控制面闭源的做法一致）。若您需要自建中继服务，请通过项目主页联系我们。

## 开发

### 环境要求

- Go 1.26+
- 各模块为独立 Go module（`core/`、`agent/`、`examples/`、`android/goclient`）

### 构建

模块路径为 `github.com/hust-lai/vialync/*`，Go 可直接从公开仓库拉取 `core`/`agent` 模块。发布/CI 必须 `GOWORK=off`，避免依赖本地未提交的 `go.work`：

```bash
# Windows 下的一键构建(agent + relay 各平台二进制)
.\build.ps1

# 或按模块单独构建
cd agent && go build -o ../bin/vialync ./cmd/vialync   # agent 客户端
```

### 运行

```bash
./vialync version        # 显示版本
./vialync up --cp=vialync.cn:4242 --tunnel=:8443 --sshd=localhost:22   # 接入网络(被控端)
./vialync ssh <device>   # SSH 连接远程设备
./vialync devices        # 列出在线设备
./vialync sessions       # 查看会话审计
```

## 项目结构

```
vialync/
├── core/        # 核心库:传输层(QUIC+Noise)/NAT(STUN)/协议/配置/日志
├── agent/       # agent 客户端:被控端守护 + CLI 控制端
├── android/     # Android 控制端 App(goclient Go 库 + Gradle 工程,详见 android/README.md)
├── examples/    # 技术预研 demo
├── scripts/     # 安装脚本 / systemd 服务模板
├── .github/     # CI 工作流
├── LICENSE
└── README.md
```

## 许可证

Apache License 2.0（详见 [LICENSE](LICENSE)）
