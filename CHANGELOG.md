# 更新日志

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 的语义约定，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

***

## \[0.1.0] - 2026-12-26

首个正式公开发布版本。

### 特性

- **跨平台客户端**：提供 Linux / Windows / macOS 的 `vialync` 命令行与守护进程，覆盖常见桌面与服务器场景。
- **识别码远程连接**：每台设备一个识别码，优先 P2P 打洞直连，失败时自动回退中继，连接全程使用 QUIC + Noise 端到端加密。
- **SSH / SFTP / SCP / rsync / 端口转发**：支持通过加密隧道使用系统 SSH 客户端，并对中继会话按用途分流。
- **设备授权与 Access Key**：支持设备绑定、授权/撤销、Access Key 准入与轮换；`vialync status` 展示登录账号与授权账号信息。
- **被控端可见**：连接建立时托盘图标红色闪烁并弹出桌面通知，可查看活动连接并断开；支持 Windows 系统服务模式与 Linux 桌面会话。
- **会话审计与流量统计**：`vialync sessions` 查看本机连接记录；Web 控制台会话审计页展示本月流量、剩余配额与每日流量柱状图。
- **Android 控制端**：包含 Android 隧道控制端工程（`android/`）及 Go 移动端库。
- **开源客户端代码**：`core/`、`agent/`、`android/`、`examples/` 全部开放，便于用户审计客户端行为。
