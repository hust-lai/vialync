# vialync-android

vialync 安卓端 —— **控制端** SSH 隧道 App：登录 vialync 账号、查看设备在线状态、把设备 sshd 转发到手机本机 `127.0.0.1:<port>`，SSH 客户端交给 Termius / JuiceSSH。

> 只作为隧道**发起方**，不注册设备、不被控、无内置终端、无 VPN。

## 目录结构

```
android/
├─ build-aar.ps1               # 重新生成 app/libs/core.aar 的一键脚本
├─ goclient/                   # Go 控制端库（gomobile bind 源）
│  ├─ client.go                #   NewClient：路径适配(VIALYNC_DATA_DIR/HOME) + 身份加载
│  ├─ auth.go                  #   登录/注册/token 持久化/CP 地址
│  ├─ devices.go               #   LIST_DEVICES + JSON 导出（gobind 不支持切片）
│  ├─ forward.go               #   按需/常驻两种生命周期 + 回环监听 + 探活重连
│  ├─ session.go               #   隧道建立：P2P 打洞 → Relay 回退
│  ├─ persist.go               #   forwards.json：端口稳定分配 + 常驻集
│  └─ goclient_test.go         #   端到端自测（mock CP + mock agent + mock STUN）
└─ app/                        # Gradle 工程（Kotlin + Compose + Material3）
   └─ src/main/java/com/vialync/android/
      ├─ VialyncApp.kt         #   Application：GoClient/AppSettings 单例
      ├─ core/GoClient.kt      #   JNI 桥：协程化封装 + 事件流
      ├─ core/Models.kt        #   JSON 解析 + 状态文案
      ├─ service/TunnelService.kt  # 前台服务：常驻恢复 + 网络监听 + 通知
      ├─ service/BootReceiver.kt   # 开机恢复常驻隧道
      └─ ui/                   #   登录 / 设备列表 / 设备详情 / 设置
```

## 构建

环境要求：Go 1.24+、JDK 17+、Android SDK + NDK（r19+）。

```powershell
# 1. 重新生成 Go AAR（goclient 改动后执行；JAVA_HOME/ANDROID_HOME 未设置时脚本会尝试自动探测）
powershell -ExecutionPolicy Bypass -File build-aar.ps1

# 2. 构建 APK（Gradle wrapper 已内置,首次运行自动下载 Gradle 8.14.3,无需本地安装）
.\gradlew.bat assembleDebug        # Windows
./gradlew assembleDebug            # Linux / macOS
# 产物: app/build/outputs/apk/debug/app-debug.apk
```

AAR 支持 `arm64-v8a` + `x86_64`（模拟器）双 ABI，minSdk 26。

## 使用

1. 登录 vialync 账号（自建控制面在登录页填写 `host:port`）。
2. 设备列表中打开某设备的「连接」→ App 在 `127.0.0.1:12022`（自动分配）监听。
3. 在 Termius / JuiceSSH 中新建 Host：地址 `127.0.0.1`、端口填 App 显示的端口、账号/密钥用**远端设备自己的 SSH 凭据**。
4. 需要后台保活的设备勾选「常驻」→ 前台服务接管，断线自动重连（指数退避，15s 起步、上限 5 分钟）、开机自动恢复、网络切换自动续接。
5. 取消「常驻」或关掉「连接」→ 端口关闭，SSH 客户端连接被拒（预期行为）。

## 隧道生命周期（与桌面端对齐）

- **按需（默认）**：每条 TCP 连接独立建隧道（SESSION_REQUEST → P2P，失败回退 Relay），无自动重连；Termius 重连即重建。
- **常驻（用户勾选）**：探活循环每分钟校验隧道，失败退避重连、永不舍弃；常驻集持久化，服务/开机时自动恢复。
- 端口分配从 12022 起自动递增，**稳定持久化**——重启 App 端口不变，Termius 配置不用改。

## 设计决策（相对开发计划的偏差说明）

| 计划项 | 实际做法 | 原因 |
|---|---|---|
| EncryptedSharedPreferences 存 token/CP/端口 | 由 Go 核心持久化在应用私有目录（`filesDir/.vialync/`） | 单一事实来源，前台服务/开机恢复无 UI 也能读；应用私有目录本身受 Android 沙箱保护；且 security-crypto 已被官方弃用 |
| 前台服务仅为常驻设备保活 | 只要有**任何**运行中的转发（含按需）就保持前台服务 | 按需隧道活跃时用户往往正在 Termius 里操作，App 进程被杀会直接断 SSH 会话；无转发的设备不建隧道、零开销，与「避免空耗」目标一致 |
| Login 参数名 `register` | 改名 `createAccount` | gobind 把参数名嵌入生成的 C 代码，`register` 是 C 关键字，NDK clang 编译失败 |
| ListDevices 返回结构体切片 | 新增 `ListDevicesJSON()` 等 JSON 变体 | gobind 跨 JNI 不支持 `[]*Device`/`[]string`，JSON 数组是 gomobile 社区通行做法 |

前台服务类型：Android 14+ 用 `specialUse`（免 Android 15 dataSync 6 小时限额），以下版本用 `dataSync`。

## 已知限制

- Release 构建通过环境变量注入正式签名：`VIALYNC_ANDROID_KEYSTORE`、`VIALYNC_ANDROID_KEYSTORE_PASSWORD`，可选 `VIALYNC_ANDROID_KEY_ALIAS`（默认 `vialync`）与 `VIALYNC_ANDROID_KEY_PASSWORD`（默认同 keystore 口令）。未设置时产出未签名 APK，仅供 CI release gate 校验。
- libgojni.so 无法被 NDK strip 工具处理，以原样打包（APK 偏大属正常）。
- 通知权限（Android 13+）在进入主界面时请求一次；拒绝后前台服务仍运行但通知不显示。
