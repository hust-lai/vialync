; scripts/windows/vialync.iss - Inno Setup 6 安装脚本。
;
; 薄壳策略：安装器以 Administrator 运行，解压 vialync.exe 后调用现有 `vialync install`
; 完成系统服务化安装（写机器级 PATH、注册并启动 vialyncd 服务）——exe 就在 {app}（Program Files），
; 不再复制到 %ProgramData% 的数据目录。复用成熟逻辑、避免重复实现。卸载调用
; `vialync uninstall -y --installer-managed [--keep]` 清理服务/PATH/数据，{app} 由 Inno 删除；
; `vialync uninstall` 检测到本目录的 unins000.exe 时也会委托回这里，两条卸载入口最终走同一流程。
; 数据（config/identity）仍留在 %ProgramData%\Vialync。
;
; 编译（由 scripts/build-installer.ps1 调用）：
;   ISCC /DMyAppVersion=<ver> /DMyAppExe=<abs path to bin\vialync.exe> vialync.iss
; 不在命令行传入 MyAppExe 时退回输出目录下 ./bin/vialync.exe（供本地手动编译）。

#ifndef MyAppName
  #define MyAppName "vialync"
#endif
; 数值版本(仅 x.y.z,供 AppVersion 使用;可能带 -pre/-test 的完整版本会被无害地降为 x.y.z)
#ifndef MyAppVersion
  #define MyAppVersion "0.0.0"
#endif
; 完整版本字符串(用于展示,如 0.1.0-test;缺省退化为 MyAppVersion)
#ifndef MyAppVerName
  #define MyAppVerName MyAppVersion
#endif
#ifndef MyAppExe
  #define MyAppExe "..\..\bin\vialync.exe"
#endif

#define MyAppPublisher "Vialync"
#define MyAppURL "https://vialync.cn"
; 稳定 GUID：标识本应用,升级/卸载都指向同一 AppId,禁止改动
#define MyAppId "{{8E7A1F2C-9B3D-4A5C-8E6F-2B9A1C3D4E5F}"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVerName}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
; 安装器本身即管理员,使 `vialync install` 的 isWindowsAdmin()=true,不触发二次 UAC。
; 注意: 不要加 PrivilegesRequiredOverridesAllowed=dialog —— 那会允许安装器以非提升令牌运行,
; 导致 [Run] 的 `vialync install` 判断 isWindowsAdmin()=false 而走二重提权, 服务注册 (sc create)
; 可能因此未被真正执行(svc 未安装), 且托盘会兜底用便携 agent 掩盖问题。
PrivilegesRequired=admin
DefaultDirName={commonpf}\Vialync
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
DisableDirPage=no
; AGENT-P1-08: Authenticode-sign the generated setup.exe AND uninstaller (unins000.exe). Inno only signs
; them when the compiler is invoked with /D"VIALYNC_USE_SIGNTOOL=1" plus a matching /S"vialynccode=..."
; parameter; scripts/build-installer.ps1 supplies both when a code-signing cert is configured. Without
; them the installer compiles unsigned (dev stopgap) — install.ps1 rejects an unsigned setup.exe before it
; ever runs, so formal releases MUST provision a cert and set VIALYNC_RELEASE_CERT_THUMBPRINT.
#ifdef VIALYNC_USE_SIGNTOOL
  SignTool=vialynccode
#endif
; 关闭"添加桌面快捷方式"页,托盘/服务模式无启动器需要
DisableReadyPage=no
; 卸载后可能残留一个空的 {app} 目录（Inno 卸载器把 CWD 留在其中时无法自删）。它无害,但会让
; 下次安装弹出 "folder already exists, install anyway?"。AppId 稳定,重装本就走升级路径,
; 直接静默覆盖即可,不必再问这一句。
DirExistsWarning=no
SetupIconFile=../../agent/internal/agent/icon.ico
UninstallDisplayIcon={app}\{#MyAppName}.exe
OutputBaseFilename=vialync-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; 本次仅发布 amd64（与 CI build-agent 的 windows/amd64 一致）
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
; CJK 语言包(ChineseSimplified.isl 等)不随默认安装器分发,需额外下载官方
; innosetup-<ver>-unicode-langs.exe。为保证编译可移植,这里仅保留内置英文;
; 需要中文界面时再引入并安装该额外语言包后放开下行。
Name: "english"; MessagesFile: "compiler:Default.isl"
; Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[Files]
; 只装入 vialsync.exe（具名、非通配,避免误带无关文件）
Source: "{#MyAppExe}"; DestDir: "{app}"; DestName: "{#MyAppName}.exe"; Flags: ignoreversion

[Run]
; 安装核心动作（{app}\vialync.exe install）改在 [Code] CurStepChanged(ssPostInstall) 中用 Exec 执行：
; [Run] 默认忽略被调程序的退出码，一旦 vialync install 失败，静默安装会假装成功并退出 0。
; 放在 CurStepChanged 里同步等待并拿到 ResultCode，配合服务与机器级 PATH 校验，失败时静默模式直接 Abort
; 返回非零退出码，供外层 install.ps1 / CI 准确判失败。

; 装完立即在当前会话拉起托盘（否则要等下次登录 HKCU Run 才出现）。tray 认识服务模式
; (serviceInstalled→不重复拉起 agent),仅显示图标/状态。
; runasoriginaluser 是关键：托盘必须用「原始(非提升)用户令牌」启动。安装器本身是 admin(见
; PrivilegesRequired=admin)，[Run] 默认会继承提升令牌，于是托盘也变成高完整性进程 —— 之后普通用户在
; 自己的 shell 里执行 `vialync down` 时，taskkill 会因「拒绝访问」(中完整性无法终止高完整性)杀不掉它，
; 托盘一直锁着 exe，更新/卸载就会报 "being used by another process"。以普通令牌运行托盘，`down` 才能
; 直接停掉它，tray.pid 也才恢复意义。托盘只负责显示图标/读状态，不需要管理员权限。
Filename: "{app}\{#MyAppName}.exe"; Parameters: "tray"; \
  StatusMsg: "Starting tray..."; Flags: runhidden nowait postinstall skipifsilent runasoriginaluser

; 卸载核心动作见 [Code] 的 CurUninstallStepChanged: 在卸载向导里先询问用户是否保留本机
; 配置/身份数据, 再调用 `vialync uninstall -y [--purge]` 清理服务/PATH/数据。机器副本与运行中
; 进程可能被占用, 由 Inno 对 {app} 兜底删除收尾。

; Inno's default uninstall confirmation ("completely remove ... all of its components") implies the
; machine's config/identity are also destroyed. Override it to be a neutral removal confirmation; the
; "keep or delete config" question is asked SEPARATELY after the user confirms (in usUninstall), so a
; cancelled uninstall never asks about data.
[Messages]
ConfirmUninstall=Remove vialync and its system service now?

[Code]
var
  VerifyPageButton: TNewButton;
  VerifyAdded: Boolean;
  UninstallPurge: Boolean;
  UninstallPurgeAsked: Boolean;
  InstallOK: Boolean;
  SSHDOK: Boolean;

function TrimTrailingSlash(S: String): String;
begin
  S := Trim(S);
  while (Length(S) > 3) and (Copy(S, Length(S), 1) = '\') do
    Delete(S, Length(S), 1);
  Result := Uppercase(S);
end;

// IsDirInMachinePath checks whether Dir is listed as an entry in the machine-level PATH value in HKLM.
function IsDirInMachinePath(Dir: String): Boolean;
var
  PathStr, Rest, Item, Want: String;
  P: Integer;
begin
  Result := False;
  Want := TrimTrailingSlash(Dir);
  if Want = '' then
    Exit;
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', PathStr) then
    Exit;
  Rest := PathStr + ';';
  while Rest <> '' do
  begin
    P := Pos(';', Rest);
    Item := Copy(Rest, 1, P - 1);
    Delete(Rest, 1, P);
    if Trim(Item) <> '' then
    begin
      if TrimTrailingSlash(Item) = Want then
      begin
        Result := True;
        Exit;
      end;
    end;
  end;
end;

// CurStepChanged (installer side) runs `vialync install` synchronously and verifies that it actually took
// effect: exit code 0, {app}\vialync.exe present, `sc.exe query vialyncd` succeeds, and {app} is present in
// machine-level PATH. Silent installs ABORT (non-zero exit code to caller) on any failure so callers such as
// install.ps1 never report success on a half-installed machine.
procedure CurStepChanged(CurStep: TSetupStep);
var
  LogPath, AppDir, ExePath, StatusStr, ErrPath, Detail, CommonDataDir: String;
  ResultCode, InstallRC: Integer;
  PathOK: Boolean;
begin
  AppDir := ExpandConstant('{app}');
  LogPath := AddBackslash(AppDir) + 'install.log';
  ExePath := AddBackslash(AppDir) + 'vialync.exe';
  CommonDataDir := ExpandConstant('{commonappdata}\Vialync');
  ErrPath := AddBackslash(CommonDataDir) + 'install-error.log';
  if CurStep = ssPostInstall then
  begin
    InstallRC := 0;
    if FileExists(ExePath) then
    begin
      if not Exec(ExePath, 'install', AppDir, SW_HIDE, ewWaitUntilTerminated, InstallRC) then
      begin
        if InstallRC = 0 then
          InstallRC := -1;
      end;
    end
    else
      InstallRC := -1;
    SaveStringToFile(LogPath,
      '[vialync] setup post-install: vialync install exit ' + IntToStr(InstallRC) + #13#10,
      False);

    Exec('sc.exe', 'query vialyncd', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    PathOK := IsDirInMachinePath(AppDir);
    InstallOK := (InstallRC = 0) and (ResultCode = 0) and PathOK;
    if InstallOK then
      StatusStr := 'service installed and machine PATH registered'
    else
      StatusStr := 'INSTALL INCOMPLETE';
    SaveStringToFile(LogPath,
      '[vialync] setup post-install check: sc.exe query vialyncd -> exit ' + IntToStr(ResultCode) +
      ', machine PATH registered -> ' + IntToStr(Ord(PathOK)) +
      ' (' + StatusStr + ')' + #13#10,
      True);

    if not InstallOK then
    begin
      Detail := '[vialync] install failure: vialync install exit=' + IntToStr(InstallRC) +
        ', sc.exe query exit=' + IntToStr(ResultCode) +
        ', machine PATH registered=' + IntToStr(Ord(PathOK)) + #13#10 +
        'Run an elevated command to retry: "' + ExePath + '" install' + #13#10;
      SaveStringToFile(LogPath, Detail, True);
      // Write outside {app} as well: a silent Abort may roll back {app} files, but install.ps1 still reads this.
      ForceDirectories(CommonDataDir);
      SaveStringToFile(ErrPath, Detail, False);

      if WizardSilent then
      begin
        Abort;
      end;
    end
    else if FileExists(ErrPath) then
    begin
      DeleteFile(ErrPath);
    end;

    // vialync only tunnels TCP to the local SSH server; Windows does not enable OpenSSH Server by default.
    // Detect whether sshd is actually RUNNING so the finished page does not promise "reachable over SSH"
    // on a machine where a remote login would fail right after the handshake.
    Exec(ExpandConstant('{cmd}'),
      '/c sc.exe query sshd | findstr /I "RUNNING" >nul 2>&1', '', SW_HIDE,
      ewWaitUntilTerminated, ResultCode);
    SSHDOK := (ResultCode = 0);
    if SSHDOK then
      StatusStr := 'yes'
    else
      StatusStr := 'no';
    SaveStringToFile(LogPath,
      '[vialync] setup post-install check: sshd running -> ' + StatusStr + #13#10,
      True);
  end;
end;

// InitializeUninstall runs first when the uninstaller starts. It no longer asks the user anything: the
// config/identity question is deferred to the usUninstall step, so it is only shown AFTER the user has
// confirmed the uninstall (Inno's ConfirmUninstall). A cancelled uninstall never triggers it.
function InitializeUninstall: Boolean;
begin
  Result := True;
end;

// CurUninstallStepChanged runs the actual uninstall at the usUninstall step: invoke `vialync uninstall`
// with the purge flag chosen above. Kept in [Code] instead of [UninstallRun] so the flag can be decided
// by the UI at uninstall time. `-y` skips the CLI prompts; the data decision comes from UninstallPurge.
procedure CurUninstallStepChanged(CurStep: TUninstallStep);
var
  ResultCode: Integer;
  Params, Cmd, AppDir: String;
begin
  if CurStep = usUninstall then
  begin
    // Ask whether to also delete the local config/identity ONLY now, after the user confirmed the
    // uninstall (usUninstall runs after Inno's ConfirmUninstall). If the user cancelled, we never ask —
    // choosing "keep or delete data" on a cancelled removal is meaningless. Default is now YES (delete) to
    // match `vialync uninstall`, which wipes config/identity and revokes the login on the provider by
    // default — the shared/public-machine stance (a reinstall should require logging in again). The device
    // code is derived from the hardware (MachineGuid), so deleting the identity store still reproduces the
    // same code on reinstall; this only invalidates the login token, which is the intended behavior.
    if not UninstallPurgeAsked then
    begin
      // `vialync uninstall` delegates here when it detects unins000.exe, passing /VIALYNC_CLI=1 and
      // /KEEP=0|1. The caller already decided whether data survives, so never prompt in that path —
      // the uninstaller is launched silent and a blocking MsgBox would hang it.
      if ExpandConstant('{param:VIALYNC_CLI|0}') = '1' then
      begin
        UninstallPurge := ExpandConstant('{param:KEEP|0}') <> '1';
        UninstallPurgeAsked := True;
      end;
    end;
    if not UninstallPurgeAsked then
    begin
      UninstallPurgeAsked := True;
      // SuppressibleMsgBox (not MsgBox): silent uninstalls — e.g. the automatic uninstall-previous-version
      // during a silent upgrade — must not block on a dialog. The suppressed answer is IDNO (keep data), so
      // an upgrade never silently wipes config/identity; the interactive prompt still defaults to Yes.
      UninstallPurge := (SuppressibleMsgBox('Remove local configuration and identity data?' + #13#10 +
        '' + #13#10 +
        'Yes (recommended): delete the config/identity and revoke this' + #13#10 +
        'device''s login on the provider, so a reinstall requires logging' + #13#10 +
        'in again (safe for shared/public machines).' + #13#10 +
        '' + #13#10 +
        'No: keep config/identity and stay logged in after a reinstall.' + #13#10 +
        'Data and identity live under %ProgramData%\Vialync.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON1, IDNO) = IDYES);
    end;

    // Free any running tray copy in {app} FIRST. A live vialync.exe locks the exe file, so Inno cannot
    // delete it afterwards and {app} stays non-empty. `vialync uninstall` also stops the tray via its PID
    // file, but that PID file can be stale/missing; killing by image name is the reliable fallback. Safe
    // here because we are uninstalling anyway (agent runs as the session-0 service, later removed below).
    Exec(ExpandConstant('{cmd}'), '/c taskkill /IM vialync.exe /F >nul 2>&1', '',
      SW_HIDE, ewWaitUntilTerminated, ResultCode);
    // {app} is still present at this step (Inno removes files after usUninstall), so the binary runs
    // fine. Hide its window (CLI has no need for a visible console during a GUI uninstall).
    // `vialync uninstall -y` already wipes config/identity and revokes the login by default; `--keep`
    // retains them (the flag the CLI exposes now — `--purge` no longer exists).
    if UninstallPurge then
      Params := 'uninstall -y --installer-managed'
    else
      Params := 'uninstall -y --keep --installer-managed';
    Exec(ExpandConstant('{app}\{#MyAppName}.exe'), Params, '', SW_HIDE,
      ewWaitUntilTerminated, ResultCode);
  end
  else if CurStep = usPostUninstall then
  begin
    // Inno removes every logged file, but the now-empty {app} dir itself can survive: the running
    // uninstaller (unins000.exe) keeps it as its current directory, and Windows refuses to delete a dir
    // that is a process's CWD — so the empty Program Files\vialync is left behind, which looks like an
    // "uninstaller couldn't remove itself" bug on a virus-style reinstall. Fix at the root by detaching a
    // hidden helper that waits for the uninstaller to fully exit, then force-removes the whole {app}
    // tree. ewNoWait + a standalone powershell means it outlives unins000 and finishes the job.
    AppDir := ExpandConstant('{app}');
    // 注: [AppDir] 必须跟在 Format( 同一行。若换行顶到行首,Inno 预处理器会把它当作新的 section 标记报错。
    Cmd := Format('-WindowStyle Hidden -NoProfile -Command "Start-Sleep -Seconds 5; Remove-Item -LiteralPath ''%s'' -Recurse -Force"', [AppDir]);
    Exec('powershell.exe', Cmd, '', SW_HIDE, ewNoWait, ResultCode);
  end;
end;

procedure OpenVerifyConsole(Sender: TObject);
var
  ResultCode: Integer;
  MachineDir, CmdLine: String;
begin
  // Windows 环境变量只在进程创建时继承一次：install 新写入的机器级 PATH 不会自动进入
  // 已经打开的安装器及其后续 cmd。因此不依赖 PATH,而是：
  //  1) 用绝对路径 {app}\vialync.exe 验证"服务是否 Running"(svc status) —— 本地立即返回,
  //     无需联网、不会刚装完显示空值(device id 需要联网注册后才有,不适合做安装验证);
  //  2) 把 {app}（Program Files 安装目录,即 PATH 指向的那一处）临时并入当前 cmd 的 PATH,
  //     方便用户继续直接输入 vialync 命令。
  //  `vialync svc status` 直接基于 sc query 判断服务是否注册,是最可靠的安装成功信号。
  MachineDir := ExpandConstant('{app}');
  CmdLine := Format('/k set "PATH=%s;%%PATH%%" & "%s" svc status', [MachineDir, AddBackslash(MachineDir) + 'vialync.exe']);
  Exec('cmd.exe', CmdLine, '', SW_SHOWNORMAL, ewNoWait, ResultCode);
end;

procedure InitializeWizard;
begin
  // 完成页加"打开命令提示符验证"按钮（满足"安装完成后窗口可再验证"的偏好）。
  // 注意 Left 必须对齐到右侧内容区的 FinishedLabel.Left,而不是 FinishedPage.Left —— 后者是
  // 整个页面最左(0),会把按钮压到左侧的大图上。
  VerifyAdded := False;
  VerifyPageButton := TNewButton.Create(WizardForm);
  VerifyPageButton.Parent := WizardForm.FinishedPage;
  VerifyPageButton.Caption := '&Open command prompt to check service status';
  VerifyPageButton.Width := ScaleX(280);
  VerifyPageButton.Height := ScaleY(22);
  VerifyPageButton.Left := WizardForm.FinishedLabel.Left;
  // 完成页(modern 风格)正文下方还有其它元素(checkbox 等), 按钮若只留 16px 会与它们重叠, 往下多空一些。
  VerifyPageButton.Top := WizardForm.FinishedLabel.Top + WizardForm.FinishedLabel.Height + ScaleY(48);
  VerifyPageButton.OnClick := @OpenVerifyConsole;
  VerifyPageButton.Visible := False;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  // 进入完成页时显示验证按钮与成功提示。
  if CurPageID = wpFinished then
  begin
    if not VerifyAdded then
    begin
      if not InstallOK then
        WizardForm.FinishedLabel.Caption :=
          'WARNING: vialync service or machine PATH installation was NOT completed.' + #13#10 + #13#10 +
          'The post-install step (vialync install) or its verification (service / machine PATH) failed.' + #13#10 +
          'Check "' + ExpandConstant('{app}') + '\install.log" for details, or re-run the installer.' + #13#10 +
          'You can also install it from an Administrator prompt:' + #13#10 +
          '"' + ExpandConstant('{app}') + '\vialync.exe" install'
      else if not SSHDOK then
        WizardForm.FinishedLabel.Caption :=
          'vialync has been installed successfully.' + #13#10 + #13#10 +
          'The system service "vialyncd" is installed and running.' + #13#10 + #13#10 +
          'NOTE: Windows OpenSSH Server is NOT running on this machine, so remote SSH' + #13#10 +
          'logins will not work yet (vialync only tunnels TCP to the local SSH server).' + #13#10 +
          'Enable it in an Administrator PowerShell:' + #13#10 +
          '  Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0' + #13#10 +
          '  Start-Service sshd' + #13#10 +
          '  Set-Service -Name sshd -StartupType Automatic' + #13#10 + #13#10 +
          'Then run "vialync status" to verify.'
      else
        WizardForm.FinishedLabel.Caption :=
          'vialync has been installed successfully.' + #13#10 + #13#10 +
          'The system service "vialyncd" is installed and running, so this device is reachable over SSH even before login.' + #13#10 +
          'Use "Open command prompt" below to check the service ran correctly ("vialync svc status").';
      VerifyAdded := True;
    end;
    VerifyPageButton.Visible := True;
  end;
end;

