Unicode true
; ===========================================================================
;  Silvox Security · 安装包 (NSIS) —— MUI2 默认界面
;  ---------------------------------------------------------------------------
;  外观：完全使用 Modern UI 2 默认外观（系统原生、扁平、干净），
;        不自绘、不用位图皮肤、不改按钮样式、不建自定义字体。
;  保留：扩展 ID 自动探测（.onInit 静默探测 + 一个朴素的收集页作兜底）。
;  说明：安装/卸载逻辑与旧版完全一致。
; ===========================================================================
SetCompressor zlib

!include "MUI2.nsh"
!include "nsDialogs.nsh"
!include "LogicLib.nsh"

; ---------------- 品牌 / 版本 ----------------
!define MUI_ICON "D:\SilverFoxGuard\shield.ico"
!define MUI_UNICON "D:\SilverFoxGuard\shield.ico"

Name "Silvox Security"
; ---------------- 产物名 ----------------
;  ★ 版本号只改这一行（以及 VIProductVersion 那 4 段数字），别散落各处。
;    改完记得同步：官网 index.html / docs.html 的代际号 + GitHub Release 名与 tag。
;  ★★ 2026-11-25：产物改为「安装引擎」，由 SilvoxSetup.exe（WebView2 外壳）静默调用。
;     对外发布的那一个 exe 由外层向导打包，不再是这个文件。
;  ★★ 2026-11-29：改用 semver。previewN 是历史格式，1.0.0 是第一个正式版；
;     更新器（updater.cpp ParseVerKey）把 semver 视为更新的一代，老装机机器
;     上残留在 version.txt 里的 previewN 能被正常升级，也不会被拉回。
!define PRODUCT_VER "1.0.0"
OutFile "D:\SilverFoxGuard\dist\SilvoxSecurity-Setup-engine.exe"
Icon "D:\SilverFoxGuard\shield.ico"
UninstallIcon "D:\SilverFoxGuard\shield.ico"
InstallDir "$PROGRAMFILES64\SilvoxSecurity"
RequestExecutionLevel admin        ; 写 HKLM + 安装 Windows 服务必须管理员
XPStyle on

; ---------------- 内核 minifilter 驱动（★ 纯注册安装，不用 INF）----------------
;  ★★ 为什么是"纯注册"：INF 安装（setupapi 的 InstallHinfSection）需要 **.cat** 目录文件，
;     而交叉签名那条链 **只签 .sys、不产 .cat**（1_sign.ps1 里没有 inf2cat）
;     ⇒ 走 INF 就得多一个签名件、多一处可能失败的地方。
;     纯注册 = sc create + 拷文件 + 写 Instances/Altitude，**只需要一个 .sys**，
;     而且正是已经在 VM 里实测过 25 轮 load/unload 的那条路。
;  ★★ 签名件来源：VM 里用 1_sign.ps1 交叉签出来的 out\sfxguard_xs.sys，
;     必须由银泊拖出 VM、放到下面 DRV_SYS 指的路径（并盖过 4_verify_signed.ps1 自检）。
;     **找不到文件时 NSIS 的 File 会直接让 makensis 报错** —— 这是故意的：
;     宁可打包失败，也绝不打出「没有驱动 / 驱动是旧版」的包。
;  ★ 临时换源：makensis /DDRV_SYS="…" installer.nsi
;
;  ★★★ 编译期签名闸门（2026-10-12 新增）——「没签名就不许打包」
;
;  机制（三步，缺一不可）：
;    ① 先删凭据文件 —— 上一轮的残留绝不能骗过闸门
;    ② 跑 tools/verify_driver_sig.ps1（内部走 signtool verify /kp，内核策略）。
;       该脚本**只在校验通过时**才写出凭据文件。
;    ③ !if /FileExists 判凭据；不存在即 !error 中止编译。
;
;  ★ 为什么不用 !system 的退出码：实测 NSIS 3.12 的 !system **完全忽略**返回值
;    （`!system 'cmd /c exit 1'` 照样编译通过并出包）⇒ 那条路根本拦不住东西。
;  ★ 实测 !system **会**展开 ${DEFINE}（探针验证通过），所以下面直接引用 ${DRV_SYS}。
;
;  ★ 本轮有意不带驱动时（例如尚不确定驱动在目标系统上的表现），显式传：
;        makensis /DDRV_SKIP installer.nsi
;    跳过分支不含驱动、也不注册驱动服务；代价必须自己清楚。
!ifdef DRV_SKIP
  !echo ""
  !echo "  ============================================================"
  !echo "   DRV_SKIP 已指定：本次构建 不含内核驱动"
  !echo "   不写 System32/drivers，不注册 sfxguard 服务"
  !echo "  ============================================================"
  !echo ""
!else
  !ifndef DRV_SYS
    !define DRV_SYS "D:\SilverFoxGuard\driver\dist\product\sfxguard.sys"
  !endif
  !define DRV_SIGPROOF "D:\SilverFoxGuard\build\tmp\drv-sigproof.txt"
  !define DRV_SIGLOG   "D:\SilverFoxGuard\build\tmp\drv-sig.log"
  !system 'cmd /c if not exist "D:\SilverFoxGuard\build\tmp" mkdir "D:\SilverFoxGuard\build\tmp"'
  !system 'cmd /c del /q "${DRV_SIGPROOF}" 2>nul'
  !system '"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "D:\SilverFoxGuard\tools\verify_driver_sig.ps1" "${DRV_SYS}" "${DRV_SIGPROOF}" "${DRV_SIGLOG}"'
  !if /FileExists "${DRV_SIGPROOF}"
    !echo "  [OK] 驱动签名校验通过（详见 ${DRV_SIGLOG}）—— 允许打包。"
  !else
    !error "驱动未通过内核签名校验，拒绝打包。详见 ${DRV_SIGLOG}。有意不带驱动请显式传 /DDRV_SKIP。"
  !endif
!endif
!define DRV_SVC  "sfxguard"
!define DRV_INST "SfxGuard Instance"
!define DRV_ALT  "370020"          ; FSFilter Activity Monitor 段：360000–389999

VIProductVersion "1.0.0.0"
VIAddVersionKey "ProductName" "Silvox Security"
VIAddVersionKey "CompanyName" "Silvox Security"
VIAddVersionKey "FileDescription" "Silvox Security安装程序"
VIAddVersionKey "LegalCopyright" "Silvox Security"
VIAddVersionKey "FileVersion" "1.0.0.0"

; ---------------- MUI2 默认页文案（只改文字，不改外观）----------------
!define MUI_WELCOMEPAGE_TITLE "欢迎安装 Silvox Security"
!define MUI_WELCOMEPAGE_TEXT "Silvox Security是面向 Windows 的实时行为监测主机防护程序，覆盖进程、网络、文件、注册表与跨进程注入五大维度。$\r$\n$\r$\n本向导将把主防程序安装为 Windows 服务并常驻后台，同时部署浏览器扩展联动与沙箱送检环境。$\r$\n$\r$\n点击「下一步」开始安装。"

!define MUI_DIRECTORYPAGE_TEXT_TOP "请选择Silvox Security主防程序的安装目录。建议保持默认位置。"

!define MUI_FINISHPAGE_TITLE "安装完成"
!define MUI_FINISHPAGE_TEXT "Silvox Security主防程序已安装为 Windows 服务并常驻后台，主界面已加入开机自启（静默托盘，点击托盘图标可打开），并已创建桌面 / 开始菜单快捷方式。$\r$\n$\r$\n浏览器扩展「Silvox Security」的盾牌状态：绿 = 正常，红 = 拦截。"

!define MUI_ABORTWARNING

; ---------------- 变量 ----------------
Var DIALOG
Var AutoNote
Var ChromeEdit
Var EdgeEdit
Var ChromeId
Var EdgeId
Var DetectedChromeId
Var DetectedEdgeId

; ★ 2026-11-15：可选组件（默认装，安装向导里可取消）
Var BindExt        ; "1" = 绑定浏览器扩展（登记 Native Messaging 宿主）
Var BindChk
; ★★ 2026-11-25：正式版不带 Agent ⇒ InstallDsh / DshChk 两个变量已随功能一起删除
;   （留着只会让 makensis 报 6001 warning，且容易被误读成"还有 Agent 开关"）

; ===========================================================================
;  初始化：释放探测脚本 + 自动探测扩展 ID
; ===========================================================================
Function .onInit
  InitPluginsDir
  ; 静默安装（/S）不会显示下面的选项页，用这里的默认值决定装什么。
  ; 默认全选 = 与改造前行为完全一致（以前是无条件装 DSH、无条件绑扩展）。
  StrCpy $BindExt "1"
  ; ★★ 2026-11-25：外层 SilvoxSetup.exe 通过**环境变量**传选项 ——
  ;   NSIS 的 /D 必须是最后一个参数且不认引号，再塞自定义开关容易互相打架；
  ;   环境变量没有解析歧义，也不需要引入 FileFunc.nsh。
  ;   SF_NOEXT=1 ⇒ 不绑定浏览器扩展（安装后清掉 Native Messaging 宿主登记）。
  ReadEnvStr $0 "SF_NOEXT"
  ${If} $0 == "1"
    StrCpy $BindExt "0"
  ${EndIf}
  SetOutPath "$PLUGINSDIR"
  File /oname=sf_detect.ps1 "D:\SilverFoxGuard\detect_ext.ps1"

  ; ---- 自动探测（写 INI 再读；失败不报错，静默继续）----
  StrCpy $DetectedChromeId ""
  StrCpy $DetectedEdgeId ""
  nsExec::ExecToStack /TIMEOUT=30000 '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$PLUGINSDIR\sf_detect.ps1" -OutFile "$PLUGINSDIR\sf_extids.ini"'
  Pop $0
  Pop $1
  ClearErrors
  ReadINIStr $DetectedChromeId "$PLUGINSDIR\sf_extids.ini" "ids" "chrome"
  ReadINIStr $DetectedEdgeId   "$PLUGINSDIR\sf_extids.ini" "ids" "edge"

  ; ---- 兜底：本机历史保存的扩展 ID（重装场景）----
  ${If} $DetectedChromeId == ""
    ReadRegStr $DetectedChromeId HKLM "SOFTWARE\SilvoxSecurity" "ExtIdChrome"
  ${EndIf}
  ${If} $DetectedEdgeId == ""
    ReadRegStr $DetectedEdgeId HKLM "SOFTWARE\SilvoxSecurity" "ExtIdEdge"
  ${EndIf}

  ; 预填（静默安装也会带上）
  StrCpy $ChromeId $DetectedChromeId
  StrCpy $EdgeId $DetectedEdgeId
FunctionEnd

; ===========================================================================
;  组件选项 ①：是否绑定浏览器扩展
; ===========================================================================
Function OptExtPageShow
  nsDialogs::Create 1018
  Pop $DIALOG
  ${If} $DIALOG == error
    Abort
  ${EndIf}

  ${NSD_CreateLabel} 0 0 100% 34u "Silvox Security可以和浏览器扩展联动：扩展里能看到盾牌状态、扫描结果和拦截记录。$\r$\n联动需要在系统里登记一个 Native Messaging 宿主（只写注册表，不装常驻进程）。"
  Pop $0

  ${NSD_CreateCheckBox} 0 40u 100% 12u "绑定浏览器扩展（推荐）"
  Pop $BindChk
  ${If} $BindExt == "1"
    ${NSD_Check} $BindChk
  ${EndIf}

  ${NSD_CreateLabel} 0 60u 100% 26u "$\r$\n不勾选则不登记宿主，扩展会一直显示「未连接」；主防自身的防护不受影响。"
  Pop $0

  nsDialogs::Show
FunctionEnd

Function OptExtPageLeave
  ${NSD_GetState} $BindChk $0
  ${If} $0 == ${BST_CHECKED}
    StrCpy $BindExt "1"
  ${Else}
    StrCpy $BindExt "0"
  ${EndIf}
FunctionEnd

; ===========================================================================
;  扩展 ID 页（朴素系统控件，无任何自绘装饰）
; ===========================================================================
Function ExtIdPageShow
  ; ★ 没勾选「绑定扩展」就跳过本页：不收集 ID，也就不该占用户一次点击。
  ;   Abort 放在 nsDialogs::Create **之前**，NSIS 会直接跳到下一页。
  ${If} $BindExt != "1"
    Abort
  ${EndIf}
  nsDialogs::Create 1018
  Pop $DIALOG
  ${If} $DIALOG == error
    Abort
  ${EndIf}

  ${NSD_CreateLabel} 0 0 100% 30u "Silvox Security通过 Native Messaging 与浏览器扩展联动。安装程序已自动扫描本机扩展，通常无需手动填写。"
  Pop $0

  ${NSD_CreateLabel} 0 34u 100% 12u ""
  Pop $AutoNote
  ${If} $ChromeId != ""
    ${NSD_SetText} $AutoNote "已自动识别扩展 ID，可直接点「安装」。"
  ${ElseIf} $EdgeId != ""
    ${NSD_SetText} $AutoNote "已自动识别扩展 ID，可直接点「安装」。"
  ${Else}
    ${NSD_SetText} $AutoNote "未检测到已安装的扩展，请手动填写（留空则无法与扩展联动）。"
  ${EndIf}

  ${NSD_CreateLabel} 0 54u 100% 12u "Chrome 扩展 ID"
  Pop $0
  ${NSD_CreateText} 0 66u 100% 13u "$ChromeId"
  Pop $ChromeEdit

  ${NSD_CreateLabel} 0 88u 100% 12u "Edge 扩展 ID（可与 Chrome 相同；留空则只注册 Chrome）"
  Pop $0
  ${NSD_CreateText} 0 100u 100% 13u "$EdgeId"
  Pop $EdgeEdit

  nsDialogs::Show
FunctionEnd

Function ExtIdPageLeave
  ${NSD_GetText} $ChromeEdit $ChromeId
  ${NSD_GetText} $EdgeEdit $EdgeId
  ${If} $ChromeId == ""
  ${AndIf} $EdgeId == ""
    MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "未获取到浏览器扩展 ID。$\r$\n$\r$\n留空仍可继续安装，但浏览器扩展会显示「未连接」（无法与主防联动）。$\r$\n装好扩展后可在扩展管理页复制 ID，重新运行本安装程序补填。$\r$\n$\r$\n是否仍要继续？" IDOK +2
      Abort
  ${EndIf}
FunctionEnd

; ===========================================================================
;  页面顺序（MUI2 默认页 + 一个朴素自定义页）
; ===========================================================================
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
Page custom OptExtPageShow OptExtPageLeave
Page custom ExtIdPageShow ExtIdPageLeave
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"

; ---------------- 沙箱静默化宏（★ 2026-09-28 新增）----------------
!macro SbieQuiet KEY VAL
  nsExec::Exec '"$INSTDIR\Sandboxie-Plus\SbieIni.exe" set GlobalSettings ${KEY}'
  nsExec::Exec '"$INSTDIR\Sandboxie-Plus\SbieIni.exe" set GlobalSettings ${KEY} ${VAL}'
!macroend

; ---------------- 安装段 ----------------
Section "安装" SEC_INSTALL
  SetOutPath "$INSTDIR"

  nsExec::Exec '"$SYSDIR\sc.exe" stop SilvoxEnvScan'
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM SilvoxEnvScan.exe'
  nsExec::Exec '"$SYSDIR\sc.exe" delete SilvoxEnvScan'
  DeleteRegKey HKLM "SOFTWARE\Google\Chrome\NativeMessagingHosts\com.silverfox.envscan"
  DeleteRegKey HKCU "SOFTWARE\Google\Chrome\NativeMessagingHosts\com.silverfox.envscan"
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.silverfox.envscan"
  DeleteRegKey HKCU "SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.silverfox.envscan"

  nsExec::Exec '"$SYSDIR\sc.exe" stop SilvoxSecurity'
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM SilvoxSecurity.exe'
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM SilvoxGUI.exe'

  IfFileExists "$INSTDIR\SilvoxSecurity.exe" 0 +2
    nsExec::Exec 'cmd.exe /c takeown /F "$INSTDIR\SilvoxSecurity.exe" >nul 2>&1 & icacls "$INSTDIR\SilvoxSecurity.exe" /grant *S-1-1-0:F /T >nul 2>&1 & rename "$INSTDIR\SilvoxSecurity.exe" SilvoxSecurity.exe.old'

  SetOutPath "$INSTDIR"
  File "D:\SilverFoxGuard\dist\SilvoxSecurity.exe"
  ; ★★ 2026-10-14：AI 文件扫描模型（Melix）——**必须与 EXE 同目录**。
  ;   mod_ai.cpp 的 MelixModelPathW() 优先在 EXE 同级找 Melix_local_model.trees.bin
  ;   （找不到才退到 %ProgramData%\SilvoxSecurity\ai\）。
  ;   ⚠️ 本清单是**显式**的：漏了这一行 ⇒ 正式安装包不带模型 ⇒
  ;      新装的机器上「AI 判定引擎」永远显示"未部署"（银泊实测踩过）。
  File "D:\SilverFoxGuard\dist\Melix_local_model.trees.bin"
  File "D:\SilverFoxGuard\dist\probe64.dll"
  File /nonfatal "D:\SilverFoxGuard\dist\probe32.dll"

  SetOutPath "$INSTDIR\data"
  File "D:\SilverFoxGuard\data\probe_rules.txt"
  File "D:\SilverFoxGuard\data\behavior_rules.txt"
  File "D:\SilverFoxGuard\data\rollback_rules.txt"
  SetOutPath "$INSTDIR"

  SetOutPath "$INSTDIR\assets"
  File "D:\SilverFoxGuard\assets\dragon-studio-new-notification-3-398649.mp3"
  SetOutPath "$INSTDIR"

  ; ★★ 2026-10-20：WebView2Runtime.7z（177 MB）**已移除** —— 主界面 gui.cpp 已删除，
  ;   主界面只用 Electron（gui.7z），不再需要 WebView2 运行时。
  File "C:\Program Files\7-Zip\7z.exe"
  File "C:\Program Files\7-Zip\7z.dll"

  SetCompress off
  File "D:\SilverFoxGuard\gui.7z"
  SetCompress auto
  RMDir /r "$INSTDIR\gui"
  ; ★★ 2026-11-25 踩坑：曾改成 nsExec::ExecToStack + -bso0/-bsp0 想藏掉
  ;    7-Zip 的黑窗，结果**归档解不出来、整个 gui\ 目录都不存在**（实测 r2 包）。
  ;    原因未完全定位（nsExec 对含 -o"path" 的命令行解析与 ExecWait 不同），
  ;    但功能完整性优先 ⇒ 改回 ExecWait（已验证可靠），黑窗另找方案。
  ExecWait '"$INSTDIR\7z.exe" x -y "$INSTDIR\gui.7z" -o"$INSTDIR"'
  Delete "$INSTDIR\gui.7z"

  ; ================= AI Agent 引擎（dsh）=================
  ;  ★ 为什么引擎是**独立归档**而不是塞进 gui.7z：
  ;    引擎约 1.4 GB / 9.4 万文件，而 gui.7z 只有 84 MB。分开放的话，
  ;    改前端只需重压 84 MB 那份，不必每次拖上引擎。
  ;  ★★ 为什么归档里**没有 junction**：dsh 的 node_modules 是 pnpm 布局，
  ;    顶层 <pkg> 与各包内部 <dep> 都是**目录 junction**（本仓库共 8802 个）。
  ;    7z/NSIS 都承载不了链接 ——
  ;      · 默认会「跟随」展开 ⇒ 体积指数级膨胀（实测 1.4 GB 源 → 6.9 GB / 39 万文件）
  ;      · `-snl` 虽不跟随，但解包后 junction **不会还原**（实测解出来是空目录）
  ;    ⇒ 归档只存真实文件（robocopy /XJ，每个包一份、零重复），
  ;      链接关系记在 dsh-junctions.tsv 里，安装时按清单重建。
  ;      目录 junction **不需要任何特权**（不同于符号链接），所以这一步无需额外提权。
  ; ★ 2026-11-15：整段变成可选。不勾选时**删掉已有引擎目录**，
  ;   保证「没勾就是不装」在覆盖安装时也成立（否则旧版本留下的 1.4 GB 会一直躺着）。
  ; ★★ 2026-11-25（银泊）：正式版不带 Agent —— engine.7z（1.4 GB / 9.4 万文件）
  ;   不再打入安装包、不再解压、也不再重建 8802 个目录 junction。
  ;   覆盖安装时顺手清掉旧版本留下的引擎目录。
  RMDir /r "$INSTDIR\gui\resources\app\dsh"

  SetCompress off
  File "D:\SilverFoxGuard\toast.7z"
  SetCompress auto
  RMDir /r "$INSTDIR\toast"
  ExecWait '"$INSTDIR\7z.exe" x -y "$INSTDIR\toast.7z" -o"$INSTDIR"'
  Delete "$INSTDIR\toast.7z"

  CreateDirectory "$SMPROGRAMS\Silvox Security"
  CreateShortCut "$SMPROGRAMS\Silvox Security\Silvox Security主界面.lnk" "$INSTDIR\gui\SilvoxGUI.exe" "" "$INSTDIR\gui\resources\app\shield.ico" 0
  CreateShortCut "$DESKTOP\Silvox Security.lnk" "$INSTDIR\gui\SilvoxGUI.exe" "" "$INSTDIR\gui\resources\app\shield.ico" 0

  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "SilvoxSecurityGUI" "$\"$INSTDIR\gui\SilvoxGUI.exe$\" --minimized"

  DetailPrint "正在生成卸载程序..."
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; ★ 2026-11-25：新式卸载界面。
  ;   卸载入口不再指向 NSIS 的 uninstall.exe（那个界面是 2003 年的向导），
  ;   而是把本安装向导本体装进安装目录，由它带 --uninstall 启动，显示
  ;   与安装一致的界面。uninstall.exe 退化为"无界面执行引擎"，只被静默调用。
  ;   ⚠️ 向导本体自带内嵌界面资源（RCDATA），不依赖额外的 ui 目录。
  SetOutPath "$INSTDIR"
  File "/oname=SilvoxSetup.exe" "D:\SilverFoxGuard\installer-v2\build\SilvoxSetup.exe"

  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\SilvoxSecurity" "DisplayName" "Silvox Security"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\SilvoxSecurity" "UninstallString" "$\"$INSTDIR\SilvoxSetup.exe$\" --uninstall"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\SilvoxSecurity" "QuietUninstallString" "$\"$INSTDIR\SilvoxSetup.exe$\" --uninstall"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\SilvoxSecurity" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\SilvoxSecurity" "DisplayIcon" "$\"$INSTDIR\SilvoxSecurity.exe$\""
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\SilvoxSecurity" "Publisher" "Silvox Security"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\SilvoxSecurity" "NoModify" "1"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\SilvoxSecurity" "NoRepair" "1"

  ; ---- 安装目录登记（进程外组件定位主程序的唯一权威来源）----
  ;  ★ 2026-10-04 新增。src/shell/SilvoxShell.dll 原来硬编码
  ;    %ProgramFiles%\SilvoxSecurity，但用户可以把 $INSTDIR 指到任意盘
  ;    （实测本机就是 D:\SilverFoxEnvScan\SilvoxSecurity）⇒ 菜单项会出现但点击没反应。
  ;    刻意写成**不带尾部反斜杠**的 $INSTDIR，让 C++ 侧拼接规则唯一。
  WriteRegStr HKLM "Software\SilvoxSecurity" "InstallDir" "$INSTDIR"

  ; ★ 2026-10-25：写入「当前安装版本」——自动更新的唯一真相源。
  ;   为什么必须单独写：PRODUCT_VER 只是构建期变量，装完就没了；exe 的
  ;   VIProductVersion(1.4.0.0) 是**资源版本**（与扩展 v1.4.x 同一套），
  ;   跟 previewN 毫无关系 —— 拿它比版本永远比不出来。
  ;   格式：一行 previewN + CRLF；读取方是更新器与主界面。
  ;   见 docs\auto-update-plan.md §3.5。
  ; ⚠️ NSIS **没有** $COMMONAPPDATA 这个变量（写了只会报 warning 6000 然后被忽略，
  ;    路径会变成空 + 相对路径 ⇒ 版本文件永远写不出来）。这里读 PROGRAMDATA 环境变量，
  ;    读不到再退回 $WINDIR\..\ProgramData。
  ReadEnvStr $1 "PROGRAMDATA"
  StrCmp $1 "" sfver_noenv
    Goto sfver_haveenv
  sfver_noenv:
    StrCpy $1 "$WINDIR\..\ProgramData"
  sfver_haveenv:
  CreateDirectory "$1\SilvoxSecurity"
  ClearErrors
  FileOpen $0 "$1\SilvoxSecurity\version.txt" w
  IfErrors sfver_fail
    FileWrite $0 "${PRODUCT_VER}$\r$\n"
    FileClose $0
    Goto sfver_done
  sfver_fail:
    DetailPrint "!! 版本记录写入失败（不影响安装；自动更新会走未知版本分支）"
  sfver_done:

  ; ---- Win11 一级右键菜单：稀疏包（IExplorerCommand）----
  ;  【为什么已经有一个 shell\Silvox Security查杀\command 了还要这个】
  ;    Win11 的一级菜单**只**认 shellex\ContextMenuHandlers 下的 COM 组件；
  ;    传统 shell\<名>\command 全部被归到「显示更多选项」（本机实测：卡巴在第一层、
  ;    我们在第二层，差别就是它走 COM）。所以两套都要留：
  ;      · 稀疏包 → Win11 一级菜单
  ;      · shell\command → Win10 及更旧、以及一级菜单里点不中时的兜底
  ;
  ;  【开发者模式的真实处置】稀疏包**强制**要求开发者模式。原写法无条件
  ;    WriteRegDWORD 强开，但那会**静默改用户的系统安全设置**（企业策略/受管机
  ;    上还会被组策略盖回）⇒ 属于不该由安装器做的决定。
  ;    改为：只**检测**，并把结果如实告诉用户；不替用户改。
  ;    未开启时仍注册稀疏包（失败也无害），但要把"右键在第二层"的后果讲清楚，
  ;    否则用户只会看到"菜单里没有"而不知道下一步做什么（铁律：别让人卡在无声失败上）。
  ReadRegDWORD $0 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock" "AllowDevelopmentWithoutDevLicense"
  ${If} $0 != 1
    DetailPrint "⚠ 开发者模式未开启 —— Win11 一级右键菜单（稀疏包）将不生效。"
    DetailPrint "   开启方法：设置 → 系统 → 开发者选项 → 开发人员模式 → 打开。"
    DetailPrint "   不开也能用：右键菜单项在「显示更多选项」里（Win10 及更旧在第一层）。"
  ${EndIf}

  SetOutPath "$LOCALAPPDATA\SilvoxSecurity\shell"
  File "D:\SilverFoxGuard\dist\shell\SilvoxShell.dll"
  File "D:\SilverFoxGuard\src\shell\AppxManifest.xml"
  ; ★ 失败不再静默：把 stderr 落到安装日志，并检测包是否真的注册上了。
  ;   原写法 `ExecWait ... $0` 把输出丢进 $0（随后被覆盖），失败也看不出 ——
  ;   实测正是"注册失败但安装器报成功"，用户界面里当然没有菜单项。
  ClearErrors
  ExecWait '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "Add-AppxPackage -Path \"$LOCALAPPDATA\SilvoxSecurity\shell\AppxManifest.xml\" -Register -ExternalLocation \"$LOCALAPPDATA\SilvoxSecurity\shell\" 2>&1 | Out-File -Encoding UTF8 \"$TEMP\sf_shellreg.log\""' $0
  ${If} ${Errors}
    DetailPrint "⚠ 稀疏包注册调用失败（详见 $TEMP\sf_shellreg.log）"
    DetailPrint "   Win11 一级右键菜单不可用；「显示更多选项」里的菜单项仍可用。"
  ${Else}
    ; 真正判据是「包在不在」，不是退出码（PowerShell 常在有非终止错误时返回 0）
    ;  ★ nsExec::ExecToStack 必须 Push/Pop 配对：返回码在 Pop 后，出栈内容在 Pop $0。
    ;    少 Push 会让 Pop 取到栈底垃圾 ⇒ 判据失效（又是"看着在判其实没判"）。
    Push 0
    nsExec::ExecToStack 'powershell -NoProfile -Command "if (Get-AppxPackage -Name Yinbo345.SilvoxShell) { Write-Output OK } else { Write-Output MISSING }"'
    Pop $0            ; 退出码（此判据不用它，只为配对）
    Pop $0            ; 输出（OK / MISSING）
    ${If} $0 != "OK"
      DetailPrint "⚠ 稀疏包未注册成功（Get-AppxPackage 查不到）—— Win11 一级右键菜单不会显示。"
      DetailPrint "   多数是「开发者模式」未开启。"
    ${EndIf}
  ${EndIf}

  WriteRegStr HKCU "Software\Classes\*\shell\Silvox Security查杀" "" "用Silvox Security查杀"
  WriteRegStr HKCU "Software\Classes\*\shell\Silvox Security查杀" "Icon" "$\"$INSTDIR\SilvoxSecurity.exe$\",0"
  WriteRegStr HKCU "Software\Classes\*\shell\Silvox Security查杀\command" "" "$\"$INSTDIR\SilvoxSecurity.exe$\" --probe --file=$\"%1$\""

  SetOutPath "$INSTDIR"

  ; ================= 内核 minifilter 驱动（★ 纯注册安装）=================
  ;  ★ 必须排在 SilvoxSecurity.exe --install **之前**：主防服务一启动就会
  ;    drv::DecideAndLoad() 去 FilterLoad，那时驱动服务注册必须已经存在，
  ;    否则主防只会看到"加载不了"（而那不是它的问题）。
  ;  ★★ start= demand(3) 是**刻意的产品形态**：让"要不要加载"由主防决定。
  ;     若配成自动启动，加载会发生在主防之前 ⇒ 主防无法投票 ⇒
  ;     「熔断决定权在主防」这句就成了空话。
  !ifndef DRV_SKIP
  DetailPrint "正在注册内核驱动（minifilter）..."
  ; 先清掉可能残留的旧注册（旧驱动可能正被加载 ⇒ 必须先卸再删）
  nsExec::Exec '"$SYSDIR\fltmc.exe" unload ${DRV_SVC}'
  nsExec::Exec '"$SYSDIR\sc.exe" stop ${DRV_SVC}'
  nsExec::Exec '"$SYSDIR\sc.exe" delete ${DRV_SVC}'
  ; 驱动本体落到 System32\drivers（binPath 指的就是这里）
  SetOutPath "$SYSDIR\drivers"
  File "${DRV_SYS}"
  ; 安装目录再留一份：卸装时用来核对，也便于取证
  SetOutPath "$INSTDIR\driver"
  File "${DRV_SYS}"
  SetOutPath "$INSTDIR"
  ; ★ 下面这一串参数必须与 VM 里实测通过的那份**完全一致**（2_load.ps1）
  nsExec::Exec '"$SYSDIR\sc.exe" create ${DRV_SVC} type= filesys start= demand error= normal binPath= "\SystemRoot\System32\drivers\sfxguard.sys" group= "FSFilter Activity Monitor" depend= FltMgr DisplayName= "Silvox Security (minifilter)"'
  ; ★★ Instances + Altitude 是 minifilter 被 FltMgr 认出并挂载的必要条件，
  ;    而它们 **sc.exe 写不了** ⇒ 只能手工写注册表（漏了就是"注册了但不挂载"）。
  WriteRegStr   HKLM "SYSTEM\CurrentControlSet\Services\${DRV_SVC}\Instances" "DefaultInstance" "${DRV_INST}"
  WriteRegStr   HKLM "SYSTEM\CurrentControlSet\Services\${DRV_SVC}\Instances\${DRV_INST}" "Altitude" "${DRV_ALT}"
  WriteRegDWORD HKLM "SYSTEM\CurrentControlSet\Services\${DRV_SVC}\Instances\${DRV_INST}" "Flags" 0
  ; ★ 这里**故意不** fltmc load —— 加载时机归主防（drv::DecideAndLoad）
  !else
  ; ★★ DRV_SKIP 分支：本次构建不带驱动。刻意**什么都不做** ——
  ;    既不去卸已有注册（那是用户机器上的既有状态，不该由跳过驱动的包去动），
  ;    也不创建服务。主防侧 drv::DecideAndLoad() 对"驱动不存在"是有兜底的
  ;    （判不出来就不加载，并留 sfxguard-driver-disabled.txt 痕迹）。
  DetailPrint "本次安装不包含内核驱动（DRV_SKIP 构建）。"
  !endif

  ${If} $BindExt == "1"
    ExecWait '"$INSTDIR\SilvoxSecurity.exe" --install --silent --ext-id=$ChromeId --edge-ext-id=$EdgeId'
  ${Else}
    ; ★ 服务的 --install 会**无条件**登记 Native Messaging 宿主（common.cpp 的
    ;   RegisterNmHost 不看 ext-id 是否为空，空的时候清单里写占位 <EXTENSION_ID>）。
    ;   所以「不绑定」不能靠「不传 ID」实现，必须在安装后把这 6 个键显式清掉。
    ExecWait '"$INSTDIR\SilvoxSecurity.exe" --install --silent'
    DetailPrint "按要求跳过扩展绑定：清除 Native Messaging 宿主登记…"
    DeleteRegKey HKLM "SOFTWARE\Google\Chrome\NativeMessagingHosts\com.silvox.security"
    DeleteRegKey HKLM "SOFTWARE\WOW6432Node\Google\Chrome\NativeMessagingHosts\com.silvox.security"
    DeleteRegKey HKLM "SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.silvox.security"
    DeleteRegKey HKLM "SOFTWARE\WOW6432Node\Microsoft\Edge\NativeMessagingHosts\com.silvox.security"
    DeleteRegKey HKCU "SOFTWARE\Google\Chrome\NativeMessagingHosts\com.silvox.security"
    DeleteRegKey HKCU "SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.silvox.security"
    Delete "$INSTDIR\com.silvox.security.json"
  ${EndIf}

  SetOutPath "$INSTDIR"
  SetCompress off
  File "D:\SilverFoxGuard\deps\Sandboxie-Plus-x64-setup.exe"
  SetCompress auto
  DetailPrint "正在后台静默安装沙箱（Sandboxie-Plus）..."
  ExecWait '"$INSTDIR\Sandboxie-Plus-x64-setup.exe" /VERYSILENT /NORESTART /SUPPRESSMSGBOXES /NOICONS /TASKS= /DIR=$\"$INSTDIR\Sandboxie-Plus$\"'
  Delete "$INSTDIR\Sandboxie-Plus-x64-setup.exe"
  nsExec::Exec '"$SYSDIR\sc.exe" config SbieSvc start= auto'
  nsExec::Exec '"$SYSDIR\sc.exe" config SbieDrv start= auto'
  nsExec::Exec '"$SYSDIR\sc.exe" start SbieSvc'
  nsExec::Exec '"$SYSDIR\sc.exe" start SbieDrv'
  nsExec::Exec '"$INSTDIR\Sandboxie-Plus\SbieIni.exe" set GlobalSettings UseSandboxieUAC n'

  nsExec::Exec '"$INSTDIR\Sandboxie-Plus\SbieIni.exe" set SilvoxBox Enabled y'
  nsExec::Exec '"$INSTDIR\Sandboxie-Plus\SbieIni.exe" set SilvoxBox DropAdminRights y'
  nsExec::Exec '"$INSTDIR\Sandboxie-Plus\SbieIni.exe" set SilvoxBox BlockDrivers y'
  nsExec::Exec '"$INSTDIR\Sandboxie-Plus\SbieIni.exe" set SilvoxBox ClosedIpcPath ""'

  !insertmacro SbieQuiet SbieCtrl_EnableAutoStart n
  !insertmacro SbieQuiet SbieCtrl_EditConfNotify      n
  !insertmacro SbieQuiet SbieCtrl_ReloadConfNotify    n
  !insertmacro SbieQuiet SbieCtrl_SettingChangeNotify n
  !insertmacro SbieQuiet SbieCtrl_TerminateNotify     n
  !insertmacro SbieQuiet SbieCtrl_ShouldDeleteNotify  n
  !insertmacro SbieQuiet SbieCtrl_TerminateWarn       n
  !insertmacro SbieQuiet SbieCtrl_ProcSettingsNotify  n
  !insertmacro SbieQuiet SbieCtrl_ResMonNotify        n
  !insertmacro SbieQuiet SbieCtrl_ShortcutNotify      n
  !insertmacro SbieQuiet SbieCtrl_HideWindowNotify    n
  !insertmacro SbieQuiet SbieCtrl_ExplorerNotify      n
  !insertmacro SbieQuiet SbieCtrl_ExplorerWarn        n
  !insertmacro SbieQuiet SbieCtrl_UpdateCheckNotify   n
  !insertmacro SbieQuiet SbieCtrl_ShowWelcome         n
  !insertmacro SbieQuiet SbieCtrl_AddContextMenu      n
  !insertmacro SbieQuiet SbieCtrl_AddDesktopIcon      n
  !insertmacro SbieQuiet SbieCtrl_AddQuickLaunchIcon  n
  !insertmacro SbieQuiet SbieCtrl_AddSendToMenu       n
  !insertmacro SbieQuiet AlertBeforeStart             n
  !insertmacro SbieQuiet AlertStartRunAccessDenied    n
  !insertmacro SbieQuiet NotifyStartRunAccessDenied   n
  !insertmacro SbieQuiet NotifyImageLoadDenied        n
  !insertmacro SbieQuiet NotifyInternetAccessDenied   n
  !insertmacro SbieQuiet NotifyMsiInstaller           n
  !insertmacro SbieQuiet NotifyBoxProtected           n
  !insertmacro SbieQuiet NotifyDirectDiskAccess       n
  !insertmacro SbieQuiet NotifyForceProcessDisabled   n
  !insertmacro SbieQuiet NotifyForceProcessEnabled    n
  !insertmacro SbieQuiet NotifyNoCopy                 n
  !insertmacro SbieQuiet NotifyProcessAccessDenied    n
  !insertmacro SbieQuiet NotifyRootProtected          n
  !insertmacro SbieQuiet CopyLimitSilent              y
  !insertmacro SbieQuiet AllowRawDiskRead             n
  !insertmacro SbieQuiet UseSandboxieUAC              n

  RMDir /r "$SMPROGRAMS\Sandboxie-Plus"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Sandboxie-Plus_is1"

SectionEnd

; ---------------- 卸载段 ----------------
Section "Uninstall"
  ExecWait '"$SYSDIR\taskkill.exe" /F /IM SilvoxSecurity.exe'
  ExecWait '"$SYSDIR\taskkill.exe" /F /IM SilvoxGUI.exe'
  ExecWait '"$SYSDIR\taskkill.exe" /F /IM SilvoxToast.exe'
  Sleep 1000
  nsExec::Exec '"$INSTDIR\Sandboxie-Plus\unins000.exe" /VERYSILENT /NORESTART'
  RMDir /r "$INSTDIR\Sandboxie-Plus"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "SilvoxSecurityGUI"
  Delete "$DESKTOP\Silvox Security.lnk"
  Delete "$SMPROGRAMS\Silvox Security\Silvox Security主界面.lnk"
  RMDir "$SMPROGRAMS\Silvox Security"
  nsExec::Exec '"$SYSDIR\sc.exe" delete SilvoxSecurity'

  ; ================= 内核驱动卸载（★ 顺序有讲究）=================
  ;  ★ 必须 **先 unload → 再 delete 服务 → 最后删文件**：
  ;    只要过滤器还挂在 FltMgr 上，System32\drivers 里那个 .sys 就是被占用的，
  ;    NSIS 的 Delete 会**静默失败**（它不报错），于是留下一个"删不掉的残留"。
  ;  ★ /REBOOTOK 是兜底：万一本机还有别的东西钉着它，至少不会静默留垃圾。
  nsExec::Exec '"$SYSDIR\fltmc.exe" unload ${DRV_SVC}'
  nsExec::Exec '"$SYSDIR\sc.exe" stop ${DRV_SVC}'
  nsExec::Exec '"$SYSDIR\sc.exe" delete ${DRV_SVC}'
  Delete "$SYSDIR\drivers\sfxguard.sys"
  Delete /REBOOTOK "$SYSDIR\drivers\sfxguard.sys"
  Delete "$INSTDIR\driver\sfxguard.sys"
  RMDir "$INSTDIR\driver"
  ; ★ 刻意**不删** C:\sfxguard-driver.log 与 C:\sfxguard-driver-disabled.txt：
  ;   前者是取证材料、后者是熔断痕迹，要清得人工清。
  nsExec::Exec '"$SYSDIR\sc.exe" stop SilvoxEnvScan'
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM SilvoxEnvScan.exe'
  nsExec::Exec '"$SYSDIR\sc.exe" delete SilvoxEnvScan'
  DeleteRegKey HKLM "SOFTWARE\Google\Chrome\NativeMessagingHosts\com.silverfox.envscan"
  DeleteRegKey HKCU "SOFTWARE\Google\Chrome\NativeMessagingHosts\com.silverfox.envscan"
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.silverfox.envscan"
  DeleteRegKey HKCU "SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.silverfox.envscan"
  ExecWait '"$INSTDIR\SilvoxSecurity.exe" --uninstall --silent'
  Delete "$INSTDIR\SilvoxSecurity.exe"
  Delete "$INSTDIR\SilvoxSecurity.exe.old"
  Delete "$INSTDIR\probe64.dll"
  Delete "$INSTDIR\probe32.dll"
  Delete "$INSTDIR\7z.exe"
  Delete "$INSTDIR\7z.dll"
  Delete "$INSTDIR\com.silvox.security.json"
  ExecWait '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "$$p = Get-AppxPackage -Name Yinbo345.SilvoxShell; if ($$p) { Remove-AppxPackage $$p.PackageFullName }"' $0
  DeleteRegKey HKCU "Software\Classes\*\shell\Silvox Security查杀"
  ; ★ 同批清理：安装目录登记（2026-10-04 新增）。
  ;   刻意**只删 InstallDir 这一个值**，不用 DeleteRegKey 删整个 Software\SilvoxSecurity ——
  ;   那个键下还有 ExeHash / ExtIdChrome / ExtIdEdge（自保与扩展 ID），
  ;   删掉会连带破坏自保校验与浏览器扩展对接。
  DeleteRegValue HKLM "Software\SilvoxSecurity" "InstallDir"
  Delete "$LOCALAPPDATA\SilvoxSecurity\shell\SilvoxShell.dll"
  Delete "$LOCALAPPDATA\SilvoxSecurity\shell\AppxManifest.xml"
  RMDir "$LOCALAPPDATA\SilvoxSecurity\shell"
  Delete "$INSTDIR\data\probe_rules.txt"
  Delete "$INSTDIR\data\behavior_rules.txt"
  Delete "$INSTDIR\data\rollback_rules.txt"
  RMDir "$INSTDIR\data"
  Delete "$INSTDIR\assets\dragon-studio-new-notification-3-398649.mp3"
  RMDir "$INSTDIR\assets"
  RMDir /r "$INSTDIR\gui"
  RMDir /r "$INSTDIR\toast"
  Delete "$INSTDIR\SilvoxSetup.exe"

  ; ================= 用户数据：默认保留，勾选「同时清除」才删 =================
  ;  ★ 2026-11-25：宿主（SilvoxSetup.exe --uninstall）通过环境变量 SF_PURGE
  ;    告知用户的选择：1 = 连隔离区/配置/记录一起删；0/未设 = 保留。
  ;    保留的理由：隔离区里可能是用户还没处置的样本，重装后还能看到。
  ReadEnvStr $0 "SF_PURGE"
  ${If} $0 == "1"
    ReadEnvStr $1 "ProgramData"
    RMDir /r "$1\SilvoxSecurity"
    RMDir /r "$APPDATA\SilvoxSecurity"
    RMDir /r "$LOCALAPPDATA\SilvoxSecurity"
  ${EndIf}

  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\SilvoxSecurity"
SectionEnd
