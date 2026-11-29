# 构建说明

本仓库是 SilvoxSecurity 的**公开源码**（非商业许可，见 [LICENSE](./LICENSE)）。
按下面的步骤可以直接编出 `SilvoxSecurity.exe`（服务 + 托盘 GUI 宿主 + Native Messaging 宿主，单文件静态链接）。

> ⚠️ 本仓库**不含**若干非公开组件（见文末「不包含什么」），因此编出来的程序
> 与官方安装包**不是**同一份二进制，检测能力也不完全相同。

## 环境

- Visual Studio 2022 Build Tools（MSVC 14.4x）+ Windows SDK 10.0.26100
- 7-Zip（仅打包界面资源时需要）
- NSIS 3.x（仅在需要生成安装包时需要）

## 编译（命令行，一步到位）

```bat
set VC=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207
set SDK=C:\Program Files (x86)\Windows Kits\10
set SDKVER=10.0.26100.0
set PATH=%VC%\bin\Hostx64\x64;%SDK%\bin\%SDKVER%\x64;%PATH%
set INCLUDE=%VC%\include;%SDK%\Include\%SDKVER%\ucrt;%SDK%\Include\%SDKVER%\um;%SDK%\Include\%SDKVER%\shared;%SDK%\Include\%SDKVER%\winrt
set LIB=%VC%\lib\x64;%SDK%\Lib\%SDKVER%\ucrt\x64;%SDK%\Lib\%SDKVER%\um\x64

rc /nologo /fo src\resource.res src\resource.rc

cl /nologo /MT /std:c++17 /utf-8 /O2 /EHsc /W3 ^
   src\*.cpp ^
   /Fo"build\\" /Fe:"build\SilvoxSecurity.exe" ^
   /link src\resource.res /SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup /MACHINE:X64 ^
   advapi32.lib bcrypt.lib shell32.lib gdi32.lib user32.lib shcore.lib dwmapi.lib ^
   ole32.lib oleaut32.lib uuid.lib wbemuuid.lib psapi.lib iphlpapi.lib ws2_32.lib ^
   taskschd.lib shlwapi.lib comsuppw.lib wtsapi32.lib version.lib winhttp.lib
```

编译前需排除两类文件（它们各自带 `main`，属于独立的回归程序）：

- `*_regress.cpp`（`behavior_regress` / `melix_regress` 等断言程序）
- `etw.cpp`（未接入的历史文件）

`build.sh` 里就是这么过滤的，直接用它也行（Bash / MSYS2 环境）。

## 目录

| 路径 | 说明 |
| --- | --- |
| `src/` | 服务、扫描链、行为引擎、规则层、GPL 无关的界面宿主、更新器等 |
| `src/behavior.cpp` + `data/behavior_rules.txt` | 行为规则库（随库热更新的规则表） |
| `driver/sfxguard_proto.h` | 内核 minifilter 与用户态共用的协议定义（仅头文件） |
| `data/` | 随程序分发的规则文本（行为规则、回滚规则、探针规则） |
| `installer.nsi` | 安装包脚本（NSIS），安装引擎由它产出 |

## 不包含什么

公开源码**刻意不包含**下列部分，原因写在括号里：

| 组件 | 原因 |
| --- | --- |
| 云端哈希查（`xigua`） | 依赖第三方接口与其凭据，不在本仓库授权范围内 |
| 文件扫描模型（Melix，EMBER V3 → 树集成） | 模型由第三方（XIGUASecurity / MelixLab）授权使用，**不得再分发** |
| 模型推理宿主（`silvox` 引擎） | 与上述模型配套实现，随模型一并排除 |
| 自身完整性校验的签名指纹、文件 ACL 加固 | 含官方证书指纹等敏感信息，不进入公开源码 |

因此本构建中：

- 「云端信誉」这条判据恒为空，铁证只来自本地特征库与本地恶意库；
- 文件扫描不投模型票，静态 PE 判定由特征库 + 行为规则 + PE 结构画像承担；
- 「程序自身完整性」一项如实显示"未包含"，不会假装通过。

看门狗、服务守护、进程/文件/网络三路实时链路、隔离与回滚、沙箱编排等**保留完整**。

## 版本

对外版本串为 semver（如 `1.0.0`）。历史装机机器上
`%ProgramData%\SilvoxSecurity\version.txt` 可能是 `previewN` 格式，
更新器同时认两种格式（semver 视为更新的一代），保证升级链不断。
