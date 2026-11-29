# SilvoxSecurity

Windows 端点防护程序：**特征库打底（快、省）+ 行为引擎补未知**。
服务端静默驻留，托盘 GUI 提供界面，并与浏览器扩展通过 Native Messaging 联动。

> 本程序是**主防程序（System Guard）**，不是浏览器扩展。扩展仓库另见
> [yinbo345/silverfox-guard](https://github.com/yinbo345/silverfox-guard)。

## 下载

最新正式版：

**<https://github.com/yinbo345/silvoxsecurity/releases/latest>**

安装包命名规则：`SilvoxSecurity-Setup-<版本号>.exe`
（例：`SilvoxSecurity-Setup-1.0.0.exe`）

国内加速下载（gh-proxy 镜像）：

```text
https://gh-proxy.com/https://github.com/yinbo345/silvoxsecurity/releases/latest/download/SilvoxSecurity-Setup-1.0.0.exe
```

下载后请核对 SHA256（每个 Release 的说明里都给出一致值）：

```powershell
Get-FileHash .\SilvoxSecurity-Setup-1.0.0.exe -Algorithm SHA256
```

## 它能做什么

- **实时防护**：进程创建 / 文件落地 / 网络访问（ETW 事件订阅）三条实时链路，
  命中即告警并按处置策略处理。
- **两层检测**：哈希与规则特征库负责"已知样本——快"；行为引擎、PE 结构画像、
  序列规则、机器学习分类器负责"只看样本认不出来的——补未知"。
- **沙箱复核**：灰区样本提交沙箱，有结论才提高处置档位；无结论时只出决策卡，
  不擅自处置。
- **勒索回滚**：受保护目录被批量加密时先止血，再按备份回滚。
- **隔离与信任**：隔离区可还原；信任目录/信任哈希双白名单；误报可一键加白。
- **安全网络**：命中已知恶意文件时给出明确来源与处置结果。
- **托盘与界面**：托盘右键菜单、主界面状态页、扫描与日志；与扩展联动后可拦截
  仿冒下载站。

## 系统要求

| 项目 | 要求 |
| --- | --- |
| 系统 | Windows 10 1809 及以上 / Windows 11，**仅 x64** |
| 权限 | 安装需要管理员权限（注册服务） |
| 安装向导 | 需要 Microsoft Edge WebView2 运行时（Win11 自带；Win10 若缺失，安装向导会提示错误码与日志路径） |
| 磁盘 | 约 600 MB（含界面运行时） |

## 安装

1. 双击 `SilvoxSecurity-Setup-1.0.0.exe`，按向导选择安装位置。
2. 安装完成后服务自动注册并启动，托盘出现图标。
3. 卸载：设置 → 应用 → SilvoxSecurity，或控制面板「程序和功能」。

安装包为已签名的单文件安装程序；若系统提示"未知发布者"，是因为证书为自签证书，
可先核对上面的 SHA256 再运行。

## 许可

本仓库采用 **SilvoxSecurity Non-Commercial License v1.0**（非商业许可），
完整条款见 [LICENSE](./LICENSE)。要点：

- 允许：个人学习、教育、研究、内部评估等非商业用途；阅读、分析、为个人非商业
  目的修改。
- 禁止：任何商业使用；未经作者书面同意的再分发、镜像、上传到其他仓库/网盘/
  论坛；发布修改版；移除版权与许可声明；绕过完整性校验与签名验证；利用本软件
  制作恶意工具；未经授权使用 "SilvoxSecurity / 银狐防护 / SilverFox Guard" 商标。
- 第三方：部分代码源自 MIT 许可的第三方作品，该部分继续适用 MIT 并保留其声明。
- 商业使用、再分发、衍生发布：请先书面联系作者。

## 免责声明

本程序**不能代替正规杀毒软件**，请与系统自带防护或正规杀软配合使用。
软件按"现状"提供，作者不对使用后果承担赔偿责任；涉及重要数据请先自行备份。

## 反馈

- 问题与建议：本仓库 [Issues](https://github.com/yinbo345/silvoxsecurity/issues)
- 邮件：tianlu345@163.com
