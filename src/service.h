// service.h — Silvox 杀毒服务（守护 / 安装 / 控制台）
#pragma once
#include <windows.h>
#include <string>      // ★ 2026-10-25：本头文件声明里用到 std::string —— 必须自包含

namespace sf {

// 服务模式入口：调用 StartServiceCtrlDispatcher，由 SCM 拉起 ServiceMain
void RunService();

// 安装 / 卸载（需管理员 / SYSTEM 权限）
bool SvcInstall();
bool SvcUninstall();
bool EnsureServiceRegistered();   // 自保：若服务被删除则重建

// 查询后台服务是否已在运行（RUNNING / START_PENDING）
bool IsServiceRunning();

// ── 看护（2026-11-16，`--watchdog`）────────────────────────────────
//
// 银泊：「服务太容易被杀，一个 kill 指令就会被杀」。
// 现实约束：管理员权限下 taskkill /F 是**杀得掉的**（除非内核拦截或 PPL，
// 两者都要微软签名，我们都没有）。所以目标不是"杀不掉"，而是：
//   ① 被杀的瞬间由 SCM 秒级拉起（失败动作 5s/5s/30s，原来是 3×60s）；
//   ② SCM 三次用完 / 失败动作被改掉时，由计划任务看护兜底（每分钟一次）；
//   ③ 每次异常终止都留痕，界面能说"刚才被强制终止过一次"。
//
// RunWatchdogOnce：给计划任务调用的单次检查（服务没跑就启动），进程即退。
void RunWatchdogOnce();

// 建立/更新（enable=true）或停用（enable=false）看护计划任务。
// 维护模式必须停用 —— 否则看护会把用户主动停掉的服务每分钟拉起来。
bool EnsureWatchdogTask(bool enable);

// 安装器（--install）：注册 NM 宿主 + 安装服务 + 加固 + 记录哈希 + 启动
bool DoInstall(const std::string& extIdChrome, const std::string& extIdEdge);
bool DoUninstall();

// 调试：前台运行守护循环（不注册服务），每 15s 扫描并打印结果
void RunConsole();

// 守护线程 / 管道服务线程
void GuardThread();
void PipeServerThread();

// 停止信号
void RequestStop();
bool IsStopRequested();

// 停止事件句柄（可等待对象，可能为空 —— 见 sfstop.h 的说明）
HANDLE StopHandle();

// 清除"引导告警活跃"标志（用户在引导告警卡上做出了选择后调用）。
// 供 mod_boot 分体使用 —— 分体不直接触碰服务层的静态状态。
void ClearBootAlertActive();

}  // namespace sf
