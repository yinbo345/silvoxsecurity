// contain.h — 处置四档里的「挂起 / 恢复」与系统关键进程保护（2026-11-17，B2）
//
// 背景：银泊定的是「默认直接杀，锁而不杀作为可切换选项」。这里实现的是后半句
// ——不依赖云端、不依赖内核驱动的用户态版本。
//
// 【为什么必须先把白名单和超时兜底写好，再谈挂起】
//   NtSuspendProcess 挂起的是**整个进程的所有线程**。如果被挂起的是持全局锁的
//   系统进程（svchost / lsass / services），整机会立刻卡死，而且用户没有任何
//   界面可以操作，只能长按电源。这不是理论风险 —— 所以：
//     · 系统关键进程**永不挂起也永不终止**（见 kProtected* 表）
//     · 挂起超过 N 分钟自动转终止（否则挂着的样本一直占内存，等于没处置）
//     · 任何一步失败一律**回退成终止**（保持"默认直接杀"的既有行为）
#pragma once
#include <cstdint>
#include <string>

namespace sf {
namespace contain {

enum class Mode { Kill = 0, Suspend = 1 };

// 当前策略（读 %ProgramData%\SilvoxSecurity\disposition.txt，默认 Kill）
Mode CurrentMode();
int  TimeoutSeconds();              // 挂起超时，默认 300 秒

// 系统关键进程：永不终止、永不挂起
bool IsProtectedImage(const std::string& imagePath);

// 按当前策略处置一个进程（含其子孙）。
//   what 回填人类可读的"做了什么"（进告警卡片与日志）
//   err  回填失败原因（为空表示成功）
// 返回 true = 已处置（挂起或终止）；false = 未处置（受保护 / 打不开 / 失败且不可回退）
bool Apply(uint32_t pid, const std::string& imagePath, int level,
           std::string* what, std::string* err);

// 撤销：仅对"当前处于挂起态"的进程有效。终止是不可逆的，这里不假装能撤销。
bool Resume(uint32_t pid, std::string* err);

// 超时巡检（由守护线程每轮调用；无挂起记录时开销可忽略）
void Tick();

// 当前可撤销的挂起记录（JSON，供 GUI 恢复按钮用）
std::string ListJson();

// 自测：不触碰真实进程，只验证白名单与策略解析（纳入构建硬失败）
bool SelfTest(std::string* report);

}  // namespace contain
}  // namespace sf
