// archive.h — 压缩包识别、清单、解压（Silvox 引擎的"包内样本"通道）
//
// ===========================================================================
//  ★ 为什么引擎要会解包
// ===========================================================================
//  扫描平台上大量的待扫对象是压缩包：样本上报一律打包、安装包本身就是容器、
//  用户拖进来的是一个 zip。静态 PE 判别器只会读字节，遇到压缩包只能给
//  「不是 PE」—— 那不是"判它干净"，而是"根本没看到里面的东西"。
//
//  但解包会引入三类必须自己兜住的风险，全部在本文件里处理：
//    ① 路径穿越（`../../windows/system32`）：绝不用条目名直接拼路径，
//       一律解压到私有临时目录再整体遍历
//    ② 压缩炸弹（42.zip 那类）：**解压前**先读清单，按总解压量/文件数/压缩比
//       三道闸拦，超限就降级为"只抽 PE 条目"而不是全解压
//    ③ 加密包挂死：7za 会从 stdin 等密码。子进程 stdin 一律接 NUL + 空密码
//       参数 + 超时 TerminateProcess，三道都上，缺一道就可能把扫描队列卡死
//
// ===========================================================================
//  ★ 为什么依赖外部 7za.exe 而不是静态链接 libarchive
// ===========================================================================
//  libarchive 在 MSVC 上要 bzip2/zlib/xz/lzma 一串依赖，静态链进来 exe 至少
//  涨 1.5MB 且要处理跨库的 CRT 冲突；7za.exe 1.33MB、零依赖、零链接风险，
//  代价只是多一个进程。而本引擎本来就是"每样本一个进程"的调用模型，
//  多一层进程不改变调度特性。
//
//  ★ 7za.exe 不支持 RAR（官方把 RAR 解码器只放在完整 7z.dll 里）。所以 rar
//    走系统 7z.exe 兜底；都没有就返回 E_NEED_TOOL，不假装"解不开=干净"。
//
//  ★ 路径全是 UTF-8，一律 W 版 API（同 silvox.cpp 的纪律）。

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace sf {
namespace archive {

// 支持的容器类型。kNone 表示"不是压缩包"。
enum class Kind {
    kNone = 0,
    kSevenZip,   // 37 7A BC AF 27 1C
    kZip,        // 50 4B 03 04 / 05 06 / 07 08
    kRar,        // 52 61 72 21 1A 07 xx
    kGz,         // 1F 8B
    kBz2,        // 42 5A 68
    kXz,         // FD 37 7A 58 5A 00
    kCab,        // 4D 53 43 46
    kTar,        // offset 257 "ustar"
    kZstd,       // 28 B5 2F FD
};

// 只看前 8KB 判类型。不是压缩包返回 kNone。
// 注意：不判 MSI/OLE（D0 CF 11 E0）—— 那是复合文档，不是打包容器，
// 里面是可执行载荷的可能性与"正常文档"同一量级，解开扫反而制造误报。
Kind DetectFromHead(const uint8_t* head, size_t len);

// "7z" / "zip" / "rar" ... （输出到 JSON 的稳定短名，改动会影响解析端）
const char* KindName(Kind k);

// 单条目。name 是归档内相对路径（UTF-8，分隔符已是 '/'）。
struct Entry {
    std::string name;
    uint64_t    size  = 0;
    bool        isDir = false;
};

struct ListInfo {
    std::vector<Entry> entries;
    uint64_t           totalBytes = 0;   // 全部条目解压后的总字节
    uint64_t           fileCount  = 0;   // 非目录条目数
    bool               encrypted  = false; // 任一条目带密码（解压必然失败，上层直接报 E_ENCRYPTED）
};

// 定位解包工具：exe 同级 7za.exe > 环境变量 SILVOX_7ZA > 系统 7z.exe。
// rar 需要支持 RAR 的解码器，7za 不行 —— 由 SupportsRar 区分。
bool FindTool(std::wstring& exeOut, bool* supportsRar, std::string* err);

// 读清单。加密封包/损坏/格式不支持 → false。
// 超时用 timeoutMs（默认 30s）；7za 对损坏包有时会跑很久。
bool List(const std::string& pathU8, const std::wstring& toolExe,
          ListInfo& out, std::string* err, int timeoutMs = 30000);

// 解压全部条目到 dir（UTF-16）。调用方必须先把 List 的安全闸过掉。
bool ExtractAll(const std::string& pathU8, const std::wstring& toolExe,
                const std::wstring& dir, std::string* err, int timeoutMs = 120000);

// 只解压指定条目到 dir（名字取自 List 的 name，保留内部路径）。
bool ExtractOne(const std::string& pathU8, const std::wstring& toolExe,
                const std::string& entryName, const std::wstring& dir,
                std::string* err, int timeoutMs = 60000);

// 递归枚举 dir 下普通文件（跳过目录联接/符号链接），UTF-8 绝对路径。
// 结果按路径名排序 —— 保证同一输入每次输出顺序一致（可回归比对）。
void WalkFiles(const std::wstring& dir, std::vector<std::string>& outUtf8,
               size_t limit = 1024);

// 临时目录：构造即创建，析构即递归删除。
// 只删自己创建的那一级（带 pid + 计数器 + tag），不做通配删除。
class TempDir {
public:
    explicit TempDir(const char* tag);
    ~TempDir();
    bool ok() const { return !path_.empty(); }
    const std::wstring& path() const { return path_; }
    const std::string& lastError() const { return err_; }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

private:
    std::wstring path_;
    std::string  err_;
};

// UTF-8 <-> UTF-16（同工程其它模块同名函数语义，失败返回空）
std::wstring Utf8ToWide(const std::string& s);
std::string  WideToUtf8(const std::wstring& s);

// 子进程执行：捕获 stdout+stderr 合并流。退出码 0 → true。
// 超时会 TerminateProcess 并返回 false（err 里标 "timeout"）。
// stdin 接 NUL —— 7za 等密码时读 stdin 会永久阻塞，这是必须堵的洞。
bool RunCapture(const std::wstring& exe, const std::wstring& args,
                std::string* captured, int timeoutMs, std::string* err);

}  // namespace archive
}  // namespace sf
