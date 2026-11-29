// archive.cpp — 压缩包识别 / 清单 / 解压（实现）
//
// 设计取舍见 archive.h 头注释。这里只记实现层面必须知道的事：
//
// ★ 7za 的输出编码必须强制 UTF-8
//   管道（非控制台）下 7-Zip 的默认输出编码跟随系统 ANSI 代码页，
//   中文条目的 `Path = ` 会变成 GBK 字节；我们再按 UTF-8 解析就是乱码，
//   表现为"解压出来的文件名对不上、抽条目永远抽不到"。加 -sccUTF-8 钉死。
//
// ★ 清单解析只认 `----------` 之后的块
//   7-Zip 的 -slt 输出前半段是**归档自身**的信息块（也有 `Path = ` 行），
//   不分区的话会把归档文件本身当成一个成员，总解压量算错、循环也错。

#include "archive.h"

#define NOMINMAX   // windows.h 的 min/max 宏会毁掉 std::min/std::max
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cwctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace sf {
namespace archive {

namespace {

// ---------------------------------------------------------------------------
//  基础转换
// ---------------------------------------------------------------------------
bool IsAbsoluteW(const std::wstring& p) {
    if (p.size() >= 2 && p[1] == L':') return true;
    if (p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\') return true;
    return false;
}

std::wstring QuoteArg(const std::wstring& a) {
    // 无空白/无引号时不必加引号；其余按 Windows 命令行规则转义。
    if (!a.empty() && a.find_first_of(L" \t\n\v\"") == std::wstring::npos) return a;
    std::wstring r;
    r.push_back(L'"');
    for (auto it = a.begin();; ++it) {
        size_t bs = 0;
        while (it != a.end() && *it == L'\\') { ++it; ++bs; }
        if (it == a.end()) { r.append(bs * 2, L'\\'); break; }
        if (*it == L'"') {
            r.append(bs * 2 + 1, L'\\');
            r.push_back(L'"');
        } else {
            r.append(bs, L'\\');
            r.push_back(*it);
        }
    }
    r.push_back(L'"');
    return r;
}

bool FileExistsW(const std::wstring& p) {
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// 递归删除。只用于自己创建的临时目录，且不跟随目录联接。
void RemoveTreeW(const std::wstring& dir, int depth) {
    if (depth > 24) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        const std::wstring child = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                RemoveDirectoryW(child.c_str());   // 联接/符号链接：只删链接本身
            } else {
                RemoveTreeW(child, depth + 1);
            }
        } else {
            SetFileAttributesW(child.c_str(), FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(child.c_str());
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    RemoveDirectoryW(dir.c_str());
}

void CollectFilesW(const std::wstring& dir, std::vector<std::wstring>& out,
                   size_t limit, int depth) {
    if (depth > 24 || out.size() >= limit) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    std::vector<std::wstring> subdirs;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        const std::wstring child = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) subdirs.push_back(child);
        } else {
            out.push_back(child);
            if (out.size() >= limit) break;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    for (const std::wstring& d : subdirs) {
        if (out.size() >= limit) break;
        CollectFilesW(d, out, limit, depth + 1);
    }
}

// 逐行切分（\r\n 与 \n 都行，行尾空白裁掉）
void SplitLines(const std::string& s, std::vector<std::string>& out) {
    out.clear();
    size_t i = 0;
    while (i < s.size()) {
        size_t j = s.find('\n', i);
        if (j == std::string::npos) j = s.size();
        size_t e = j;
        if (e > i && s[e - 1] == '\r') --e;
        out.emplace_back(s.substr(i, e - i));
        i = j + 1;
    }
}

bool StartsWith(const std::string& s, const char* p) {
    const size_t n = strlen(p);
    return s.size() >= n && memcmp(s.data(), p, n) == 0;
}

}  // namespace

// ===========================================================================
//  UTF 转换
// ===========================================================================
std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) {
        // 兼容早期传 ANSI 的调用方（同 ember.cpp 的兜底策略，优先信 UTF-8）
        n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), nullptr, 0);
        if (n <= 0) return std::wstring();
        std::wstring w((size_t)n, L'\0');
        MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), &w[0], n);
        return w;
    }
    std::wstring w((size_t)n, L'\0');
    if (MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n) != n) return std::wstring();
    return w;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

// ===========================================================================
//  类型识别
// ===========================================================================
Kind DetectFromHead(const uint8_t* h, size_t n) {
    if (!h || n < 4) return Kind::kNone;
    auto eq = [&](size_t off, const uint8_t* pat, size_t len) -> bool {
        return n >= off + len && memcmp(h + off, pat, len) == 0;
    };

    static const uint8_t k7z[6] = {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C};
    if (eq(0, k7z, 6)) return Kind::kSevenZip;

    // zip 有四种签名：普通/空档/分卷/临时
    if (h[0] == 0x50 && h[1] == 0x4B) {
        if ((h[2] == 0x03 && h[3] == 0x04) || (h[2] == 0x05 && h[3] == 0x06) ||
            (h[2] == 0x07 && h[3] == 0x08))
            return Kind::kZip;
    }

    if (h[0] == 0x52 && h[1] == 0x61 && h[2] == 0x72 && h[3] == 0x21 &&
        n >= 7 && h[4] == 0x1A && h[5] == 0x07)
        return Kind::kRar;

    if (h[0] == 0x1F && h[1] == 0x8B) return Kind::kGz;
    if (h[0] == 0x42 && h[1] == 0x5A && h[2] == 0x68) return Kind::kBz2;

    static const uint8_t kxz[6] = {0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00};
    if (eq(0, kxz, 6)) return Kind::kXz;

    static const uint8_t kcab[4] = {0x4D, 0x53, 0x43, 0x46};
    if (eq(0, kcab, 4)) return Kind::kCab;

    static const uint8_t kzstd[4] = {0x28, 0xB5, 0x2F, 0xFD};
    if (eq(0, kzstd, 4)) return Kind::kZstd;

    // tar 的魔数在偏移 257
    if (n >= 262 && memcmp(h + 257, "ustar", 5) == 0) return Kind::kTar;

    return Kind::kNone;
}

const char* KindName(Kind k) {
    switch (k) {
        case Kind::kSevenZip: return "7z";
        case Kind::kZip:      return "zip";
        case Kind::kRar:      return "rar";
        case Kind::kGz:       return "gz";
        case Kind::kBz2:      return "bz2";
        case Kind::kXz:       return "xz";
        case Kind::kCab:      return "cab";
        case Kind::kTar:      return "tar";
        case Kind::kZstd:     return "zstd";
        default:              return "";
    }
}

// ===========================================================================
//  子进程
// ===========================================================================
bool RunCapture(const std::wstring& exe, const std::wstring& args,
                std::string* captured, int timeoutMs, std::string* err) {
    if (captured) captured->clear();
    if (err) err->clear();
    if (exe.empty()) { if (err) *err = "empty exe path"; return false; }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 1 << 16)) {
        if (err) *err = "CreatePipe failed";
        return false;
    }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    // stdin 接 NUL：7za 在需要密码时会读 stdin，不接就会永久阻塞在扫描队列里。
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &sa, OPEN_EXISTING, 0, nullptr);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = (nul != INVALID_HANDLE_VALUE) ? nul : nullptr;
    si.hStdOutput = wr;
    si.hStdError = wr;   // 合并流：清单解析按行匹配，stderr 的错误行不会误命中

    std::wstring cmd = QuoteArg(exe);
    if (!args.empty()) { cmd.push_back(L' '); cmd += args; }
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);

    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(exe.c_str(), buf.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);

    if (!ok) {
        if (err) *err = "CreateProcess failed (" + std::to_string(GetLastError()) + ")";
        CloseHandle(rd);
        return false;
    }
    CloseHandle(pi.hThread);

    std::string acc;
    bool timedOut = false;
    const ULONGLONG t0 = GetTickCount64();

    for (;;) {
        DWORD avail = 0;
        if (PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            char tmp[8192];
            DWORD need = (avail < sizeof(tmp)) ? avail : (DWORD)sizeof(tmp);
            DWORD got = 0;
            if (ReadFile(rd, tmp, need, &got, nullptr) && got > 0) acc.append(tmp, got);
            continue;
        }
        const DWORD w = WaitForSingleObject(pi.hProcess, 20);
        if (w == WAIT_OBJECT_0) {
            // 进程退出后管道里可能还有尾数据，读干净再走。
            for (int guard = 0; guard < 256; ++guard) {
                DWORD a2 = 0;
                if (!PeekNamedPipe(rd, nullptr, 0, nullptr, &a2, nullptr) || a2 == 0) break;
                char tmp[8192];
                DWORD need = (a2 < sizeof(tmp)) ? a2 : (DWORD)sizeof(tmp);
                DWORD got = 0;
                if (!ReadFile(rd, tmp, need, &got, nullptr) || got == 0) break;
                acc.append(tmp, got);
            }
            break;
        }
        if ((int)(GetTickCount64() - t0) > timeoutMs) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 2000);
            timedOut = true;
            break;
        }
    }

    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);

    if (captured) *captured = acc;
    if (timedOut) { if (err) *err = "timeout"; return false; }
    if (code != 0) { if (err) *err = "exit code " + std::to_string((int)code); return false; }
    return true;
}

// ===========================================================================
//  工具定位
// ===========================================================================
bool FindTool(std::wstring& exeOut, bool* supportsRar, std::string* err) {
    exeOut.clear();
    if (supportsRar) *supportsRar = false;

    // ① exe 同级（分发包形态）：7za.exe 优先，其次 7z.exe + 7z.dll
    {
        wchar_t self[MAX_PATH * 4];
        DWORD n = GetModuleFileNameW(nullptr, self, (DWORD)(sizeof(self) / sizeof(self[0])));
        if (n > 0 && n < sizeof(self) / sizeof(self[0])) {
            std::wstring dir(self, n);
            const size_t pos = dir.find_last_of(L"\\/");
            if (pos != std::wstring::npos) {
                dir.resize(pos);
                if (FileExistsW(dir + L"\\7za.exe")) {
                    exeOut = dir + L"\\7za.exe";
                    return true;   // 7za 无 RAR 解码器
                }
                if (FileExistsW(dir + L"\\7z.exe") && FileExistsW(dir + L"\\7z.dll")) {
                    exeOut = dir + L"\\7z.exe";
                    if (supportsRar) *supportsRar = true;
                    return true;
                }
            }
        }
    }

    // ② 环境变量覆盖（部署方可能把 7za 放在别处）
    {
        wchar_t env[MAX_PATH * 4];
        DWORD n = GetEnvironmentVariableW(L"SILVOX_7ZA", env, (DWORD)(sizeof(env) / sizeof(env[0])));
        if (n > 0 && n < sizeof(env) / sizeof(env[0])) {
            std::wstring p(env, n);
            if (FileExistsW(p)) {
                exeOut = p;
                // 名字是 7z.exe 才可能带 RAR
                const std::wstring low = [&] {
                    std::wstring s = p;
                    for (wchar_t& c : s) c = (wchar_t)towlower(c);
                    return s;
                }();
                if (supportsRar) *supportsRar = (low.size() >= 6 &&
                                                 low.compare(low.size() - 6, 6, L"7z.exe") == 0);
                return true;
            }
        }
    }

    // ③ 系统安装路径兜底（支持 RAR）
    static const wchar_t* kCandidates[] = {
        L"C:\\Program Files\\7-Zip\\7z.exe",
        L"C:\\Program Files (x86)\\7-Zip\\7z.exe",
    };
    for (const wchar_t* c : kCandidates) {
        if (FileExistsW(c)) {
            exeOut = c;
            if (supportsRar) *supportsRar = true;
            return true;
        }
    }

    if (err) *err = "7za.exe not found (expect next to engine, SILVOX_7ZA, or 7-Zip install)";
    return false;
}

// ===========================================================================
//  清单
// ===========================================================================
bool List(const std::string& pathU8, const std::wstring& toolExe,
          ListInfo& out, std::string* err, int timeoutMs) {
    out.entries.clear();
    out.totalBytes = 0;
    out.fileCount = 0;
    out.encrypted = false;

    const std::wstring wpath = Utf8ToWide(pathU8);
    if (wpath.empty()) { if (err) *err = "invalid utf-8 path"; return false; }

    // -slt 详细列表 / -sccUTF-8 强制 UTF-8 / -p"" 空密码不提示 / -y 全部默认是
    const std::wstring args = L"l -slt -sccUTF-8 -p\"\" -y -- " + QuoteArg(wpath);
    std::string raw;
    if (!RunCapture(toolExe, args, &raw, timeoutMs, err)) return false;

    std::vector<std::string> lines;
    SplitLines(raw, lines);

    bool inEntries = false;
    Entry cur;
    bool haveCur = false;
    auto flush = [&] {
        if (!haveCur) return;
        // 归一化成 '/' 分隔（JSON 里好看，跨平台比较也稳定）
        for (char& c : cur.name) if (c == '\\') c = '/';
        out.entries.push_back(cur);
        if (!cur.isDir) {
            out.totalBytes += cur.size;
            ++out.fileCount;
        }
        cur = Entry();
        haveCur = false;
    };

    for (const std::string& ln : lines) {
        if (!inEntries) {
            if (StartsWith(ln, "----------")) inEntries = true;
            continue;
        }
        if (ln.empty()) { flush(); continue; }
        if (StartsWith(ln, "Path = ")) {
            flush();
            cur.name = ln.substr(7);
            haveCur = true;
        } else if (StartsWith(ln, "Size = ")) {
            if (haveCur) cur.size = (uint64_t)strtoull(ln.c_str() + 7, nullptr, 10);
        } else if (StartsWith(ln, "Attributes = ")) {
            if (haveCur && ln.find('D') != std::string::npos) cur.isDir = true;
        } else if (StartsWith(ln, "Encrypted = ")) {
            // 7-Zip 的详细列表里加密条目标 "+"。
            // 这一条比"解压时才发现失败"重要得多：加密包解压必然 exit code 2，
            // 如果只靠失败路径报告，上层看到的是"解压失败"，会被当成引擎有 bug。
            if (haveCur && ln.find('+') != std::string::npos) out.encrypted = true;
        }
    }
    flush();

    // 空归档（entries 为空）也是合法结果：调用方按"无 PE 成员"处理。
    return true;
}

// ===========================================================================
//  解压
// ===========================================================================
bool ExtractAll(const std::string& pathU8, const std::wstring& toolExe,
                const std::wstring& dir, std::string* err, int timeoutMs) {
    const std::wstring wpath = Utf8ToWide(pathU8);
    if (wpath.empty()) { if (err) *err = "invalid utf-8 path"; return false; }
    // -o 后面紧跟路径，不能有空格
    const std::wstring args = L"x -y -p\"\" -sccUTF-8 -bso0 -bsp0 -o" + QuoteArg(dir) +
                              L" -- " + QuoteArg(wpath);
    return RunCapture(toolExe, args, nullptr, timeoutMs, err);
}

bool ExtractOne(const std::string& pathU8, const std::wstring& toolExe,
                const std::string& entryName, const std::wstring& dir,
                std::string* err, int timeoutMs) {
    const std::wstring wpath = Utf8ToWide(pathU8);
    const std::wstring wentry = Utf8ToWide(entryName);
    if (wpath.empty() || wentry.empty()) { if (err) *err = "invalid utf-8 path"; return false; }
    const std::wstring args = L"x -y -p\"\" -sccUTF-8 -bso0 -bsp0 -o" + QuoteArg(dir) +
                              L" -- " + QuoteArg(wpath) + L" " + QuoteArg(wentry);
    return RunCapture(toolExe, args, nullptr, timeoutMs, err);
}

void WalkFiles(const std::wstring& dir, std::vector<std::string>& outUtf8, size_t limit) {
    outUtf8.clear();
    std::vector<std::wstring> files;
    CollectFilesW(dir, files, limit, 0);
    std::sort(files.begin(), files.end());
    outUtf8.reserve(files.size());
    for (const std::wstring& f : files) {
        std::string u = WideToUtf8(f);
        if (!u.empty()) outUtf8.push_back(u);
    }
}

// ===========================================================================
//  临时目录
// ===========================================================================
TempDir::TempDir(const char* tag) {
    wchar_t tmp[MAX_PATH + 1] = {0};
    const DWORD n = GetTempPathW(MAX_PATH, tmp);
    if (n == 0 || n > MAX_PATH) { err_ = "GetTempPathW failed"; return; }

    static std::atomic<unsigned> sSeq{0};
    for (int i = 0; i < 32; ++i) {
        wchar_t name[160];
        _snwprintf_s(name, _countof(name), _TRUNCATE, L"silvox-%lu-%u-%hs",
                     (unsigned long)GetCurrentProcessId(), sSeq.fetch_add(1),
                     (tag && *tag) ? tag : "x");
        std::wstring p = std::wstring(tmp) + name;
        if (CreateDirectoryW(p.c_str(), nullptr)) {
            path_ = p;
            return;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            err_ = "CreateDirectoryW failed (" + std::to_string(GetLastError()) + ")";
            return;
        }
    }
    err_ = "cannot create unique temp dir";
}

TempDir::~TempDir() {
    if (!path_.empty()) RemoveTreeW(path_, 0);
}

}  // namespace archive
}  // namespace sf
