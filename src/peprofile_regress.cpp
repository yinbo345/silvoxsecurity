// peprofile_regress.cpp — PE 画像判据的自测 + 分布体检
//
// 用法：
//   peprofile_regress.exe <文件或目录> [...]       逐文件打印画像
//   peprofile_regress.exe --sweep <目录> [上限]    只打统计（正常文件不该高分）
//
// ★ 为什么必须有这个：结构分的每一条都来自"攻击者要付出成本才能改变"的事实，
//   但它们**同样出现在合法加壳软件、游戏反作弊、安装器**里。改权重前先看真实
//   分布，别凭直觉调 —— 这是本项目在随机名判据上返工四次的教训。
#include "peprofile.h"

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>
#include <filesystem>

namespace fs = std::filesystem;

static void PrintOne(const std::string& path, bool showApis = false) {
    sf::pep::Profile p;
    std::vector<std::string> apis;
    if (!sf::pep::AnalyzeVerbose(path, &p, showApis ? &apis : nullptr)) {
        printf("  [非PE/读不到] %s\n", path.c_str());
        return;
    }
    printf("%-62s struct=%2d  dlls=%3d funcs=%5d  caps=%s\n",
           path.c_str(), sf::pep::StructureScore(p), p.importDlls, p.importFuncs,
           sf::pep::CapabilityWhy(p).c_str());
    const std::string w = sf::pep::StructureWhy(p);
    if (!w.empty()) printf("      └ %s\n", w.c_str());
    if (showApis) {
        printf("      └ 命中 API(%zu): ", apis.size());
        for (size_t i = 0; i < apis.size(); ++i) {
            printf("%s%s", i ? ", " : "", apis[i].c_str());
        }
        printf("\n");
    }
}

static bool ExecLike(const std::string& p) {
    auto ends = [&](const char* e) {
        const size_t n = strlen(e);
        if (p.size() < n) return false;
        std::string tail = p.substr(p.size() - n);
        for (char& c : tail) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        return tail == e;
    };
    return ends(".exe") || ends(".dll") || ends(".sys") || ends(".ocx") || ends(".cpl") || ends(".scr");
}

static void Sweep(const std::string& dir, int limit) {
    int hist[16] = {0};
    int total = 0, pe = 0, noCode = 0;
    int hitStruct = 0, hitCap = 0, hitEither = 0;
    std::vector<std::pair<int, std::string>> hi;   // struct>=3 的清单
    std::vector<std::string> capHit;               // R3 命中清单

    std::error_code ec;
    for (fs::recursive_directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), end;
         it != end && total < limit; it.increment(ec)) {
        if (ec) break;
        if (!it->is_regular_file(ec)) continue;
        std::string p = it->path().string();
        if (!ExecLike(p)) continue;
        ++total;
        sf::pep::Profile pr;
        if (!sf::pep::Analyze(p, &pr)) continue;
        ++pe;
        if (!pr.hasCode) { ++noCode; continue; }
        const int s = sf::pep::StructureScore(pr);
        ++hist[(s < 0 ? 0 : (s > 15 ? 15 : s))];
        const bool cs = (s >= 3);
        const bool cc = sf::pep::HasMaliciousCapCombo(pr);
        if (cs) ++hitStruct;
        if (cc) { ++hitCap; capHit.push_back(p); }
        if (cs || cc) ++hitEither;
        if (cs) hi.emplace_back(s, p);
    }

    printf("\n目录: %s\n", dir.c_str());
    printf("文件 %d（PE %d，其中有代码段 %d）\n", total, pe, pe - noCode);
    printf("结构分分布: ");
    for (int i = 0; i < 16; ++i) if (hist[i]) printf(" %d分=%d ", i, hist[i]);
    printf("\n");
    printf("命中统计:  R2(结构≥3)=%d   R3(能力组合)=%d   任一=%d\n",
           hitStruct, hitCap, hitEither);
    std::sort(hi.begin(), hi.end(), [](auto& a, auto& b) { return a.first > b.first; });
    printf("≥3 分的有 %zu 个：\n", hi.size());
    for (size_t i = 0; i < hi.size() && i < 40; ++i) {
        sf::pep::Profile pr;
        sf::pep::Analyze(hi[i].second, &pr);
        printf("  %2d  %-66s %s\n", hi[i].first, hi[i].second.c_str(),
               sf::pep::StructureWhy(pr).c_str());
    }

    // R3 命中清单：误报排查的关键 —— "导入表里有注入+联网"到底是恶意还是工具，
    // 只能逐个看文件。前 40 个足够判断这批命中的性质。
    if (!capHit.empty()) {
        printf("R3 命中清单（前 40）：\n");
        for (size_t i = 0; i < capHit.size() && i < 40; ++i) {
            sf::pep::Profile pr;
            sf::pep::Analyze(capHit[i], &pr);
            printf("  %s\t%d\t%llu\t%d\t%s\n", capHit[i].c_str(), pr.importDlls,
                   (unsigned long long)pr.fileSize, pr.isDebugger ? 1 : 0,
                   sf::pep::CapabilityWhy(pr).c_str());
        }
    }
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        printf("用法: peprofile_regress.exe <文件或目录> | --sweep <目录> [上限]\n");
        return 2;
    }
    auto narrow = [](const wchar_t* w) {
        const int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
        std::string s((size_t)(n > 0 ? n - 1 : 0), '\0');
        if (n > 1) WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, nullptr, nullptr);
        return s;
    };

    if (wcscmp(argv[1], L"--sweep") == 0 && argc >= 3) {
        const std::string dir = narrow(argv[2]);
        const int lim = (argc >= 4) ? _wtoi(argv[3]) : 3000;
        Sweep(dir, lim);
        return 0;
    }

    // --apis：逐个文件列出命中的导入名（验能力表用）
    const bool showApis = (wcscmp(argv[1], L"--apis") == 0);
    for (int i = showApis ? 2 : 1; i < argc; ++i) {
        const std::string arg = narrow(argv[i]);
        std::error_code ec;
        if (fs::is_directory(arg, ec)) {
            int n = 0;
            for (fs::directory_iterator it(arg, fs::directory_options::skip_permission_denied, ec), end;
                 it != end && n < 400; it.increment(ec)) {
                if (ec) break;
                if (!it->is_regular_file(ec)) continue;
                std::string p = it->path().string();
                if (!ExecLike(p)) continue;
                PrintOne(p, showApis);
                ++n;
            }
        } else {
            PrintOne(arg, showApis);
        }
    }
    return 0;
}
