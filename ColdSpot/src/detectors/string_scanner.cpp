#include "detectors/string_scanner.h"
#include "core/win_utils.h"
#include <fstream>
#include <unordered_set>
#include <algorithm>

namespace gc {

static std::string TrimA(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) b++;
    size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) e--;
    return s.substr(b, e - b);
}

static bool LoadStringRules(const std::wstring& filePath, std::vector<std::string>& outRules) {
    std::ifstream f(filePath);
    if (!f) return false;
    std::string line;
    std::unordered_set<std::string> dedup;
    while (std::getline(f, line)) {
        std::string t = TrimA(line);
        if (t.empty() || t[0] == '#') continue;
        if (t.size() < 3 || t.size() > 128) continue;
        std::string low = ToLowerA(t);
        if (dedup.insert(low).second) {
            outRules.push_back(std::move(low));
        }
    }
    return !outRules.empty();
}

static bool MatchAsciiCI(const BYTE* data, size_t len, const std::string& needleLow, size_t& outOff) {
    size_t nLen = needleLow.size();
    if (len < nLen) return false;
    for (size_t i = 0; i + nLen <= len; i++) {
        if ((char)tolower(data[i]) != needleLow[0]) continue;
        size_t j = 1;
        for (; j < nLen; j++) {
            if ((char)tolower(data[i + j]) != needleLow[j]) break;
        }
        if (j == nLen) {
            outOff = i;
            return true;
        }
    }
    return false;
}

static bool MatchUtf16LeCI(const BYTE* data, size_t len, const std::string& needleLow, size_t& outOff) {
    size_t nLen = needleLow.size();
    size_t byteLen = nLen * 2;
    if (len < byteLen) return false;
    for (size_t i = 0; i + byteLen <= len; i += 2) {
        if (data[i + 1] != 0 || (char)tolower(data[i]) != needleLow[0]) continue;
        size_t j = 1;
        for (; j < nLen; j++) {
            if (data[i + j * 2 + 1] != 0 || (char)tolower(data[i + j * 2]) != needleLow[j]) break;
        }
        if (j == nLen) {
            outOff = i;
            return true;
        }
    }
    return false;
}

void RunOptionalStringScanner(
    const TargetProcess& target,
    const std::wstring& rulesFilePath,
    std::vector<Finding>& findings)
{
    if (rulesFilePath.empty()) return;

    std::vector<std::string> rules;
    if (!LoadStringRules(rulesFilePath, rules)) {
        Finding f{};
        f.severity = Severity::INFO;
        f.confidence = Confidence::LOW;
        f.category = L"STRING SCAN";
        f.title = L"Unable to Load String Rules File";
        f.detail = L"The file specified via --strings could not be opened or contained no valid rules (min length 3 chars).";
        f.evidence = rulesFilePath;
        findings.push_back(std::move(f));
        return;
    }

    std::unordered_set<std::string> matchedRules;
    uintptr_t addr = 0x10000;
    MEMORY_BASIC_INFORMATION mbi{};
    size_t totalScanned = 0;
    const size_t kMaxTotalScan = 256ULL * 1024 * 1024;

    while (totalScanned < kMaxTotalScan && matchedRules.size() < rules.size() &&
           VirtualQueryEx(target.handle, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != 0) {
        uintptr_t regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        size_t regionSize = mbi.RegionSize;
        uintptr_t nextAddr = regionBase + regionSize;
        if (nextAddr <= addr) break;
        addr = nextAddr;

        if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) continue;
        DWORD prot = mbi.Protect & 0xFF;
        if (prot == PAGE_NOACCESS || (mbi.Protect & PAGE_GUARD)) continue;
        if (regionSize < 0x1000 || regionSize > 16 * 1024 * 1024) continue;

        std::vector<BYTE> buf(regionSize);
        SIZE_T cbRead = 0;
        if (!ReadProcessMemory(target.handle, reinterpret_cast<LPCVOID>(regionBase), buf.data(), regionSize, &cbRead) || cbRead < 16) {
            continue;
        }
        totalScanned += cbRead;

        for (const auto& rule : rules) {
            if (matchedRules.count(rule) > 0) continue;
            size_t hitOff = 0;
            bool isUtf16 = false;
            bool hit = MatchAsciiCI(buf.data(), cbRead, rule, hitOff);
            if (!hit) {
                hit = MatchUtf16LeCI(buf.data(), cbRead, rule, hitOff);
                isUtf16 = hit;
            }
            if (hit) {
                matchedRules.insert(rule);
                Finding f{};
                f.severity = Severity::SUSPICIOUS;
                f.confidence = Confidence::LOW;
                f.category = L"CUSTOM STRING MATCH";
                f.title = L"Custom Rule Matched in Private Memory: \"" + Utf8ToWide(rule) + L"\"";
                f.detail = L"User-supplied string rule matched in MEM_PRIVATE memory (heuristic only: verify context to rule out chat logs or benign strings).";
                f.evidence = L"VA: " + FormatHex(regionBase + hitOff) + (isUtf16 ? L" [UTF-16LE]" : L" [ASCII]");
                findings.push_back(std::move(f));
            }
        }
    }
}

}
