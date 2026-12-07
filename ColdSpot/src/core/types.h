#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace gc {

enum class Severity {
    INFO,
    SUSPICIOUS,
    CRITICAL
};

enum class Confidence {
    LOW,
    MEDIUM,
    HIGH
};

struct Finding {
    Severity severity = Severity::INFO;
    Confidence confidence = Confidence::MEDIUM;
    std::wstring category;
    std::wstring title;
    std::wstring detail;
    std::wstring evidence;
};

struct ModuleInfo {
    std::wstring name;
    std::wstring fullPath;
    uintptr_t base = 0;
    size_t size = 0;
};

struct TargetProcess {
    DWORD pid = 0;
    std::wstring exeName;
    std::wstring exePath;
    std::wstring commandLine;
    HANDLE handle = nullptr;
    std::vector<ModuleInfo> modules;
    ModuleInfo jvmModule;
    ModuleInfo openglModule;
};

struct InspectorConfig {
    DWORD targetPid = 0;
    bool verbose = false;
    bool noColor = false;
    bool italian = false;
    std::wstring jsonOutPath;
    std::wstring stringsFilePath;
};

inline const wchar_t* SeverityToString(Severity s) {
    switch (s) {
        case Severity::CRITICAL:   return L"CRITICAL";
        case Severity::SUSPICIOUS: return L"SUSPICIOUS";
        default:                   return L"INFO";
    }
}

inline const wchar_t* ConfidenceToString(Confidence c) {
    switch (c) {
        case Confidence::HIGH:   return L"HIGH";
        case Confidence::MEDIUM: return L"MEDIUM";
        default:                 return L"LOW";
    }
}

}
