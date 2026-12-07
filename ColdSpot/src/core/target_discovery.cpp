#include "core/target_discovery.h"
#include "core/win_utils.h"
#include <tlhelp32.h>
#include <psapi.h>

#pragma comment(lib, "psapi.lib")

namespace gc {

static bool PopulateTargetModules(TargetProcess& target) {
    DWORD cbNeeded = 0;
    std::vector<HMODULE> mods(512);
    if (!EnumProcessModulesEx(target.handle, mods.data(), (DWORD)(mods.size() * sizeof(HMODULE)),
                              &cbNeeded, LIST_MODULES_ALL)) {
        return false;
    }
    size_t count = cbNeeded / sizeof(HMODULE);
    if (count > mods.size()) {
        mods.resize(count);
        if (!EnumProcessModulesEx(target.handle, mods.data(), cbNeeded, &cbNeeded, LIST_MODULES_ALL)) {
            return false;
        }
        count = cbNeeded / sizeof(HMODULE);
    }

    bool hasJvm = false;
    bool hasGraphics = false;

    for (size_t i = 0; i < count; i++) {
        wchar_t pathBuf[MAX_PATH] = {};
        if (GetModuleFileNameExW(target.handle, mods[i], pathBuf, MAX_PATH) == 0) continue;

        MODULEINFO mi{};
        if (!GetModuleInformation(target.handle, mods[i], &mi, sizeof(mi))) continue;

        ModuleInfo info{};
        info.fullPath = pathBuf;
        size_t sl = info.fullPath.find_last_of(L"\\/");
        info.name = (sl != std::wstring::npos) ? info.fullPath.substr(sl + 1) : info.fullPath;
        info.base = reinterpret_cast<uintptr_t>(mi.lpBaseOfDll);
        info.size = mi.SizeOfImage;

        std::wstring low = ToLowerW(info.name);
        if (low == L"jvm.dll") {
            hasJvm = true;
            target.jvmModule = info;
        } else if (low == L"opengl32.dll") {
            target.openglModule = info;
            hasGraphics = true;
        } else if (low.find(L"lwjgl") != std::wstring::npos || low.find(L"glfw") != std::wstring::npos) {
            hasGraphics = true;
        }

        target.modules.push_back(std::move(info));
    }

    return hasJvm && hasGraphics;
}

static bool TryInspectCandidate(DWORD pid, const std::wstring& exeName, bool forceInclude, TargetProcess& outTarget) {
    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) return false;

    TargetProcess t{};
    t.pid = pid;
    t.exeName = exeName;
    t.handle = hProc;

    wchar_t exeBuf[MAX_PATH] = {};
    DWORD exeLen = MAX_PATH;
    if (QueryFullProcessImageNameW(hProc, 0, exeBuf, &exeLen)) {
        t.exePath = exeBuf;
    }

    bool isMinecraft = PopulateTargetModules(t);
    if (!isMinecraft && !forceInclude) {
        CloseHandle(hProc);
        return false;
    }

    t.commandLine = GetRemoteCommandLine(hProc);
    outTarget = std::move(t);
    return true;
}

std::vector<TargetProcess> DiscoverMinecraftTargets(DWORD specificPid) {
    std::vector<TargetProcess> results;

    if (specificPid != 0) {
        TargetProcess t{};
        if (TryInspectCandidate(specificPid, L"pid_" + std::to_wstring(specificPid), true, t)) {
            if (!t.exePath.empty()) {
                size_t sl = t.exePath.find_last_of(L"\\/");
                t.exeName = (sl != std::wstring::npos) ? t.exePath.substr(sl + 1) : t.exePath;
            }
            results.push_back(std::move(t));
        }
        return results;
    }

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return results;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(hSnap, &pe)) {
        do {
            if (pe.th32ProcessID <= 4) continue;
            TargetProcess t{};
            if (TryInspectCandidate(pe.th32ProcessID, pe.szExeFile, false, t)) {
                results.push_back(std::move(t));
            }
        } while (Process32NextW(hSnap, &pe));
    }

    CloseHandle(hSnap);
    return results;
}

void CloseTargetProcess(TargetProcess& target) {
    if (target.handle) {
        CloseHandle(target.handle);
        target.handle = nullptr;
    }
}

}
