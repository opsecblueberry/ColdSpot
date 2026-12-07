#include "core/types.h"
#include "core/win_utils.h"
#include "core/target_discovery.h"
#include "detectors/vad_scanner.h"
#include "detectors/hook_auditor.h"
#include "detectors/thread_auditor.h"
#include "detectors/handle_auditor.h"
#include "detectors/jvm_auditor.h"
#include "detectors/anti_cleaning.h"
#include "detectors/string_scanner.h"
#include "report/reporter.h"
#include <iostream>

static bool ParseArgs(int argc, wchar_t* argv[], gc::InspectorConfig& cfg, bool& showHelp) {
    showHelp = false;
    for (int i = 1; i < argc; i++) {
        std::wstring arg = gc::ToLowerW(argv[i]);
        if (arg == L"-h" || arg == L"--help") {
            showHelp = true;
            return true;
        } else if (arg == L"-v" || arg == L"--verbose") {
            cfg.verbose = true;
        } else if (arg == L"--no-color") {
            cfg.noColor = true;
        } else if (arg == L"--italian" || arg == L"--it") {
            cfg.italian = true;
        } else if (arg == L"--pid" && i + 1 < argc) {
            long val = _wtol(argv[++i]);
            if (val > 0) cfg.targetPid = static_cast<DWORD>(val);
        } else if (arg == L"--json" && i + 1 < argc) {
            cfg.jsonOutPath = argv[++i];
        } else if (arg == L"--strings" && i + 1 < argc) {
            cfg.stringsFilePath = argv[++i];
        }
    }
    return true;
}

int wmain(int argc, wchar_t* argv[]) {
    gc::InspectorConfig cfg{};
    bool showHelp = false;
    ParseArgs(argc, argv, cfg, showHelp);

    gc::InitConsole(cfg.noColor);
    gc::PrintBanner();

    if (showHelp) {
        gc::PrintUsage();
        return 0;
    }

    if (!gc::EnableSeDebugPrivilege()) {
        std::wcout << L"[!] Warning: SeDebugPrivilege not enabled (run as Administrator for full visibility).\n";
    }

    auto targets = gc::DiscoverMinecraftTargets(cfg.targetPid);
    if (targets.empty()) {
        if (cfg.targetPid != 0) {
            std::wcout << L"[!] Unable to open or inspect PID " << cfg.targetPid << L".\n";
        } else {
            std::wcout << L"[*] No running Minecraft JVM instances detected.\n";
        }
        return 1;
    }

    const int kTotalPhases = cfg.stringsFilePath.empty() ? 6 : 7;
    for (auto& target : targets) {
        gc::PrintTargetHeader(target, cfg.verbose);
        std::vector<gc::Finding> findings;

        auto runPhase = [&](int idx, const wchar_t* label, auto fn) {
            size_t before = findings.size();
            try {
                fn(target, findings);
            } catch (...) {
                std::wcout << L"[!] Unhandled exception in phase " << idx << L" (" << label << L")\n";
            }
            gc::PrintPhaseStatus(idx, kTotalPhases, label, findings.size() - before);
        };

        runPhase(1, L"Unbacked VAD / Manual-Map Scan ", gc::RunVadScanner);
        runPhase(2, L"Graphics, CoW & WndProc Audit ",  gc::RunHookAuditor);
        runPhase(3, L"Thread & Module Integrity ",      gc::RunThreadAndModuleAuditor);
        runPhase(4, L"Cross-Process Handle Hunter ",    gc::RunCrossProcessHandleAuditor);
        runPhase(5, L"JVM Flags & Runtime Audit ",      gc::RunJvmAuditor);
        runPhase(6, L"Anti-Cleaning Struct Integrity ", gc::RunAntiCleaningAuditor);
        if (!cfg.stringsFilePath.empty()) {
            runPhase(7, L"Optional Custom String Scan ", [&](const gc::TargetProcess& t, std::vector<gc::Finding>& f) {
                gc::RunOptionalStringScanner(t, cfg.stringsFilePath, f);
            });
        }

        gc::PrintFindingsSummary(target, findings, cfg.verbose, cfg.italian);

        if (!cfg.jsonOutPath.empty()) {
            if (gc::ExportJsonReport(cfg.jsonOutPath, target, findings)) {
                std::wcout << L"\n[+] JSON report exported: " << cfg.jsonOutPath << L"\n";
            } else {
                std::wcout << L"\n[!] Failed to write JSON report: " << cfg.jsonOutPath << L"\n";
            }
        }

        gc::CloseTargetProcess(target);
    }

    return 0;
}
