#include "detectors/handle_auditor.h"
#include "core/win_utils.h"
#include <tlhelp32.h>
#include <winternl.h>
#include <unordered_set>
#include <cstdio>

namespace gc {

#pragma pack(push, 8)
struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID     Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG     GrantedAccess;
    USHORT    CreatorBackTraceIndex;
    USHORT    ObjectTypeIndex;
    ULONG     HandleAttributes;
    ULONG     Reserved;
};

struct SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
};
#pragma pack(pop)

static bool HasUnbackedPrivateThread(DWORD pid) {
    using NtQueryInformationThreadFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto pNtQit = reinterpret_cast<NtQueryInformationThreadFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));
    if (!pNtQit) return false;

    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) return false;

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) { CloseHandle(hProc); return false; }

    bool found = false;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(hSnap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            HANDLE hTh = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
            if (!hTh) continue;
            uintptr_t startAddr = 0;
            ULONG retLen = 0;
            if (pNtQit(hTh, 9, &startAddr, sizeof(startAddr), &retLen) == 0 && startAddr != 0) {
                if (IsAddressInPrivateMemory(hProc, startAddr)) {
                    found = true;
                }
            }
            CloseHandle(hTh);
            if (found) break;
        } while (Thread32Next(hSnap, &te));
    }

    CloseHandle(hSnap);
    CloseHandle(hProc);
    return found;
}

static bool IsProcessSystemPpl(HANDLE hProc) {
    using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto pNtQip = reinterpret_cast<NtQueryInformationProcessFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (!pNtQip) return false;

    BYTE prot = 0;
    ULONG retLen = 0;
    if (pNtQip(hProc, 61, &prot, sizeof(prot), &retLen) != 0) return false;
    BYTE pType   = prot & 0x07;
    BYTE pSigner = (prot >> 4) & 0x0F;
    return (pType != 0 && pSigner >= 4);
}

void RunCrossProcessHandleAuditor(const TargetProcess& target, std::vector<Finding>& findings) {
    using NtQuerySystemInformationFn = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    static auto pNtQsi = reinterpret_cast<NtQuerySystemInformationFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    if (!pNtQsi) return;

    ULONG bufSize = 8 * 1024 * 1024;
    std::vector<BYTE> buf;
    NTSTATUS status = 0;
    for (int attempt = 0; attempt < 5; attempt++) {
        buf.resize(bufSize);
        ULONG retLen = 0;
        status = pNtQsi(64, buf.data(), bufSize, &retLen);
        if (status == (NTSTATUS)0xC0000004L) {
            bufSize = (retLen > bufSize) ? (retLen + 1024 * 1024) : (bufSize * 2);
            if (bufSize > 128 * 1024 * 1024) return;
            continue;
        }
        break;
    }
    if (status != 0) return;

    const auto* info = reinterpret_cast<const SYSTEM_HANDLE_INFORMATION_EX*>(buf.data());
    DWORD myPid = GetCurrentProcessId();

    DWORD parentPid = 0;
    {
        using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
        static auto pNtQip = reinterpret_cast<NtQueryInformationProcessFn>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
        if (pNtQip) {
            PROCESS_BASIC_INFORMATION pbi{};
            ULONG retLen = 0;
            if (pNtQip(target.handle, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen) == 0) {
                parentPid = static_cast<DWORD>(reinterpret_cast<uintptr_t>(pbi.Reserved3));
            }
        }
    }

    USHORT processTypeIdx = 0;
    uintptr_t myHandleVal = reinterpret_cast<uintptr_t>(target.handle);
    PVOID targetEprocObj = nullptr;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; i++) {
        const auto& h = info->Handles[i];
        if (h.UniqueProcessId == myPid && h.HandleValue == myHandleVal) {
            processTypeIdx = h.ObjectTypeIndex;
            targetEprocObj = h.Object;
            break;
        }
    }
    if (!targetEprocObj) return;

    std::unordered_set<DWORD> alertedHolders;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; i++) {
        const auto& h = info->Handles[i];
        if (h.Object != targetEprocObj) continue;
        if (processTypeIdx != 0 && h.ObjectTypeIndex != processTypeIdx) continue;

        DWORD holderPid = static_cast<DWORD>(h.UniqueProcessId);
        if (holderPid <= 4 || holderPid == myPid || holderPid == target.pid) continue;

        DWORD acc = h.GrantedAccess;
        bool hasVmRead   = (acc & PROCESS_VM_READ) != 0;
        bool hasVmWrite  = (acc & PROCESS_VM_WRITE) != 0;
        bool hasVmOp     = (acc & PROCESS_VM_OPERATION) != 0;
        bool hasCreateTh = (acc & PROCESS_CREATE_THREAD) != 0;
        if (!hasVmRead && !hasVmWrite && !hasCreateTh) continue;

        if (!alertedHolders.insert(holderPid).second) continue;

        HANDLE hHolder = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, holderPid);
        if (!hHolder) continue;

        if (IsProcessSystemPpl(hHolder)) {
            CloseHandle(hHolder);
            continue;
        }

        wchar_t pathBuf[MAX_PATH] = {};
        DWORD pathLen = MAX_PATH;
        std::wstring holderPath;
        if (QueryFullProcessImageNameW(hHolder, 0, pathBuf, &pathLen)) {
            holderPath = pathBuf;
        }
        CloseHandle(hHolder);

        std::wstring holderName = holderPath;
        size_t sl = holderName.find_last_of(L"\\/");
        if (sl != std::wstring::npos) holderName = holderName.substr(sl + 1);
        if (holderName.empty()) holderName = L"PID_" + std::to_wstring(holderPid);

        SignatureInfo sig = VerifyFileAuthenticode(holderPath);

        bool isBenignParent = (holderPid == parentPid && sig.isSigned);
        bool isBenignMsSvc  = (sig.isSigned && !hasCreateTh &&
                               (sig.signerName == L"Microsoft Windows" || sig.signerName == L"Microsoft Windows Publisher"));
        if ((isBenignParent || isBenignMsSvc) && !HasUnbackedPrivateThread(holderPid)) {
            continue;
        }

        Severity sev = Severity::INFO;
        Confidence conf = Confidence::MEDIUM;
        if (hasVmWrite || (hasCreateTh && hasVmOp)) {
            sev = Severity::CRITICAL;
            conf = Confidence::HIGH;
        } else if (hasVmRead && !sig.isSigned) {
            sev = Severity::SUSPICIOUS;
            conf = Confidence::HIGH;
        } else {
            continue;
        }

        wchar_t accHex[32];
        swprintf_s(accHex, L"0x%06X", acc);
        std::wstring flags;
        if (hasVmRead)   flags += L"[VM_READ]";
        if (hasVmWrite)  flags += L"[VM_WRITE]";
        if (hasVmOp)     flags += L"[VM_OP]";
        if (hasCreateTh) flags += L"[CREATE_THREAD]";

        Finding f{};
        f.severity = sev;
        f.confidence = conf;
        f.category = L"EXTERNAL HANDLE";
        f.title = L"External Process Holds Memory Handle to Minecraft: " + holderName + L" (PID " + std::to_wstring(holderPid) + L")";
        f.detail = (hasVmWrite || hasCreateTh)
            ? L"A non-PPL external process holds PROCESS_VM_WRITE / CREATE_THREAD access to the Minecraft JVM (external/hybrid cheat or injector)."
            : L"An unsigned external process holds PROCESS_VM_READ access to the Minecraft JVM.";
        f.evidence = holderPath + L" | Access: " + accHex + L" " + flags +
                     L" | Signed=" + (sig.isSigned ? L"YES" : L"NO") +
                     (sig.signerName.empty() ? L"" : L" (" + sig.signerName + L")");
        findings.push_back(std::move(f));
    }
}

}
