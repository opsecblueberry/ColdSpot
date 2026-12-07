#include "detectors/thread_auditor.h"
#include "core/win_utils.h"
#include <tlhelp32.h>
#include <winternl.h>
#include <fstream>
#include <cstring>

namespace gc {

struct UnsignedPeAudit {
    bool parsed = false;
    bool importsJniGetCreatedVms = false;
    bool exportsJavaJni = false;
    DWORD forwardedExportCount = 0;
    std::wstring sampleForwarder;
};

static UnsignedPeAudit InspectUnsignedPeOnDisk(const std::wstring& filePath) {
    UnsignedPeAudit res{};
    std::ifstream f(filePath, std::ios::binary | std::ios::ate);
    if (!f) return res;
    std::streamsize sz = f.tellg();
    if (sz < 0x400 || sz > 64 * 1024 * 1024) return res;
    f.seekg(0, std::ios::beg);
    std::vector<BYTE> img((size_t)sz);
    if (!f.read(reinterpret_cast<char*>(img.data()), sz)) return res;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0x40 ||
        (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > img.size()) return res;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return res;

    res.parsed = true;
    const auto* secs = IMAGE_FIRST_SECTION(nt);
    WORD nSec = nt->FileHeader.NumberOfSections;

    auto rvaToOff = [&](DWORD rva) -> DWORD {
        for (WORD i = 0; i < nSec; i++) {
            DWORD va = secs[i].VirtualAddress;
            DWORD vs = secs[i].Misc.VirtualSize ? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
            if (rva >= va && rva < va + vs) {
                return secs[i].PointerToRawData + (rva - va);
            }
        }
        return 0;
    };

    DWORD expRva  = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD expSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (expRva && expSize) {
        DWORD expOff = rvaToOff(expRva);
        if (expOff && (uint64_t)expOff + sizeof(IMAGE_EXPORT_DIRECTORY) <= img.size()) {
            const auto* expDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(img.data() + expOff);
            DWORD funcsOff = rvaToOff(expDir->AddressOfFunctions);
            if (funcsOff && expDir->NumberOfFunctions <= 65536 &&
                (uint64_t)funcsOff + (uint64_t)expDir->NumberOfFunctions * sizeof(DWORD) <= img.size()) {
                const auto* funcs = reinterpret_cast<const DWORD*>(img.data() + funcsOff);
                for (DWORD i = 0; i < expDir->NumberOfFunctions; i++) {
                    DWORD fnRva = funcs[i];
                    if (fnRva >= expRva && fnRva < expRva + expSize) {
                        res.forwardedExportCount++;
                        if (res.sampleForwarder.empty()) {
                            DWORD fwOff = rvaToOff(fnRva);
                            if (fwOff && fwOff < img.size()) {
                                const char* fwStr = reinterpret_cast<const char*>(img.data() + fwOff);
                                size_t maxLen = std::min((size_t)128, img.size() - fwOff);
                                size_t sLen = strnlen(fwStr, maxLen);
                                if (sLen > 0 && sLen < maxLen) {
                                    res.sampleForwarder = Utf8ToWide(std::string(fwStr, sLen));
                                }
                            }
                        }
                    }
                }
            }
            DWORD namesOff = rvaToOff(expDir->AddressOfNames);
            if (namesOff && expDir->NumberOfNames <= 65536 &&
                (uint64_t)namesOff + (uint64_t)expDir->NumberOfNames * sizeof(DWORD) <= img.size()) {
                const auto* names = reinterpret_cast<const DWORD*>(img.data() + namesOff);
                for (DWORD i = 0; i < expDir->NumberOfNames; i++) {
                    DWORD nOff = rvaToOff(names[i]);
                    if (!nOff || nOff >= img.size()) continue;
                    const char* fn = reinterpret_cast<const char*>(img.data() + nOff);
                    size_t maxLen = img.size() - nOff;
                    if (strnlen(fn, maxLen) == maxLen) continue;
                    if (strncmp(fn, "Java_", 5) == 0 || strcmp(fn, "JNI_OnLoad") == 0) {
                        res.exportsJavaJni = true;
                        break;
                    }
                }
            }
        }
    }

    DWORD impRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (impRva) {
        DWORD impOff = rvaToOff(impRva);
        if (impOff && (uint64_t)impOff + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= img.size()) {
            const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(img.data() + impOff);
            for (size_t d = 0; d < 128 && (const BYTE*)(desc + 1) <= img.data() + img.size(); d++, desc++) {
                if (desc->Name == 0 && desc->FirstThunk == 0) break;
                DWORD thunkRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
                DWORD thunkOff = rvaToOff(thunkRva);
                if (!thunkOff || thunkOff >= img.size()) continue;
                const auto* thunks = reinterpret_cast<const uint64_t*>(img.data() + thunkOff);
                for (size_t t = 0; t < 1024 && (const BYTE*)(thunks + 1) <= img.data() + img.size(); t++, thunks++) {
                    uint64_t val = *thunks;
                    if (val == 0) break;
                    if (val & 0x8000000000000000ULL) continue;
                    DWORD nameOff = rvaToOff((DWORD)(val & 0x7FFFFFFFULL));
                    if (!nameOff || (uint64_t)nameOff + 3 >= img.size()) continue;
                    const char* fn = reinterpret_cast<const char*>(img.data() + nameOff + 2);
                    size_t maxLen = img.size() - (nameOff + 2);
                    if (strnlen(fn, maxLen) == maxLen) continue;
                    if (_stricmp(fn, "JNI_GetCreatedJavaVMs") == 0 ||
                        _stricmp(fn, "JNI_GetDefaultJavaVMInitArgs") == 0) {
                        res.importsJniGetCreatedVms = true;
                        break;
                    }
                }
                if (res.importsJniGetCreatedVms) break;
            }
        }
    }

    return res;
}

static std::vector<std::wstring> ExtractJvmNativeDirs(const std::wstring& cmdLine) {
    std::vector<std::wstring> dirs;
    if (cmdLine.empty()) return dirs;
    std::wstring low = ToLowerW(cmdLine);

    auto extractProp = [&](const std::wstring& prop) {
        size_t pos = low.find(prop);
        while (pos != std::wstring::npos) {
            size_t valStart = pos + prop.size();
            size_t valEnd = std::wstring::npos;
            if (valStart < cmdLine.size() && cmdLine[valStart] == L'"') {
                valStart++;
                valEnd = cmdLine.find(L'"', valStart);
            } else {
                valEnd = cmdLine.find(L' ', valStart);
            }
            std::wstring val = (valEnd == std::wstring::npos)
                ? cmdLine.substr(valStart)
                : cmdLine.substr(valStart, valEnd - valStart);

            size_t start = 0;
            while (start < val.size()) {
                size_t sep = val.find(L';', start);
                std::wstring part = (sep == std::wstring::npos) ? val.substr(start) : val.substr(start, sep - start);
                if (!part.empty()) {
                    std::wstring pLow = ToLowerW(part);
                    if (pLow.back() != L'\\') pLow.push_back(L'\\');
                    dirs.push_back(pLow);
                }
                if (sep == std::wstring::npos) break;
                start = sep + 1;
            }
            pos = low.find(prop, valStart);
        }
    };

    extractProp(L"-djava.library.path=");
    extractProp(L"-djna.tmpdir=");
    extractProp(L"-dorg.lwjgl.librarypath=");
    return dirs;
}

static bool IsInsideJvmNativeDirs(const std::wstring& fullPath, const std::vector<std::wstring>& nativeDirs) {
    std::wstring low = ToLowerW(fullPath);
    for (const auto& d : nativeDirs) {
        if (low.rfind(d, 0) == 0) return true;
    }
    return false;
}

void RunThreadAndModuleAuditor(const TargetProcess& target, std::vector<Finding>& findings) {
    using NtQueryInformationThreadFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto pNtQit = reinterpret_cast<NtQueryInformationThreadFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));

    if (pNtQit) {
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnap != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te{};
            te.dwSize = sizeof(te);
            if (Thread32First(hSnap, &te)) {
                do {
                    if (te.th32OwnerProcessID != target.pid) continue;
                    HANDLE hTh = OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT, FALSE, te.th32ThreadID);
                    if (!hTh) hTh = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
                    if (!hTh) continue;

                    uintptr_t startAddr = 0;
                    ULONG retLen = 0;
                    if (pNtQit(hTh, 9, &startAddr, sizeof(startAddr), &retLen) == 0 && startAddr != 0) {
                        if (FindModuleContaining(target, startAddr) == nullptr &&
                            IsAddressInPrivateMemory(target.handle, startAddr)) {
                            Finding f{};
                            f.severity = Severity::CRITICAL;
                            f.confidence = Confidence::HIGH;
                            f.category = L"UNBACKED THREAD";
                            f.title = L"Thread Win32StartAddress Points to Private Unbacked Memory";
                            f.detail = L"A live thread inside the Minecraft process started in unbacked MEM_PRIVATE memory (classic CreateRemoteThread / manual-mapped payload).";
                            f.evidence = L"TID: " + std::to_wstring(te.th32ThreadID) +
                                         L" | StartAddress: " + FormatHex(startAddr);
                            findings.push_back(std::move(f));
                        }
                    }

                    CONTEXT ctx{};
                    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    if (GetThreadContext(hTh, &ctx)) {
                        bool drEnabled = (ctx.Dr7 & 0xFFULL) != 0;
                        if (drEnabled && (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)) {
                            uintptr_t bpAddr = ctx.Dr0 ? ctx.Dr0 : (ctx.Dr1 ? ctx.Dr1 : (ctx.Dr2 ? ctx.Dr2 : ctx.Dr3));
                            const ModuleInfo* bpMod = FindModuleContaining(target, bpAddr);
                            Finding f{};
                            f.severity = Severity::CRITICAL;
                            f.confidence = Confidence::HIGH;
                            f.category = L"HWBP / VEH HOOK";
                            f.title = L"Active Hardware Breakpoint (DR0-DR3) Detected on Thread";
                            f.detail = L"A thread has active CPU debug registers enabled (classic VEH + Hardware Breakpoint hook used to bypass Copy-on-Write code integrity checks).";
                            f.evidence = L"TID: " + std::to_wstring(te.th32ThreadID) +
                                         L" | Target VA: " + FormatHex(bpAddr) +
                                         (bpMod ? (L" (" + bpMod->name + L")") : L"") +
                                         L" | DR7: " + FormatHex(ctx.Dr7);
                            findings.push_back(std::move(f));
                        }
                    }

                    CloseHandle(hTh);
                } while (Thread32Next(hSnap, &te));
            }
            CloseHandle(hSnap);
        }
    }

    std::vector<std::wstring> jvmNativeDirs = ExtractJvmNativeDirs(target.commandLine);
    std::vector<std::pair<const ModuleInfo*, UnsignedPeAudit>> unsignedModules;

    for (const auto& m : target.modules) {
        if (m.fullPath.empty()) continue;

        DWORD attrs = GetFileAttributesW(m.fullPath.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            Finding f{};
            f.severity = Severity::CRITICAL;
            f.confidence = Confidence::HIGH;
            f.category = L"DELETED MODULE";
            f.title = L"Loaded DLL Backing File Was Deleted From Disk";
            f.detail = L"A DLL remains mapped in the Minecraft process while its file on disk no longer exists (common self-destruct / drop-and-delete pattern).";
            f.evidence = m.fullPath + L" @ " + FormatHex(m.base);
            findings.push_back(std::move(f));
            continue;
        }

        SignatureInfo sig = VerifyFileAuthenticode(m.fullPath);
        if (!sig.isSigned) {
            UnsignedPeAudit peAudit = InspectUnsignedPeOnDisk(m.fullPath);
            if (peAudit.exportsJavaJni && !peAudit.importsJniGetCreatedVms && peAudit.forwardedExportCount == 0) {
                size_t sl = m.fullPath.find_last_of(L"\\/");
                if (sl != std::wstring::npos) {
                    std::wstring dir = ToLowerW(m.fullPath.substr(0, sl + 1));
                    jvmNativeDirs.push_back(std::move(dir));
                }
            }
            unsignedModules.push_back({ &m, std::move(peAudit) });
        }
    }

    for (const auto& item : unsignedModules) {
        const ModuleInfo& m = *item.first;
        const UnsignedPeAudit& peAudit = item.second;
        bool inNativeDir = IsInsideJvmNativeDirs(m.fullPath, jvmNativeDirs);

        if (peAudit.forwardedExportCount > 0) {
            Finding f{};
            f.severity = Severity::CRITICAL;
            f.confidence = Confidence::HIGH;
            f.category = L"DLL PROXYING";
            f.title = L"Unsigned Module Uses Forwarded Exports (DLL Proxy / Sideload): " + m.name;
            f.detail = L"An unsigned DLL loaded into Minecraft contains forwarded exports, a strong structural indicator of DLL proxying/hijacking.";
            f.evidence = m.fullPath + L" | Forwarders: " + std::to_wstring(peAudit.forwardedExportCount) +
                         (peAudit.sampleForwarder.empty() ? L"" : L" (e.g. " + peAudit.sampleForwarder + L")");
            findings.push_back(std::move(f));
        } else if (peAudit.importsJniGetCreatedVms) {
            Finding f{};
            f.severity = Severity::CRITICAL;
            f.confidence = Confidence::HIGH;
            f.category = L"JNI INJECTION DLL";
            f.title = L"Unsigned Module Imports JNI_GetCreatedJavaVMs: " + m.name;
            f.detail = L"Legitimate Java native libraries receive JNIEnv* directly and do not import JNI_GetCreatedJavaVMs; this is a hallmark of injected internal JNI clients.";
            f.evidence = m.fullPath + L" @ " + FormatHex(m.base);
            findings.push_back(std::move(f));
        } else if (!inNativeDir && !peAudit.exportsJavaJni) {
            Finding f{};
            f.severity = Severity::SUSPICIOUS;
            f.confidence = Confidence::MEDIUM;
            f.category = L"UNSIGNED EXTERNAL DLL";
            f.title = L"Unsigned Non-JNI Module Loaded Outside JVM Native Paths: " + m.name;
            f.detail = L"Module failed Authenticode/Catalog verification, resides outside JVM/JNI native directories, and does not export standard Java_* JNI symbols.";
            f.evidence = m.fullPath + L" @ " + FormatHex(m.base);
            findings.push_back(std::move(f));
        }
    }
}

}
