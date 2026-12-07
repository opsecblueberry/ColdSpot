#include "detectors/hook_auditor.h"
#include "core/win_utils.h"
#include <psapi.h>
#include <unordered_set>
#include <fstream>
#include <cstring>

namespace gc {

static bool ResolveExportOnDisk(
    const std::wstring& filePath,
    const char* exportName,
    DWORD& outRva,
    std::vector<BYTE>& outCleanBytes)
{
    std::ifstream f(filePath, std::ios::binary | std::ios::ate);
    if (!f) return false;
    std::streamsize sz = f.tellg();
    if (sz < 0x400 || sz > 64 * 1024 * 1024) return false;
    f.seekg(0, std::ios::beg);
    std::vector<BYTE> img((size_t)sz);
    if (!f.read(reinterpret_cast<char*>(img.data()), sz)) return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0x40 ||
        (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > img.size()) return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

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

    DWORD expRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD expSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (expRva == 0) return false;
    DWORD expOff = rvaToOff(expRva);
    if (expOff == 0 || expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > img.size()) return false;

    const auto* expDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(img.data() + expOff);
    DWORD namesOff = rvaToOff(expDir->AddressOfNames);
    DWORD ordsOff  = rvaToOff(expDir->AddressOfNameOrdinals);
    DWORD funcsOff = rvaToOff(expDir->AddressOfFunctions);
    if (!namesOff || !ordsOff || !funcsOff) return false;

    if (expDir->NumberOfNames > 65536 || expDir->NumberOfFunctions > 65536) return false;
    if ((uint64_t)namesOff + (uint64_t)expDir->NumberOfNames * sizeof(DWORD) > img.size()) return false;
    if ((uint64_t)ordsOff  + (uint64_t)expDir->NumberOfNames * sizeof(WORD)  > img.size()) return false;
    if ((uint64_t)funcsOff + (uint64_t)expDir->NumberOfFunctions * sizeof(DWORD) > img.size()) return false;

    const auto* names = reinterpret_cast<const DWORD*>(img.data() + namesOff);
    const auto* ords  = reinterpret_cast<const WORD*>(img.data() + ordsOff);
    const auto* funcs = reinterpret_cast<const DWORD*>(img.data() + funcsOff);

    for (DWORD i = 0; i < expDir->NumberOfNames; i++) {
        DWORD nOff = rvaToOff(names[i]);
        if (!nOff || nOff >= img.size()) continue;
        const char* cur = reinterpret_cast<const char*>(img.data() + nOff);
        size_t maxStr = img.size() - nOff;
        if (strnlen(cur, maxStr) == maxStr) continue;
        if (_stricmp(cur, exportName) == 0) {
            WORD ord = ords[i];
            if (ord >= expDir->NumberOfFunctions) return false;
            outRva = funcs[ord];
            if (outRva >= expRva && outRva < expRva + expSize) return false;
            DWORD fnOff = rvaToOff(outRva);
            if (!fnOff || (uint64_t)fnOff + 16 > img.size()) return false;
            outCleanBytes.assign(img.begin() + fnOff, img.begin() + fnOff + 16);
            return true;
        }
    }
    return false;
}

static uintptr_t TryDecodeSingleJump(HANDLE hProc, uintptr_t fnVa, const BYTE* b) {
    if (b[0] == 0xE9) {
        int32_t rel = *reinterpret_cast<const int32_t*>(b + 1);
        return fnVa + 5 + rel;
    }
    if (b[0] == 0xFF && b[1] == 0x25) {
        int32_t disp = *reinterpret_cast<const int32_t*>(b + 2);
        uintptr_t ptrVa = fnVa + 6 + disp;
        uintptr_t dst = 0;
        if (ReadRemoteMemory(hProc, ptrVa, &dst, sizeof(dst))) return dst;
    }
    if ((b[0] == 0x48 || b[0] == 0x49) && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) {
        return *reinterpret_cast<const uintptr_t*>(b + 2);
    }
    if (b[0] == 0x49 && b[1] == 0xBA && b[10] == 0x41 && b[11] == 0xFF && b[12] == 0xE2) {
        return *reinterpret_cast<const uintptr_t*>(b + 2);
    }
    if (b[0] == 0x68 && b[5] == 0xC3) {
        return static_cast<uintptr_t>(*reinterpret_cast<const uint32_t*>(b + 1));
    }
    return 0;
}

static uintptr_t ResolveDetourChain(HANDLE hProc, uintptr_t fnVa, const BYTE* initialBytes, int& outHops) {
    outHops = 0;
    uintptr_t cur = TryDecodeSingleJump(hProc, fnVa, initialBytes);
    if (cur == 0) return 0;
    outHops = 1;

    for (int hop = 1; hop < 4; hop++) {
        BYTE nextBytes[16] = {};
        if (!ReadRemoteMemory(hProc, cur, nextBytes, sizeof(nextBytes))) break;
        uintptr_t next = TryDecodeSingleJump(hProc, cur, nextBytes);
        if (next == 0 || next == cur) break;
        cur = next;
        outHops++;
    }
    return cur;
}

static bool IsCodePageUnmodifiedShared(HANDLE hProc, uintptr_t va) {
    PSAPI_WORKING_SET_EX_INFORMATION ws{};
    ws.VirtualAddress = reinterpret_cast<PVOID>(va & ~static_cast<uintptr_t>(0xFFF));
    if (!QueryWorkingSetEx(hProc, &ws, sizeof(ws))) return true;
    if (!ws.VirtualAttributes.Valid) return true;
    return ws.VirtualAttributes.Shared != 0;
}

static void AuditExportPrologue(
    const TargetProcess& target,
    const ModuleInfo& mod,
    const char* exportName,
    std::unordered_set<uintptr_t>& benignHookPages,
    std::vector<Finding>& findings)
{
    if (mod.base == 0 || mod.fullPath.empty()) return;
    DWORD rva = 0;
    std::vector<BYTE> clean;
    if (!ResolveExportOnDisk(mod.fullPath, exportName, rva, clean) || clean.size() < 16) return;

    uintptr_t fnVa = mod.base + rva;
    BYTE live[16] = {};
    if (!ReadRemoteMemory(target.handle, fnVa, live, sizeof(live))) return;

    if (memcmp(live, clean.data(), 12) == 0) {
        PSAPI_WORKING_SET_EX_INFORMATION ws{};
        ws.VirtualAddress = reinterpret_cast<PVOID>(fnVa & ~static_cast<uintptr_t>(0xFFF));
        if (QueryWorkingSetEx(target.handle, &ws, sizeof(ws)) &&
            ws.VirtualAttributes.Valid && !ws.VirtualAttributes.Shared) {
            std::wstring fnW = mod.name + L"!" + Utf8ToWide(exportName);
            Finding f{};
            f.severity = Severity::CRITICAL;
            f.confidence = Confidence::HIGH;
            f.category = L"SELF-DESTRUCT / RESTORED HOOK";
            f.title = L"Restored Inline Hook Detected (Copy-on-Write Scar) on " + fnW;
            f.detail = L"Prologue bytes match disk again, but the read-only code page is private (Shared=0) — proving it was modified in memory and later unhooked.";
            f.evidence = fnW + L" @ " + FormatHex(fnVa) + L" | Page: " + FormatHex(fnVa & ~static_cast<uintptr_t>(0xFFF)) + L" (Shared=0)";
            findings.push_back(std::move(f));
        }
        return;
    }

    int hops = 0;
    uintptr_t dst = ResolveDetourChain(target.handle, fnVa, live, hops);
    const ModuleInfo* dstMod = dst ? FindModuleContaining(target, dst) : nullptr;
    bool dstPrivate = dst ? IsAddressInPrivateMemory(target.handle, dst) : false;

    Finding f{};
    f.category = L"INLINE HOOK";
    std::wstring fnW = mod.name + L"!" + Utf8ToWide(exportName);
    std::wstring hopInfo = (hops > 1) ? (L" (" + std::to_wstring(hops) + L" hops)") : L"";

    if (dstPrivate || (dst != 0 && dstMod == nullptr)) {
        f.severity = Severity::CRITICAL;
        f.confidence = Confidence::HIGH;
        f.title = L"Inline Hook Redirects " + fnW + L" to Unbacked Memory";
        f.detail = L"Prologue bytes differ from disk and final jump target lands in private/unbacked memory (classic internal client graphics/JNI hook).";
        f.evidence = fnW + L" @ " + FormatHex(fnVa) + L" -> Unbacked " + FormatHex(dst) + hopInfo;
    } else if (dstMod != nullptr) {
        SignatureInfo sig = VerifyFileAuthenticode(dstMod->fullPath);
        if (sig.isSigned) {
            if (!IsCodePageUnmodifiedShared(target.handle, dst)) {
                f.severity = Severity::CRITICAL;
                f.confidence = Confidence::HIGH;
                f.category = L"STOMPED SIGNED MODULE";
                f.title = L"Inline Hook Targets Stomped (CoW) Page Inside Signed Module " + dstMod->name;
                f.detail = L"Prologue jumps into a signed DLL, but the destination code page is private (Shared=0) — indicating module stomping inside a legitimate signed module.";
                f.evidence = fnW + L" -> " + dstMod->fullPath + L" @ " + FormatHex(dst) + hopInfo + L" (DestPage Shared=0)";
            } else {
                benignHookPages.insert(fnVa & ~static_cast<uintptr_t>(0xFFF));
                return;
            }
        } else {
            f.severity = Severity::SUSPICIOUS;
            f.confidence = Confidence::HIGH;
            f.title = L"Inline Hook on " + fnW + L" -> Unsigned " + dstMod->name;
            f.detail = L"Prologue redirected to an UNSIGNED disk-backed module.";
            f.evidence = fnW + L" -> " + dstMod->fullPath + hopInfo + L" (Signed=NO)";
        }
    } else {
        f.severity = Severity::SUSPICIOUS;
        f.confidence = Confidence::MEDIUM;
        f.title = L"Modified Prologue Bytes on " + fnW;
        f.detail = L"In-memory prologue bytes do not match the clean on-disk PE file.";
        wchar_t hexBuf[64];
        swprintf_s(hexBuf, L"Live: %02X %02X %02X %02X %02X %02X", live[0], live[1], live[2], live[3], live[4], live[5]);
        f.evidence = fnW + L" @ " + FormatHex(fnVa) + L" | " + hexBuf;
    }

    findings.push_back(std::move(f));
}

struct EnumWndCtx {
    DWORD pid = 0;
    std::vector<HWND> hwnds;
};

static BOOL CALLBACK EnumWindowsForPid(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<EnumWndCtx*>(lParam);
    DWORD wPid = 0;
    GetWindowThreadProcessId(hwnd, &wPid);
    if (wPid == ctx->pid && IsWindowVisible(hwnd)) {
        ctx->hwnds.push_back(hwnd);
    }
    return TRUE;
}

static void AuditWindowProcs(const TargetProcess& target, std::vector<Finding>& findings) {
    EnumWndCtx ctx{};
    ctx.pid = target.pid;
    EnumWindows(EnumWindowsForPid, reinterpret_cast<LPARAM>(&ctx));

    for (HWND hwnd : ctx.hwnds) {
        LONG_PTR wndProc = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
        if (wndProc == 0) continue;
        uintptr_t wpAddr = static_cast<uintptr_t>(wndProc);
        if ((wpAddr & 0xFFFF000000000000ULL) == 0xFFFF000000000000ULL) continue;

        if (IsAddressInPrivateMemory(target.handle, wpAddr) && FindModuleContaining(target, wpAddr) == nullptr) {
            wchar_t title[128] = {};
            GetWindowTextW(hwnd, title, 128);
            Finding f{};
            f.severity = Severity::CRITICAL;
            f.confidence = Confidence::HIGH;
            f.category = L"WNDPROC HOOK";
            f.title = L"Minecraft Window GWLP_WNDPROC Points to Unbacked Memory";
            f.detail = L"The target window procedure was subclassed to a private/unbacked memory address (typical internal menu/input hook).";
            f.evidence = L"Window: \"" + std::wstring(title) + L"\" | WndProc: " + FormatHex(wpAddr);
            findings.push_back(std::move(f));
        }
    }
}

static bool IsPageModifiedOnlyBySignedOverlay(
    const TargetProcess& target,
    const std::vector<BYTE>& diskImg,
    DWORD rawOff,
    uintptr_t pageVa)
{
    if (rawOff == 0 || (uint64_t)rawOff + 0x1000 > diskImg.size()) return false;
    BYTE livePage[0x1000] = {};
    if (!ReadRemoteMemory(target.handle, pageVa, livePage, sizeof(livePage))) return false;
    const BYTE* cleanPage = diskImg.data() + rawOff;

    if (memcmp(livePage, cleanPage, sizeof(livePage)) == 0) return false;

    for (size_t i = 0; i + 12 <= sizeof(livePage); i++) {
        if (livePage[i] != cleanPage[i]) {
            int hops = 0;
            uintptr_t dst = ResolveDetourChain(target.handle, pageVa + i, livePage + i, hops);
            if (dst != 0) {
                const ModuleInfo* dstMod = FindModuleContaining(target, dst);
                if (dstMod != nullptr &&
                    VerifyFileAuthenticode(dstMod->fullPath).isSigned &&
                    IsCodePageUnmodifiedShared(target.handle, dst)) {
                    return true;
                }
            }
            return false;
        }
    }
    return false;
}

static void AuditModuleCodeSectionCoW(
    const TargetProcess& target,
    const ModuleInfo& mod,
    const std::unordered_set<uintptr_t>& benignHookPages,
    std::vector<Finding>& findings)
{
    if (mod.base == 0 || mod.size < 0x2000 || mod.fullPath.empty()) return;

    std::vector<BYTE> diskImg;
    {
        std::ifstream f(mod.fullPath, std::ios::binary | std::ios::ate);
        if (f) {
            std::streamsize sz = f.tellg();
            if (sz >= 0x400 && sz <= 64 * 1024 * 1024) {
                f.seekg(0, std::ios::beg);
                diskImg.resize((size_t)sz);
                if (!f.read(reinterpret_cast<char*>(diskImg.data()), sz)) diskImg.clear();
            }
        }
    }

    BYTE hdr[0x1000] = {};
    if (!ReadRemoteMemory(target.handle, mod.base, hdr, sizeof(hdr))) return;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0x40 ||
        (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > sizeof(hdr)) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return;

    const auto* secs = IMAGE_FIRST_SECTION(nt);
    for (WORD s = 0; s < nt->FileHeader.NumberOfSections && (const BYTE*)(&secs[s + 1]) <= hdr + sizeof(hdr); s++) {
        DWORD ch = secs[s].Characteristics;
        if (!(ch & IMAGE_SCN_MEM_EXECUTE) || (ch & IMAGE_SCN_MEM_WRITE)) continue;

        size_t secSize = secs[s].Misc.VirtualSize ? secs[s].Misc.VirtualSize : secs[s].SizeOfRawData;
        size_t pageCount = (secSize + 0xFFF) / 0x1000;
        if (pageCount == 0 || pageCount > 8192) continue;

        std::vector<PSAPI_WORKING_SET_EX_INFORMATION> ws(pageCount);
        for (size_t p = 0; p < pageCount; p++) {
            ws[p].VirtualAddress = reinterpret_cast<PVOID>(mod.base + secs[s].VirtualAddress + p * 0x1000);
        }
        if (!QueryWorkingSetEx(target.handle, ws.data(), (DWORD)(ws.size() * sizeof(PSAPI_WORKING_SET_EX_INFORMATION)))) {
            continue;
        }

        size_t privatePages = 0;
        uintptr_t firstPrivVa = 0;
        for (size_t p = 0; p < pageCount; p++) {
            uintptr_t pageVa = reinterpret_cast<uintptr_t>(ws[p].VirtualAddress);
            if (benignHookPages.count(pageVa) > 0) continue;
            if (ws[p].VirtualAttributes.Valid && !ws[p].VirtualAttributes.Shared) {
                DWORD rawOff = secs[s].PointerToRawData + (DWORD)(p * 0x1000);
                if (!diskImg.empty() && IsPageModifiedOnlyBySignedOverlay(target, diskImg, rawOff, pageVa)) {
                    continue;
                }
                if (firstPrivVa == 0) firstPrivVa = pageVa;
                privatePages++;
            }
        }

        if (privatePages > 0) {
            char secName[9] = {};
            memcpy(secName, secs[s].Name, 8);
            Finding f{};
            f.severity = Severity::SUSPICIOUS;
            f.confidence = Confidence::HIGH;
            f.category = L"CODE SECTION TAMPER (CoW)";
            f.title = L"Modified or Restored Executable Code Pages (Copy-on-Write) in " + mod.name;
            f.detail = L"Read-only executable section pages are private (Shared=0) and not explained by a signed overlay hook (inline tamper or post-self-destruct scar).";
            f.evidence = mod.name + L" [" + Utf8ToWide(secName) + L"] | Modified Pages: " + std::to_wstring(privatePages) +
                         L" | First VA: " + FormatHex(firstPrivVa);
            findings.push_back(std::move(f));
        }
    }
}

void RunHookAuditor(const TargetProcess& target, std::vector<Finding>& findings) {
    std::unordered_set<uintptr_t> benignHookPages;

    AuditExportPrologue(target, target.openglModule, "wglSwapBuffers", benignHookPages, findings);
    AuditExportPrologue(target, target.openglModule, "wglMakeCurrent", benignHookPages, findings);
    AuditExportPrologue(target, target.jvmModule, "JNI_GetCreatedJavaVMs", benignHookPages, findings);

    for (const auto& m : target.modules) {
        std::wstring low = ToLowerW(m.name);
        if (low == L"user32.dll") {
            AuditExportPrologue(target, m, "GetAsyncKeyState", benignHookPages, findings);
            AuditExportPrologue(target, m, "GetCursorPos", benignHookPages, findings);
        }
    }

    AuditWindowProcs(target, findings);

    AuditModuleCodeSectionCoW(target, target.jvmModule, benignHookPages, findings);
    AuditModuleCodeSectionCoW(target, target.openglModule, benignHookPages, findings);
    for (const auto& m : target.modules) {
        std::wstring low = ToLowerW(m.name);
        if (low.find(L"lwjgl") != std::wstring::npos ||
            low.find(L"glfw") != std::wstring::npos ||
            low == L"gdi32.dll" ||
            low == L"user32.dll" ||
            low == L"ws2_32.dll") {
            AuditModuleCodeSectionCoW(target, m, benignHookPages, findings);
        }
    }
}

}
