#include "detectors/jvm_auditor.h"
#include "detectors/metaspace_auditor.h"
#include "core/win_utils.h"
#include <unordered_map>
#include <fstream>
#include <cstring>

namespace gc {

static void CheckFlag(
    const std::wstring& cmd,
    const std::wstring& cmdLow,
    const std::wstring& flagLow,
    Severity sev,
    const std::wstring& title,
    std::vector<Finding>& findings)
{
    size_t pos = cmdLow.find(flagLow);
    if (pos == std::wstring::npos) return;

    size_t endPos = cmd.find(L' ', pos);
    std::wstring snippet = (endPos == std::wstring::npos) ? cmd.substr(pos) : cmd.substr(pos, endPos - pos);

    Finding f{};
    f.severity = sev;
    f.confidence = Confidence::MEDIUM;
    f.category = L"JVM AGENT / FLAG";
    f.title = title;
    f.detail = L"JVM command line includes an instrumentation or native agent argument (verify whether expected by the launcher).";
    f.evidence = snippet;
    findings.push_back(std::move(f));
}

static bool ResolveExportsRvaOnDisk(
    const std::wstring& filePath,
    std::unordered_map<std::string, DWORD>& exportMap)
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
            if (rva >= va && rva < va + vs) return secs[i].PointerToRawData + (rva - va);
        }
        return 0;
    };

    DWORD expRva  = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD expSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!expRva) return false;
    DWORD expOff = rvaToOff(expRva);
    if (!expOff || (uint64_t)expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > img.size()) return false;

    const auto* expDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(img.data() + expOff);
    if (expDir->NumberOfNames > 65536 || expDir->NumberOfFunctions > 65536) return false;
    DWORD namesOff = rvaToOff(expDir->AddressOfNames);
    DWORD ordsOff  = rvaToOff(expDir->AddressOfNameOrdinals);
    DWORD funcsOff = rvaToOff(expDir->AddressOfFunctions);
    if (!namesOff || !ordsOff || !funcsOff) return false;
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
        size_t maxLen = img.size() - nOff;
        if (strnlen(cur, maxLen) == maxLen) continue;
        auto it = exportMap.find(cur);
        if (it != exportMap.end()) {
            WORD ord = ords[i];
            if (ord < expDir->NumberOfFunctions) {
                DWORD fnRva = funcs[ord];
                if (!(fnRva >= expRva && fnRva < expRva + expSize)) {
                    it->second = fnRva;
                }
            }
        }
    }
    return true;
}

static bool ReadRemoteCString(HANDLE hProc, uintptr_t va, std::string& out, size_t maxLen = 128) {
    if (va < 0x10000) return false;
    char buf[129] = {};
    size_t toRead = std::min(maxLen, (size_t)128);
    SIZE_T cb = 0;
    if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(va), buf, toRead, &cb) || cb == 0) return false;
    buf[cb] = '\0';
    out = buf;
    return !out.empty();
}

static void AuditHotSpotJvmtiState(const TargetProcess& target, std::vector<Finding>& findings) {
    if (target.jvmModule.base == 0 || target.jvmModule.fullPath.empty()) return;

    std::unordered_map<std::string, DWORD> exps = {
        { "gHotSpotVMStructs", 0 },
        { "gHotSpotVMStructEntryTypeNameOffset", 0 },
        { "gHotSpotVMStructEntryFieldNameOffset", 0 },
        { "gHotSpotVMStructEntryIsStaticOffset", 0 },
        { "gHotSpotVMStructEntryAddressOffset", 0 },
        { "gHotSpotVMStructEntryArrayStride", 0 }
    };
    if (!ResolveExportsRvaOnDisk(target.jvmModule.fullPath, exps)) return;
    for (const auto& kv : exps) {
        if (kv.second == 0) return;
    }

    auto readQword = [&](const char* name, uint64_t& val) -> bool {
        return ReadRemoteMemory(target.handle, target.jvmModule.base + exps[name], &val, sizeof(val));
    };

    uint64_t structsPtr = 0, offType = 0, offField = 0, offStatic = 0, offAddr = 0, stride = 0;
    if (!readQword("gHotSpotVMStructs", structsPtr) || structsPtr < 0x10000) return;
    if (!readQword("gHotSpotVMStructEntryTypeNameOffset", offType)) return;
    if (!readQword("gHotSpotVMStructEntryFieldNameOffset", offField)) return;
    if (!readQword("gHotSpotVMStructEntryIsStaticOffset", offStatic)) return;
    if (!readQword("gHotSpotVMStructEntryAddressOffset", offAddr)) return;
    if (!readQword("gHotSpotVMStructEntryArrayStride", stride)) return;

    if (stride < 32 || stride > 256) return;

    const size_t kMaxEntries = 4096;
    const size_t kBatch = 128;
    std::vector<BYTE> batchBuf((size_t)(kBatch * stride));
    std::vector<std::wstring> activeJvmtiFlags;
    bool hasRedefinedClass = false;
    bool hasClassFileLoadHook = false;
    bool hasHotswap = false;

    for (size_t idx = 0; idx < kMaxEntries; idx += kBatch) {
        SIZE_T cb = 0;
        if (!ReadProcessMemory(target.handle, reinterpret_cast<LPCVOID>(structsPtr + idx * stride),
                               batchBuf.data(), batchBuf.size(), &cb) || cb < stride) {
            break;
        }
        size_t count = cb / (size_t)stride;
        bool reachedEnd = false;
        for (size_t i = 0; i < count; i++) {
            const BYTE* entry = batchBuf.data() + i * (size_t)stride;
            uint64_t typePtr = *reinterpret_cast<const uint64_t*>(entry + offType);
            uint64_t fieldPtr = *reinterpret_cast<const uint64_t*>(entry + offField);
            if (fieldPtr == 0) { reachedEnd = true; break; }
            if (typePtr == 0) continue;

            int32_t isStatic = *reinterpret_cast<const int32_t*>(entry + offStatic);
            if (!isStatic) continue;

            std::string typeName;
            if (!ReadRemoteCString(target.handle, (uintptr_t)typePtr, typeName, 64)) continue;
            if (typeName != "JvmtiExport") continue;

            std::string fieldName;
            if (!ReadRemoteCString(target.handle, (uintptr_t)fieldPtr, fieldName, 96)) continue;
            uint64_t fieldAddr = *reinterpret_cast<const uint64_t*>(entry + offAddr);
            if (fieldAddr < 0x10000) continue;

            BYTE bVal = 0;
            if (!ReadRemoteMemory(target.handle, (uintptr_t)fieldAddr, &bVal, 1)) continue;
            if (bVal != 0) {
                if (fieldName == "_has_redefined_a_class") hasRedefinedClass = true;
                if (fieldName == "_should_post_class_file_load_hook") hasClassFileLoadHook = true;

                if (fieldName == "_has_redefined_a_class" ||
                    fieldName == "_should_post_class_file_load_hook") {
                    activeJvmtiFlags.push_back(Utf8ToWide(fieldName) + L"=" + std::to_wstring(bVal));
                }
            }
        }
        if (reachedEnd) break;
    }

    if (!activeJvmtiFlags.empty()) {
        std::wstring joined;
        for (size_t i = 0; i < activeJvmtiFlags.size(); i++) {
            if (i > 0) joined += L", ";
            joined += activeJvmtiFlags[i];
        }
        Finding f{};
        f.severity = (hasRedefinedClass || hasClassFileLoadHook || hasHotswap) ? Severity::CRITICAL : Severity::SUSPICIOUS;
        f.confidence = Confidence::HIGH;
        f.category = L"HOTSPOT / JVMTI TAMPER";
        f.title = L"HotSpot JvmtiExport Instrumentation / Class Redefinition Active";
        f.detail = L"jvm.dll internal JvmtiExport flags indicate JVMTI class retransformation/redefinition or hotswap capabilities were enabled in this JVM (survives native self-destruct).";
        f.evidence = L"JvmtiExport: " + joined;
        findings.push_back(std::move(f));
    }
}

void RunJvmAuditor(const TargetProcess& target, std::vector<Finding>& findings) {
    bool hasJavaAgentArg = false;
    if (!target.commandLine.empty()) {
        std::wstring low = ToLowerW(target.commandLine);
        hasJavaAgentArg = (low.find(L"-javaagent:") != std::wstring::npos);
        CheckFlag(target.commandLine, low, L"-javaagent:", Severity::SUSPICIOUS,
                  L"Java Instrumentation Agent (-javaagent) Present", findings);
        CheckFlag(target.commandLine, low, L"-agentlib:", Severity::SUSPICIOUS,
                  L"JVMTI Native Agent (-agentlib) Present", findings);
        CheckFlag(target.commandLine, low, L"-agentpath:", Severity::SUSPICIOUS,
                  L"JVMTI Native Agent Path (-agentpath) Present", findings);
        CheckFlag(target.commandLine, low, L"-xx:+enabledynamicagentloading", Severity::INFO,
                  L"Dynamic JVMTI Agent Loading Enabled", findings);
    }

    if (!hasJavaAgentArg) {
        for (const auto& m : target.modules) {
            if (ToLowerW(m.name) == L"instrument.dll") {
                Finding f{};
                f.severity = Severity::CRITICAL;
                f.confidence = Confidence::HIGH;
                f.category = L"DYNAMIC JAVA AGENT";
                f.title = L"Dynamic Java Instrumentation Agent Attached at Runtime (instrument.dll)";
                f.detail = L"instrument.dll is loaded in the JVM even though no -javaagent flag was passed at launch (runtime Attach API injection; survives self-destruct).";
                f.evidence = m.fullPath + L" @ " + FormatHex(m.base);
                findings.push_back(std::move(f));
                break;
            }
        }
    }

    AuditHotSpotJvmtiState(target, findings);
    RunMetaspaceAuditor(target, findings);
}

}
