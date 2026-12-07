#include "detectors/metaspace_auditor.h"
#include "core/win_utils.h"
#include <unordered_map>
#include <unordered_set>
#include <fstream>
#include <cstring>

namespace gc {

struct HotSpotMetaOffsets {
    uintptr_t addrCldHead = 0;
    uint64_t  offCldNext = 0;
    uint64_t  offCldKlasses = 0;
    uint64_t  offCldLoader = 0;
    uint64_t  offKlassNext = 0;
    uint64_t  offKlassName = 0;
    uint64_t  offPrevVersions = 0;
    uint64_t  offMiscFlags = 0;
    uint64_t  offSymBody = 0;
    uint64_t  offSymLen = 0;
    uint64_t  offSymLenRef = 0;
    bool hasCldNext = false;
    bool hasCldKlasses = false;
    bool hasCldLoader = false;
    bool hasKlassNext = false;
    bool hasKlassName = false;
    bool hasPrevVersions = false;
    bool hasMiscFlags = false;
    bool hasSymBody = false;
    bool hasSymLen = false;
    bool hasSymLenRef = false;

    bool IsReady() const {
        return addrCldHead != 0 && hasCldNext && hasCldKlasses &&
               hasKlassNext && hasKlassName && (hasPrevVersions || hasMiscFlags) &&
               hasSymBody && (hasSymLen || hasSymLenRef);
    }
};

static bool ResolveJvmExports(const std::wstring& filePath, std::unordered_map<std::string, DWORD>& exportMap) {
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
                if (!(fnRva >= expRva && fnRva < expRva + expSize)) it->second = fnRva;
            }
        }
    }
    return true;
}

static bool ReadCString(HANDLE hProc, uintptr_t va, std::string& out, size_t maxLen = 96) {
    if (va < 0x10000) return false;
    char buf[97] = {};
    size_t n = std::min(maxLen, (size_t)96);
    SIZE_T cb = 0;
    if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(va), buf, n, &cb) || cb == 0) return false;
    buf[cb] = '\0';
    out = buf;
    return !out.empty();
}

static bool ResolveMetaspaceOffsets(const TargetProcess& target, HotSpotMetaOffsets& out) {
    std::unordered_map<std::string, DWORD> exps = {
        { "gHotSpotVMStructs", 0 },
        { "gHotSpotVMStructEntryTypeNameOffset", 0 },
        { "gHotSpotVMStructEntryFieldNameOffset", 0 },
        { "gHotSpotVMStructEntryIsStaticOffset", 0 },
        { "gHotSpotVMStructEntryOffsetOffset", 0 },
        { "gHotSpotVMStructEntryAddressOffset", 0 },
        { "gHotSpotVMStructEntryArrayStride", 0 }
    };
    if (!ResolveJvmExports(target.jvmModule.fullPath, exps)) return false;
    for (const auto& kv : exps) if (kv.second == 0) return false;

    auto readQ = [&](const char* name, uint64_t& val) {
        return ReadRemoteMemory(target.handle, target.jvmModule.base + exps[name], &val, sizeof(val));
    };

    uint64_t structsPtr = 0, offType = 0, offField = 0, offStatic = 0, offOffset = 0, offAddr = 0, stride = 0;
    if (!readQ("gHotSpotVMStructs", structsPtr) || structsPtr < 0x10000) return false;
    if (!readQ("gHotSpotVMStructEntryTypeNameOffset", offType)) return false;
    if (!readQ("gHotSpotVMStructEntryFieldNameOffset", offField)) return false;
    if (!readQ("gHotSpotVMStructEntryIsStaticOffset", offStatic)) return false;
    if (!readQ("gHotSpotVMStructEntryOffsetOffset", offOffset)) return false;
    if (!readQ("gHotSpotVMStructEntryAddressOffset", offAddr)) return false;
    if (!readQ("gHotSpotVMStructEntryArrayStride", stride) || stride < 32 || stride > 256) return false;

    const size_t kBatch = 128;
    std::vector<BYTE> batchBuf((size_t)(kBatch * stride));

    for (size_t idx = 0; idx < 4096; idx += kBatch) {
        SIZE_T cb = 0;
        if (!ReadProcessMemory(target.handle, reinterpret_cast<LPCVOID>(structsPtr + idx * stride),
                               batchBuf.data(), batchBuf.size(), &cb) || cb < stride) break;
        size_t count = cb / (size_t)stride;
        bool end = false;
        for (size_t i = 0; i < count; i++) {
            const BYTE* e = batchBuf.data() + i * (size_t)stride;
            uint64_t typePtr  = *reinterpret_cast<const uint64_t*>(e + offType);
            uint64_t fieldPtr = *reinterpret_cast<const uint64_t*>(e + offField);
            if (fieldPtr == 0) { end = true; break; }
            if (typePtr == 0) continue;

            std::string typeName, fieldName;
            if (!ReadCString(target.handle, (uintptr_t)typePtr, typeName, 64)) continue;

            if (typeName != "ClassLoaderDataGraph" && typeName != "ClassLoaderData" &&
                typeName != "Klass" && typeName != "InstanceKlass" && typeName != "Symbol") {
                continue;
            }
            if (!ReadCString(target.handle, (uintptr_t)fieldPtr, fieldName, 64)) continue;

            int32_t isStatic = *reinterpret_cast<const int32_t*>(e + offStatic);
            uint64_t offset  = *reinterpret_cast<const uint64_t*>(e + offOffset);
            uint64_t address = *reinterpret_cast<const uint64_t*>(e + offAddr);

            if (typeName == "ClassLoaderDataGraph" && isStatic && fieldName == "_head") {
                out.addrCldHead = (uintptr_t)address;
            } else if (typeName == "ClassLoaderData" && !isStatic) {
                if (fieldName == "_next")         { out.offCldNext = offset;    out.hasCldNext = true; }
                if (fieldName == "_klasses")      { out.offCldKlasses = offset; out.hasCldKlasses = true; }
                if (fieldName == "_class_loader") { out.offCldLoader = offset;  out.hasCldLoader = true; }
            } else if (typeName == "Klass" && !isStatic) {
                if (fieldName == "_next_link") { out.offKlassNext = offset; out.hasKlassNext = true; }
                if (fieldName == "_name")      { out.offKlassName = offset; out.hasKlassName = true; }
            } else if (typeName == "InstanceKlass" && !isStatic) {
                if (fieldName == "_previous_versions") { out.offPrevVersions = offset; out.hasPrevVersions = true; }
                if (fieldName == "_misc_flags")        { out.offMiscFlags = offset;    out.hasMiscFlags = true; }
            } else if (typeName == "Symbol" && !isStatic) {
                if (fieldName == "_body")                { out.offSymBody = offset;   out.hasSymBody = true; }
                if (fieldName == "_length")              { out.offSymLen = offset;    out.hasSymLen = true; }
                if (fieldName == "_length_and_refcount") { out.offSymLenRef = offset; out.hasSymLenRef = true; }
            }
        }
        if (end) break;
    }
    return out.IsReady();
}

static bool ReadHotSpotSymbol(HANDLE hProc, uintptr_t symVa, const HotSpotMetaOffsets& off, std::string& outName) {
    if (symVa < 0x10000) return false;
    uint16_t len = 0;
    if (off.hasSymLenRef) {
        uint32_t lr = 0;
        if (!ReadRemoteMemory(hProc, symVa + (uintptr_t)off.offSymLenRef, &lr, sizeof(lr))) return false;
        len = static_cast<uint16_t>((lr >> 16) & 0xFFFF);
    } else {
        if (!ReadRemoteMemory(hProc, symVa + (uintptr_t)off.offSymLen, &len, sizeof(len))) return false;
    }
    if (len == 0 || len > 256) return false;

    std::string s(len, '\0');
    if (!ReadRemoteMemory(hProc, symVa + (uintptr_t)off.offSymBody, s.data(), len)) return false;
    for (unsigned char c : s) {
        if (c < 0x20 || c > 0x7E) return false;
    }
    outName = std::move(s);
    return true;
}

void RunMetaspaceAuditor(const TargetProcess& target, std::vector<Finding>& findings) {
    if (target.jvmModule.base == 0 || target.jvmModule.fullPath.empty()) return;

    HotSpotMetaOffsets off{};
    if (!ResolveMetaspaceOffsets(target, off)) return;

    uintptr_t cld = 0;
    if (!ReadRemoteMemory(target.handle, off.addrCldHead, &cld, sizeof(cld)) || cld < 0x10000) return;

    std::unordered_set<uintptr_t> visitedClds;
    std::unordered_set<uintptr_t> visitedKlasses;
    std::vector<std::wstring> redefinedClasses;

    const size_t kMaxClds = 4096;
    const size_t kMaxClasses = 65536;

    while (cld >= 0x10000 && visitedClds.size() < kMaxClds && visitedKlasses.size() < kMaxClasses) {
        if (!visitedClds.insert(cld).second) break;

        bool isBootstrapCld = false;
        if (off.hasCldLoader) {
            uintptr_t loaderHandle = 0;
            if (ReadRemoteMemory(target.handle, cld + (uintptr_t)off.offCldLoader, &loaderHandle, sizeof(loaderHandle)) &&
                loaderHandle == 0) {
                isBootstrapCld = true;
            }
        }

        uintptr_t klass = 0;
        if (!isBootstrapCld && ReadRemoteMemory(target.handle, cld + (uintptr_t)off.offCldKlasses, &klass, sizeof(klass))) {
            while (klass >= 0x10000 && visitedKlasses.size() < kMaxClasses) {
                if (!visitedKlasses.insert(klass).second) break;

                uintptr_t symVa = 0;
                if (ReadRemoteMemory(target.handle, klass + (uintptr_t)off.offKlassName, &symVa, sizeof(symVa))) {
                    std::string clsName;
                    if (ReadHotSpotSymbol(target.handle, symVa, off, clsName)) {
                        if (!clsName.empty() && clsName[0] != '[') {
                            bool isRedefined = false;
                            if (off.hasPrevVersions) {
                                uintptr_t prevVer = 0;
                                if (ReadRemoteMemory(target.handle, klass + (uintptr_t)off.offPrevVersions, &prevVer, sizeof(prevVer)) &&
                                    prevVer >= 0x10000 && prevVer < 0x00007FFFFFFFFFFFULL) {
                                    isRedefined = true;
                                }
                            } else if (off.hasMiscFlags) {
                                uint16_t flags = 0;
                                if (ReadRemoteMemory(target.handle, klass + (uintptr_t)off.offMiscFlags, &flags, sizeof(flags)) &&
                                    (flags & 0x0080) != 0) {
                                    isRedefined = true;
                                }
                            }
                            if (isRedefined) {
                                redefinedClasses.push_back(Utf8ToWide(clsName));
                            }
                        }
                    }
                }

                uintptr_t nextKlass = 0;
                if (!ReadRemoteMemory(target.handle, klass + (uintptr_t)off.offKlassNext, &nextKlass, sizeof(nextKlass))) break;
                klass = nextKlass;
            }
        }

        uintptr_t nextCld = 0;
        if (!ReadRemoteMemory(target.handle, cld + (uintptr_t)off.offCldNext, &nextCld, sizeof(nextCld))) break;
        cld = nextCld;
    }

    if (!redefinedClasses.empty()) {
        std::wstring sample;
        size_t shown = std::min(redefinedClasses.size(), (size_t)8);
        for (size_t i = 0; i < shown; i++) {
            if (i > 0) sample += L", ";
            sample += redefinedClasses[i];
        }
        if (redefinedClasses.size() > shown) {
            sample += L" (+ " + std::to_wstring(redefinedClasses.size() - shown) + L" more)";
        }

        Finding f{};
        f.severity = Severity::CRITICAL;
        f.confidence = Confidence::HIGH;
        f.category = L"METASPACE / REDEFINED CLASS";
        f.title = L"Runtime Class Redefinition Detected in HotSpot Metaspace (" +
                  std::to_wstring(redefinedClasses.size()) + L" class(es))";
        f.detail = L"InstanceKlass::_previous_versions is non-null, proving classes were redefined/retransformed at runtime via JVMTI (survives self-destruct).";
        f.evidence = L"Redefined: " + sample;
        findings.push_back(std::move(f));
    }
}

}
