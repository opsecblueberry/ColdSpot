#include "detectors/vad_scanner.h"
#include "core/win_utils.h"
#include <unordered_set>
#include <algorithm>
#include <cstring>

namespace gc {

static bool IsExecutableProtect(DWORD prot) {
    DWORD base = prot & 0xFF;
    return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

static bool ValidatePeHeader(const BYTE* buf, size_t len, bool& is64, bool& isDll, DWORD& sizeOfImage) {
    if (!buf || len < 0x200) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew < 0x40 || (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS32) > len) return false;

    const auto* nt32 = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf + dos->e_lfanew);
    if (nt32->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt32->FileHeader.NumberOfSections == 0 || nt32->FileHeader.NumberOfSections > 64) return false;

    isDll = (nt32->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
    if (nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
        (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) <= len) {
        const auto* nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(buf + dos->e_lfanew);
        is64 = true;
        sizeOfImage = nt64->OptionalHeader.SizeOfImage;
        return sizeOfImage >= 0x1000 && sizeOfImage <= 64 * 1024 * 1024;
    }
    if (nt32->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        is64 = false;
        sizeOfImage = nt32->OptionalHeader.SizeOfImage;
        return sizeOfImage >= 0x1000 && sizeOfImage <= 64 * 1024 * 1024;
    }
    return false;
}

static bool DetectStrippedMzPe(const BYTE* buf, size_t len, DWORD& outPeOff, bool& is64) {
    if (!buf || len < 0x200) return false;
    if (buf[0] == 'M' && buf[1] == 'Z') return false;
    for (size_t off = 0x40; off + sizeof(IMAGE_NT_HEADERS64) <= len; off += 4) {
        if (buf[off] == 'P' && buf[off + 1] == 'E' && buf[off + 2] == 0 && buf[off + 3] == 0) {
            const auto* nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(buf + off);
            if (nt64->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 &&
                nt64->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
                nt64->FileHeader.NumberOfSections > 0 && nt64->FileHeader.NumberOfSections <= 64 &&
                nt64->OptionalHeader.SizeOfImage >= 0x1000 && nt64->OptionalHeader.SizeOfImage <= 64 * 1024 * 1024) {
                outPeOff = (DWORD)off;
                is64 = true;
                return true;
            }
        }
    }
    return false;
}

static bool IsValidPdbPath(const std::string& raw) {
    if (raw.size() < 5) return false;
    std::string low = ToLowerA(raw);
    return (low.size() >= 4 && low.substr(low.size() - 4) == ".pdb");
}

void RunVadScanner(const TargetProcess& target, std::vector<Finding>& findings) {
    uintptr_t addr = 0x10000;
    MEMORY_BASIC_INFORMATION mbi{};
    std::unordered_set<std::string> seenPdbs;
    int shellcodeHits = 0;
    int pdbHits = 0;

    while (VirtualQueryEx(target.handle, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != 0) {
        uintptr_t regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        size_t regionSize = mbi.RegionSize;
        uintptr_t nextAddr = regionBase + regionSize;
        if (nextAddr <= addr) break;
        addr = nextAddr;

        if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) continue;
        if (!IsExecutableProtect(mbi.Protect)) continue;
        if (regionSize < 0x1000 || regionSize > 64 * 1024 * 1024) continue;
        if (FindModuleContaining(target, regionBase) != nullptr) continue;

        BYTE hdr[0x1000] = {};
        if (!ReadRemoteMemory(target.handle, regionBase, hdr, sizeof(hdr))) continue;

        bool is64 = false, isDll = false;
        DWORD szImg = 0;
        if (ValidatePeHeader(hdr, sizeof(hdr), is64, isDll, szImg)) {
            Finding f{};
            f.severity = Severity::CRITICAL;
            f.confidence = Confidence::HIGH;
            f.category = L"UNBACKED PE / MANUAL MAP";
            f.title = isDll ? L"Manual-Mapped / Reflective DLL in Private Executable Memory"
                            : L"Unbacked PE Image in Private Executable Memory";
            f.detail = L"Detected a valid PE header inside a MEM_PRIVATE executable region (not backed by any file on disk).";
            f.evidence = L"VA: " + FormatHex(regionBase) + L" | RegionSize: " + std::to_wstring(regionSize / 1024) +
                         L" KB | SizeOfImage: " + std::to_wstring(szImg / 1024) + L" KB | " +
                         (is64 ? L"PE64" : L"PE32");
            findings.push_back(std::move(f));
            continue;
        }

        DWORD peOff = 0;
        if (DetectStrippedMzPe(hdr, sizeof(hdr), peOff, is64)) {
            Finding f{};
            f.severity = Severity::CRITICAL;
            f.confidence = Confidence::HIGH;
            f.category = L"UNBACKED PE / STRIPPED HEADER";
            f.title = L"Stripped-MZ PE Header in Private Executable Memory";
            f.detail = L"DOS header ('MZ') was wiped while an intact PE64 NT header remains in private executable memory (anti-forensics manual mapping).";
            f.evidence = L"VA: " + FormatHex(regionBase) + L" | PE Offset: " + FormatHex(peOff) +
                         L" | RegionSize: " + std::to_wstring(regionSize / 1024) + L" KB";
            findings.push_back(std::move(f));
            continue;
        }

        size_t scanLen = std::min(regionSize, (size_t)(256 * 1024));
        std::vector<BYTE> buf(scanLen);
        SIZE_T cbRead = 0;
        if (!ReadProcessMemory(target.handle, reinterpret_cast<LPCVOID>(regionBase), buf.data(), scanLen, &cbRead) || cbRead < 64) {
            continue;
        }

        if (shellcodeHits < 5) {
            for (size_t i = 0; i + 16 <= cbRead; i++) {
                if (buf[i] == 0x65 && buf[i + 1] == 0x48 && buf[i + 2] == 0x8B &&
                    (buf[i + 3] == 0x04 || buf[i + 3] == 0x14 || buf[i + 3] == 0x34) &&
                    buf[i + 4] == 0x25 && buf[i + 5] == 0x60 && buf[i + 6] == 0x00 &&
                    buf[i + 7] == 0x00 && buf[i + 8] == 0x00) {
                    size_t endJ = std::min(cbRead, i + 200);
                    for (size_t j = i + 9; j + 3 <= endJ; j++) {
                        if (buf[j] == 0xC1 && (buf[j + 1] >= 0xC8 && buf[j + 1] <= 0xCF) && buf[j + 2] == 0x0D) {
                            shellcodeHits++;
                            Finding f{};
                            f.severity = Severity::CRITICAL;
                            f.confidence = Confidence::HIGH;
                            f.category = L"UNBACKED SHELLCODE";
                            f.title = L"x64 PEB-Walk + ROR13 API Hashing Shellcode in Private Memory";
                            f.detail = L"Detected position-independent shellcode stub (gs:[0x60] PEB walk + ROR-13 export hashing) inside an unbacked executable region.";
                            f.evidence = L"VA: " + FormatHex(regionBase + i) + L" | RegionBase: " + FormatHex(regionBase);
                            findings.push_back(std::move(f));
                            break;
                        }
                    }
                    if (shellcodeHits >= 5) break;
                }
            }
        }

        if (pdbHits < 8) {
            for (size_t i = 0; i + 36 <= cbRead; i++) {
                if (buf[i] == 'R' && buf[i + 1] == 'S' && buf[i + 2] == 'D' && buf[i + 3] == 'S') {
                    DWORD age = *reinterpret_cast<const DWORD*>(buf.data() + i + 20);
                    if (age == 0 || age > 0x10000) continue;
                    const char* pStr = reinterpret_cast<const char*>(buf.data() + i + 24);
                    size_t maxLen = std::min((size_t)240, cbRead - (i + 24));
                    size_t sLen = 0;
                    bool ok = true;
                    while (sLen < maxLen && pStr[sLen] != '\0') {
                        unsigned char c = (unsigned char)pStr[sLen];
                        if (c < 0x20 || c > 0x7E) { ok = false; break; }
                        sLen++;
                    }
                    if (!ok || sLen < 12 || sLen >= maxLen || pStr[sLen] != '\0') continue;
                    std::string pdb(pStr, sLen);
                    if (!IsValidPdbPath(pdb)) continue;
                    if (!seenPdbs.insert(ToLowerA(pdb)).second) continue;

                    pdbHits++;
                    Finding f{};
                    f.severity = Severity::SUSPICIOUS;
                    f.confidence = Confidence::MEDIUM;
                    f.category = L"ORPHAN RSDS PDB";
                    f.title = L"Developer Build PDB Path Found in Private Executable Region";
                    f.detail = L"Found an unbacked CodeView RSDS record pointing to a local developer build directory.";
                    f.evidence = L"VA: " + FormatHex(regionBase + i) + L" | PDB: " + Utf8ToWide(pdb);
                    findings.push_back(std::move(f));
                    break;
                }
            }
        }
    }
}

}
