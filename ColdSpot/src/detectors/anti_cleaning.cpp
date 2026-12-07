#include "detectors/anti_cleaning.h"
#include "core/win_utils.h"
#include <tlhelp32.h>
#include <winternl.h>
#include <unordered_set>
#include <algorithm>

namespace gc {

struct RemoteUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    DWORD  Pad;
    uintptr_t Buffer;
};

struct ThreadBasicInfo {
    NTSTATUS ExitStatus;
    PVOID    TebBaseAddress;
    CLIENT_ID ClientId;
    KAFFINITY AffinityMask;
    LONG     Priority;
    LONG     BasePriority;
};

static std::vector<std::pair<uintptr_t, uintptr_t>> CollectThreadStackRanges(const TargetProcess& target) {
    std::vector<std::pair<uintptr_t, uintptr_t>> ranges;
    using NtQueryInformationThreadFn = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto pNtQit = reinterpret_cast<NtQueryInformationThreadFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));
    if (!pNtQit) return ranges;

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return ranges;

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(hSnap, &te)) {
        do {
            if (te.th32OwnerProcessID != target.pid) continue;
            HANDLE hTh = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
            if (!hTh) continue;
            ThreadBasicInfo tbi{};
            ULONG retLen = 0;
            if (pNtQit(hTh, 0, &tbi, sizeof(tbi), &retLen) == 0 && tbi.TebBaseAddress) {
                NT_TIB tib{};
                if (ReadRemoteMemory(target.handle, reinterpret_cast<uintptr_t>(tbi.TebBaseAddress), &tib, sizeof(tib))) {
                    uintptr_t lo = reinterpret_cast<uintptr_t>(tib.StackLimit);
                    uintptr_t hi = reinterpret_cast<uintptr_t>(tib.StackBase);
                    if (lo && hi > lo) {
                        ranges.push_back({ lo, hi });
                    }
                }
            }
            CloseHandle(hTh);
        } while (Thread32Next(hSnap, &te));
    }
    CloseHandle(hSnap);
    return ranges;
}

static bool OverlapsThreadStack(uintptr_t regionBase, size_t regionSize,
                                const std::vector<std::pair<uintptr_t, uintptr_t>>& stacks) {
    uintptr_t regionEnd = regionBase + regionSize;
    for (const auto& s : stacks) {
        if (regionBase < s.second && regionEnd > s.first) return true;
    }
    return false;
}

void RunAntiCleaningAuditor(const TargetProcess& target, std::vector<Finding>& findings) {
    auto threadStacks = CollectThreadStackRanges(target);
    uintptr_t addr = 0x10000;
    MEMORY_BASIC_INFORMATION mbi{};
    std::unordered_set<uintptr_t> seenBuffers;
    int zeroedHits = 0;
    int truncatedHits = 0;
    const int kMaxHits = 10;

    size_t totalScanned = 0;
    const size_t kMaxTotalScan = 512ULL * 1024 * 1024;

    while (totalScanned < kMaxTotalScan &&
           VirtualQueryEx(target.handle, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != 0) {
        uintptr_t regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        size_t regionSize = mbi.RegionSize;
        uintptr_t nextAddr = regionBase + regionSize;
        if (nextAddr <= addr) break;
        addr = nextAddr;

        if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) continue;
        if ((mbi.Protect & 0xFF) != PAGE_READWRITE) continue;
        if (regionSize < 0x1000 || regionSize > 4 * 1024 * 1024) continue;
        if (OverlapsThreadStack(regionBase, regionSize, threadStacks)) continue;

        std::vector<BYTE> buf(regionSize);
        SIZE_T cbRead = 0;
        if (!ReadProcessMemory(target.handle, reinterpret_cast<LPCVOID>(regionBase), buf.data(), regionSize, &cbRead) || cbRead < 32) {
            continue;
        }
        totalScanned += cbRead;

        int regionZeroed = 0;
        uintptr_t firstRegionZeroedVa = 0;
        USHORT firstRegionZeroedLen = 0;

        for (size_t off = 0; off + sizeof(RemoteUnicodeString) <= cbRead; off += 8) {
            if (zeroedHits + truncatedHits >= kMaxHits) break;

            const auto* us = reinterpret_cast<const RemoteUnicodeString*>(buf.data() + off);
            if (us->Pad != 0) continue;
            if (us->Length < 16 || us->Length > 512 || (us->Length & 1) != 0) continue;
            if (us->MaximumLength < us->Length || us->MaximumLength > 1024 || (us->MaximumLength & 1) != 0) continue;
            if (us->MaximumLength - us->Length > 64) continue;
            if (us->Buffer < 0x10000 || us->Buffer >= 0x00007FFFFFFFFFFFULL || (us->Buffer & 1) != 0) continue;
            if (us->Buffer == regionBase + off) continue;

            if (!seenBuffers.insert(us->Buffer).second) continue;

            size_t wcharCount = us->Length / 2;
            std::vector<wchar_t> strBuf(wcharCount, L'\0');
            if (!ReadRemoteMemory(target.handle, us->Buffer, strBuf.data(), us->Length)) continue;

            size_t firstNull = wcharCount;
            size_t nonZeroChars = 0;
            for (size_t i = 0; i < wcharCount; i++) {
                if (strBuf[i] == L'\0') {
                    if (firstNull == wcharCount) firstNull = i;
                } else {
                    nonZeroChars++;
                }
            }

            if (nonZeroChars == 0) {
                if (us->Length >= 32 && (us->MaximumLength == us->Length || us->MaximumLength == us->Length + 2)) {
                    MEMORY_BASIC_INFORMATION bufMbi{};
                    if (IsAddressInPrivateMemory(target.handle, us->Buffer, &bufMbi) && (bufMbi.Protect & 0xFF) == PAGE_READWRITE) {
                        if (regionZeroed == 0) {
                            firstRegionZeroedVa = regionBase + off;
                            firstRegionZeroedLen = us->Length;
                        }
                        regionZeroed++;
                    }
                }
            } else if (firstNull < wcharCount && firstNull >= 4) {
                bool printablePrefix = true;
                for (size_t i = 0; i < firstNull; i++) {
                    if (strBuf[i] < 0x20 || strBuf[i] > 0x7E) { printablePrefix = false; break; }
                }
                bool tailZeroed = true;
                for (size_t i = firstNull; i < wcharCount; i++) {
                    if (strBuf[i] != L'\0') { tailZeroed = false; break; }
                }
                if (printablePrefix && tailZeroed && (wcharCount - firstNull) >= 4) {
                    truncatedHits++;
                    std::wstring prefix(strBuf.data(), firstNull);
                    Finding f{};
                    f.severity = Severity::SUSPICIOUS;
                    f.confidence = Confidence::MEDIUM;
                    f.category = L"ANTI-CLEANING / TRUNCATED STRING";
                    f.title = L"UNICODE_STRING Buffer Truncated Relative to Declared Length";
                    f.detail = L"A UNICODE_STRING buffer terminates early with trailing zeroes while Length still reflects the original longer string.";
                    f.evidence = L"Struct VA: " + FormatHex(regionBase + off) + L" | Declared: " +
                                 std::to_wstring(wcharCount) + L" chars, Actual: " + std::to_wstring(firstNull) +
                                 L" chars | Prefix: \"" + prefix + L"\"";
                    findings.push_back(std::move(f));
                }
            }
        }

        if (regionZeroed >= 4 && zeroedHits < kMaxHits) {
            zeroedHits++;
            Finding f{};
            f.severity = Severity::SUSPICIOUS;
            f.confidence = Confidence::MEDIUM;
            f.category = L"ANTI-CLEANING / ZEROED CLUSTER";
            f.title = L"Cluster of Zeroed UNICODE_STRING Buffers in Heap Region";
            f.detail = L"Multiple UNICODE_STRING structs in the same RW heap region declare non-empty lengths but have completely zeroed buffers (bulk string cleaning).";
            f.evidence = L"Region: " + FormatHex(regionBase) + L" | Count: " + std::to_wstring(regionZeroed) +
                         L" | First VA: " + FormatHex(firstRegionZeroedVa) + L" (Len=" + std::to_wstring(firstRegionZeroedLen) + L")";
            findings.push_back(std::move(f));
        }
    }
}

}
