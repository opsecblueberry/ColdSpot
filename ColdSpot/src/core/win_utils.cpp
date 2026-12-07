#include "core/win_utils.h"
#include <winternl.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <mscat.h>
#include <bcrypt.h>
#include <unordered_map>
#include <algorithm>
#include <cstdio>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace gc {

bool EnableSeDebugPrivilege() {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return false;
    }
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(hToken);
    return ok;
}

std::wstring ToLowerW(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return (wchar_t)towlower(c); });
    return s;
}

std::string ToLowerA(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return (char)tolower(c); });
    return s;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring FormatHex(uintptr_t val) {
    wchar_t buf[32];
    swprintf_s(buf, L"0x%llX", (unsigned long long)val);
    return buf;
}

bool ReadRemoteMemory(HANDLE hProc, uintptr_t addr, void* outBuf, size_t len) {
    if (!hProc || !addr || !outBuf || len == 0) return false;
    SIZE_T read = 0;
    return ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(addr), outBuf, len, &read) && read == len;
}

std::wstring GetRemoteCommandLine(HANDLE hProc) {
    using NtQueryInformationProcessFn = NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    static auto pNtQip = reinterpret_cast<NtQueryInformationProcessFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (!pNtQip) return L"";

    PROCESS_BASIC_INFORMATION pbi{};
    ULONG retLen = 0;
    if (pNtQip(hProc, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen) != 0 || !pbi.PebBaseAddress) {
        return L"";
    }

    PEB peb{};
    if (!ReadRemoteMemory(hProc, reinterpret_cast<uintptr_t>(pbi.PebBaseAddress), &peb, sizeof(peb))) {
        return L"";
    }
    if (!peb.ProcessParameters) return L"";

    RTL_USER_PROCESS_PARAMETERS params{};
    if (!ReadRemoteMemory(hProc, reinterpret_cast<uintptr_t>(peb.ProcessParameters), &params, sizeof(params))) {
        return L"";
    }
    if (params.CommandLine.Length == 0 || params.CommandLine.Length > 32768 || !params.CommandLine.Buffer) {
        return L"";
    }

    std::wstring cmd(params.CommandLine.Length / sizeof(wchar_t), L'\0');
    if (!ReadRemoteMemory(hProc, reinterpret_cast<uintptr_t>(params.CommandLine.Buffer),
                          cmd.data(), params.CommandLine.Length)) {
        return L"";
    }
    return cmd;
}

const ModuleInfo* FindModuleContaining(const TargetProcess& target, uintptr_t addr) {
    for (const auto& m : target.modules) {
        if (addr >= m.base && addr < m.base + m.size) {
            return &m;
        }
    }
    return nullptr;
}

bool IsAddressInPrivateMemory(HANDLE hProc, uintptr_t addr, MEMORY_BASIC_INFORMATION* outMbi) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(hProc, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) {
        return false;
    }
    if (outMbi) *outMbi = mbi;
    return (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE);
}

static std::wstring ExtractSignerNameFromFile(const std::wstring& filePath) {
    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;
    DWORD enc = 0, contentType = 0, fmtType = 0;
    std::wstring name;
    if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, filePath.c_str(),
                         CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                         CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                         &enc, &contentType, &fmtType, &hStore, &hMsg, nullptr)) {
        DWORD cbSigner = 0;
        if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &cbSigner) && cbSigner > 0) {
            std::vector<BYTE> buf(cbSigner);
            if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, buf.data(), &cbSigner)) {
                auto* si = reinterpret_cast<PCMSG_SIGNER_INFO>(buf.data());
                CERT_INFO ci{};
                ci.Issuer = si->Issuer;
                ci.SerialNumber = si->SerialNumber;
                PCCERT_CONTEXT pCert = CertFindCertificateInStore(
                    hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &ci, nullptr);
                if (pCert) {
                    wchar_t nameBuf[256] = {};
                    if (CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nameBuf, 256) > 1) {
                        name = nameBuf;
                    }
                    CertFreeCertificateContext(pCert);
                }
            }
        }
        if (hStore) CertCloseStore(hStore, 0);
        if (hMsg) CryptMsgClose(hMsg);
    }
    return name;
}

static bool VerifyCatalogSignature(const std::wstring& filePath, std::wstring& outSigner) {
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    GUID driverGuid = DRIVER_ACTION_VERIFY;
    auto tryWithAlg = [&](LPCWSTR alg) -> bool {
        HCATADMIN hCatAdmin = nullptr;
        if (alg) {
            if (!CryptCATAdminAcquireContext2(&hCatAdmin, &driverGuid, alg, nullptr, 0))
                return false;
        } else {
            if (!CryptCATAdminAcquireContext(&hCatAdmin, &driverGuid, 0))
                return false;
        }

        DWORD cbHash = 0;
        bool okHash = alg
            ? (CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, &cbHash, nullptr, 0) != 0)
            : (CryptCATAdminCalcHashFromFileHandle(hFile, &cbHash, nullptr, 0) != 0);
        if ((!okHash && GetLastError() != ERROR_INSUFFICIENT_BUFFER) || cbHash == 0 || cbHash > 128) {
            CryptCATAdminReleaseContext(hCatAdmin, 0);
            return false;
        }

        std::vector<BYTE> hash(cbHash);
        okHash = alg
            ? (CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, &cbHash, hash.data(), 0) != 0)
            : (CryptCATAdminCalcHashFromFileHandle(hFile, &cbHash, hash.data(), 0) != 0);
        if (!okHash) {
            CryptCATAdminReleaseContext(hCatAdmin, 0);
            return false;
        }

        std::wstring memberTag;
        memberTag.reserve(cbHash * 2);
        const wchar_t* hex = L"0123456789ABCDEF";
        for (DWORD i = 0; i < cbHash; i++) {
            memberTag.push_back(hex[(hash[i] >> 4) & 0xF]);
            memberTag.push_back(hex[hash[i] & 0xF]);
        }

        bool verified = false;
        HCATINFO hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash.data(), cbHash, 0, nullptr);
        while (hCatInfo) {
            CATALOG_INFO catInfo{};
            catInfo.cbStruct = sizeof(catInfo);
            if (CryptCATCatalogInfoFromContext(hCatInfo, &catInfo, 0)) {
                WINTRUST_CATALOG_INFO wci{};
                wci.cbStruct = sizeof(wci);
                wci.pcwszCatalogFilePath = catInfo.wszCatalogFile;
                wci.pcwszMemberFilePath = filePath.c_str();
                wci.pcwszMemberTag = memberTag.c_str();
                wci.pbCalculatedFileHash = hash.data();
                wci.cbCalculatedFileHash = cbHash;
                wci.hMemberFile = hFile;

                WINTRUST_DATA wtData{};
                wtData.cbStruct = sizeof(wtData);
                wtData.dwUIChoice = WTD_UI_NONE;
                wtData.fdwRevocationChecks = WTD_REVOKE_NONE;
                wtData.dwUnionChoice = WTD_CHOICE_CATALOG;
                wtData.pCatalog = &wci;
                wtData.dwStateAction = WTD_STATEACTION_VERIFY;
                wtData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

                GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                LONG status = WinVerifyTrust(nullptr, &action, &wtData);
                wtData.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(nullptr, &action, &wtData);

                if (status == ERROR_SUCCESS) {
                    verified = true;
                    outSigner = ExtractSignerNameFromFile(catInfo.wszCatalogFile);
                    if (outSigner.empty()) outSigner = L"Windows Catalog Signed";
                    CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                    break;
                }
            }
            hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash.data(), cbHash, 0, &hCatInfo);
        }

        CryptCATAdminReleaseContext(hCatAdmin, 0);
        return verified;
    };

    bool ok = tryWithAlg(BCRYPT_SHA256_ALGORITHM);
    if (!ok) ok = tryWithAlg(nullptr);
    CloseHandle(hFile);
    return ok;
}

SignatureInfo VerifyFileAuthenticode(const std::wstring& filePath) {
    SignatureInfo res{};
    if (filePath.empty()) return res;

    static std::unordered_map<std::wstring, SignatureInfo> s_cache;
    std::wstring key = ToLowerW(filePath);
    auto it = s_cache.find(key);
    if (it != s_cache.end()) return it->second;

    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = filePath.c_str();

    WINTRUST_DATA wtData{};
    wtData.cbStruct = sizeof(wtData);
    wtData.dwUIChoice = WTD_UI_NONE;
    wtData.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtData.dwUnionChoice = WTD_CHOICE_FILE;
    wtData.pFile = &fileInfo;
    wtData.dwStateAction = WTD_STATEACTION_VERIFY;
    wtData.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &action, &wtData);
    wtData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wtData);

    if (status == ERROR_SUCCESS) {
        res.isSigned = true;
        res.viaCatalog = false;
        res.signerName = ExtractSignerNameFromFile(filePath);
    } else if (VerifyCatalogSignature(filePath, res.signerName)) {
        res.isSigned = true;
        res.viaCatalog = true;
    }

    s_cache[key] = res;
    return res;
}

}
