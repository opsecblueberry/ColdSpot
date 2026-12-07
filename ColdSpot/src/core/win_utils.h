#pragma once
#include "core/types.h"

namespace gc {

bool EnableSeDebugPrivilege();
std::wstring ToLowerW(std::wstring s);
std::string ToLowerA(std::string s);
std::wstring Utf8ToWide(const std::string& s);
std::string WideToUtf8(const std::wstring& w);
std::wstring FormatHex(uintptr_t val);

bool ReadRemoteMemory(HANDLE hProc, uintptr_t addr, void* outBuf, size_t len);
std::wstring GetRemoteCommandLine(HANDLE hProc);

const ModuleInfo* FindModuleContaining(const TargetProcess& target, uintptr_t addr);
bool IsAddressInPrivateMemory(HANDLE hProc, uintptr_t addr, MEMORY_BASIC_INFORMATION* outMbi = nullptr);

struct SignatureInfo {
    bool isSigned = false;
    bool viaCatalog = false;
    std::wstring signerName;
};

SignatureInfo VerifyFileAuthenticode(const std::wstring& filePath);

}
