#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>
#include <cstdio>

namespace gc::console {

inline bool& ColorsEnabled() {
    static bool enabled = false;
    return enabled;
}

inline void Init(bool forceNoColor = false) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    if (forceNoColor || !_isatty(_fileno(stdout))) {
        ColorsEnabled() = false;
        return;
    }

    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE || hOut == nullptr) {
        ColorsEnabled() = false;
        return;
    }

    DWORD mode = 0;
    if (GetConsoleMode(hOut, &mode)) {
        mode |= (ENABLE_VIRTUAL_TERMINAL_PROCESSING | ENABLE_PROCESSED_OUTPUT);
        ColorsEnabled() = (SetConsoleMode(hOut, mode) != 0);
    } else {
        ColorsEnabled() = false;
    }
}

inline const wchar_t* Code(const wchar_t* ansi) {
    return ColorsEnabled() ? ansi : L"";
}

namespace Fore {
    inline const wchar_t* RED()           { return Code(L"\033[38;2;235;70;70m"); }
    inline const wchar_t* LIGHT_RED()     { return Code(L"\033[38;2;255;110;110m"); }
    inline const wchar_t* GREEN()         { return Code(L"\033[38;2;85;220;120m"); }
    inline const wchar_t* YELLOW()        { return Code(L"\033[38;2;245;200;65m"); }
    inline const wchar_t* CYAN()          { return Code(L"\033[38;2;75;210;240m"); }
    inline const wchar_t* MAGENTA()       { return Code(L"\033[38;2;220;115;250m"); }
    inline const wchar_t* WHITE()         { return Code(L"\033[38;2;240;240;240m"); }
    inline const wchar_t* GRAY()          { return Code(L"\033[38;2;130;135;145m"); }
}

namespace Back {
    inline const wchar_t* DARK_RED()      { return Code(L"\033[48;2;90;18;18m"); }
    inline const wchar_t* DARK_YELLOW()   { return Code(L"\033[48;2;85;65;12m"); }
    inline const wchar_t* DARK_GREEN()    { return Code(L"\033[48;2;18;70;32m"); }
}

namespace Style {
    inline const wchar_t* BRIGHT()        { return Code(L"\033[1m"); }
    inline const wchar_t* DIM()           { return Code(L"\033[2m"); }
    inline const wchar_t* RESET_ALL()     { return Code(L"\033[0m"); }
}

}
