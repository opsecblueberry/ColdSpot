#include "report/reporter.h"
#include "core/win_utils.h"
#include "ui/console_style.h"
#include <iostream>
#include <fstream>
#include <io.h>
#include <fcntl.h>

namespace gc {

using namespace gc::console;

void InitConsole(bool noColor) {
    console::Init(noColor);
    (void)_setmode(_fileno(stdout), _O_U8TEXT);
}

void PrintBanner() {
    std::wcout << Fore::CYAN() << Style::BRIGHT()
               << L"   ██████╗ ██████╗ ██╗     ██████╗ ███████╗██████╗  ██████╗ ████████╗\n"
               << L"  ██╔════╝██╔═══██╗██║     ██╔══██╗██╔════╝██╔══██╗██╔═══██╗╚══██╔══╝\n"
               << L"  ██║     ██║   ██║██║     ██║  ██║███████╗██████╔╝██║   ██║   ██║   \n"
               << L"  ██║     ██║   ██║██║     ██║  ██║╚════██║██╔═══╝ ██║   ██║   ██║   \n"
               << L"  ╚██████╗╚██████╔╝███████╗██████╔╝███████║██║     ╚██████╔╝   ██║   \n"
               << L"   ╚═════╝ ╚═════╝ ╚══════╝╚═════╝ ╚══════╝╚═╝      ╚═════╝    ╚═╝   \n"
               << Style::RESET_ALL()
               << Fore::GRAY()
               << L"  HotSpot JVM & Native Memory Forensics // x64\n"
               << L"  ──────────────────────────────────────────────────────────────────\n"
               << Style::RESET_ALL();
}

void PrintUsage() {
    std::wcout << L"\nUsage:\n"
               << L"  ColdSpot.exe                      Auto-detect running Minecraft JVM(s)\n"
               << L"  ColdSpot.exe --pid <PID>          Inspect a specific process ID\n"
               << L"  ColdSpot.exe -v | --verbose       Print full technical details & evidence\n"
               << L"  ColdSpot.exe --italian | --it     Show explanations and verdict in Italian\n"
               << L"  ColdSpot.exe --strings <file.txt> Optional custom ASCII/UTF-16 string rules\n"
               << L"  ColdSpot.exe --json <file.json>   Export structured JSON report\n"
               << L"  ColdSpot.exe --no-color           Disable ANSI console colors\n"
               << L"  ColdSpot.exe -h | --help          Show this help message\n\n";
}

void PrintTargetHeader(const TargetProcess& target, bool verbose) {
    std::wcout << L"\n" << Fore::GRAY() << L"┌─ " << Style::RESET_ALL()
               << Style::BRIGHT() << L"TARGET " << Fore::CYAN() << target.exeName << Style::RESET_ALL()
               << Fore::GRAY() << L" (PID " << target.pid << L" │ " << target.modules.size() << L" modules)\n"
               << Style::RESET_ALL();
    if (verbose) {
        if (!target.exePath.empty())
            std::wcout << Fore::GRAY() << L"│  Path:   " << target.exePath << Style::RESET_ALL() << L"\n";
        if (!target.jvmModule.fullPath.empty())
            std::wcout << Fore::GRAY() << L"│  JVM:    " << target.jvmModule.fullPath << Style::RESET_ALL() << L"\n";
        if (!target.openglModule.fullPath.empty())
            std::wcout << Fore::GRAY() << L"│  OpenGL: " << target.openglModule.fullPath << Style::RESET_ALL() << L"\n";
    }
    std::wcout << Fore::GRAY() << L"└───────────────────────────────────────────────────────────────\n" << Style::RESET_ALL();
}

void PrintPhaseStatus(int idx, int total, const wchar_t* name, size_t newFindings) {
    wchar_t prefix[32];
    swprintf_s(prefix, L"  [%d/%d] ", idx, total);
    std::wstring label = name;
    if (label.size() < 34) label.append(34 - label.size(), L'.');

    std::wcout << Fore::GRAY() << prefix << Style::RESET_ALL() << label << L" ";
    if (newFindings == 0) {
        std::wcout << Fore::GREEN() << L"CLEAN" << Style::RESET_ALL() << L"\n";
    } else {
        std::wcout << Fore::YELLOW() << Style::BRIGHT() << newFindings << L" finding(s)" << Style::RESET_ALL() << L"\n";
    }
}

static std::wstring GetHumanMeaning(const std::wstring& category, bool italian) {
    if (category == L"UNBACKED PE / MANUAL MAP" || category == L"UNBACKED PE / STRIPPED HEADER") {
        return italian
            ? L"Una DLL nascosta e' stata iniettata direttamente nella RAM di Minecraft senza essere caricata dal disco."
            : L"A hidden DLL was injected directly into Minecraft's memory without being loaded from disk.";
    }
    if (category == L"UNBACKED SHELLCODE") {
        return italian
            ? L"E' stato rilevato codice eseguibile iniettato (shellcode) in memoria anonima dentro Minecraft."
            : L"Injected raw executable shellcode was detected in unbacked memory inside Minecraft.";
    }
    if (category == L"ORPHAN RSDS PDB") {
        return italian
            ? L"Trovato un percorso di compilazione (.pdb) residuo in memoria eseguibile non mappata (possibile DLL iniettata)."
            : L"Found a leftover developer build (.pdb) path in unbacked executable memory (possible injected DLL).";
    }
    if (category == L"INLINE HOOK") {
        return italian
            ? L"Una funzione grafica o JVM di Minecraft e' stata dirottata verso codice nascosto o non firmato (tipico dei client interni)."
            : L"A core Minecraft graphics or JVM function was hijacked to jump into hidden or unsigned code (typical of internal cheats).";
    }
    if (category == L"SELF-DESTRUCT / RESTORED HOOK") {
        return italian
            ? L"Una funzione di Minecraft e' stata agganciata e poi ripristinata: prova tipica di un cheat che ha eseguito il self-destruct."
            : L"A Minecraft function was hooked and later restored: strong proof of a cheat that ran self-destruct to hide its tracks.";
    }
    if (category == L"STOMPED SIGNED MODULE") {
        return italian
            ? L"Il codice di una DLL firmata e' stato sovrascritto in memoria (module stomping) per nascondere un hook."
            : L"Code inside a legitimate signed DLL was overwritten in memory (module stomping) to disguise a hook.";
    }
    if (category == L"WNDPROC HOOK") {
        return italian
            ? L"La gestione input/finestra di Minecraft e' stata intercettata da codice iniettato in memoria nascosta."
            : L"Minecraft's window/input handler was intercepted by hidden injected code (typical of cheat menus/clickers).";
    }
    if (category == L"CODE SECTION TAMPER (CoW)") {
        return italian
            ? L"Il codice eseguibile di una libreria di gioco/sistema e' stato modificato in memoria (hook attivo o residuo di self-destruct)."
            : L"Executable code inside a game/system library was altered in memory (active hook or leftover scar from a cheat self-destruct).";
    }
    if (category == L"UNBACKED THREAD") {
        return italian
            ? L"Un thread attivo dentro Minecraft e' partito da memoria anonima iniettata, non da una libreria legittima."
            : L"A live thread inside Minecraft was launched from hidden injected memory rather than a legitimate library.";
    }
    if (category == L"HWBP / VEH HOOK") {
        return italian
            ? L"Un thread di Minecraft ha Hardware Breakpoint CPU attivi (tecnica usata per agganciare il gioco senza modificare il codice)."
            : L"A Minecraft thread has active CPU Hardware Breakpoints (technique used to hook the game without altering code pages).";
    }
    if (category == L"DELETED MODULE") {
        return italian
            ? L"Una DLL caricata in Minecraft e' stata cancellata dal disco dopo l'iniezione (tecnica tipica di self-destruct)."
            : L"A DLL still loaded in Minecraft was deleted from disk after injection (common drop-and-delete / self-destruct pattern).";
    }
    if (category == L"DLL PROXYING") {
        return italian
            ? L"Una DLL non firmata usa export inoltrati (DLL proxying) per caricarsi al posto di una libreria legittima."
            : L"An unsigned DLL uses forwarded exports (DLL proxying) to hijack a legitimate library load.";
    }
    if (category == L"JNI INJECTION DLL") {
        return italian
            ? L"Una DLL non firmata si e' agganciata alla JVM tramite JNI_GetCreatedJavaVMs (firma tipica dei cheat interni)."
            : L"An unsigned DLL attached to the JVM via JNI_GetCreatedJavaVMs (hallmark of injected internal clients).";
    }
    if (category == L"UNSIGNED EXTERNAL DLL") {
        return italian
            ? L"Una DLL non firmata estranea alle cartelle native di Minecraft e' stata caricata nel processo del gioco."
            : L"An unsigned DLL from outside Minecraft's native library directories was loaded into the game process.";
    }
    if (category == L"EXTERNAL HANDLE") {
        return italian
            ? L"Un programma esterno sta leggendo o scrivendo attivamente nella memoria di Minecraft (loader, injector o cheat ibrido)."
            : L"An external program is actively reading or writing Minecraft's memory (cheat loader, injector, or hybrid client).";
    }
    if (category == L"DYNAMIC JAVA AGENT") {
        return italian
            ? L"Un Java Agent (instrument.dll) e' stato collegato a Minecraft dopo l'avvio (tipico di client Java/JVMTI come Doomsday)."
            : L"A Java Instrumentation Agent (instrument.dll) was dynamically attached after launch (typical of JVMTI clients like Doomsday).";
    }
    if (category == L"METASPACE / REDEFINED CLASS") {
        return italian
            ? L"Classi interne del gioco sono state modificate a runtime dentro Java (resta anche dopo il self-destruct di client Java/JVMTI)."
            : L"Game classes were altered at runtime inside Java (survives self-destruct of Java/JVMTI clients).";
    }
    if (category == L"HOTSPOT / JVMTI TAMPER" || category == L"JVM AGENT / FLAG") {
        return italian
            ? L"La JVM ha attivi flag o strumenti di modifica del bytecode del gioco."
            : L"The JVM has bytecode instrumentation agents or flags enabled.";
    }
    if (category == L"ANTI-CLEANING / ZEROED CLUSTER" || category == L"ANTI-CLEANING / TRUNCATED STRING") {
        return italian
            ? L"Sono state trovate stringhe in memoria azzerate o troncate in modo anomalo (possibile uso di uno string cleaner)."
            : L"Corrupted/wiped string buffers were found in memory (indicative of an in-memory string cleaner).";
    }
    if (category == L"CUSTOM STRING MATCH") {
        return italian
            ? L"Una regola del file --strings ha trovato una corrispondenza (euristica: verificare il contesto)."
            : L"A custom rule from --strings matched in memory (heuristic only: verify context).";
    }
    return L"";
}

void PrintFindingsSummary(const TargetProcess& target, const std::vector<Finding>& findings, bool verbose, bool italian) {
    size_t nCrit = 0, nSusp = 0, nInfo = 0;
    for (const auto& f : findings) {
        if (f.severity == Severity::CRITICAL) nCrit++;
        else if (f.severity == Severity::SUSPICIOUS) nSusp++;
        else nInfo++;
    }

    std::wstring leftPart = std::wstring(italian ? L"RIEPILOGO (PID " : L"SUMMARY (PID ") + std::to_wstring(target.pid) + L")   ";
    std::wstring critPart = L"CRITICAL: " + std::to_wstring(nCrit);
    std::wstring suspPart = L"SUSPICIOUS: " + std::to_wstring(nSusp);
    std::wstring infoPart = L"INFO: " + std::to_wstring(nInfo);
    size_t contentLen = leftPart.size() + critPart.size() + 3 + suspPart.size() + 3 + infoPart.size();
    size_t innerWidth = std::max<size_t>(64, contentLen + 2);
    size_t padRight = (innerWidth > contentLen + 1) ? (innerWidth - contentLen - 1) : 1;

    std::wstring horiz(innerWidth, L'─');
    std::wcout << L"\n" << Fore::GRAY() << L"┌" << horiz << L"┐\n"
               << L"│ " << Style::RESET_ALL()
               << Style::BRIGHT() << leftPart << Style::RESET_ALL()
               << Fore::RED() << Style::BRIGHT() << critPart << Style::RESET_ALL() << Fore::GRAY() << L" │ " << Style::RESET_ALL()
               << Fore::YELLOW() << Style::BRIGHT() << suspPart << Style::RESET_ALL() << Fore::GRAY() << L" │ " << Style::RESET_ALL()
               << Fore::CYAN() << infoPart << Style::RESET_ALL()
               << std::wstring(padRight, L' ') << Fore::GRAY() << L"│\n"
               << L"└" << horiz << L"┘\n" << Style::RESET_ALL();

    if (findings.empty()) {
        std::wcout << L"  " << Back::DARK_GREEN() << Fore::GREEN() << Style::BRIGHT()
                   << (italian ? L" VERDETTO: PULITO " : L" VERDICT: CLEAN ") << Style::RESET_ALL()
                   << L" " << Fore::GREEN()
                   << (italian ? L"Nessuna anomalia strutturale rilevata.\n" : L"No structural anomalies detected.\n")
                   << Style::RESET_ALL();
        return;
    }

    auto printTier = [&](Severity sev, const wchar_t* tag, const wchar_t* bg, const wchar_t* fg) {
        for (const auto& f : findings) {
            if (f.severity != sev) continue;
            if (!verbose && sev == Severity::INFO) continue;

            std::wcout << L"\n  " << bg << fg << Style::BRIGHT() << tag << Style::RESET_ALL()
                       << L" [" << Fore::WHITE() << f.category << Style::RESET_ALL() << L"] " << Style::BRIGHT() << f.title << Style::RESET_ALL()
                       << Fore::GRAY() << L" (Conf: " << ConfidenceToString(f.confidence) << L")" << Style::RESET_ALL() << L"\n";

            std::wstring meaning = GetHumanMeaning(f.category, italian);
            if (!meaning.empty()) {
                std::wcout << L"         " << Fore::CYAN() << (italian ? L"Significato: " : L"Meaning:     ")
                           << Style::RESET_ALL() << meaning << L"\n";
            }
            if (verbose && !f.detail.empty()) {
                std::wcout << L"         " << Fore::GRAY() << (italian ? L"Tecnico:     " : L"Technical:   ")
                           << f.detail << Style::RESET_ALL() << L"\n";
            }
            if (!f.evidence.empty()) {
                std::wcout << L"         " << Fore::GRAY() << (italian ? L"Evidenza:    " : L"Evidence:    ")
                           << f.evidence << Style::RESET_ALL() << L"\n";
            }
        }
    };

    printTier(Severity::CRITICAL,   L" CRIT ", Back::DARK_RED(),    Fore::LIGHT_RED());
    printTier(Severity::SUSPICIOUS, L" SUSP ", Back::DARK_YELLOW(), Fore::YELLOW());
    if (verbose) {
        printTier(Severity::INFO, L" INFO ", L"", Fore::CYAN());
    } else if (nInfo > 0) {
        std::wcout << Fore::GRAY() << L"\n  [*] " << nInfo
                   << (italian ? L" voce/i INFO nascoste (usa -v per mostrarle).\n"
                               : L" INFO item(s) hidden (use -v / --verbose to display).\n")
                   << Style::RESET_ALL();
    }

    std::wcout << L"\n  ";
    if (nCrit > 0) {
        std::wcout << Back::DARK_RED() << Fore::LIGHT_RED() << Style::BRIGHT()
                   << (italian ? L" VERDETTO: MANOMISSIONE RILEVATA " : L" VERDICT: TAMPERING DETECTED ")
                   << Style::RESET_ALL() << L" " << Fore::LIGHT_RED()
                   << (italian ? L"Rilevate violazioni strutturali ad alta confidenza.\n"
                               : L"High-confidence structural tampering detected.\n")
                   << Style::RESET_ALL();
    } else if (nSusp > 0) {
        std::wcout << Back::DARK_YELLOW() << Fore::YELLOW() << Style::BRIGHT()
                   << (italian ? L" VERDETTO: SOSPETTO " : L" VERDICT: SUSPICIOUS ")
                   << Style::RESET_ALL() << L" " << Fore::YELLOW()
                   << (italian ? L"Rilevati artefatti anomali in memoria (verificare le evidenze sopra).\n"
                               : L"Anomalous memory artifacts detected (review evidence above).\n")
                   << Style::RESET_ALL();
    }
}

static std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back((char)c);
                }
        }
    }
    return out;
}

bool ExportJsonReport(const std::wstring& outPath, const TargetProcess& target, const std::vector<Finding>& findings) {
    std::ofstream f(outPath, std::ios::binary | std::ios::trunc);
    if (!f) return false;

    f << "{\n";
    f << "  \"schema_version\": \"1.0\",\n";
    f << "  \"tool\": \"ColdSpot\",\n";
    f << "  \"target\": {\n";
    f << "    \"pid\": " << target.pid << ",\n";
    f << "    \"exe_name\": \"" << JsonEscape(WideToUtf8(target.exeName)) << "\",\n";
    f << "    \"exe_path\": \"" << JsonEscape(WideToUtf8(target.exePath)) << "\",\n";
    f << "    \"module_count\": " << target.modules.size() << "\n";
    f << "  },\n";
    f << "  \"findings\": [\n";
    for (size_t i = 0; i < findings.size(); i++) {
        const auto& item = findings[i];
        f << "    {\n";
        f << "      \"severity\": \"" << WideToUtf8(SeverityToString(item.severity)) << "\",\n";
        f << "      \"confidence\": \"" << WideToUtf8(ConfidenceToString(item.confidence)) << "\",\n";
        f << "      \"category\": \"" << JsonEscape(WideToUtf8(item.category)) << "\",\n";
        f << "      \"title\": \"" << JsonEscape(WideToUtf8(item.title)) << "\",\n";
        f << "      \"detail\": \"" << JsonEscape(WideToUtf8(item.detail)) << "\",\n";
        f << "      \"evidence\": \"" << JsonEscape(WideToUtf8(item.evidence)) << "\"\n";
        f << "    }" << (i + 1 < findings.size() ? "," : "") << "\n";
    }
    f << "  ]\n";
    f << "}\n";
    return f.good();
}

}
