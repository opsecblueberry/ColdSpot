# ColdSpot — HotSpot JVM & Native Memory Inspector

Native **C++17 (x64)** live forensic inspector for Minecraft processes on Windows.
Built around **structural and behavioral invariants** rather than fragile string/YARA signatures or name-based whitelists.

Works across Minecraft versions (**1.7.10 – 1.21+**, Java 8 / 17 / 21) and launchers (**Vanilla, Forge, Fabric, Prism, Lunar, Badlion, Feather**) without hardcoding JVM offsets or launcher names.

---

## Detection Modules

1. **Structural Target Discovery (`core/target_discovery`)**
   - Locates running Minecraft instances structurally by verifying loaded modules (`jvm.dll` + `opengl32.dll` / `lwjgl*` / `glfw*`), independent of process or launcher name.

2. **Unbacked Memory & Manual-Mapping Scanner (`detectors/vad_scanner`)**
   - Walks all virtual memory regions (`VirtualQueryEx`) looking for private/unbacked executable regions (`MEM_PRIVATE` / `PAGE_EXECUTE*`).
   - Distinguishes legitimate HotSpot JIT buffers from injected payloads by checking for:
     - Intact PE headers (`MZ` + valid `IMAGE_NT_HEADERS`) in unbacked memory
     - Stripped-MZ PE headers (wiped DOS header with intact `PE\0\0`)
     - Rolling XOR-obfuscated PE headers
     - Position-independent x64 shellcode stubs (`mov reg, gs:[0x60]` PEB-walk + `ROR13` API hashing)
     - Developer `RSDS` CodeView PDB paths in private regions

3. **Native Graphics, CoW & Window Hook Auditor (`detectors/hook_auditor`)**
   - Inspects `opengl32.dll!wglSwapBuffers` / `wglMakeCurrent`, `jvm.dll!JNI_GetCreatedJavaVMs`, and `user32.dll` prologues against clean on-disk PE bytes, following multi-hop relay trampolines (up to 4 hops).
   - Verifies Copy-on-Write (`QueryWorkingSetEx`, `Shared == 0`) across `jvm.dll`, `opengl32.dll`, `lwjgl*`, `glfw*`, `gdi32.dll`, `user32.dll`, and `ws2_32.dll`, diffing modified pages against disk to filter intact signed overlays while catching **post-self-destruct restored hooks** and **signed-module stomping**.
   - Audits the Minecraft window's `GWLP_WNDPROC` against unbacked memory.

4. **Thread, HWBP & Module Integrity (`detectors/thread_auditor`)**
   - Enumerates all target threads (`NtQueryInformationThread(ThreadQuerySetWin32StartAddress)` + `GetThreadContext(CONTEXT_DEBUG_REGISTERS)`) to flag threads starting in unbacked `MEM_PRIVATE` memory or carrying active CPU Hardware Breakpoints (`DR0`–`DR3` / `DR7`, typical of VEH hooks bypassing CoW).
   - Verifies all loaded DLLs via embedded Authenticode + Windows Catalog (`CryptCATAdmin` + `WinVerifyTrust`), flagging deleted backing files, DLL proxying (forwarded exports), `JNI_GetCreatedJavaVMs` imports, and unsigned non-JNI modules outside JVM/JNI native directories.

5. **Cross-Process Handle Hunter (`detectors/handle_auditor`)**
   - Enumerates system-wide handles (`NtQuerySystemInformation(SystemExtendedHandleInformation)`) to detect non-PPL external/hybrid processes holding `VM_READ` / `VM_WRITE` / `CREATE_THREAD` handles to Minecraft, including pivot-host thread checks on signed holders.

6. **JVM Flags & HotSpot Metaspace Auditor (`detectors/jvm_auditor`, `detectors/metaspace_auditor`)**
   - Audits launch flags (`-javaagent:`, `-agentlib:`, `-agentpath:`) and dynamic `instrument.dll` attachment via Attach API.
   - Walks HotSpot's Metaspace (`ClassLoaderDataGraph` → `InstanceKlass`) dynamically via `gHotSpotVMStructs` (Java 8 / 11 / 17 / 21, zero hardcoded offsets) to detect runtime class redefinition (`_previous_versions` / `_misc_has_been_redefined`) on non-bootstrap game ClassLoaders — surviving native and Java self-destruct.

7. **Anti-Cleaning & Struct Integrity Detector (`detectors/anti_cleaning`)**
   - Scans native RW heap regions (excluding thread stacks) for `UNICODE_STRING` structs whose buffers were truncated or bulk-zeroed without updating `Length`.

---

## Build (Windows x64)

Requirements: **Visual Studio 2022** (MSVC `v143` toolset, Windows 10/11 SDK).

```powershell
# Command-line build (Release x64)
msbuild ColdSpot.sln /p:Configuration=Release /p:Platform=x64 /m
```

Output binary: `x64\Release\ColdSpot.exe` (requires Administrator privileges for `PROCESS_VM_READ` / `PROCESS_QUERY_INFORMATION` and `SeDebugPrivilege`).

---

## Usage

```powershell
# Auto-detect running Minecraft instance(s) (minimal console output)
.\ColdSpot.exe

# Target a specific PID
.\ColdSpot.exe --pid 12345

# Verbose console output (detailed per-module breakdown)
.\ColdSpot.exe -v

# Italian explanations and verdict (default is English)
.\ColdSpot.exe --italian

# Export structured JSON report
.\ColdSpot.exe --json report.json

# Optional: run user-supplied ASCII/UTF-16LE string rules (disabled by default)
.\ColdSpot.exe --strings rules.txt
```

### Optional `--strings` Rules File Format
Create a plain text file with **one pattern per line** (minimum 3 characters, case-insensitive, matched as both ASCII and UTF-16LE in `MEM_PRIVATE` regions). Lines starting with `#` are ignored:

```text
# Example custom rules (heuristic only)
my_custom_pattern
example_indicator
```

> **Note on String Scanning:** Plain string matching is inherently fragile (easily bypassed by obfuscation and prone to false positives from in-game chat logs, resource packs, or benign mods). It is disabled by default and reported with `Confidence: LOW`. Always rely primarily on the structural detectors above.

---

## Showcase

[![ColdSpot Showcase](https://img.youtube.com/vi/NXe7LD2ZMs4/hqdefault.jpg)](https://youtu.be/NXe7LD2ZMs4)

---

## Honest Scope & Limitations
- **User-mode live tool**: operates via standard Windows APIs (`ReadProcessMemory`, `VirtualQueryEx`, `NtQueryInformationThread`, `QueryWorkingSetEx`, `WinVerifyTrust`, `CryptCATAdmin`). It does **not** load a kernel driver and cannot defeat an active Ring 0 rootkit or EPT hypervisor hiding memory from Windows APIs.
- **Complementary to RAM forensics**: for full offline kernel, boot-chain, and post-mortem analysis, pair ColdSpot with a full physical RAM dump analyzer (such as **Red John**, my upcoming native C++17 Windows memory forensics engine — *coming soon*).

---

## License & Redistribution Policy

Licensed under the **ColdSpot Non-Commercial Attribution License v1.0** — see [LICENSE](LICENSE).

**Summary (not a substitute for the full license):**
- **Free** for personal, educational, DFIR research, and non-commercial community use.
- **No commercial exploitation**: you may not sell ColdSpot, wrap it in a paid service/subscription, or place it behind a paywall without written permission.
- **Sharing / "Free Tools" listings allowed ONLY if**:
  1. The original name **ColdSpot** is preserved (**no rebranding** or claiming it as your own tool),
  2. This `LICENSE` and all copyright notices remain intact, and
  3. Clear author credit and a **direct clickable link to this official GitHub repository** are displayed directly on the webpage/listing where it is shared.
ECHO attivo.
