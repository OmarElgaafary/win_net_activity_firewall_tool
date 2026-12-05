# Windows Network Monitor

A minimal **Windows OS** CLI application written in the **C programming language** for real-time network monitoring:

- **Mode A — Network Monitoring**: Live, continuously updating view of active TCP/UDP connections, PIDs, process names, and remote hostnames.
- **Mode B — Network Firewall**: *Not implemented yet.*

![Mode A — Real-Time Network Monitor](docs/monitor_preview.jpg)

---

## Source Files

- `src/cli_main.c` — Entry point and Mode A real-time monitor (with async reverse-DNS and PID caches).
- `src/win_get_network_tables.c` — TCP/UDP transport table enumeration and reverse-DNS lookups.
- `src/win_get_exec_path_from_pid.c` — Resolves a process ID (PID) to its executable path.
- `src/win_process_data.c` — Reads executable metadata (`ProductName`, version, publisher) from Windows version resources.

---

## Build & Run

**Requirements:** Windows 10/11 and Visual Studio (MSVC + Windows 10/11 SDK).

**Build**
```powershell
# Option 1: MSBuild
msbuild src\low_level_engineer_test.vcxproj /p:Configuration=Release /p:Platform=x64 /t:Rebuild

# Option 2: Direct cl.exe (from x64 Native Tools Command Prompt)
cl /O2 /W3 src\cli_main.c /Fe:nettool.exe
```
*(Or open `low_level_engineer_test.slnx` in Visual Studio and build `Release | x64`.)*

**Run**
```powershell
.\src\x64\Release\low_level_engineer_test.exe          # Interactive menu
.\src\x64\Release\low_level_engineer_test.exe monitor  # Mode A: Live monitor
```

- **Mode A keys:** `[Up/Down/PgUp/PgDn/Home/End]` Scroll · `[T]` TCP/UDP/BOTH · `[E]` ESTABLISHED-only · `[P]` Pause · `[Q]` Quit

---

## Architecture & Libraries (Microsoft Docs Sources)

No third-party libraries or external drivers are linked. The binary uses only native **Microsoft Windows SDK** libraries (linked via `#pragma comment(lib, ...)`):

| Library | Why Selected & Integration | Functionality | Microsoft Docs Source |
| :--- | :--- | :--- | :--- |
| **`iphlpapi.lib`** (`<iphlpapi.h>`) | Direct user-mode access to OS socket tables without drivers (`src/win_get_network_tables.c`). | Enumerates TCP/UDP connections and owning PIDs (`GetExtendedTcpTable`, `GetExtendedUdpTable`). | [IP Helper API](https://learn.microsoft.com/en-us/windows/win32/iphlp/ip-helper-start-page) |
| **`ws2_32.lib`** (`<winsock2.h>`, `<ws2tcpip.h>`) | Standard Windows networking and DNS API (`src/win_get_network_tables.c`). | Formats IP addresses (`inet_ntop`) and runs reverse-DNS PTR lookups (`getnameinfo`). | [Windows Sockets 2 (Winsock)](https://learn.microsoft.com/en-us/windows/win32/winsock/windows-sockets-start-page-2) |
| **`Version.lib`** (`<windows.h>`) | Lightweight PE metadata lookup without WMI (`src/win_process_data.c`). | Extracts application `ProductName` and version info (`GetFileVersionInfoW`, `VerQueryValueW`). | [Version Information API](https://learn.microsoft.com/en-us/windows/win32/menurc/version-information) |
| **`kernel32.lib`** (`<windows.h>`, auto-linked) | Core Win32 OS services (`src/win_get_exec_path_from_pid.c`, `src/cli_main.c`). | PID-to-path lookup (`QueryFullProcessImageNameW`), worker threads, timers (`GetTickCount64`), and console rendering. | [Windows Base API Reference](https://learn.microsoft.com/en-us/windows/win32/apiindex/windows-api-list) |

*(Note: `third_party/WinDivert` in the repo is unused and not required to build or run.)*

---

## Key Technical Decisions & Challenges

- **Non-Blocking Live Monitor:** Reverse DNS (`getnameinfo`) can stall for seconds on IPs without PTR records, so Mode A runs lookups on a background thread with IP and PID caches to keep refreshes smooth at 1 second.
- **Flicker-Free Diff Rendering & Scrolling:** Builds the entire viewport into a single in-memory frame buffer, compares it against the previous frame, and writes to the console (`WriteConsoleA`) in one call **only when content changes**, with keyboard scrolling (`Up`/`Down`/`PgUp`/`PgDn`/`Home`/`End`) through all connections.

---

## Known Limitations

- **Mode B (Network Firewall) Not Implemented Yet:** OS-level IP and domain firewalling is not yet implemented.
- **No Application-Layer (L7) Protocol Classification:** Mode A only reads OS transport tables (TCP/UDP) and does not inspect payloads, so it cannot classify application-layer protocols such as HTTP/1.1 (`h1`), HTTP/2 (`h2`), HTTP/3/QUIC (`h3`), TLS, or DNS.
- **Inaccurate Reverse-DNS (PTR) Hostnames:** Remote domain names are resolved via reverse-DNS PTR lookups (`getnameinfo`), which are often missing (`N/A`) or inaccurate—shared hosting, CDNs, and cloud IPs typically return generic infrastructure names (e.g., `*.amazonaws.com`, `*.1e100.net`, `*.cloudfront.net`) rather than the actual domain requested by the application.
- **Protected Processes:** Protected system processes (PID `0`, `4`, PPL) restrict `OpenProcess` and display fallback names unless elevated (and some remain protected even when elevated).
