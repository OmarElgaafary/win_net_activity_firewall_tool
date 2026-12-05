#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "win_get_network_tables.c"
#include "win_get_exec_path_from_pid.c"
#include "win_process_data.c"

#include <conio.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MONITOR_REFRESH_MS 1000
#define DNS_CACHE_CAPACITY 256
#define PROC_CACHE_CAPACITY 256
#define PROC_CACHE_TTL_MS 15000ULL

static volatile LONG g_ctrlC = 0;

static BOOL WINAPI consoleCtrlHandler(DWORD ctrlType) {
	if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
		InterlockedExchange(&g_ctrlC, 1);
		return TRUE;
	}
	return FALSE;
}

// Async reverse-DNS cache so PTR lookups do not block the 1s monitor refresh
typedef struct {
	int family;
	UCHAR addr[16];
	bool used;
	bool resolved;
	char host[NI_MAXHOST];
} DnsCacheEntry;

typedef struct {
	DnsCacheEntry entries[DNS_CACHE_CAPACITY];
	size_t nextEvict;
	CRITICAL_SECTION lock;
	HANDLE stopEvent;
	HANDLE wakeEvent;
	HANDLE worker;
} AsyncDnsCache;

static DWORD WINAPI dnsWorkerThread(LPVOID param) {
	AsyncDnsCache* cache = (AsyncDnsCache*)param;

	while (true) {
		HANDLE waits[2] = { cache->stopEvent, cache->wakeEvent };
		if (WaitForMultipleObjects(2, waits, FALSE, 250) == WAIT_OBJECT_0)
			break;

		while (true) {
			if (WaitForSingleObject(cache->stopEvent, 0) == WAIT_OBJECT_0)
				return 0;

			int targetFamily = 0;
			UCHAR targetAddr[16] = { 0 };
			bool found = false;

			EnterCriticalSection(&cache->lock);
			for (size_t i = 0; i < DNS_CACHE_CAPACITY; i++) {
				if (cache->entries[i].used && !cache->entries[i].resolved) {
					targetFamily = cache->entries[i].family;
					memcpy(targetAddr, cache->entries[i].addr, 16);
					found = true;
					break;
				}
			}
			LeaveCriticalSection(&cache->lock);

			if (!found)
				break;

			char hostBuf[NI_MAXHOST] = { 0 };
			if (targetFamily == AF_INET) {
				DWORD ip4 = 0;
				memcpy(&ip4, targetAddr, sizeof(ip4));
				getDomainFromIp(ip4, hostBuf, sizeof(hostBuf));
			} else {
				getDomainFromIp6(targetAddr, hostBuf, sizeof(hostBuf));
			}

			EnterCriticalSection(&cache->lock);
			for (size_t i = 0; i < DNS_CACHE_CAPACITY; i++) {
				if (cache->entries[i].used && cache->entries[i].family == targetFamily && memcmp(cache->entries[i].addr, targetAddr, 16) == 0) {
					strncpy_s(cache->entries[i].host, sizeof(cache->entries[i].host), hostBuf, _TRUNCATE);
					cache->entries[i].resolved = true;
					break;
				}
			}
			LeaveCriticalSection(&cache->lock);
		}
	}

	return 0;
}

static void initDnsCache(AsyncDnsCache* cache) {
	memset(cache, 0, sizeof(*cache));
	InitializeCriticalSection(&cache->lock);
	cache->stopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
	cache->wakeEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
	cache->worker = CreateThread(NULL, 0, dnsWorkerThread, cache, 0, NULL);
}

static void destroyDnsCache(AsyncDnsCache* cache) {
	if (cache->stopEvent != NULL)
		SetEvent(cache->stopEvent);
	if (cache->worker != NULL) {
		WaitForSingleObject(cache->worker, 2000);
		CloseHandle(cache->worker);
	}
	if (cache->stopEvent != NULL)
		CloseHandle(cache->stopEvent);
	if (cache->wakeEvent != NULL)
		CloseHandle(cache->wakeEvent);
	DeleteCriticalSection(&cache->lock);
}

static void lookupDnsCache(AsyncDnsCache* cache, int family, const void* addrBytes, char* outHost, size_t outSize) {
	UCHAR key[16] = { 0 };
	if (family == AF_INET) {
		DWORD ip4 = 0;
		memcpy(&ip4, addrBytes, sizeof(ip4));
		if (ip4 == 0 || ip4 == htonl(INADDR_LOOPBACK)) {
			snprintf(outHost, outSize, "N/A");
			return;
		}
		memcpy(key, &ip4, sizeof(ip4));
	} else if (family == AF_INET6) {
		struct in6_addr a6;
		memcpy(a6.u.Byte, addrBytes, 16);
		if (IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_LOOPBACK(&a6)) {
			snprintf(outHost, outSize, "N/A");
			return;
		}
		memcpy(key, addrBytes, 16);
	} else {
		snprintf(outHost, outSize, "N/A");
		return;
	}

	EnterCriticalSection(&cache->lock);
	for (size_t i = 0; i < DNS_CACHE_CAPACITY; i++) {
		if (cache->entries[i].used && cache->entries[i].family == family && memcmp(cache->entries[i].addr, key, 16) == 0) {
			snprintf(outHost, outSize, "%s", cache->entries[i].resolved ? cache->entries[i].host : "...");
			LeaveCriticalSection(&cache->lock);
			return;
		}
	}

	size_t idx = cache->nextEvict;
	cache->nextEvict = (cache->nextEvict + 1) % DNS_CACHE_CAPACITY;
	cache->entries[idx].family = family;
	memcpy(cache->entries[idx].addr, key, 16);
	cache->entries[idx].used = true;
	cache->entries[idx].resolved = false;
	cache->entries[idx].host[0] = '\0';
	LeaveCriticalSection(&cache->lock);

	SetEvent(cache->wakeEvent);
	snprintf(outHost, outSize, "...");
}

// PID -> process display name cache
typedef struct {
	DWORD pid;
	bool used;
	ULONGLONG updatedTickMs;
	char displayName[64];
} ProcCacheEntry;

typedef struct {
	ProcCacheEntry entries[PROC_CACHE_CAPACITY];
	size_t nextEvict;
} ProcCache;

static void wideToUtf8(const wchar_t* src, char* dst, size_t dstSize) {
	if (src == NULL || src[0] == L'\0' || dstSize == 0) {
		if (dstSize > 0)
			dst[0] = '\0';
		return;
	}

	if (WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, (int)dstSize, NULL, NULL) <= 0)
		dst[0] = '\0';
}

static void resolveProcessName(DWORD pid, char* outName, size_t outSize) {
	if (pid == 0) {
		snprintf(outName, outSize, "System Idle");
		return;
	}
	if (pid == 4) {
		snprintf(outName, outSize, "System");
		return;
	}

	wchar_t exePath[MAX_PATH] = { 0 };
	if (getExecutablePathFromPID(pid, exePath, MAX_PATH) != 0 || exePath[0] == L'\0') {
		snprintf(outName, outSize, "PID %lu", pid);
		return;
	}

	const wchar_t* baseName = wcsrchr(exePath, L'\\');
	baseName = (baseName != NULL) ? (baseName + 1) : exePath;

	ProcessMetaData meta = getProcessMetaData(exePath);
	if (meta.appName != NULL && meta.appName[0] != L'\0')
		wideToUtf8(meta.appName, outName, outSize);
	else
		wideToUtf8(baseName, outName, outSize);

	freeProcessMetaData(&meta);

	if (outName[0] == '\0')
		snprintf(outName, outSize, "PID %lu", pid);
}

static const char* lookupProcCache(ProcCache* cache, DWORD pid, ULONGLONG now) {
	for (size_t i = 0; i < PROC_CACHE_CAPACITY; i++) {
		if (cache->entries[i].used && cache->entries[i].pid == pid) {
			if (now - cache->entries[i].updatedTickMs >= PROC_CACHE_TTL_MS) {
				resolveProcessName(pid, cache->entries[i].displayName, sizeof(cache->entries[i].displayName));
				cache->entries[i].updatedTickMs = now;
			}
			return cache->entries[i].displayName;
		}
	}

	size_t idx = cache->nextEvict;
	cache->nextEvict = (cache->nextEvict + 1) % PROC_CACHE_CAPACITY;
	cache->entries[idx].pid = pid;
	cache->entries[idx].used = true;
	cache->entries[idx].updatedTickMs = now;
	resolveProcessName(pid, cache->entries[idx].displayName, sizeof(cache->entries[idx].displayName));
	return cache->entries[idx].displayName;
}

static void clearConsole(HANDLE hOut) {
	CONSOLE_SCREEN_BUFFER_INFO csbi;
	if (!GetConsoleScreenBufferInfo(hOut, &csbi))
		return;

	DWORD cellCount = (DWORD)csbi.dwSize.X * (DWORD)csbi.dwSize.Y;
	COORD home = { 0, 0 };
	DWORD written = 0;
	FillConsoleOutputCharacterA(hOut, ' ', cellCount, home, &written);
	FillConsoleOutputAttribute(hOut, csbi.wAttributes, cellCount, home, &written);
	SetConsoleCursorPosition(hOut, home);
}

typedef struct {
	char proto[6];
	char local[64];
	char remote[64];
	char state[16];
	DWORD pid;
	char process[64];
	char domain[NI_MAXHOST];
} MonitorRow;

// Appends one formatted line padded/clipped to the terminal width into a single frame buffer
static void appendFrameLine(char** buf, size_t* len, size_t* cap, int width, bool newline, const char* fmt, ...) {
	char line[1024];
	va_list args;
	va_start(args, fmt);
	int n = vsnprintf(line, sizeof(line), fmt, args);
	va_end(args);

	if (n < 0)
		n = 0;

	int lineWidth = (width > 1) ? (width - 1) : 79;
	if (lineWidth >= (int)sizeof(line) - 2)
		lineWidth = (int)sizeof(line) - 2;

	if (n > lineWidth) {
		n = lineWidth;
		if (lineWidth >= 3) {
			line[lineWidth - 3] = '.';
			line[lineWidth - 2] = '.';
			line[lineWidth - 1] = '.';
		}
	}
	while (n < lineWidth)
		line[n++] = ' ';

	if (newline)
		line[n++] = '\n';

	size_t needed = *len + (size_t)n + 1;
	if (needed > *cap) {
		size_t newCap = (*cap == 0) ? 16384 : (*cap * 2);
		while (newCap < needed)
			newCap *= 2;
		char* grown = (char*)realloc(*buf, newCap);
		if (grown == NULL)
			return;
		*buf = grown;
		*cap = newCap;
	}

	memcpy(*buf + *len, line, (size_t)n);
	*len += (size_t)n;
	(*buf)[*len] = '\0';
}

// Collects all matching TCP/TCP6/UDP/UDP6 rows for the current snapshot
static size_t collectMonitorRows(NetworkTables* tables, bool establishedOnly, ProcCache* procCache, AsyncDnsCache* dnsCache, ULONGLONG now, MonitorRow** outRows, size_t* outCap) {
	size_t maxPossible = 0;
	if (tables->pTcpTable != NULL) maxPossible += tables->pTcpTable->dwNumEntries;
	if (tables->pTcp6Table != NULL) maxPossible += tables->pTcp6Table->dwNumEntries;
	if (tables->pUdpTable != NULL) maxPossible += tables->pUdpTable->dwNumEntries;
	if (tables->pUdp6Table != NULL) maxPossible += tables->pUdp6Table->dwNumEntries;

	if (maxPossible > *outCap) {
		MonitorRow* grown = (MonitorRow*)realloc(*outRows, maxPossible * sizeof(MonitorRow));
		if (grown == NULL)
			return 0;
		*outRows = grown;
		*outCap = maxPossible;
	}

	size_t count = 0;
	char ipBuf[INET6_ADDRSTRLEN];
	struct in_addr ip4;

	if (tables->pTcpTable != NULL) {
		for (DWORD i = 0; i < tables->pTcpTable->dwNumEntries; i++) {
			MIB_TCPROW_OWNER_MODULE* r = &tables->pTcpTable->table[i];
			if (establishedOnly && r->dwState != MIB_TCP_STATE_ESTAB)
				continue;

			MonitorRow* m = &(*outRows)[count++];
			snprintf(m->proto, sizeof(m->proto), "TCP");
			ip4.S_un.S_addr = r->dwLocalAddr;
			inet_ntop(AF_INET, &ip4, ipBuf, sizeof(ipBuf));
			snprintf(m->local, sizeof(m->local), "%s:%u", ipBuf, ntohs((u_short)r->dwLocalPort));
			ip4.S_un.S_addr = r->dwRemoteAddr;
			inet_ntop(AF_INET, &ip4, ipBuf, sizeof(ipBuf));
			snprintf(m->remote, sizeof(m->remote), "%s:%u", ipBuf, ntohs((u_short)r->dwRemotePort));
			snprintf(m->state, sizeof(m->state), "%s", getTcpStateString(r->dwState));
			m->pid = r->dwOwningPid;
			snprintf(m->process, sizeof(m->process), "%s", lookupProcCache(procCache, r->dwOwningPid, now));
			lookupDnsCache(dnsCache, AF_INET, &r->dwRemoteAddr, m->domain, sizeof(m->domain));
		}
	}

	if (tables->pTcp6Table != NULL) {
		for (DWORD i = 0; i < tables->pTcp6Table->dwNumEntries; i++) {
			MIB_TCP6ROW_OWNER_MODULE* r = &tables->pTcp6Table->table[i];
			if (establishedOnly && r->dwState != MIB_TCP_STATE_ESTAB)
				continue;

			MonitorRow* m = &(*outRows)[count++];
			snprintf(m->proto, sizeof(m->proto), "TCP6");
			inet_ntop(AF_INET6, r->ucLocalAddr, ipBuf, sizeof(ipBuf));
			snprintf(m->local, sizeof(m->local), "[%s]:%u", ipBuf, ntohs((u_short)r->dwLocalPort));
			inet_ntop(AF_INET6, r->ucRemoteAddr, ipBuf, sizeof(ipBuf));
			snprintf(m->remote, sizeof(m->remote), "[%s]:%u", ipBuf, ntohs((u_short)r->dwRemotePort));
			snprintf(m->state, sizeof(m->state), "%s", getTcpStateString(r->dwState));
			m->pid = r->dwOwningPid;
			snprintf(m->process, sizeof(m->process), "%s", lookupProcCache(procCache, r->dwOwningPid, now));
			lookupDnsCache(dnsCache, AF_INET6, r->ucRemoteAddr, m->domain, sizeof(m->domain));
		}
	}

	if (tables->pUdpTable != NULL && !establishedOnly) {
		for (DWORD i = 0; i < tables->pUdpTable->dwNumEntries; i++) {
			MIB_UDPROW_OWNER_MODULE* r = &tables->pUdpTable->table[i];
			MonitorRow* m = &(*outRows)[count++];
			snprintf(m->proto, sizeof(m->proto), "UDP");
			ip4.S_un.S_addr = r->dwLocalAddr;
			inet_ntop(AF_INET, &ip4, ipBuf, sizeof(ipBuf));
			snprintf(m->local, sizeof(m->local), "%s:%u", ipBuf, ntohs((u_short)r->dwLocalPort));
			snprintf(m->remote, sizeof(m->remote), "*");
			snprintf(m->state, sizeof(m->state), "N/A");
			m->pid = r->dwOwningPid;
			snprintf(m->process, sizeof(m->process), "%s", lookupProcCache(procCache, r->dwOwningPid, now));
			snprintf(m->domain, sizeof(m->domain), "N/A");
		}
	}

	if (tables->pUdp6Table != NULL && !establishedOnly) {
		for (DWORD i = 0; i < tables->pUdp6Table->dwNumEntries; i++) {
			MIB_UDP6ROW_OWNER_MODULE* r = &tables->pUdp6Table->table[i];
			MonitorRow* m = &(*outRows)[count++];
			snprintf(m->proto, sizeof(m->proto), "UDP6");
			inet_ntop(AF_INET6, r->ucLocalAddr, ipBuf, sizeof(ipBuf));
			snprintf(m->local, sizeof(m->local), "[%s]:%u", ipBuf, ntohs((u_short)r->dwLocalPort));
			snprintf(m->remote, sizeof(m->remote), "*");
			snprintf(m->state, sizeof(m->state), "N/A");
			m->pid = r->dwOwningPid;
			snprintf(m->process, sizeof(m->process), "%s", lookupProcCache(procCache, r->dwOwningPid, now));
			snprintf(m->domain, sizeof(m->domain), "N/A");
		}
	}

	return count;
}

// Mode A: Flicker-free, scrollable real-time monitor (redraws only when content changes)
static void runModeMonitor(void) {
	HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
	CONSOLE_CURSOR_INFO origCursor;
	bool hasCursorInfo = GetConsoleCursorInfo(hOut, &origCursor) != 0;
	if (hasCursorInfo) {
		CONSOLE_CURSOR_INFO hidden = origCursor;
		hidden.bVisible = FALSE;
		SetConsoleCursorInfo(hOut, &hidden);
	}

	AsyncDnsCache dnsCache;
	initDnsCache(&dnsCache);

	ProcCache procCache = { 0 };
	ProtocolFlags proto = PROTO_BOTH;
	bool establishedOnly = false;
	bool paused = false;
	bool running = true;
	int scrollOffset = 0;

	MonitorRow* rows = NULL;
	size_t rowsCap = 0;
	size_t rowCount = 0;
	DWORD tcpTotal = 0;
	DWORD udpTotal = 0;
	DWORD estabCount = 0;
	DWORD lastTableStatus = NO_ERROR;

	char* currFrame = NULL;
	size_t currFrameCap = 0;
	char* prevFrame = NULL;
	size_t prevFrameCap = 0;
	int prevWidth = 0;
	int prevHeight = 0;

	InterlockedExchange(&g_ctrlC, 0);
	clearConsole(hOut);

	ULONGLONG lastPollMs = 0;
	bool needPoll = true;
	bool needRender = true;

	while (running && !g_ctrlC) {
		CONSOLE_SCREEN_BUFFER_INFO csbi;
		int winWidth = 120;
		int winHeight = 30;
		if (GetConsoleScreenBufferInfo(hOut, &csbi)) {
			winWidth = csbi.srWindow.Right - csbi.srWindow.Left + 1;
			winHeight = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
			if (winWidth < 40) winWidth = 40;
			if (winHeight < 8) winHeight = 8;
		}

		int pageRows = winHeight - 5; // 4 header lines + 1 footer line
		if (pageRows < 1) pageRows = 1;

		if (winWidth != prevWidth || winHeight != prevHeight) {
			prevWidth = winWidth;
			prevHeight = winHeight;
			clearConsole(hOut);
			if (prevFrame != NULL)
				prevFrame[0] = '\0';
			needRender = true;
		}

		while (_kbhit()) {
			int ch = _getch();
			if (ch == 0 || ch == 224) {
				int ext = _getch();
				if (ext == 72) scrollOffset--; // Up arrow
				else if (ext == 80) scrollOffset++; // Down arrow
				else if (ext == 73) scrollOffset -= pageRows; // Page Up
				else if (ext == 81) scrollOffset += pageRows; // Page Down
				else if (ext == 71) scrollOffset = 0; // Home
				else if (ext == 79) scrollOffset = (int)rowCount; // End
				needRender = true;
				continue;
			}

			ch = toupper(ch);
			if (ch == 'Q' || ch == 27) {
				running = false;
				break;
			} else if (ch == 'T') {
				proto = (ProtocolFlags)((proto + 1) % 3);
				scrollOffset = 0;
				needPoll = true;
			} else if (ch == 'E') {
				establishedOnly = !establishedOnly;
				scrollOffset = 0;
				needPoll = true;
			} else if (ch == 'P') {
				paused = !paused;
				needRender = true;
			} else if (ch == 'W' || ch == 'K') {
				scrollOffset--;
				needRender = true;
			} else if (ch == 'S' || ch == 'J') {
				scrollOffset++;
				needRender = true;
			}
		}

		if (!running || g_ctrlC)
			break;

		ULONGLONG now = GetTickCount64();
		if (needPoll || (!paused && (now - lastPollMs) >= MONITOR_REFRESH_MS)) {
			lastPollMs = now;
			needPoll = false;

			NetworkTables tables;
			lastTableStatus = getTransportTables(proto, &tables);

			if (lastTableStatus == NO_ERROR) {
				tcpTotal = ((tables.pTcpTable != NULL) ? tables.pTcpTable->dwNumEntries : 0) + ((tables.pTcp6Table != NULL) ? tables.pTcp6Table->dwNumEntries : 0);
				udpTotal = ((tables.pUdpTable != NULL) ? tables.pUdpTable->dwNumEntries : 0) + ((tables.pUdp6Table != NULL) ? tables.pUdp6Table->dwNumEntries : 0);
				estabCount = 0;
				if (tables.pTcpTable != NULL) {
					for (DWORD i = 0; i < tables.pTcpTable->dwNumEntries; i++) {
						if (tables.pTcpTable->table[i].dwState == MIB_TCP_STATE_ESTAB)
							estabCount++;
					}
				}
				if (tables.pTcp6Table != NULL) {
					for (DWORD i = 0; i < tables.pTcp6Table->dwNumEntries; i++) {
						if (tables.pTcp6Table->table[i].dwState == MIB_TCP_STATE_ESTAB)
							estabCount++;
					}
				}

				rowCount = collectMonitorRows(&tables, establishedOnly, &procCache, &dnsCache, now, &rows, &rowsCap);
				FreeNetworkTables(&tables);
			} else {
				rowCount = 0;
			}

			needRender = true;
		}

		if (needRender) {
			needRender = false;

			int maxScroll = ((int)rowCount > pageRows) ? ((int)rowCount - pageRows) : 0;
			if (scrollOffset < 0) scrollOffset = 0;
			if (scrollOffset > maxScroll) scrollOffset = maxScroll;

			size_t frameLen = 0;
			const char* protoLabel = (proto == PROTO_TCP) ? "TCP" : (proto == PROTO_UDP ? "UDP" : "BOTH");

			appendFrameLine(&currFrame, &frameLen, &currFrameCap, winWidth, true, "=== Mode A: Network Monitor === | Proto: %-4s | Filter: %-11s | TCP: %lu (ESTAB: %lu) | UDP: %lu%s", protoLabel, establishedOnly ? "ESTABLISHED" : "ALL", tcpTotal, estabCount, udpTotal, paused ? "  [PAUSED]" : "");
			appendFrameLine(&currFrame, &frameLen, &currFrameCap, winWidth, true, "Controls: [Up/Down/PgUp/PgDn] Scroll  [T] Proto  [E] Estab-only  [P] %s  [Q] Back", paused ? "Resume" : "Pause");
			appendFrameLine(&currFrame, &frameLen, &currFrameCap, winWidth, true, "%-5s | %-28s | %-28s | %-11s | %-6s | %-18s | %s", "PROTO", "LOCAL", "REMOTE", "STATE", "PID", "PROCESS", "REMOTE DOMAIN");
			appendFrameLine(&currFrame, &frameLen, &currFrameCap, winWidth, true, "------+------------------------------+------------------------------+-------------+--------+--------------------+-------------------------");

			int printed = 0;
			if (lastTableStatus != NO_ERROR) {
				appendFrameLine(&currFrame, &frameLen, &currFrameCap, winWidth, true, "Error reading transport tables (code %lu)", lastTableStatus);
				printed++;
			} else {
				for (int i = 0; i < pageRows && (size_t)(scrollOffset + i) < rowCount; i++) {
					MonitorRow* m = &rows[scrollOffset + i];
					appendFrameLine(&currFrame, &frameLen, &currFrameCap, winWidth, true, "%-5s | %-28.28s | %-28.28s | %-11s | %-6lu | %-18.18s | %s", m->proto, m->local, m->remote, m->state, m->pid, m->process, m->domain);
					printed++;
				}
			}

			while (printed < pageRows) {
				appendFrameLine(&currFrame, &frameLen, &currFrameCap, winWidth, true, "");
				printed++;
			}

			size_t firstShown = (rowCount > 0) ? (size_t)(scrollOffset + 1) : 0;
			size_t lastShown = (size_t)(scrollOffset + pageRows);
			if (lastShown > rowCount) lastShown = rowCount;

			appendFrameLine(&currFrame, &frameLen, &currFrameCap, winWidth, false, "Showing %zu-%zu of %zu connections (auto-updates on change)", firstShown, lastShown, rowCount);

			// Only write to the console if the rendered frame actually changed
			if (currFrame != NULL && (prevFrame == NULL || strcmp(currFrame, prevFrame) != 0)) {
				COORD home = { 0, 0 };
				SetConsoleCursorPosition(hOut, home);
				DWORD written = 0;
				WriteConsoleA(hOut, currFrame, (DWORD)frameLen, &written, NULL);

				if (frameLen + 1 > prevFrameCap) {
					char* grown = (char*)realloc(prevFrame, frameLen + 1);
					if (grown != NULL) {
						prevFrame = grown;
						prevFrameCap = frameLen + 1;
					}
				}
				if (prevFrame != NULL && prevFrameCap >= frameLen + 1)
					memcpy(prevFrame, currFrame, frameLen + 1);
			}
		}

		Sleep(40);
	}

	free(rows);
	free(currFrame);
	free(prevFrame);
	destroyDnsCache(&dnsCache);

	if (hasCursorInfo)
		SetConsoleCursorInfo(hOut, &origCursor);

	clearConsole(hOut);
}

static void printUsage(const char* prog) {
	const char* name = strrchr(prog, '\\');
	name = (name != NULL) ? (name + 1) : prog;
	printf("Usage:\n");
	printf("  %s                    Interactive mode selector\n", name);
	printf("  %s monitor | -m | A   Mode A: Real-time network monitoring\n", name);
	printf("  %s firewall | -f | B  Mode B: Network firewall (not implemented yet)\n", name);
}

int main(int argc, char* argv[]) {
	WSADATA wsaData;
	if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
		printf("WSAStartup failed.\n");
		return 1;
	}

	SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);

	int exitCode = 0;

	if (argc >= 2) {
		const char* mode = argv[1];
		if (_stricmp(mode, "monitor") == 0 || _stricmp(mode, "-m") == 0 || _stricmp(mode, "a") == 0) {
			runModeMonitor();
		} else if (_stricmp(mode, "firewall") == 0 || _stricmp(mode, "-f") == 0 || _stricmp(mode, "b") == 0) {
			printf("Mode B (Network Firewall) is not implemented yet.\n");
		} else {
			printUsage(argv[0]);
			exitCode = (_stricmp(mode, "-h") == 0 || _stricmp(mode, "--help") == 0) ? 0 : 1;
		}
	} else {
		char choice[32];
		while (!g_ctrlC) {
			printf("=== Windows Network Monitor ===\n");
			printf("  [A] Network Monitoring (real-time)\n");
			printf("  [B] Network Firewall   (not implemented yet)\n");
			printf("  [Q] Quit\n");
			printf("Select mode: ");
			fflush(stdout);

			if (fgets(choice, sizeof(choice), stdin) == NULL)
				break;

			char c = (char)toupper((unsigned char)choice[0]);
			if (c == 'A')
				runModeMonitor();
			else if (c == 'B')
				printf("Mode B (Network Firewall) is not implemented yet.\n\n");
			else if (c == 'Q')
				break;
			else
				printf("Invalid selection. Choose A, B, or Q.\n\n");
		}
	}

	WSACleanup();
	return exitCode;
}
