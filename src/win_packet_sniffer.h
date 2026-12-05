// win_packet_sniffer.h
// Background thread that copies every IPv4 TCP/UDP packet via WinDivert (sniff mode,
// so traffic is never blocked or modified), classifies it, and records the result
// in the flow cache. Requires Administrator rights to load the WinDivert driver.
#pragma once

#include <winsock2.h>           // Before windows.h.
#include <windows.h>            // HANDLE.

// Starts the sniffer thread. flowCacheInit() must have been called first.
// Returns the thread handle, or NULL if the thread could not be created.
HANDLE snifferStart(void);

// Signals the sniffer to stop, unblocks it, waits up to 2 s for it to exit,
// and closes hThread. Safe to call with NULL.
void snifferStop(HANDLE hThread);
