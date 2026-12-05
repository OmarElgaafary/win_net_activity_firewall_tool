// win_flow_cache.h
// Thread-safe table mapping a connection (protocol + local/remote address and port)
// to the application protocol and TLS SNI the sniffer detected for it.
// Written by the sniffer thread, read by main when printing the TCP/UDP tables.
#pragma once

#include <winsock2.h>           // Before windows.h; also defines u_short.
#include <windows.h>            // DWORD, CRITICAL_SECTION.
#include "win_app_proto_detect.h" // APP_PROTO_MAX and SNI_MAX buffer sizes.

// Must be called once before any other flow cache function (initialises the lock).
void flowCacheInit(void);

// Must be called once after the sniffer thread has stopped (destroys the lock).
void flowCacheDestroy(void);

// Records proto/sni for a flow, creating the entry if it is new.
// IPs are in network byte order, ports in host byte order.
// For UDP only isUdp + localPort identify the flow (the UDP table has no remote endpoint).
void updateFlowCache(int isUdp, DWORD localIp, u_short localPort,
                     DWORD remoteIp, u_short remotePort,
                     const char* proto, const char* sni);

// Looks a flow up. Writes its protocol (or "UNKNOWN") to outProto, and its SNI (or "") to outSni.
void lookupFlowProto(int isUdp, DWORD localIp, u_short localPort,
                     DWORD remoteIp, u_short remotePort,
                     char* outProto, size_t outSize,
                     char* outSni, size_t sniSize);
