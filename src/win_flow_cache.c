// win_flow_cache.c
// Fixed-size array of detected flows, guarded by one critical section.
#include "win_flow_cache.h"     // Our prototypes.
#include <stdio.h>              // snprintf
#include <string.h>             // strcmp, strncmp

#define MAX_FLOWS 2048          // Maximum number of distinct flows remembered (no eviction; enough for a short capture).

// One remembered flow.
typedef struct {
	int isUdp;                  // 1 = UDP flow, 0 = TCP flow.
	DWORD localIp;              // Local IPv4 address, network byte order.
	u_short localPort;          // Local port, host byte order.
	DWORD remoteIp;             // Remote IPv4 address, network byte order (unused for UDP matching).
	u_short remotePort;         // Remote port, host byte order (unused for UDP matching).
	char appProto[APP_PROTO_MAX]; // Detected protocol label, e.g. "HTTPS (h2)", "HTTP/3 (h3)", "UNKNOWN".
	char sni[SNI_MAX];          // TLS SNI hostname from the ClientHello, or "" if none was seen.
} FlowEntry;

static FlowEntry g_flows[MAX_FLOWS];  // The cache itself. static = only this file can touch it directly.
static int g_flowCount = 0;           // Number of used entries in g_flows (entries are never removed).
static CRITICAL_SECTION g_flowLock;   // Serialises access between the sniffer thread (writer) and main (reader).

// True if proto is exactly the generic "TLS" label.
static int isGenericTls(const char* proto) {
	return strcmp(proto, "TLS") == 0;
}

// True if proto is a specific HTTPS label such as "HTTPS (h2)" or "HTTPS (h1)".
static int isSpecificHttps(const char* proto) {
	return strncmp(proto, "HTTPS (", 7) == 0;           // Compare only the 7-char prefix "HTTPS (".
}

// True if entry e belongs to the flow described by the other arguments.
static int flowMatches(const FlowEntry* e, int isUdp, DWORD localIp, u_short localPort,
                       DWORD remoteIp, u_short remotePort) {
	if (e->isUdp != isUdp || e->localPort != localPort) return 0; // Protocol and local port must always match.
	if (isUdp) return 1;                                // UDP: local port alone identifies the endpoint.
	return e->localIp == localIp &&                     // TCP: the full 4-tuple must match.
	       e->remoteIp == remoteIp &&
	       e->remotePort == remotePort;
}

void flowCacheInit(void) {
	InitializeCriticalSection(&g_flowLock);             // Create the lock before either thread uses the cache.
}

void flowCacheDestroy(void) {
	DeleteCriticalSection(&g_flowLock);                 // Free the lock's kernel resources.
}

void updateFlowCache(int isUdp, DWORD localIp, u_short localPort,
                     DWORD remoteIp, u_short remotePort,
                     const char* proto, const char* sni) {
	EnterCriticalSection(&g_flowLock);                  // Take exclusive access.
	for (int i = 0; i < g_flowCount; i++) {             // Linear search for an existing entry.
		if (flowMatches(&g_flows[i], isUdp, localIp, localPort, remoteIp, remotePort)) {
			// Update the label, unless that would downgrade "HTTPS (h2|h1)" to plain "TLS".
			// (A TLS 1.3 ServerHello hides ALPN and always parses as "TLS".)
			if (proto && proto[0] &&
				!(isGenericTls(proto) && isSpecificHttps(g_flows[i].appProto))) {
				snprintf(g_flows[i].appProto, sizeof(g_flows[i].appProto), "%s", proto);
			}
			if (sni && sni[0] && g_flows[i].sni[0] == '\0') { // SNI is write-once: keep the first hostname seen.
				snprintf(g_flows[i].sni, sizeof(g_flows[i].sni), "%s", sni);
			}
			LeaveCriticalSection(&g_flowLock);          // Release before returning.
			return;
		}
	}
	if (g_flowCount < MAX_FLOWS) {                      // New flow and the table still has room.
		FlowEntry* e = &g_flows[g_flowCount++];         // Take the next free entry.
		e->isUdp = isUdp;                               // Store the key fields...
		e->localIp = localIp;
		e->localPort = localPort;
		e->remoteIp = remoteIp;
		e->remotePort = remotePort;
		snprintf(e->appProto, sizeof(e->appProto), "%s", (proto && proto[0]) ? proto : "UNKNOWN"); // ...and the label.
		if (sni && sni[0]) {
			snprintf(e->sni, sizeof(e->sni), "%s", sni); // Store the SNI if we have one...
		} else {
			e->sni[0] = '\0';                           // ...otherwise leave it empty.
		}
	}                                                   // If the table is full, the flow is silently dropped.
	LeaveCriticalSection(&g_flowLock);                  // Release the lock.
}

void lookupFlowProto(int isUdp, DWORD localIp, u_short localPort,
                     DWORD remoteIp, u_short remotePort,
                     char* outProto, size_t outSize,
                     char* outSni, size_t sniSize) {
	snprintf(outProto, outSize, "UNKNOWN");             // Default answer if the flow was never classified.
	if (outSni && sniSize > 0) outSni[0] = '\0';        // Default: no SNI.
	EnterCriticalSection(&g_flowLock);                  // The sniffer thread may be writing right now.
	for (int i = 0; i < g_flowCount; i++) {
		if (flowMatches(&g_flows[i], isUdp, localIp, localPort, remoteIp, remotePort)) {
			snprintf(outProto, outSize, "%s", g_flows[i].appProto); // Copy out the label (copy, so no pointer escapes the lock).
			if (outSni && sniSize > 0 && g_flows[i].sni[0] != '\0') {
				snprintf(outSni, sniSize, "%s", g_flows[i].sni);    // Copy out the SNI if one was recorded.
			}
			break;                                      // First match wins.
		}
	}
	LeaveCriticalSection(&g_flowLock);
}
