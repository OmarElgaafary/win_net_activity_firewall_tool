#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <stdio.h>
#include "win_flow_cache.h"
#include "win_packet_sniffer.h"

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

#define MALLOC(x) HeapAlloc(GetProcessHeap(), 0, (x))
#define FREE(x) HeapFree(GetProcessHeap(), 0, (x))

typedef enum {
	PROTO_TCP,
	PROTO_UDP,
	PROTO_BOTH
} ProtocolFlags;

// Finds IP's PTR record and returns the domain name. If not found, returns "N/A". Skips
void getDomainFromIp(DWORD ipAddrNetOrder, char* outHost, size_t outSize) {
	// Skip 0.0.0.0 (LISTEN sockets) and 127.0.0.1 (loopback)
	if (ipAddrNetOrder == 0 || ipAddrNetOrder == htonl(INADDR_LOOPBACK)) {
		snprintf(outHost, outSize, "N/A");
		return;
	}

	struct sockaddr_in sa = { 0 };
	sa.sin_family = AF_INET;
	sa.sin_addr.S_un.S_addr = ipAddrNetOrder;

	if (getnameinfo((struct sockaddr*)&sa, sizeof(sa),
		outHost, (DWORD)outSize, NULL, 0, NI_NAMEREQD) != 0) {
		snprintf(outHost, outSize, "N/A");
	}
}

typedef struct {
	PMIB_TCPTABLE_OWNER_MODULE pTcpTable;
	PMIB_UDPTABLE_OWNER_MODULE pUdpTable;
} NetworkTables;

void FreeNetworkTables(NetworkTables* tables) {
	if (tables->pTcpTable != NULL) {
		FREE(tables->pTcpTable);
		tables->pTcpTable = NULL;
	}
	if (tables->pUdpTable != NULL) {
		FREE(tables->pUdpTable);
		tables->pUdpTable = NULL;
	}
}

const char* getTcpStateString(DWORD state) {
	switch (state) {
	case MIB_TCP_STATE_CLOSED:     return "CLOSED";
	case MIB_TCP_STATE_LISTEN:     return "LISTEN";
	case MIB_TCP_STATE_SYN_SENT:   return "SYN_SENT";
	case MIB_TCP_STATE_SYN_RCVD:   return "SYN_RCVD";
	case MIB_TCP_STATE_ESTAB:      return "ESTABLISHED";
	case MIB_TCP_STATE_FIN_WAIT1:  return "FIN_WAIT1";
	case MIB_TCP_STATE_FIN_WAIT2:  return "FIN_WAIT2";
	case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
	case MIB_TCP_STATE_CLOSING:    return "CLOSING";
	case MIB_TCP_STATE_LAST_ACK:   return "LAST_ACK";
	case MIB_TCP_STATE_TIME_WAIT:  return "TIME_WAIT";
	case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
	default:                       return "UNKNOWN";
	}
}

void formatTimestamp(LARGE_INTEGER liCreateTimestamp, char* outBuf, size_t bufSize) {
	if (liCreateTimestamp.QuadPart == 0) {
		snprintf(outBuf, bufSize, "N/A");
		return;
	}

	FILETIME ft;
	ft.dwLowDateTime = liCreateTimestamp.LowPart;
	ft.dwHighDateTime = liCreateTimestamp.HighPart;

	SYSTEMTIME stUtc, stLocal;
	FileTimeToSystemTime(&ft, &stUtc);
	SystemTimeToTzSpecificLocalTime(NULL, &stUtc, &stLocal);

	snprintf(outBuf, bufSize, "%04d-%02d-%02d %02d:%02d:%02d",
		stLocal.wYear, stLocal.wMonth, stLocal.wDay,
		stLocal.wHour, stLocal.wMinute, stLocal.wSecond);
}

DWORD getTransportTables(int flags, NetworkTables* refTable) {
	refTable->pTcpTable = NULL;
	refTable->pUdpTable = NULL;

	DWORD dwSize = 0;
	DWORD dwRetVal = 0;

	if (flags == PROTO_TCP || flags == PROTO_BOTH) {
		dwSize = 0;
		dwRetVal = GetExtendedTcpTable(NULL, &dwSize, TRUE, AF_INET, TCP_TABLE_OWNER_MODULE_ALL, 0);

		while (dwRetVal == ERROR_INSUFFICIENT_BUFFER) {
			if (refTable->pTcpTable != NULL)
				FREE(refTable->pTcpTable);

			refTable->pTcpTable = (PMIB_TCPTABLE_OWNER_MODULE)MALLOC(dwSize);
			if (refTable->pTcpTable == NULL) {
				printf("error(getTransportTables): out of memory while allocating heap memory for tcp table\n");
				return ERROR_OUTOFMEMORY;
			}

			dwRetVal = GetExtendedTcpTable(refTable->pTcpTable, &dwSize, TRUE, AF_INET, TCP_TABLE_OWNER_MODULE_ALL, 0);
		}

		if (dwRetVal != NO_ERROR) {
			printf("error(getTransportTables): error occured while fetching tcp table\n");
			FreeNetworkTables(refTable);
			return dwRetVal;
		}
	}

	if (flags == PROTO_UDP || flags == PROTO_BOTH) {
		dwSize = 0;
		dwRetVal = GetExtendedUdpTable(NULL, &dwSize, TRUE, AF_INET, UDP_TABLE_OWNER_MODULE, 0);

		while (dwRetVal == ERROR_INSUFFICIENT_BUFFER) {
			if (refTable->pUdpTable != NULL)
				FREE(refTable->pUdpTable);

			refTable->pUdpTable = (PMIB_UDPTABLE_OWNER_MODULE)MALLOC(dwSize);
			if (refTable->pUdpTable == NULL) {
				printf("error(getTransportTables): out of memory while allocating heap memory for udp table\n");
				return ERROR_OUTOFMEMORY;
			}

			dwRetVal = GetExtendedUdpTable(refTable->pUdpTable, &dwSize, TRUE, AF_INET, UDP_TABLE_OWNER_MODULE, 0);
		}

		if (dwRetVal != NO_ERROR) {
			printf("error(getTransportTables): error occured while fetching udp table\n");
			FreeNetworkTables(refTable);
			return dwRetVal;
		}
	}

	return NO_ERROR;
}

int main() {
	WSADATA wsaData;
	if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
		printf("WSAStartup failed.\n");
		return 1;
	}

	flowCacheInit();
	HANDLE hSniffer = snifferStart();

	printf("Sniffing traffic for 5 seconds to capture TLS/QUIC handshakes...\n");
	Sleep(5000);

	NetworkTables tables;
	DWORD status = getTransportTables(PROTO_BOTH, &tables);

	if (status != NO_ERROR) {
		printf("Failed to get transport tables. Error code: %lu\n", status);
		snifferStop(hSniffer);
		flowCacheDestroy();
		return 1;
	}

	char localIp[INET_ADDRSTRLEN];
	char remoteIp[INET_ADDRSTRLEN];
	char remoteDomain[NI_MAXHOST];
	char timeStr[32];
	char appProto[APP_PROTO_MAX];
	char sni[SNI_MAX];
	struct in_addr ipAddr;

	// 1. Print TCP rows with Remote Domain
	if (tables.pTcpTable != NULL) {
		printf("\n=== TCP Connections (%lu) ===\n", tables.pTcpTable->dwNumEntries);
		for (DWORD i = 0; i < tables.pTcpTable->dwNumEntries; i++) {
			MIB_TCPROW_OWNER_MODULE row = tables.pTcpTable->table[i];

			ipAddr.S_un.S_addr = row.dwLocalAddr;
			inet_ntop(AF_INET, &ipAddr, localIp, sizeof(localIp));

			ipAddr.S_un.S_addr = row.dwRemoteAddr;
			inet_ntop(AF_INET, &ipAddr, remoteIp, sizeof(remoteIp));

			u_short localPort = ntohs((u_short)row.dwLocalPort);
			u_short remotePort = ntohs((u_short)row.dwRemotePort);

			formatTimestamp(row.liCreateTimestamp, timeStr, sizeof(timeStr));
			lookupFlowProto(0, row.dwLocalAddr, localPort, row.dwRemoteAddr, remotePort,
				appProto, sizeof(appProto), sni, sizeof(sni));
			if (sni[0] != '\0') {
				snprintf(remoteDomain, sizeof(remoteDomain), "%s", sni);
			} else {
				getDomainFromIp(row.dwRemoteAddr, remoteDomain, sizeof(remoteDomain));
			}

			printf("TCP | App: %-11s | Local: %-15s:%-5u | Remote: %-15s:%-5u | State: %-11s | PID: %-6lu | Created: %s | Domain: %s\n",
				appProto, localIp, localPort, remoteIp, remotePort,
				getTcpStateString(row.dwState), row.dwOwningPid, timeStr, remoteDomain);
		}
	}

	// 2. Print UDP rows (no remote IP to resolve)
	if (tables.pUdpTable != NULL) {
		printf("\n=== UDP Endpoints (%lu) ===\n", tables.pUdpTable->dwNumEntries);
		for (DWORD i = 0; i < tables.pUdpTable->dwNumEntries; i++) {
			MIB_UDPROW_OWNER_MODULE row = tables.pUdpTable->table[i];

			ipAddr.S_un.S_addr = row.dwLocalAddr;
			inet_ntop(AF_INET, &ipAddr, localIp, sizeof(localIp));

			u_short localPort = ntohs((u_short)row.dwLocalPort);
			formatTimestamp(row.liCreateTimestamp, timeStr, sizeof(timeStr));
			lookupFlowProto(1, row.dwLocalAddr, localPort, 0, 0,
				appProto, sizeof(appProto), sni, sizeof(sni));

			printf("UDP | App: %-11s | Local: %-15s:%-5u | Remote: %-21s | State: %-11s | PID: %-6lu | Created: %s | Domain: N/A\n",
				appProto, localIp, localPort, "N/A", "N/A", row.dwOwningPid, timeStr);
		}
	}

	FreeNetworkTables(&tables);
	snifferStop(hSniffer);
	flowCacheDestroy();
	WSACleanup();
	return 0;
}