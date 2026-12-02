#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <stdio.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

#define MALLOC(x) HeapAlloc(GetProcessHeap(), 0, (x))
#define FREE(x) HeapFree(GetProcessHeap(), 0, (x))

typedef enum {
	PROTO_TCP,
	PROTO_UDP,
	PROTO_BOTH
} ProtocolFlags;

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
	NetworkTables tables;
	DWORD status = getTransportTables(PROTO_BOTH, &tables);

	if (status != NO_ERROR) {
		printf("Failed to get transport tables. Error code: %lu\n", status);
		return 1;
	}

	char localIp[INET_ADDRSTRLEN];
	char remoteIp[INET_ADDRSTRLEN];
	char timeStr[32];
	struct in_addr ipAddr;

	// 1. Print TCP rows
	if (tables.pTcpTable != NULL) {
		printf("=== TCP Connections (%lu) ===\n", tables.pTcpTable->dwNumEntries);
		for (DWORD i = 0; i < tables.pTcpTable->dwNumEntries; i++) {
			MIB_TCPROW_OWNER_MODULE row = tables.pTcpTable->table[i];

			ipAddr.S_un.S_addr = row.dwLocalAddr;
			inet_ntop(AF_INET, &ipAddr, localIp, sizeof(localIp));

			ipAddr.S_un.S_addr = row.dwRemoteAddr;
			inet_ntop(AF_INET, &ipAddr, remoteIp, sizeof(remoteIp));

			u_short localPort = ntohs((u_short)row.dwLocalPort);
			u_short remotePort = ntohs((u_short)row.dwRemotePort);

			formatTimestamp(row.liCreateTimestamp, timeStr, sizeof(timeStr));

			printf("TCP | Local: %-15s:%-5u | Remote: %-15s:%-5u | State: %-11s | PID: %-6lu | Created: %s\n",
				localIp, localPort, remoteIp, remotePort,
				getTcpStateString(row.dwState), row.dwOwningPid, timeStr);
		}
	}

	// 2. Print UDP rows
	if (tables.pUdpTable != NULL) {
		printf("\n=== UDP Endpoints (%lu) ===\n", tables.pUdpTable->dwNumEntries);
		for (DWORD i = 0; i < tables.pUdpTable->dwNumEntries; i++) {
			MIB_UDPROW_OWNER_MODULE row = tables.pUdpTable->table[i];

			ipAddr.S_un.S_addr = row.dwLocalAddr;
			inet_ntop(AF_INET, &ipAddr, localIp, sizeof(localIp));

			u_short localPort = ntohs((u_short)row.dwLocalPort);

			formatTimestamp(row.liCreateTimestamp, timeStr, sizeof(timeStr));

			printf("UDP | Local: %-15s:%-5u | Remote: %-21s | State: %-11s | PID: %-6lu | Created: %s\n",
				localIp, localPort, "N/A", "N/A", row.dwOwningPid, timeStr);
		}
	}

	FreeNetworkTables(&tables);
	return 0;
}