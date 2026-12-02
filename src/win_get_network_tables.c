#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <stdio.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

#define MALLOC(x) HeapAlloc(GetProcessHeap(), 0, (x))
#define FREE(x) HeapFree(GetProcessHeap(), 0, (x))

// docs : https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-gettcptable

typedef enum {
	PROTO_TCP,
	PROTO_UDP,
	PROTO_BOTH
} ProtocolFlags;

typedef struct {
	PMIB_TCPTABLE_OWNER_PID pTcpTable;
	PMIB_UDPTABLE_OWNER_PID pUdpTable;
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

DWORD getTransportTables(int flags, NetworkTables* refTable) {
	// Ensure input table is empty
	refTable->pTcpTable = NULL;
	refTable->pUdpTable = NULL;

	// Initalize table, size, return value
	DWORD dwSize = 0;
	DWORD dwRetVal = 0;

	// arrays for holding ip addresses, 128 bytes is for cushioning
	char szIPAddrLocal[128];
	char szIPAddrRemote[128];

	struct in_addr IPAddr;

	// Get TCP Table

	if (flags == PROTO_TCP || flags == PROTO_BOTH) {
		// First call to GetExtendedTCPTables is used
		// to measure how big the current TCP connection
		// Table is and copies that values to dwSize and returns
		// a guaranteed ERROR_INSUFFICIENT_BUFFER since the size is set to 0

		dwSize = 0;
		dwRetVal = GetExtendedTcpTable(NULL, &dwSize, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);

		// dwSize contains resize, redo inside while statement
		while (dwRetVal == ERROR_INSUFFICIENT_BUFFER) {
			if (refTable->pTcpTable != NULL)
				FREE(refTable->pTcpTable);

			// Now dwSize contains current size allocate heap memory to dest tcpTable
			refTable->pTcpTable = (PMIB_TCPTABLE_OWNER_PID)MALLOC(dwSize);
			if (refTable->pTcpTable == NULL) {
				printf("error(getTransportTables): out of memory while allocating heap memory for tcp table\n");
				return ERROR_OUTOFMEMORY;
			}

			dwRetVal = GetExtendedTcpTable(refTable->pTcpTable, &dwSize, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
		}

		if (dwRetVal != NO_ERROR) {
			printf("error(getTransportTables): error occured while fetching tcp table");
			FreeNetworkTables(refTable);
			return dwRetVal;
		}
	}

	if (flags == PROTO_UDP || flags == PROTO_BOTH) {
		dwSize = 0;
		dwRetVal = GetExtendedUdpTable(NULL, &dwSize, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0);

		// dwSize contains resize, redo inside while statement
		while (dwRetVal == ERROR_INSUFFICIENT_BUFFER) {
			if (refTable->pUdpTable != NULL)
				FREE(refTable->pUdpTable);

			// Now dwSize contains current size allocate heap memory to dest udpTable
			refTable->pUdpTable = (PMIB_UDPTABLE_OWNER_PID)MALLOC(dwSize);
			if (refTable->pUdpTable == NULL) {
				printf("error(getTransportTables): out of memory while allocating heap memory for udp table\n");
				return ERROR_OUTOFMEMORY;
			}

			dwRetVal = GetExtendedUdpTable(refTable->pUdpTable, &dwSize, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0);
		}

		if (dwRetVal != NO_ERROR) {
			printf("error(getTransportTables): error occured while fetching udp table");
			FreeNetworkTables(refTable);
			return dwRetVal;
		}
	}

	return NO_ERROR;
}

int main() {
	// TODO : Network
	// Domain Name, Ports, Application Layer Protocol, Conenction status and timestamp
	NetworkTables tables;
	DWORD status = getTransportTables(PROTO_BOTH, &tables);

	if (status != NO_ERROR) {
		printf("Failed to get transport tables. Error code: %lu\n", status);
		return 1;
	}

	char localIp[INET_ADDRSTRLEN];
	char remoteIp[INET_ADDRSTRLEN];
	struct in_addr ipAddr;

	// 1. Print TCP rows (Protocol, Local IP, Remote IP, PID)
	if (tables.pTcpTable != NULL) {
		printf("=== TCP Connections (%lu) ===\n", tables.pTcpTable->dwNumEntries);
		for (DWORD i = 0; i < tables.pTcpTable->dwNumEntries; i++) {
			MIB_TCPROW_OWNER_PID row = tables.pTcpTable->table[i];

			ipAddr.S_un.S_addr = row.dwLocalAddr;
			inet_ntop(AF_INET, &ipAddr, localIp, sizeof(localIp));

			ipAddr.S_un.S_addr = row.dwRemoteAddr;
			inet_ntop(AF_INET, &ipAddr, remoteIp, sizeof(remoteIp));

			u_short localPort = ntohs((u_short)row.dwLocalPort);
			u_short remotePort = ntohs((u_short)row.dwRemotePort);

			printf("TCP | Local: %-15s:%-5u | Remote: %-15s:%-5u | PID: %lu\n",
				localIp, localPort, remoteIp, remotePort, row.dwOwningPid);
		}
	}

	// 2. Print UDP rows (Protocol, Local IP, PID)
	if (tables.pUdpTable != NULL) {
		printf("\n=== UDP Endpoints (%lu) ===\n", tables.pUdpTable->dwNumEntries);
		for (DWORD i = 0; i < tables.pUdpTable->dwNumEntries; i++) {
			MIB_UDPROW_OWNER_PID row = tables.pUdpTable->table[i];

			ipAddr.S_un.S_addr = row.dwLocalAddr;
			inet_ntop(AF_INET, &ipAddr, localIp, sizeof(localIp));

			u_short localPort = ntohs((u_short)row.dwLocalPort);

			printf("UDP | Local: %-15s:%-5u | Remote: %-21s | PID: %lu\n",
				localIp, localPort, "N/A", row.dwOwningPid);
		}
	}

	// 3. Free allocated heap memory
	FreeNetworkTables(&tables);
	return 0;
}