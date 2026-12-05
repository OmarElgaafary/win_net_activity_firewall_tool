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

	if (getnameinfo((struct sockaddr*)&sa, sizeof(sa), outHost, (DWORD)outSize, NULL, 0, NI_NAMEREQD) != 0) {
		snprintf(outHost, outSize, "N/A");
	}
}

void getDomainFromIp6(const UCHAR ip6Addr[16], char* outHost, size_t outSize) {
	struct sockaddr_in6 sa = { 0 };
	sa.sin6_family = AF_INET6;
	memcpy(sa.sin6_addr.u.Byte, ip6Addr, 16);

	if (IN6_IS_ADDR_UNSPECIFIED(&sa.sin6_addr) || IN6_IS_ADDR_LOOPBACK(&sa.sin6_addr)) {
		snprintf(outHost, outSize, "N/A");
		return;
	}

	if (getnameinfo((struct sockaddr*)&sa, sizeof(sa), outHost, (DWORD)outSize, NULL, 0, NI_NAMEREQD) != 0) {
		snprintf(outHost, outSize, "N/A");
	}
}

typedef struct {
	PMIB_TCPTABLE_OWNER_MODULE pTcpTable;
	PMIB_UDPTABLE_OWNER_MODULE pUdpTable;
	PMIB_TCP6TABLE_OWNER_MODULE pTcp6Table;
	PMIB_UDP6TABLE_OWNER_MODULE pUdp6Table;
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
	if (tables->pTcp6Table != NULL) {
		FREE(tables->pTcp6Table);
		tables->pTcp6Table = NULL;
	}
	if (tables->pUdp6Table != NULL) {
		FREE(tables->pUdp6Table);
		tables->pUdp6Table = NULL;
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

	snprintf(outBuf, bufSize, "%04d-%02d-%02d %02d:%02d:%02d", stLocal.wYear, stLocal.wMonth, stLocal.wDay, stLocal.wHour, stLocal.wMinute, stLocal.wSecond);
}

DWORD getTransportTables(int flags, NetworkTables* refTable) {
	refTable->pTcpTable = NULL;
	refTable->pUdpTable = NULL;
	refTable->pTcp6Table = NULL;
	refTable->pUdp6Table = NULL;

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

		// IPv6 TCP table
		dwSize = 0;
		dwRetVal = GetExtendedTcpTable(NULL, &dwSize, TRUE, AF_INET6, TCP_TABLE_OWNER_MODULE_ALL, 0);

		while (dwRetVal == ERROR_INSUFFICIENT_BUFFER) {
			if (refTable->pTcp6Table != NULL)
				FREE(refTable->pTcp6Table);

			refTable->pTcp6Table = (PMIB_TCP6TABLE_OWNER_MODULE)MALLOC(dwSize);
			if (refTable->pTcp6Table == NULL) {
				FreeNetworkTables(refTable);
				return ERROR_OUTOFMEMORY;
			}

			dwRetVal = GetExtendedTcpTable(refTable->pTcp6Table, &dwSize, TRUE, AF_INET6, TCP_TABLE_OWNER_MODULE_ALL, 0);
		}

		if (dwRetVal != NO_ERROR && dwRetVal != ERROR_NOT_SUPPORTED) {
			if (refTable->pTcp6Table != NULL) {
				FREE(refTable->pTcp6Table);
				refTable->pTcp6Table = NULL;
			}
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
				FreeNetworkTables(refTable);
				return ERROR_OUTOFMEMORY;
			}

			dwRetVal = GetExtendedUdpTable(refTable->pUdpTable, &dwSize, TRUE, AF_INET, UDP_TABLE_OWNER_MODULE, 0);
		}

		if (dwRetVal != NO_ERROR) {
			printf("error(getTransportTables): error occured while fetching udp table\n");
			FreeNetworkTables(refTable);
			return dwRetVal;
		}

		// IPv6 UDP table
		dwSize = 0;
		dwRetVal = GetExtendedUdpTable(NULL, &dwSize, TRUE, AF_INET6, UDP_TABLE_OWNER_MODULE, 0);

		while (dwRetVal == ERROR_INSUFFICIENT_BUFFER) {
			if (refTable->pUdp6Table != NULL)
				FREE(refTable->pUdp6Table);

			refTable->pUdp6Table = (PMIB_UDP6TABLE_OWNER_MODULE)MALLOC(dwSize);
			if (refTable->pUdp6Table == NULL) {
				FreeNetworkTables(refTable);
				return ERROR_OUTOFMEMORY;
			}

			dwRetVal = GetExtendedUdpTable(refTable->pUdp6Table, &dwSize, TRUE, AF_INET6, UDP_TABLE_OWNER_MODULE, 0);
		}

		if (dwRetVal != NO_ERROR && dwRetVal != ERROR_NOT_SUPPORTED) {
			if (refTable->pUdp6Table != NULL) {
				FREE(refTable->pUdp6Table);
				refTable->pUdp6Table = NULL;
			}
		}
	}

	return NO_ERROR;
}
