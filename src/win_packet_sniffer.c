// win_packet_sniffer.c
// WinDivert capture loop: receive packet -> parse headers -> classify payload -> update flow cache.
#include "win_packet_sniffer.h"     // Our prototypes.
#include "win_app_proto_detect.h"   // detectAppProtocol, APP_PROTO_MAX, SNI_MAX.
#include "win_tls_reassembly.h"     // tryReassembleTlsClientHello.
#include "win_flow_cache.h"         // updateFlowCache.
#include <stdio.h>                  // printf
#include "windivert.h"              // WinDivertOpen/Recv/Shutdown/Close and header structs.

#pragma comment(lib, "WinDivert.lib") // Link against WinDivert's import library (WinDivert.dll at run time).

static volatile LONG g_running = 1;                 // 1 while the capture loop should keep going; set to 0 to stop.
static HANDLE g_wdHandle = INVALID_HANDLE_VALUE;    // Open WinDivert handle, published so snifferStop can unblock Recv.

static DWORD WINAPI PacketSnifferThread(LPVOID lpParam) {
	(void)lpParam;                                      // Thread parameter unused; silences the unused-variable warning.

	// Open a WinDivert handle at the network layer:
	//   filter "ip and (tcp or udp)"  - IPv4 TCP and UDP only (IPv6 is not captured)
	//   priority 0                    - default
	//   WINDIVERT_FLAG_SNIFF          - get a COPY of each packet; the original continues untouched
	HANDLE handle = WinDivertOpen("ip and (tcp or udp)", WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_SNIFF);
	if (handle == INVALID_HANDLE_VALUE) {
		printf("WinDivertOpen failed (Error %lu). Run as Administrator.\n", GetLastError()); // Usually ERROR_ACCESS_DENIED (5).
		return 1;                                       // Thread exits; every row will print "UNKNOWN".
	}
	g_wdHandle = handle;                                // Publish the handle so snifferStop can shut it down.

	UINT8 packet[65535];                                // Receive buffer: the largest possible IPv4 packet.
	UINT packetLen;                                     // Bytes actually received.
	WINDIVERT_ADDRESS addr;                             // Metadata for the packet (direction, interface, ...).

	// InterlockedCompareExchange(&x, 1, 1) is an atomic read of x (it only writes 1 if x is already 1).
	while (InterlockedCompareExchange(&g_running, 1, 1)) {
		if (!WinDivertRecv(handle, packet, sizeof(packet), &packetLen, &addr)) { // Blocks until a packet arrives.
			if (!InterlockedCompareExchange(&g_running, 1, 1)) break; // Recv failed because we are shutting down.
			continue;                                   // Transient failure: try again.
		}

		PWINDIVERT_IPHDR ipHdr = NULL;                  // IPv4 header, if present.
		PWINDIVERT_TCPHDR tcpHdr = NULL;                // TCP header, if this is TCP.
		PWINDIVERT_UDPHDR udpHdr = NULL;                // UDP header, if this is UDP.
		PVOID payload = NULL;                           // Start of the application-layer bytes.
		UINT payloadLen = 0;                            // Number of application-layer bytes.

		// Split the raw packet into header pointers + payload (NULLs = fields we do not need: IPv6, ICMP, ...).
		WinDivertHelperParsePacket(packet, packetLen, &ipHdr, NULL, NULL, NULL, NULL,
		                           &tcpHdr, &udpHdr, &payload, &payloadLen, NULL, NULL);

		if (!ipHdr || !payload || payloadLen == 0) continue; // Skip non-IPv4 and empty packets (bare ACKs, SYNs, ...).
		int isUdp = (udpHdr != NULL);                   // Transport protocol.
		if (!isUdp && !tcpHdr) continue;                // Neither TCP nor UDP parsed: skip.

		// Normalise to local/remote. Outbound: we are the source. Inbound: we are the destination.
		DWORD localIp   = addr.Outbound ? ipHdr->SrcAddr : ipHdr->DstAddr;   // Network byte order (same as the IP Helper tables).
		DWORD remoteIp  = addr.Outbound ? ipHdr->DstAddr : ipHdr->SrcAddr;
		u_short srcPort = isUdp ? ntohs(udpHdr->SrcPort) : ntohs(tcpHdr->SrcPort); // Ports converted to host order.
		u_short dstPort = isUdp ? ntohs(udpHdr->DstPort) : ntohs(tcpHdr->DstPort);
		u_short localPort  = addr.Outbound ? srcPort : dstPort;
		u_short remotePort = addr.Outbound ? dstPort : srcPort;

		char detected[APP_PROTO_MAX] = { 0 };           // Protocol label produced by the classifiers.
		char sni[SNI_MAX] = { 0 };                      // SNI hostname produced by the TLS parser.

		// Outbound TCP may be part of a ClientHello split over several segments: try reassembly first.
		if (!isUdp && addr.Outbound) {
			int reasm = tryReassembleTlsClientHello(
				localIp, localPort, remoteIp, remotePort,
				ntohl(tcpHdr->SeqNum), (const UINT8*)payload, payloadLen, // Sequence number in host order.
				detected, sizeof(detected), sni, sizeof(sni));
			if (reasm == TLS_REASM_RESULT_BUFFERED) {
				continue;                               // Waiting for the rest of the ClientHello.
			}
			if (reasm == TLS_REASM_RESULT_DONE) {
				updateFlowCache(0, localIp, localPort, remoteIp, remotePort, detected, sni); // Record the reassembled result.
				continue;                               // This packet is fully handled.
			}
			// TLS_REASM_RESULT_NONE: fall through to single-packet detection.
		}

		// Single-packet classification (TLS that fits in one segment, QUIC, HTTP, SMTP, FTP).
		if (detectAppProtocol(isUdp, (const UINT8*)payload, payloadLen,
		                      detected, sizeof(detected), sni, sizeof(sni))) {
			updateFlowCache(isUdp, localIp, localPort, remoteIp, remotePort, detected, sni);
		}
	}

	g_wdHandle = INVALID_HANDLE_VALUE;                  // Un-publish before closing so nobody shuts down a dead handle.
	WinDivertClose(handle);                             // Release the driver handle.
	return 0;
}

HANDLE snifferStart(void) {
	InterlockedExchange(&g_running, 1);                 // Allow the loop to run (also allows a restart after a stop).
	return CreateThread(NULL, 0, PacketSnifferThread, NULL, 0, NULL); // Default security, default stack, start now.
}

void snifferStop(HANDLE hThread) {
	InterlockedExchange(&g_running, 0);                 // Ask the loop to exit after its current iteration.
	if (g_wdHandle != INVALID_HANDLE_VALUE) {
		WinDivertShutdown(g_wdHandle, WINDIVERT_SHUTDOWN_BOTH); // Makes the blocked WinDivertRecv return FALSE.
	}
	if (hThread) {
		WaitForSingleObject(hThread, 2000);             // Give the thread up to 2 s to finish.
		CloseHandle(hThread);                           // Release our reference to the thread object.
	}
}
