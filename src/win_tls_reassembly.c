// win_tls_reassembly.c
// Fixed-size pool of reassembly buffers, one per in-progress split ClientHello.
#include "win_tls_reassembly.h"     // Our prototype and TLS_REASM_RESULT_* codes.
#include "win_app_proto_detect.h"   // parseTlsAlpn, run once the record is complete.
#include <string.h>                 // memcpy

#define MAX_TLS_REASM       32      // How many split ClientHellos can be in flight at the same time.
#define MAX_TLS_REASM_BYTES 4096    // Largest ClientHello we will buffer (PQ ClientHellos are ~1.8-2 KB).

// One reassembly buffer, keyed by the TCP 4-tuple of the connection it belongs to.
typedef struct {
	int active;                     // 1 while waiting for more segments, 0 when the slot is free.
	DWORD localIp;                  // Local IPv4 address, network byte order.
	u_short localPort;              // Local TCP port, host byte order.
	DWORD remoteIp;                 // Remote IPv4 address, network byte order.
	u_short remotePort;             // Remote TCP port, host byte order.
	UINT32 nextSeq;                 // TCP sequence number we expect the next segment to start at.
	UINT expectedLen;               // Full TLS record size: 5-byte header + record length field.
	UINT len;                       // Bytes collected in buf so far.
	UINT8 buf[MAX_TLS_REASM_BYTES]; // The ClientHello bytes, in order.
} TlsReasmSlot;

// The pool. static = private to this file. Zero-initialised, so every slot starts inactive.
// Only the sniffer thread touches it, so it needs no lock.
static TlsReasmSlot g_reasm[MAX_TLS_REASM];

int tryReassembleTlsClientHello(DWORD localIp, u_short localPort,
                                DWORD remoteIp, u_short remotePort,
                                UINT32 seqNum, const UINT8* payload, UINT payloadLen,
                                char* outProto, size_t outSize,
                                char* outSni, size_t sniSize) {
	// Step 1: does this segment continue a ClientHello we are already collecting?
	for (int i = 0; i < MAX_TLS_REASM; i++) {
		TlsReasmSlot* s = &g_reasm[i];                  // Shorthand for the current slot.
		if (s->active && s->localIp == localIp && s->localPort == localPort &&
			s->remoteIp == remoteIp && s->remotePort == remotePort) { // Same connection (4-tuple match).
			if (seqNum != s->nextSeq) {
				return TLS_REASM_RESULT_NONE;           // Retransmission or out-of-order: ignore it, keep waiting.
			}
			UINT avail = MAX_TLS_REASM_BYTES - s->len;  // Space left in the buffer.
			UINT toCopy = (payloadLen < avail) ? payloadLen : avail; // Never overflow buf.
			memcpy(s->buf + s->len, payload, toCopy);   // Append this segment's bytes.
			s->len += toCopy;                           // Track how much we have.
			s->nextSeq += payloadLen;                   // Next segment starts right after this one.

			if (s->len >= s->expectedLen || s->len == MAX_TLS_REASM_BYTES) { // Record complete (or buffer full).
				int ok = parseTlsAlpn(s->buf, s->len, outProto, outSize, outSni, sniSize); // Classify the whole record.
				s->active = 0;                          // Free the slot for another connection.
				return ok ? TLS_REASM_RESULT_DONE : TLS_REASM_RESULT_NONE;
			}
			return TLS_REASM_RESULT_BUFFERED;           // Still missing bytes: wait for the next segment.
		}
	}

	// Step 2: is this the FIRST segment of a ClientHello that does not fit in one packet?
	// payload[0] = 0x16 (Handshake record), payload[5] = 0x01 (ClientHello).
	if (payloadLen >= 6 && payload[0] == 0x16 && payload[5] == 0x01) {
		UINT recLen = ((UINT)payload[3] << 8) | payload[4]; // TLS record length from the record header.
		UINT expectedLen = 5 + recLen;                  // Total bytes = 5-byte header + record body.
		if (expectedLen > payloadLen && expectedLen <= MAX_TLS_REASM_BYTES) { // Truncated here, but small enough to buffer.
			int slotIdx = 0;                            // Fallback: evict slot 0 if every slot is busy.
			for (int i = 0; i < MAX_TLS_REASM; i++) {
				if (!g_reasm[i].active) { slotIdx = i; break; } // Prefer the first free slot.
			}
			TlsReasmSlot* s = &g_reasm[slotIdx];        // Claim it.
			s->active = 1;                              // Mark busy.
			s->localIp = localIp;                       // Remember which connection this is.
			s->localPort = localPort;
			s->remoteIp = remoteIp;
			s->remotePort = remotePort;
			s->expectedLen = expectedLen;               // How many bytes make a complete record.
			s->len = payloadLen;                        // We already have this segment's bytes...
			s->nextSeq = seqNum + payloadLen;           // ...so the next segment should start here.
			memcpy(s->buf, payload, payloadLen);        // Save them (payloadLen < expectedLen <= buffer size).
			return TLS_REASM_RESULT_BUFFERED;           // Do not classify yet: ALPN/SNI may be in the next segment.
		}
	}

	return TLS_REASM_RESULT_NONE;                       // Not a split ClientHello: let detectAppProtocol handle it.
}
