// win_tls_reassembly.h
// Stitches together outbound TLS ClientHello records that are split across several
// TCP segments, so ALPN and SNI that land in the 2nd+ segment are not lost.
// Post-quantum key shares (X25519MLKEM768) push ClientHellos past one MSS (~1460 bytes).
// Not thread-safe: call only from the packet sniffer thread.
#pragma once

#include <winsock2.h>           // Before windows.h (see win_app_proto_detect.h).
#include <windows.h>            // DWORD, UINT, UINT8, UINT32.

#define TLS_REASM_RESULT_NONE     0   // Not a split ClientHello (or out-of-order segment): run normal detection.
#define TLS_REASM_RESULT_DONE     1   // A full ClientHello was reassembled and parsed: outProto/outSni are filled.
#define TLS_REASM_RESULT_BUFFERED (-1)// Bytes were buffered; wait for the next segment before classifying.

// Feeds one outbound TCP segment into the reassembler.
// seqNum is the TCP sequence number in host byte order.
// Returns one of the TLS_REASM_RESULT_* values above.
int tryReassembleTlsClientHello(DWORD localIp, u_short localPort,
                                DWORD remoteIp, u_short remotePort,
                                UINT32 seqNum, const UINT8* payload, UINT payloadLen,
                                char* outProto, size_t outSize,
                                char* outSni, size_t sniSize);
