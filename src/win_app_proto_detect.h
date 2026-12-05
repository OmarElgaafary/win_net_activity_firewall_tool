// win_app_proto_detect.h
// Stateless Layer 7 (application layer) protocol classifiers. Every function here
// looks at ONE buffer of payload bytes and decides what protocol it belongs to.
// None of them keep state between calls (see win_tls_reassembly.h for that).
#pragma once                    // Include this header at most once per translation unit.

#include <winsock2.h>           // Must come before windows.h, otherwise windows.h pulls in the old winsock.h.
#include <windows.h>            // Provides UINT8, UINT, UINT16, UINT32 fixed-width typedefs.

#define APP_PROTO_MAX 24        // Buffer size for a protocol label, e.g. "HTTPS (h2)" plus '\0'.
#define SNI_MAX       256       // Buffer size for a TLS SNI hostname (DNS names are at most 253 chars) plus '\0'.

// Parses a TLS handshake record (ClientHello or ServerHello) that starts at p[0].
// Writes "HTTPS (h2)", "HTTPS (h1)" or "TLS" to outProto, and the SNI hostname (ClientHello only)
// to outSni. Returns 1 if p is a parsable ClientHello/ServerHello, 0 otherwise.
int parseTlsAlpn(const UINT8* p, UINT len,
                 char* outProto, size_t outSize,
                 char* outSni, size_t sniSize);

// Classifies a single TCP or UDP payload by its leading bytes (TLS, QUIC, HTTP, SMTP, FTP).
// Returns 1 and fills outProto (and outSni for TLS) on a match, 0 if the protocol is unknown.
int detectAppProtocol(int isUdp, const UINT8* payload, UINT len,
                      char* outProto, size_t outSize,
                      char* outSni, size_t sniSize);
