// win_app_proto_detect.c
// Stateless payload classifiers: TLS ClientHello/ServerHello parsing (ALPN + SNI),
// QUIC long-header detection, and plaintext HTTP/SMTP/FTP signatures.
#include "win_app_proto_detect.h"   // Our own prototypes and APP_PROTO_MAX / SNI_MAX.
#include <stdio.h>                  // snprintf
#include <string.h>                 // memcmp, memcpy, strstr

// ---------------------------------------------------------------------------
// parseTlsAlpn
// TLS record layout handled here (all multi-byte integers are big-endian):
//   [0]      record content type   (0x16 = Handshake)
//   [1..2]   record version
//   [3..4]   record length
//   [5]      handshake type        (0x01 = ClientHello, 0x02 = ServerHello)
//   [6..8]   handshake length (24-bit)
//   [9..10]  client/server version
//   [11..42] 32-byte random
//   [43]     session ID length, then the session ID bytes
//   ClientHello: cipher suites (2-byte len + list), compression methods (1-byte len + list)
//   ServerHello: one chosen cipher suite (2 bytes) and one compression method (1 byte)
//   then: extensions block (2-byte total length + list of [type:2][len:2][data])
// ---------------------------------------------------------------------------
int parseTlsAlpn(const UINT8* p, UINT len, char* outProto, size_t outSize,
                 char* outSni, size_t sniSize) {
	if (outSni && sniSize > 0) outSni[0] = '\0';        // Start with an empty SNI so callers never read garbage.

	// 44 bytes is the smallest size that still reaches the session-ID length byte at p[43].
	if (len < 44 || p[0] != 0x16) return 0;             // Too short, or not a TLS Handshake record: not ours.
	UINT8 hsType = p[5];                                // Handshake message type sits right after the 5-byte record header.
	if (hsType != 0x01 && hsType != 0x02) return 0;     // Only ClientHello (0x01) and ServerHello (0x02) carry ALPN/SNI in clear.

	UINT pos = 9 + 2 + 32;                              // Jump over record hdr(5) + handshake hdr(4) + version(2) + random(32) = 43.
	if (pos >= len) return 0;                           // Defensive bounds check (already guaranteed by len >= 44).

	UINT8 sidLen = p[pos];                              // Session ID length (0..32).
	pos += 1 + sidLen;                                  // Skip the length byte and the session ID itself.
	if (pos + 2 > len) return 0;                        // Need at least 2 more bytes for the next length field.

	if (hsType == 0x01) {                               // ClientHello: variable-length cipher and compression lists.
		UINT16 csLen = (p[pos] << 8) | p[pos + 1];      // Cipher-suites list length in bytes (big-endian).
		pos += 2 + csLen;                               // Skip the length field and every offered cipher suite.
		if (pos >= len) return 0;                       // Truncated packet: compression length byte is missing.
		UINT8 cmLen = p[pos];                           // Compression-methods list length (normally 1: "null").
		pos += 1 + cmLen;                               // Skip the length byte and the methods.
	} else {                                            // ServerHello: the server picked exactly one of each.
		pos += 2 + 1;                                   // Skip chosen cipher suite (2) + chosen compression (1).
	}

	if (pos + 2 > len) return 0;                        // No room for the extensions length: no extensions to read.
	UINT16 extTotalLen = (p[pos] << 8) | p[pos + 1];    // Total size of all extensions.
	pos += 2;                                           // Move to the first extension.
	UINT extEnd = (pos + extTotalLen < len) ? (pos + extTotalLen) : len; // Clamp to the captured bytes so we never over-read.

	int sawH2 = 0, sawH1 = 0;                           // Which ALPN protocols were listed.
	while (pos + 4 <= extEnd) {                         // Every extension starts with a 4-byte [type][len] header.
		UINT16 extType = (p[pos] << 8) | p[pos + 1];    // Extension type code.
		UINT16 extLen  = (p[pos + 2] << 8) | p[pos + 3];// Extension body length.
		pos += 4;                                       // Now pointing at the extension body.
		if (pos + extLen > extEnd) break;               // Body runs past what we have: stop, the rest is truncated.

		if (extType == 0x0000 && hsType == 0x01 && extLen >= 5 && outSni && sniSize > 0) {
			// server_name (SNI) extension, only meaningful in a ClientHello.
			// Body: [server_name_list length:2][name_type:1][host_name length:2][host_name bytes]
			if (p[pos + 2] == 0x00) {                   // name_type 0 = host_name (the only type defined).
				UINT16 hostLen = (p[pos + 3] << 8) | p[pos + 4];        // Hostname length.
				if (5 + (UINT)hostLen <= extLen && hostLen > 0) {       // Hostname must fit inside this extension.
					size_t copyLen = (hostLen < sniSize - 1) ? hostLen : (sniSize - 1); // Leave room for '\0'.
					memcpy(outSni, p + pos + 5, copyLen);               // Copy the ASCII hostname.
					outSni[copyLen] = '\0';                             // NUL-terminate it.
				}
			}
		} else if (extType == 0x0010 && extLen > 2) {   // application_layer_protocol_negotiation (ALPN) extension.
			UINT alpnPos = pos + 2;                     // Skip the 2-byte protocol_name_list length.
			UINT alpnEnd = pos + extLen;                // End of this extension's body.
			while (alpnPos < alpnEnd) {                 // Walk the list of [len:1][name] entries.
				UINT8 protoLen = p[alpnPos++];          // Length of this protocol name; advance past it.
				if (alpnPos + protoLen > alpnEnd) break;// Malformed entry: stop.
				if (protoLen == 2 && memcmp(p + alpnPos, "h2", 2) == 0) {
					sawH2 = 1;                          // "h2" = HTTP/2 over TLS.
				}
				if (protoLen >= 7 && memcmp(p + alpnPos, "http/1.", 7) == 0) {
					sawH1 = 1;                          // "http/1.0" or "http/1.1".
				}
				alpnPos += protoLen;                    // Move to the next entry.
			}
		}
		pos += extLen;                                  // Skip to the next extension.
	}

	// Note: in a ClientHello the ALPN list is the client's OFFER (browsers send "h2,http/1.1"),
	// so h2 wins whenever it is offered. Only a TLS 1.2 ServerHello carries the server's actual choice.
	if (sawH2) {
		snprintf(outProto, outSize, "HTTPS (h2)");      // HTTP/2 offered/selected.
		return 1;
	}
	if (sawH1) {
		snprintf(outProto, outSize, "HTTPS (h1)");      // Only HTTP/1.x offered/selected.
		return 1;
	}
	// TLS 1.3 moves the ServerHello's ALPN into the encrypted EncryptedExtensions message, and
	// non-HTTP TLS (e.g. IMAPS) has no HTTP ALPN at all. Report plain "TLS"; the flow cache
	// refuses to let this overwrite an earlier, more specific "HTTPS (...)" label.
	snprintf(outProto, outSize, "TLS");
	return 1;
}

// ---------------------------------------------------------------------------
// detectAppProtocol
// Signature-based classifier: decides the protocol from the first bytes of a payload.
// ---------------------------------------------------------------------------
int detectAppProtocol(int isUdp, const UINT8* payload, UINT len,
                      char* outProto, size_t outSize,
                      char* outSni, size_t sniSize) {
	if (outSni && sniSize > 0) outSni[0] = '\0';        // Only TLS fills SNI; clear it for every other outcome.
	if (len < 4) return 0;                              // Every signature below needs at least 4 bytes.

	if (isUdp) {
		// QUIC long header: first byte has bit 7 (Header Form = long) and bit 6 (Fixed Bit) set.
		// Long headers are only used during the handshake, so this sees new connections only.
		if (len >= 5 && (payload[0] & 0xC0) == 0xC0) {
			UINT32 quicVer = ((UINT32)payload[1] << 24) | ((UINT32)payload[2] << 16) |
			                 ((UINT32)payload[3] << 8)  | (UINT32)payload[4]; // 32-bit version after the flags byte.
			if (quicVer == 0x00000001 || quicVer == 0x6b3343cf) { // RFC 9000 QUIC v1, RFC 9369 QUIC v2.
				snprintf(outProto, outSize, "HTTP/3 (h3)"); // Assumes QUIC carries HTTP/3 (true for browser traffic).
				return 1;
			}
		}
		return 0;                                       // No other UDP protocols are classified.
	}

	// 1. TLS: record type 0x16 (Handshake). parseTlsAlpn decides h2 / h1 / generic TLS and extracts SNI.
	if (payload[0] == 0x16) {
		return parseTlsAlpn(payload, len, outProto, outSize, outSni, sniSize);
	}

	// 2. Cleartext HTTP/2 (h2c): every h2c connection starts with this fixed client preface.
	if (len >= 14 && memcmp(payload, "PRI * HTTP/2.0", 14) == 0) {
		snprintf(outProto, outSize, "HTTP (h2c)");
		return 1;
	}

	// 3. Cleartext HTTP/1.x: a request method (client side) or a status line "HTTP/" (server side).
	if ((len >= 4 && (memcmp(payload, "GET ", 4) == 0 || memcmp(payload, "PUT ", 4) == 0)) ||
		(len >= 5 && (memcmp(payload, "POST ", 5) == 0 || memcmp(payload, "HEAD ", 5) == 0 || memcmp(payload, "HTTP/", 5) == 0))) {
		snprintf(outProto, outSize, "HTTP (h1)");
		return 1;
	}

	// 4. SMTP client commands.
	if ((len >= 5 && (memcmp(payload, "EHLO ", 5) == 0 || memcmp(payload, "HELO ", 5) == 0)) ||
		(len >= 10 && memcmp(payload, "MAIL FROM:", 10) == 0)) {
		snprintf(outProto, outSize, "SMTP");
		return 1;
	}

	// 5. FTP: client login commands...
	if (len >= 5 && (memcmp(payload, "USER ", 5) == 0 || memcmp(payload, "PASS ", 5) == 0)) {
		snprintf(outProto, outSize, "FTP");
		return 1;
	}
	// ...or a server "220 " greeting that mentions FTP (SMTP servers also greet with "220 ").
	if (len >= 4 && memcmp(payload, "220 ", 4) == 0) {
		char banner[65];                                // Up to 64 bytes of banner plus '\0'.
		size_t n = (len < 64) ? len : 64;               // Never copy more than we captured.
		memcpy(banner, payload, n);                     // Payload is not NUL-terminated, so copy it first...
		banner[n] = '\0';                               // ...and terminate it so strstr is safe.
		if (strstr(banner, "FTP") != NULL) {
			snprintf(outProto, outSize, "FTP");
			return 1;
		}
	}

	return 0;                                           // Nothing matched: protocol unknown.
}
