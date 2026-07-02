/*
 * dtls_hs.h - AC-side data-channel DTLS 1.2 handshake terminator (capwap-dp).
 */
#ifndef __CAPWAP_DP_DTLS_HS_H
#define __CAPWAP_DP_DTLS_HS_H

#include <stdint.h>
#include <sys/socket.h>

struct client;

/* Feed one received DTLS handshake record (content type 20/21/22) from 'src';
 * drives the per-WTP OpenSSL DTLS server and sends responses out 'fd'. */
void capwap_dtls_hs_feed(int fd, const struct sockaddr *src, socklen_t srclen,
			 const uint8_t *rec, unsigned int len);

/* Try to decrypt an app-data datagram from a source whose handshake completed
 * but which has not been add_wtp'd yet (the bootstrap keepalive). Returns the
 * plaintext length or -1. */
int  capwap_dtls_hs_bootstrap_decrypt(const struct sockaddr *src,
				      const uint8_t *in, unsigned int len,
				      uint8_t *out, unsigned int cap);

/* On add_wtp: move the completed handshake's derived keys into the new client
 * and drop the pending entry. */
void capwap_dtls_hs_claim(const struct sockaddr *src, struct client *wtp);

#endif /* __CAPWAP_DP_DTLS_HS_H */
