/*
 * dtls.h - in-userspace CAPWAP data-channel DTLS 1.2 record layer for capwap-dp.
 *
 * This is the AC-side counterpart to the WTP's in-kernel record layer
 * (freewtp/datapath/dtls.c). It MUST be wire-compatible with it: DTLS 1.2
 * AES-128-GCM (RFC 6347 + RFC 5288/6655), 13-byte header, 8-byte explicit
 * nonce, 16-byte GCM tag, 48-bit sequence + 64-packet anti-replay.
 *
 * The DTLS handshake runs in the Erlang control plane; the negotiated key
 * material is pushed here per-WTP (capwap_dtls_set_keys) over the existing
 * erl_interface command channel. Crypto is OpenSSL EVP (libcrypto).
 */
#ifndef __CAPWAP_DP_DTLS_H
#define __CAPWAP_DP_DTLS_H

#include <stdint.h>
#include <stddef.h>
#include <pthread.h>

#define CW_DTLS_CIPHER_AES128_GCM	0

#define CW_DTLS_KEY_LEN			16	/* AES-128 */
#define CW_DTLS_SALT_LEN		4	/* implicit GCM salt */
#define CW_DTLS_TAG_LEN			16	/* GCM auth tag */
#define CW_DTLS_EXPLICIT_NONCE_LEN	8	/* per-record (epoch||seq) */
#define CW_DTLS_HDR_LEN			13	/* type+ver+epoch+seq+length */
#define CW_DTLS_IV_LEN			12	/* salt(4) || explicit_nonce(8) */

/* Overhead added to every data record: header + explicit nonce + tag = 37. */
#define CW_DTLS_OVERHEAD \
	(CW_DTLS_HDR_LEN + CW_DTLS_EXPLICIT_NONCE_LEN + CW_DTLS_TAG_LEN)

/* Packed 43-byte key material pushed from the control plane (matches the WTP's
 * WTPDP_ATTR_DTLS_KEYMAT): cipher(1) epoch(2 BE) tx_key(16) tx_salt(4)
 * rx_key(16) rx_salt(4). "tx" is the AC's write direction (downlink to WTP). */
#define CW_DTLS_KEYMAT_LEN		43

/*
 * Per-WTP DTLS session, embedded in struct client. Plain data + a replay-window
 * mutex; the OpenSSL EVP contexts are created per-operation inside dtls.c (EVP
 * contexts are not thread-safe and capwap-dp decrypts concurrently in workers).
 */
struct capwap_dtls {
	int		active;		/* 0 = clear-text (default)         */
	uint16_t	epoch;
	uint8_t		tx_key[CW_DTLS_KEY_LEN];	/* AC write (downlink)   */
	uint8_t		tx_salt[CW_DTLS_SALT_LEN];
	uint8_t		rx_key[CW_DTLS_KEY_LEN];	/* WTP write (uplink)    */
	uint8_t		rx_salt[CW_DTLS_SALT_LEN];
	uint64_t	tx_seq;		/* next 48-bit send seq (atomic add) */

	pthread_mutex_t	rx_lock;	/* guards the anti-replay window     */
	uint64_t	rx_top;		/* highest authenticated seq         */
	uint64_t	rx_bitmap;	/* 64-packet window below rx_top     */
};

/* Install / clear / query the per-WTP DTLS session. 0 / -1. */
int  capwap_dtls_set_keys(struct capwap_dtls *d, const uint8_t *keymat, size_t len);
void capwap_dtls_clear(struct capwap_dtls *d);
int  capwap_dtls_active(const struct capwap_dtls *d);

/*
 * Encrypt one CAPWAP data packet (in,inlen) into a complete DTLS record in out
 * (cap >= inlen + CW_DTLS_OVERHEAD). Returns record length or -1.
 */
int capwap_dtls_encrypt(struct capwap_dtls *d,
			const uint8_t *in, unsigned int inlen,
			uint8_t *out, unsigned int outcap);

/*
 * Decrypt a received DTLS record (in,inlen) into CAPWAP plaintext in out
 * (cap >= inlen). Returns plaintext length, or -1 on auth/replay/format error.
 */
int capwap_dtls_decrypt(struct capwap_dtls *d,
			const uint8_t *in, unsigned int inlen,
			uint8_t *out, unsigned int outcap);

/* Per-session init/teardown (mutex lifecycle). */
void capwap_dtls_init(struct capwap_dtls *d);
void capwap_dtls_destroy(struct capwap_dtls *d);

/* Optional self-test (encrypt->decrypt round-trip). 0 = pass. */
int  capwap_dtls_selftest(void);

#endif /* __CAPWAP_DP_DTLS_H */
