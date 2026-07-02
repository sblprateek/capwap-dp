/*
 * dtls.c - AC-side CAPWAP data-channel DTLS 1.2 record layer (OpenSSL EVP).
 *
 * Wire-compatible counterpart to the WTP's in-kernel record layer
 * (freewtp/datapath/dtls.c). Keep the two in lockstep:
 *
 *   record  = type(1)=0x17 | ver(2)=0xFEFD | epoch(2 BE) | seq(6 BE=48-bit) |
 *             length(2 BE = 8 + ctlen + 16) | explicit_nonce(8) | ct | tag(16)
 *   AAD(13) = epoch(2) | seq(6) | 0x17 | 0xFE 0xFD | plaintext_len(2)
 *   IV(12)  = salt(4) | explicit_nonce(8);  explicit_nonce = epoch(2) | seq(6)
 *
 * AES-128-GCM. 48-bit tx sequence (atomic), 64-packet anti-replay (checked
 * before auth, marked after good auth) per RFC 6347 / 4303.
 */
#include <string.h>
#include <stdio.h>

#include <openssl/evp.h>

#include "dtls.h"

#define DTLS_CT_APPLICATION_DATA	0x17
#define DTLS_VERSION_1_2_HI		0xfe
#define DTLS_VERSION_1_2_LO		0xfd

#define DTLS_SEQ48_MASK			0x0000ffffffffffffULL
#define DTLS_REPLAY_WINDOW		64

static inline void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static inline void put48(uint8_t *p, uint64_t v)
{
	p[0] = (uint8_t)(v >> 40);
	p[1] = (uint8_t)(v >> 32);
	p[2] = (uint8_t)(v >> 24);
	p[3] = (uint8_t)(v >> 16);
	p[4] = (uint8_t)(v >> 8);
	p[5] = (uint8_t)v;
}

static inline uint64_t get48(const uint8_t *p)
{
	return ((uint64_t)p[0] << 40) | ((uint64_t)p[1] << 32) |
	       ((uint64_t)p[2] << 24) | ((uint64_t)p[3] << 16) |
	       ((uint64_t)p[4] << 8)  |  (uint64_t)p[5];
}

/* 13-byte GCM AAD: epoch(2) | seq(6) | type | version | plaintext_len. */
static void dtls_build_aad(uint8_t aad[CW_DTLS_HDR_LEN], uint16_t epoch,
			   uint64_t seq, unsigned int plaintext_len)
{
	put16(aad, epoch);
	put48(aad + 2, seq);
	aad[8]  = DTLS_CT_APPLICATION_DATA;
	aad[9]  = DTLS_VERSION_1_2_HI;
	aad[10] = DTLS_VERSION_1_2_LO;
	put16(aad + 11, (uint16_t)plaintext_len);
}

/* IV(12) = salt(4) || explicit_nonce(8); explicit_nonce = epoch || seq. */
static void dtls_build_iv(uint8_t iv[CW_DTLS_IV_LEN],
			  const uint8_t salt[CW_DTLS_SALT_LEN],
			  uint16_t epoch, uint64_t seq)
{
	memcpy(iv, salt, CW_DTLS_SALT_LEN);
	put16(iv + CW_DTLS_SALT_LEN, epoch);
	put48(iv + CW_DTLS_SALT_LEN + 2, seq);
}

void capwap_dtls_init(struct capwap_dtls *d)
{
	memset(d, 0, sizeof(*d));
	pthread_mutex_init(&d->rx_lock, NULL);
}

void capwap_dtls_destroy(struct capwap_dtls *d)
{
	d->active = 0;
	pthread_mutex_destroy(&d->rx_lock);
}

int capwap_dtls_active(const struct capwap_dtls *d)
{
	/* read the publish flag with acquire ordering vs set_keys */
	return __atomic_load_n(&d->active, __ATOMIC_ACQUIRE);
}

int capwap_dtls_set_keys(struct capwap_dtls *d, const uint8_t *km, size_t len)
{
	if (len != CW_DTLS_KEYMAT_LEN || km[0] != CW_DTLS_CIPHER_AES128_GCM)
		return -1;

	__atomic_store_n(&d->active, 0, __ATOMIC_RELEASE);	/* quiesce */

	d->epoch = ((uint16_t)km[1] << 8) | km[2];
	memcpy(d->tx_key,  km + 3,  CW_DTLS_KEY_LEN);
	memcpy(d->tx_salt, km + 19, CW_DTLS_SALT_LEN);
	memcpy(d->rx_key,  km + 23, CW_DTLS_KEY_LEN);
	memcpy(d->rx_salt, km + 39, CW_DTLS_SALT_LEN);
	__atomic_store_n(&d->tx_seq, 0, __ATOMIC_RELAXED);

	pthread_mutex_lock(&d->rx_lock);
	d->rx_top = 0;
	d->rx_bitmap = 0;
	pthread_mutex_unlock(&d->rx_lock);

	__atomic_store_n(&d->active, 1, __ATOMIC_RELEASE);
	return 0;
}

void capwap_dtls_clear(struct capwap_dtls *d)
{
	__atomic_store_n(&d->active, 0, __ATOMIC_RELEASE);
}

/* return 1 = replay/old (reject), 0 = ok to accept (caller marks after auth) */
static int dtls_replay_check(struct capwap_dtls *d, uint64_t seq)
{
	int rc = 0;

	pthread_mutex_lock(&d->rx_lock);
	if (seq <= d->rx_top) {
		if (d->rx_top - seq >= DTLS_REPLAY_WINDOW ||
		    (d->rx_bitmap & (1ULL << (d->rx_top - seq))))
			rc = 1;
	}
	pthread_mutex_unlock(&d->rx_lock);
	return rc;
}

static void dtls_replay_mark(struct capwap_dtls *d, uint64_t seq)
{
	pthread_mutex_lock(&d->rx_lock);
	if (seq > d->rx_top) {
		uint64_t shift = seq - d->rx_top;

		if (shift >= DTLS_REPLAY_WINDOW)
			d->rx_bitmap = 0;
		else
			d->rx_bitmap <<= shift;
		d->rx_bitmap |= 1ULL;
		d->rx_top = seq;
	} else if (d->rx_top - seq < DTLS_REPLAY_WINDOW) {
		d->rx_bitmap |= (1ULL << (d->rx_top - seq));
	}
	pthread_mutex_unlock(&d->rx_lock);
}

static int gcm_seal(const uint8_t *key, const uint8_t *iv,
		    const uint8_t *aad, int aadlen,
		    const uint8_t *pt, int ptlen,
		    uint8_t *ct, uint8_t *tag)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int len, ok = -1;

	if (!ctx)
		return -1;
	if (EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) != 1 ||
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, CW_DTLS_IV_LEN, NULL) != 1 ||
	    EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1 ||
	    EVP_EncryptUpdate(ctx, NULL, &len, aad, aadlen) != 1 ||
	    EVP_EncryptUpdate(ctx, ct, &len, pt, ptlen) != 1 ||
	    EVP_EncryptFinal_ex(ctx, ct + len, &len) != 1 ||
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, CW_DTLS_TAG_LEN, tag) != 1)
		goto out;
	ok = 0;
out:
	EVP_CIPHER_CTX_free(ctx);
	return ok;
}

static int gcm_open(const uint8_t *key, const uint8_t *iv,
		    const uint8_t *aad, int aadlen,
		    const uint8_t *ct, int ctlen,
		    const uint8_t *tag, uint8_t *pt)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int len, ok = -1;

	if (!ctx)
		return -1;
	if (EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) != 1 ||
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, CW_DTLS_IV_LEN, NULL) != 1 ||
	    EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1 ||
	    EVP_DecryptUpdate(ctx, NULL, &len, aad, aadlen) != 1 ||
	    EVP_DecryptUpdate(ctx, pt, &len, ct, ctlen) != 1 ||
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, CW_DTLS_TAG_LEN, (void *)tag) != 1)
		goto out;
	if (EVP_DecryptFinal_ex(ctx, pt + len, &len) != 1)	/* tag check */
		goto out;
	ok = 0;
out:
	EVP_CIPHER_CTX_free(ctx);
	return ok;
}

int capwap_dtls_encrypt(struct capwap_dtls *d,
			const uint8_t *in, unsigned int inlen,
			uint8_t *out, unsigned int outcap)
{
	uint8_t aad[CW_DTLS_HDR_LEN];
	uint8_t iv[CW_DTLS_IV_LEN];
	uint16_t epoch;
	uint64_t seq;
	uint8_t *nonce, *ct, *tag;

	if (!capwap_dtls_active(d))
		return -1;
	if (outcap < inlen + CW_DTLS_OVERHEAD)
		return -1;

	epoch = d->epoch;
	seq = __atomic_fetch_add(&d->tx_seq, 1, __ATOMIC_RELAXED) & DTLS_SEQ48_MASK;

	/* record header */
	out[0] = DTLS_CT_APPLICATION_DATA;
	out[1] = DTLS_VERSION_1_2_HI;
	out[2] = DTLS_VERSION_1_2_LO;
	put16(out + 3, epoch);
	put48(out + 5, seq);
	put16(out + 11, (uint16_t)(CW_DTLS_EXPLICIT_NONCE_LEN + inlen + CW_DTLS_TAG_LEN));

	nonce = out + CW_DTLS_HDR_LEN;			/* 8B explicit nonce */
	put16(nonce, epoch);
	put48(nonce + 2, seq);

	ct  = nonce + CW_DTLS_EXPLICIT_NONCE_LEN;
	tag = ct + inlen;

	dtls_build_aad(aad, epoch, seq, inlen);
	dtls_build_iv(iv, d->tx_salt, epoch, seq);

	if (gcm_seal(d->tx_key, iv, aad, CW_DTLS_HDR_LEN, in, inlen, ct, tag) != 0)
		return -1;

	return (int)(inlen + CW_DTLS_OVERHEAD);
}

int capwap_dtls_decrypt(struct capwap_dtls *d,
			const uint8_t *in, unsigned int inlen,
			uint8_t *out, unsigned int outcap)
{
	uint8_t aad[CW_DTLS_HDR_LEN];
	uint8_t iv[CW_DTLS_IV_LEN];
	uint16_t epoch;
	uint64_t seq;
	unsigned int plen;
	const uint8_t *ct, *tag;

	if (!capwap_dtls_active(d))
		return -1;
	if (inlen < CW_DTLS_OVERHEAD || in[0] != DTLS_CT_APPLICATION_DATA)
		return -1;

	epoch = ((uint16_t)in[3] << 8) | in[4];
	seq = get48(in + 5);
	plen = inlen - CW_DTLS_OVERHEAD;

	if (epoch != d->epoch)			/* rekey/epoch handling = later */
		return -1;
	if (outcap < plen)
		return -1;
	if (dtls_replay_check(d, seq))		/* reject replays before auth */
		return -1;

	ct  = in + CW_DTLS_HDR_LEN + CW_DTLS_EXPLICIT_NONCE_LEN;
	tag = ct + plen;

	dtls_build_aad(aad, epoch, seq, plen);
	dtls_build_iv(iv, d->rx_salt, epoch, seq);

	if (gcm_open(d->rx_key, iv, aad, CW_DTLS_HDR_LEN, ct, plen, tag, out) != 0)
		return -1;

	dtls_replay_mark(d, seq);		/* mark seen AFTER good auth */
	return (int)plen;
}

/* --- self-test: encrypt -> decrypt round-trip with symmetric keys --- */
int capwap_dtls_selftest(void)
{
	struct capwap_dtls a, b;
	uint8_t km[CW_DTLS_KEYMAT_LEN];
	uint8_t pt[] = "capwap-dp DTLS record self-test payload 0123456789";
	uint8_t rec[256], dec[256];
	int rc = -1, rlen, dlen, i;

	memset(km, 0, sizeof(km));
	km[0] = CW_DTLS_CIPHER_AES128_GCM;
	km[1] = 0; km[2] = 1;				/* epoch 1 */
	for (i = 0; i < CW_DTLS_KEY_LEN; i++) {
		km[3 + i]  = (uint8_t)(0xA0 + i);	/* tx_key */
		km[23 + i] = (uint8_t)(0xA0 + i);	/* rx_key = tx_key */
	}
	km[19] = 0xDE; km[20] = 0xAD; km[21] = 0xBE; km[22] = 0xEF;	/* tx_salt */
	km[39] = 0xDE; km[40] = 0xAD; km[41] = 0xBE; km[42] = 0xEF;	/* rx_salt */

	capwap_dtls_init(&a);
	capwap_dtls_init(&b);
	if (capwap_dtls_set_keys(&a, km, sizeof(km)) != 0 ||
	    capwap_dtls_set_keys(&b, km, sizeof(km)) != 0)
		goto out;

	rlen = capwap_dtls_encrypt(&a, pt, sizeof(pt), rec, sizeof(rec));
	if (rlen != (int)(sizeof(pt) + CW_DTLS_OVERHEAD))
		goto out;
	dlen = capwap_dtls_decrypt(&b, rec, rlen, dec, sizeof(dec));
	if (dlen != (int)sizeof(pt) || memcmp(pt, dec, sizeof(pt)) != 0)
		goto out;
	/* replay of the same record must now be rejected */
	if (capwap_dtls_decrypt(&b, rec, rlen, dec, sizeof(dec)) != -1)
		goto out;
	rc = 0;
out:
	capwap_dtls_destroy(&a);
	capwap_dtls_destroy(&b);
	return rc;
}
