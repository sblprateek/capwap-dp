/*
 * dtls_hs.c - AC-side CAPWAP data-channel DTLS 1.2 handshake terminator.
 *
 * Counterpart to the WTP's userspace handshake (freewtp/src/dtls_data_hs.c).
 * capwap-dp owns the data socket, so it terminates the DTLS handshake here with
 * an OpenSSL DTLS_server SSL object per WTP (memory BIOs), fed the relayed
 * handshake records (DTLS content types 20/21/22) and emitting responses out
 * the same socket. On completion it derives the AEAD keymat (TLS 1.2 PRF over
 * the master secret + randoms, identical to the WTP) and hands it to the
 * in-kernel-equivalent record layer (capwap_dtls, dtls.c).
 *
 * Bootstrap: the handshake arrives before ergw add_wtp's the WTP (add_wtp fires
 * on the first data keepalive, which is itself encrypted). So a per-source
 * "pending" map holds the SSL + derived keymat until the bootstrap keepalive is
 * decrypted (capwap_dtls_hs_bootstrap_decrypt) -> add_wtp -> claim.
 */
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <string.h>
#include <stdlib.h>
#include <pthread.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <openssl/hmac.h>
#include <openssl/err.h>

/* capwap-dp.h embeds urcu + libev types; pull their headers in first (mirrors
 * the include order in worker.c / capwap-dp.c). */
#include <ev.h>
#include <urcu.h>
#include <urcu/ref.h>
#include <urcu/rcuhlist.h>
#include <urcu/rculfhash.h>

#include "log.h"
#include "capwap-dp.h"
#include "dtls.h"
#include "dtls_hs.h"

#define HS_CIPHERS	"ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256"

static SSL_CTX *g_ctx;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

struct hs_pending {
	struct hs_pending	*next;
	struct sockaddr_storage	addr;
	SSL			*ssl;
	int			feed_fd;	/* our end of the localhost UDP pair feeding OpenSSL */
	int			done;
	uint8_t			final[512];	/* cached server [CCS,Finished] for retransmit */
	int			final_len;
	uint8_t			keymat[CW_DTLS_KEYMAT_LEN];
	struct capwap_dtls	dtls;		/* for the bootstrap keepalive */
};
static struct hs_pending *g_pending;

static const char *envdef(const char *e, const char *d)
{
	const char *v = getenv(e);
	return (v && v[0]) ? v : d;
}

/* DTLS HelloVerifyRequest cookie. The WTP (wolfSSL) runs the standard two-flight
 * cookie exchange (ClientHello -> HVR -> ClientHello+cookie), so the AC MUST send
 * the HVR; otherwise the AC skips it, the message_seqs go off by one, and the
 * client Certificate (mseq 2) is buffered forever against an expected mseq 1.
 * A fixed cookie is fine here (the segment is trusted; this is for interop, not
 * DoS protection). */
static const unsigned char HS_COOKIE[16] = "capwap-dtls-hs01";

static int hs_cookie_gen(SSL *ssl, unsigned char *cookie, unsigned int *len)
{
	(void)ssl;
	memcpy(cookie, HS_COOKIE, sizeof(HS_COOKIE));
	*len = sizeof(HS_COOKIE);
	return 1;
}

static int hs_cookie_verify(SSL *ssl, const unsigned char *cookie, unsigned int len)
{
	(void)ssl;
	return len == sizeof(HS_COOKIE) && memcmp(cookie, HS_COOKIE, len) == 0;
}

static int hs_ctx_init(void)
{
	if (g_ctx)
		return 0;
	SSL_library_init();
	SSL_load_error_strings();
	g_ctx = SSL_CTX_new(DTLS_server_method());
	if (!g_ctx)
		return -1;
	/* The CAPWAP PKI is legacy (the control DTLS negotiates old RSA/SHA1 suites),
	 * which OpenSSL 3.0's default security level rejects -> handshake_failure with
	 * no shared cipher. Drop the level and allow DTLS 1.0+ so the WTP's offered
	 * AES-128-GCM suite is accepted. */
	SSL_CTX_set_security_level(g_ctx, 0);
	SSL_CTX_set_min_proto_version(g_ctx, DTLS1_VERSION);
	/* The WTP (wolfSSL 3.9.6) offers ECDHE-RSA + DHE-RSA AES-128-GCM but sends no
	 * supported_groups extension, so OpenSSL 3.0 can't pick a curve for ECDHE and
	 * has no DH params for DHE -> "no shared cipher". Enable automatic DH params
	 * (makes DHE-RSA-AES128-GCM-SHA256 usable) and a default curve list. */
	SSL_CTX_set_dh_auto(g_ctx, 1);
	SSL_CTX_set1_groups_list(g_ctx, "P-256:P-384:P-521");
	if (SSL_CTX_use_certificate_file(g_ctx, envdef("CAPWAP_DTLS_CERT", "/etc/capwap/pki/server.pem"), SSL_FILETYPE_PEM) != 1 ||
	    SSL_CTX_use_PrivateKey_file(g_ctx, envdef("CAPWAP_DTLS_KEY", "/etc/capwap/pki/server.key"), SSL_FILETYPE_PEM) != 1 ||
	    SSL_CTX_load_verify_locations(g_ctx, envdef("CAPWAP_DTLS_CA", "/etc/capwap/pki/cacerts.pem"), NULL) != 1) {
		log(LOG_ERR, "data DTLS: server cert load failed");
		SSL_CTX_free(g_ctx);
		g_ctx = NULL;
		return -1;
	}
	SSL_CTX_set_verify(g_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
	SSL_CTX_set_cipher_list(g_ctx, HS_CIPHERS);
	SSL_CTX_set_cookie_generate_cb(g_ctx, hs_cookie_gen);
	SSL_CTX_set_cookie_verify_cb(g_ctx, hs_cookie_verify);
	return 0;
}

static int sa_eq(const struct sockaddr_storage *a, const struct sockaddr *b)
{
	if (a->ss_family != b->sa_family)
		return 0;
	if (b->sa_family == AF_INET) {
		const struct sockaddr_in *x = (const void *)a, *y = (const void *)b;
		return x->sin_addr.s_addr == y->sin_addr.s_addr && x->sin_port == y->sin_port;
	}
	if (b->sa_family == AF_INET6) {
		const struct sockaddr_in6 *x = (const void *)a, *y = (const void *)b;
		return x->sin6_port == y->sin6_port &&
		       memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(x->sin6_addr)) == 0;
	}
	return 0;
}

/* caller holds g_lock */
static struct hs_pending *hs_find(const struct sockaddr *src)
{
	struct hs_pending *p;

	for (p = g_pending; p; p = p->next)
		if (sa_eq(&p->addr, src))
			return p;
	return NULL;
}

/* TLS 1.2 PRF (P_SHA256) via OpenSSL HMAC. */
static void p_sha256(const uint8_t *secret, int slen, const uint8_t *seed, int seedlen,
		     uint8_t *out, int outlen)
{
	uint8_t A[32], block[32];
	unsigned int n;
	int pos = 0;

	HMAC(EVP_sha256(), secret, slen, seed, seedlen, A, &n);
	while (pos < outlen) {
		HMAC_CTX *h = HMAC_CTX_new();
		HMAC_Init_ex(h, secret, slen, EVP_sha256(), NULL);
		HMAC_Update(h, A, sizeof(A));
		HMAC_Update(h, seed, seedlen);
		HMAC_Final(h, block, &n);
		HMAC_CTX_free(h);
		int c = (outlen - pos < 32) ? (outlen - pos) : 32;
		memcpy(out + pos, block, c);
		pos += c;
		HMAC(EVP_sha256(), secret, slen, A, sizeof(A), A, &n);
	}
}

/* Derive the 43-byte keymat (AC = server: tx=server_write, rx=client_write). */
static int hs_extract(SSL *ssl, uint8_t keymat[CW_DTLS_KEYMAT_LEN])
{
	uint8_t ms[48], cr[32], sr[32], seed[64], kb[40];
	size_t mslen;

	mslen = SSL_SESSION_get_master_key(SSL_get_session(ssl), ms, sizeof(ms));
	if (mslen != 48)
		return -1;
	if (SSL_get_client_random(ssl, cr, 32) != 32 || SSL_get_server_random(ssl, sr, 32) != 32)
		return -1;
	memcpy(seed, sr, 32);
	memcpy(seed + 32, cr, 32);

	{
		/* key_block = PRF(master_secret, "key expansion", server_random|client_random) */
		uint8_t lseed[13 + 64];
		memcpy(lseed, "key expansion", 13);
		memcpy(lseed + 13, seed, 64);
		p_sha256(ms, 48, lseed, sizeof(lseed), kb, sizeof(kb));
	}

	memset(keymat, 0, CW_DTLS_KEYMAT_LEN);
	keymat[0] = 0; keymat[1] = 0; keymat[2] = 1;	/* AES-128-GCM, epoch 1 */
	/* AC tx = server_write (kb+16, salt kb+36); rx = client_write (kb+0, salt kb+32) */
	memcpy(keymat + 3,  kb + 16, 16); memcpy(keymat + 19, kb + 36, 4);
	memcpy(keymat + 23, kb + 0,  16); memcpy(keymat + 39, kb + 32, 4);
	return 0;
}

/*
 * OpenSSL DTLS needs a real *datagram* BIO: it reads a fixed buffer and parses
 * records up to the datagram boundary. A BIO_s_mem is a byte stream with no
 * boundaries, so OpenSSL parses past the end of each datagram into stale memory
 * and the client flight is never decoded. Give it a connected localhost UDP
 * socket pair instead: writing one datagram to feed_fd delivers exactly one
 * datagram to OpenSSL's fd (and vice-versa). Returns the OpenSSL-side fd (-1 on
 * error), sets *feed_fd to our side and *ossl_peer to feed_fd's address (the
 * BIO's send peer). */
static int hs_dgram_pair(int *feed_fd, struct sockaddr_in *ossl_peer)
{
	struct sockaddr_in la, lb;
	socklen_t sl;
	/* Non-blocking: OpenSSL reads ossl_fd until empty and must get EWOULDBLOCK
	 * (-> WANT_READ) instead of blocking the worker thread forever; we drain our
	 * side with MSG_DONTWAIT. */
	int a = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);	/* OpenSSL side */
	int b = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);	/* capwap-dp side */

	if (a < 0 || b < 0)
		goto fail;
	memset(&la, 0, sizeof(la));
	la.sin_family = AF_INET;
	la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	la.sin_port = 0;
	lb = la;
	if (bind(a, (struct sockaddr *)&la, sizeof(la)) < 0 ||
	    bind(b, (struct sockaddr *)&lb, sizeof(lb)) < 0)
		goto fail;
	sl = sizeof(la);
	if (getsockname(a, (struct sockaddr *)&la, &sl) < 0)
		goto fail;
	sl = sizeof(lb);
	if (getsockname(b, (struct sockaddr *)&lb, &sl) < 0)
		goto fail;
	if (connect(b, (struct sockaddr *)&la, sizeof(la)) < 0)	/* feed -> ossl */
		goto fail;
	*feed_fd = b;
	*ossl_peer = lb;					/* ossl sends -> feed */
	return a;
fail:
	if (a >= 0) close(a);
	if (b >= 0) close(b);
	return -1;
}

void capwap_dtls_hs_feed(int fd, const struct sockaddr *src, socklen_t srclen,
			 const uint8_t *rec, unsigned int len)
{
	struct hs_pending *p;
	uint8_t out[4096];
	int r;

	pthread_mutex_lock(&g_lock);
	if (hs_ctx_init()) {
		pthread_mutex_unlock(&g_lock);
		return;
	}
	p = hs_find(src);
	if (!p) {
		struct sockaddr_in ossl_peer;
		int feed_fd = -1, ossl_fd;
		BIO *bio;

		ossl_fd = hs_dgram_pair(&feed_fd, &ossl_peer);
		if (ossl_fd < 0) {
			pthread_mutex_unlock(&g_lock);
			return;
		}
		p = calloc(1, sizeof(*p));
		if (!p) {
			close(ossl_fd);
			close(feed_fd);
			pthread_mutex_unlock(&g_lock);
			return;
		}
		p->feed_fd = feed_fd;
		memcpy(&p->addr, src, srclen);
		p->ssl = SSL_new(g_ctx);
		SSL_set_options(p->ssl, SSL_OP_COOKIE_EXCHANGE);	/* send the HVR */
		bio = BIO_new_dgram(ossl_fd, BIO_CLOSE);	/* real datagram BIO */
		BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_PEER, 0, &ossl_peer);
		SSL_set_bio(p->ssl, bio, bio);
		/* localhost MTU is huge; force OpenSSL to fragment its flight to <=1400
		 * so the datagrams we forward to the WTP don't IP-fragment and get lost. */
		SSL_set_options(p->ssl, SSL_OP_NO_QUERY_MTU);
		DTLS_set_link_mtu(p->ssl, 1400);
		SSL_set_accept_state(p->ssl);
		capwap_dtls_init(&p->dtls);
		p->next = g_pending;
		g_pending = p;
		log(LOG_INFO, "data DTLS: new handshake (af %d, port %d)",
		    src->sa_family, ntohs(((struct sockaddr_in *)src)->sin_port));
	}

	/* Already complete: the WTP is retransmitting its final flight because it
	 * missed our [CCS,Finished] (DTLS has no ACKs). OpenSSL won't re-emit it once
	 * the handshake is done, so explicitly re-send the cached server final flight
	 * on every retransmit. (No app data flows here -- the kernel data plane owns
	 * post-handshake traffic.) */
	if (p->done) {
		if (p->final_len > 0)
			sendto(fd, p->final, p->final_len, 0, src, srclen);
		log(LOG_INFO, "data DTLS: re-sent final flight %d bytes", p->final_len);
		pthread_mutex_unlock(&g_lock);
		return;
	}

	/* Deliver the received datagram to OpenSSL (one datagram in), run the state
	 * machine, then forward every datagram OpenSSL emits back to the WTP. */
	if (send(p->feed_fd, rec, len, 0) < 0)
		log(LOG_ERR, "data DTLS: feed send: %m");
	r = SSL_do_handshake(p->ssl);
	if (rec[0] == 22 && len >= 25)
		log(LOG_INFO, "data DTLS: hs_feed %u htype=%u mseq=%u foff=%u flen=%u r=%d state=%s",
		    len, rec[13], (rec[17] << 8) | rec[18],
		    (rec[19] << 16) | (rec[20] << 8) | rec[21],
		    (rec[22] << 16) | (rec[23] << 8) | rec[24], r, SSL_state_string_long(p->ssl));
	else
		log(LOG_INFO, "data DTLS: hs_feed %u type %u r=%d err=%d state=%s",
		    len, rec[0], r, SSL_get_error(p->ssl, r), SSL_state_string_long(p->ssl));

	if (r <= 0) {
		int e = SSL_get_error(p->ssl, r);

		if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
			unsigned long q = ERR_peek_last_error();
			char eb[256];

			ERR_error_string_n(q, eb, sizeof(eb));
			log(LOG_ERR, "data DTLS: handshake error: ssl_err=%d %s", e, eb);
			ERR_clear_error();
		}
	}

	/* OpenSSL emits each flight as proper <=1400 datagrams on its dgram BIO;
	 * forward every one to the WTP via the shared CAPWAP data socket. */
	{
		int fwd = 0, dgs = 0, n;

		for (;;) {
			n = recv(p->feed_fd, out, sizeof(out), MSG_DONTWAIT);
			if (n <= 0)
				break;
			sendto(fd, out, n, 0, src, srclen);
			/* On the completing feed, cache the server final flight so we can
			 * re-send it on the WTP's retransmits (see the p->done branch). */
			if (r == 1 && p->final_len + n <= (int)sizeof(p->final)) {
				memcpy(p->final + p->final_len, out, n);
				p->final_len += n;
			}
			fwd += n;
			dgs++;
		}
		log(LOG_INFO, "data DTLS: drain r=%d done=%d -> %d datagrams %d bytes",
		    r, p->done, dgs, fwd);
	}

	if (r == 1 && !p->done) {
		if (hs_extract(p->ssl, p->keymat) == 0 &&
		    capwap_dtls_set_keys(&p->dtls, p->keymat, sizeof(p->keymat)) == 0) {
			p->done = 1;
			log(LOG_INFO, "data DTLS: handshake complete (%s)", SSL_get_cipher(p->ssl));
		} else {
			log(LOG_ERR, "data DTLS: key derivation failed");
		}
	}
	pthread_mutex_unlock(&g_lock);
}

int capwap_dtls_hs_bootstrap_decrypt(const struct sockaddr *src,
				     const uint8_t *in, unsigned int len,
				     uint8_t *out, unsigned int cap)
{
	struct hs_pending *p;
	int r = -1;

	pthread_mutex_lock(&g_lock);
	p = hs_find(src);
	if (p && p->done)
		r = capwap_dtls_decrypt(&p->dtls, in, len, out, cap);
	pthread_mutex_unlock(&g_lock);
	return r;
}

void capwap_dtls_hs_claim(const struct sockaddr *src, struct client *wtp)
{
	struct hs_pending *p, **pp;

	pthread_mutex_lock(&g_lock);
	for (pp = &g_pending; (p = *pp); pp = &p->next) {
		if (sa_eq(&p->addr, src))
			break;
	}
	if (p && p->done) {
		capwap_dtls_set_keys(&wtp->dtls, p->keymat, sizeof(p->keymat));
		log(LOG_INFO, "data DTLS: keys claimed for WTP");
	}
	if (p) {
		*pp = p->next;
		capwap_dtls_destroy(&p->dtls);
		SSL_free(p->ssl);		/* closes the OpenSSL-side dgram fd (BIO_CLOSE) */
		if (p->feed_fd >= 0)
			close(p->feed_fd);
		free(p);
	}
	pthread_mutex_unlock(&g_lock);
}
