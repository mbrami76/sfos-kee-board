// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "crypto.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <zlib.h>
#include <stdlib.h>
#include <unistd.h>
#include <argon2.h>

namespace keeboard {
namespace core {

Secret sha256(View a, View b) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    Secret out(32);
    unsigned n = 0;
    EVP_DigestInit_ex(c, EVP_sha256(), NULL);
    if (a.n) EVP_DigestUpdate(c, a.p, a.n);
    if (b.n) EVP_DigestUpdate(c, b.p, b.n);
    EVP_DigestFinal_ex(c, out.data(), &n);
    EVP_MD_CTX_free(c);
    return out;
}

Secret sha512(View a, View b, View d) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    Secret out(64);
    unsigned n = 0;
    EVP_DigestInit_ex(c, EVP_sha512(), NULL);
    if (a.n) EVP_DigestUpdate(c, a.p, a.n);
    if (b.n) EVP_DigestUpdate(c, b.p, b.n);
    if (d.n) EVP_DigestUpdate(c, d.p, d.n);
    EVP_DigestFinal_ex(c, out.data(), &n);
    EVP_MD_CTX_free(c);
    return out;
}

Secret hmacSha256(View key, View d1, View d2, View d3) {
    Secret out(32);
    unsigned n = 0;
    HMAC_CTX *c = HMAC_CTX_new();
    HMAC_Init_ex(c, key.p, (int)key.n, EVP_sha256(), NULL);
    if (d1.n) HMAC_Update(c, d1.p, d1.n);
    if (d2.n) HMAC_Update(c, d2.p, d2.n);
    if (d3.n) HMAC_Update(c, d3.p, d3.n);
    HMAC_Final(c, out.data(), &n);
    HMAC_CTX_free(c);
    return out;
}

void randomBytes(uint8_t *out, size_t n) {
    if (RAND_bytes(out, (int)n) != 1) throw Error(ErrIo, "random generator failed");
}

bool constantTimeEqual(View a, View b) {
    return a.n == b.n && (a.n == 0 || CRYPTO_memcmp(a.p, b.p, a.n) == 0);
}

Secret aes256CbcDecrypt(View key, View iv, View data) {
    if (key.n != 32 || iv.n != 16) throw Error(ErrFormat, "bad AES key or IV size");
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    Secret out(data.n + 16);
    int n1 = 0, n2 = 0;
    bool ok = EVP_DecryptInit_ex(c, EVP_aes_256_cbc(), NULL, key.p, iv.p) == 1 &&
              EVP_DecryptUpdate(c, out.data(), &n1, data.p, (int)data.n) == 1 &&
              EVP_DecryptFinal_ex(c, out.data() + n1, &n2) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok) throw Error(ErrFormat, "AES decryption failed");
    out.resize(n1 + n2);
    return out;
}

Bytes aes256CbcEncrypt(View key, View iv, View data) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    Bytes out(data.n + 16);
    int n1 = 0, n2 = 0;
    bool ok = EVP_EncryptInit_ex(c, EVP_aes_256_cbc(), NULL, key.p, iv.p) == 1 &&
              EVP_EncryptUpdate(c, out.data(), &n1, data.p, (int)data.n) == 1 &&
              EVP_EncryptFinal_ex(c, out.data() + n1, &n2) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok) throw Error(ErrIo, "AES encryption failed");
    out.resize(n1 + n2);
    return out;
}

Secret aes256CbcDecryptBlocks(View key, View iv, View data) {
    if (key.n != 32 || iv.n != 16 || data.n % 16) throw Error(ErrFormat, "bad AES key, IV or data size");
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    Secret out(data.n);
    int n = 0;
    bool ok = EVP_DecryptInit_ex(c, EVP_aes_256_cbc(), NULL, key.p, iv.p) == 1 &&
              EVP_CIPHER_CTX_set_padding(c, 0) == 1 &&
              EVP_DecryptUpdate(c, out.data(), &n, data.p, (int)data.n) == 1 && (size_t)n == data.n;
    EVP_CIPHER_CTX_free(c);
    if (!ok) throw Error(ErrFormat, "AES decryption failed");
    return out;
}

void chacha20Xor(View key, View nonce, uint64_t off, const uint8_t *in, uint8_t *out, size_t n) {
    if (key.n != 32 || nonce.n != 12) throw Error(ErrFormat, "bad ChaCha20 key or nonce size");
    uint32_t counter = (uint32_t)(off / 64);
    size_t skip = (size_t)(off % 64);
    uint8_t iv[16];
    iv[0] = counter & 0xff; iv[1] = (counter >> 8) & 0xff;
    iv[2] = (counter >> 16) & 0xff; iv[3] = (counter >> 24) & 0xff;
    memcpy(iv + 4, nonce.p, 12);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    bool ok = EVP_EncryptInit_ex(c, EVP_chacha20(), NULL, key.p, iv) == 1;
    int len = 0;
    if (ok && skip) {
        uint8_t junk[64] = {0}, sink[64];
        ok = EVP_EncryptUpdate(c, sink, &len, junk, (int)skip) == 1;
        OPENSSL_cleanse(sink, sizeof sink);
    }
    if (ok && n) ok = EVP_EncryptUpdate(c, out, &len, in, (int)n) == 1;
    EVP_CIPHER_CTX_free(c);
    if (!ok) throw Error(ErrIo, "ChaCha20 failed");
}

Secret aesKdf(View key32, View seed, uint64_t rounds) {
    if (key32.n != 32 || seed.n != 32) throw Error(ErrFormat, "bad AES-KDF input");
    Secret buf(key32.p, key32.p + 32);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_256_ecb(), NULL, seed.p, NULL);
    EVP_CIPHER_CTX_set_padding(c, 0);
    int len = 0;
    for (uint64_t i = 0; i < rounds; i++) {
        if (EVP_EncryptUpdate(c, buf.data(), &len, buf.data(), 32) != 1) {
            EVP_CIPHER_CTX_free(c);
            throw Error(ErrIo, "AES-KDF failed");
        }
    }
    EVP_CIPHER_CTX_free(c);
    return sha256(buf);
}

uint32_t argon2Threads(uint32_t lanes) {
    long n = 1;
    const char *e = getenv("KEEBOARD_ARGON2_THREADS");
    if (e && atol(e) > 0) n = atol(e);
    else {
#if defined(_SC_NPROCESSORS_ONLN)
        n = sysconf(_SC_NPROCESSORS_ONLN);
#endif
        if (n < 1) n = 1;
    }
    return (uint32_t)(n < (long)lanes ? n : lanes);
}

static Argon2AllocFn g_alloc = 0;
static Argon2FreeFn g_free = 0;
void argon2SetAllocator(Argon2AllocFn a, Argon2FreeFn f) { g_alloc = a; g_free = f; }

Secret argon2(int type, View pw, View salt, uint32_t t, uint32_t memKiB, uint32_t lanes,
              uint32_t version, View secret, View ad) {
    Secret out(32);
    // The library wipes the password and the secret it is given when the flags say so, so it
    // works on private copies; the copies are Secret, which is wiped on release anyway.
    Secret pwc(pw.p, pw.p + pw.n), skc(secret.p, secret.p + secret.n), adc(ad.p, ad.p + ad.n);
    argon2_context c;
    memset(&c, 0, sizeof c);
    c.out = out.data();
    c.outlen = 32;
    c.pwd = pwc.data();
    c.pwdlen = (uint32_t)pwc.size();
    c.salt = const_cast<uint8_t *>(salt.p);
    c.saltlen = (uint32_t)salt.n;
    c.secret = skc.empty() ? NULL : skc.data();
    c.secretlen = (uint32_t)skc.size();
    c.ad = adc.empty() ? NULL : adc.data();
    c.adlen = (uint32_t)adc.size();
    c.t_cost = t;
    c.m_cost = memKiB;
    c.lanes = lanes;
    c.threads = argon2Threads(lanes);
    c.version = version;
    c.allocate_cbk = g_alloc;
    c.free_cbk = g_free;
    c.flags = ARGON2_FLAG_CLEAR_PASSWORD | ARGON2_FLAG_CLEAR_SECRET;
    FLAG_clear_internal_memory = 1;  // wipe the working memory before it is released
    int rc = argon2_ctx(&c, type == 0 ? Argon2_d : type == 1 ? Argon2_i : Argon2_id);
    if (rc != ARGON2_OK) {
        std::string m = argon2_error_message(rc);
        throw Error(rc == ARGON2_MEMORY_ALLOCATION_ERROR ? ErrIo : ErrFormat, "Argon2 failed: " + m);
    }
    return out;
}

namespace {

// zlib keeps windows of the data it works on: its memory is wiped before it is released.
voidpf zlibAlloc(voidpf, uInt items, uInt size) {
    const size_t head = 16, n = (size_t)items * size;
    uint8_t *p = static_cast<uint8_t *>(malloc(n + head));
    if (!p) return Z_NULL;
    memcpy(p, &n, sizeof n);
    return p + head;
}

void zlibFree(voidpf, voidpf at) {
    uint8_t *p = static_cast<uint8_t *>(at) - 16;
    size_t n;
    memcpy(&n, p, sizeof n);
    wipeMem(at, n);
    free(p);
}

void wipingStream(z_stream &s) {
    memset(&s, 0, sizeof s);
    s.zalloc = zlibAlloc;
    s.zfree = zlibFree;
}

}  // namespace

Bytes gzipCompress(View in) {
    z_stream s;
    wipingStream(s);
    if (deflateInit2(&s, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 31, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        throw Error(ErrIo, "deflateInit failed");
    Bytes out(deflateBound(&s, (uLong)in.n) + 32);
    s.next_in = const_cast<uint8_t *>(in.p);
    s.avail_in = (uInt)in.n;
    s.next_out = out.data();
    s.avail_out = (uInt)out.size();
    int rc = deflate(&s, Z_FINISH);
    out.resize(s.total_out);
    deflateEnd(&s);
    if (rc != Z_STREAM_END) throw Error(ErrIo, "deflate failed");
    return out;
}

Secret gzipDecompress(View in) {
    z_stream s;
    wipingStream(s);
    if (inflateInit2(&s, 31) != Z_OK) throw Error(ErrFormat, "inflateInit failed");
    Secret out;
    out.resize(in.n * 4 + 4096);
    s.next_in = const_cast<uint8_t *>(in.p);
    s.avail_in = (uInt)in.n;
    int rc;
    for (;;) {
        s.next_out = out.data() + s.total_out;
        s.avail_out = (uInt)(out.size() - s.total_out);
        rc = inflate(&s, Z_NO_FLUSH);
        if (rc == Z_STREAM_END) break;
        if (rc != Z_OK && rc != Z_BUF_ERROR) { inflateEnd(&s); throw Error(ErrFormat, "gzip data corrupt"); }
        if (s.avail_out == 0) out.resize(out.size() * 2);
        else if (s.avail_in == 0) { inflateEnd(&s); throw Error(ErrFormat, "gzip data truncated"); }
    }
    out.resize(s.total_out);
    inflateEnd(&s);
    return out;
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64Encode(View in) {
    std::string o;
    o.reserve((in.n + 2) / 3 * 4);
    for (size_t i = 0; i < in.n; i += 3) {
        uint32_t v = in.p[i] << 16;
        if (i + 1 < in.n) v |= in.p[i + 1] << 8;
        if (i + 2 < in.n) v |= in.p[i + 2];
        o += B64[(v >> 18) & 63];
        o += B64[(v >> 12) & 63];
        o += i + 1 < in.n ? B64[(v >> 6) & 63] : '=';
        o += i + 2 < in.n ? B64[v & 63] : '=';
    }
    return o;
}

Bytes base64Decode(const std::string &s) {
    Bytes o;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < s.size(); i++) {
        char ch = s[i];
        if (ch == '=' || ch == '\n' || ch == '\r' || ch == ' ' || ch == '\t') continue;
        const char *p = strchr(B64, ch);
        if (!p || !ch) throw Error(ErrFormat, "bad base64");
        acc = (acc << 6) | (uint32_t)(p - B64);
        bits += 6;
        if (bits >= 8) { bits -= 8; o.push_back((acc >> bits) & 0xff); }
    }
    return o;
}

std::string hex(View in) {
    static const char H[] = "0123456789abcdef";
    std::string o;
    for (size_t i = 0; i < in.n; i++) { o += H[in.p[i] >> 4]; o += H[in.p[i] & 15]; }
    return o;
}

}  // namespace core
}  // namespace keeboard
