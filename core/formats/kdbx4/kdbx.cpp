// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "kdbx.h"
#include <algorithm>

namespace keeboard {
namespace kdbx4 {
using namespace core;

namespace {

const uint8_t UUID_AES256[16] = {0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff};
const uint8_t UUID_CHACHA[16] = {0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a};
const uint8_t UUID_ARGON2D[16] = {0xef, 0x63, 0x6d, 0xdf, 0x8c, 0x29, 0x44, 0x4b, 0x91, 0xf7, 0xa9, 0xa4, 0x03, 0xe3, 0x0a, 0x0c};
const uint8_t UUID_ARGON2ID[16] = {0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1, 0xe6};
const uint8_t UUID_AESKDF[16] = {0xc9, 0xd9, 0xf3, 0x9a, 0x62, 0x8a, 0x44, 0x60, 0xbf, 0x74, 0x0d, 0x08, 0xc1, 0x8a, 0x4f, 0xea};
const size_t BLOCK_SIZE = 1 << 20;

struct Reader {
    const uint8_t *p;
    size_t n, i;
    Reader(const uint8_t *d, size_t len) : p(d), n(len), i(0) {}
    void need(size_t k) { if (k > n - i) throw Error(ErrFormat, "file truncated"); }
    uint8_t u8() { need(1); return p[i++]; }
    uint16_t u16() { need(2); uint16_t v = p[i] | (p[i + 1] << 8); i += 2; return v; }
    uint32_t u32() { need(4); uint32_t v = p[i] | (p[i + 1] << 8) | (p[i + 2] << 16) | ((uint32_t)p[i + 3] << 24); i += 4; return v; }
    uint64_t u64() { uint64_t lo = u32(); uint64_t hi = u32(); return lo | (hi << 32); }
    Bytes bytes(size_t k) { need(k); Bytes b(p + i, p + i + k); i += k; return b; }
};

void put16(Bytes &b, uint16_t v) { b.push_back(v & 0xff); b.push_back(v >> 8); }
template <class C> void put32(C &b, uint32_t v) { for (int k = 0; k < 4; k++) b.push_back((v >> (8 * k)) & 0xff); }
void put64(Bytes &b, uint64_t v) { for (int k = 0; k < 8; k++) b.push_back((v >> (8 * k)) & 0xff); }
void putBytes(Bytes &b, const Bytes &d) { b.insert(b.end(), d.begin(), d.end()); }

uint64_t le(const Bytes &d) {
    uint64_t v = 0;
    for (size_t k = 0; k < d.size() && k < 8; k++) v |= (uint64_t)d[k] << (8 * k);
    return v;
}

Secret innerStreamKey(const Secret &raw, Secret &nonce) {
    Secret h = sha512(raw);
    nonce.assign(h.begin() + 32, h.begin() + 44);
    return Secret(h.begin(), h.begin() + 32);
}

}  // namespace

// ---- header, key derivation, block stream ----------------------------------------------

struct Codec {
    static Secret deriveTransformed(const Database &db, const Secret &composite, View seed) {
        const KdfSettings &k = db.kdf_;
        Secret out;
        if (k.kind == KdfSettings::AesKdf) {
            out = aesKdf(composite, seed, k.rounds);
        } else {
            if (k.memoryBytes % 1024 || k.memoryBytes / 1024 > 0xffffffffull)
                throw Error(ErrUnsupported, "Argon2 memory out of range");
            // Optional secret key ("K") and associated data ("A") of the KDF parameters.
            Database::VItem *sk = dictFind(const_cast<std::vector<Database::VItem> &>(db.kdfDict_), "K");
            Database::VItem *ad = dictFind(const_cast<std::vector<Database::VItem> &>(db.kdfDict_), "A");
            Secret skey = sk ? Secret(sk->data.begin(), sk->data.end()) : Secret();
            Secret adata = ad ? Secret(ad->data.begin(), ad->data.end()) : Secret();
            out = argon2(k.kind == KdfSettings::Argon2d ? 0 : 2, composite, seed, k.iterations,
                         (uint32_t)(k.memoryBytes / 1024), k.lanes, k.version, skey, adata);
        }
        return out;
    }

    static std::vector<Database::VItem> readDict(const Bytes &d) {
        Reader r(d.data(), d.size());
        if ((r.u16() >> 8) != 1) throw Error(ErrUnsupported, "unknown variant dictionary version");
        std::vector<Database::VItem> v;
        for (;;) {
            uint8_t t = r.u8();
            if (t == 0) break;
            Database::VItem it;
            it.type = t;
            uint32_t kl = r.u32();
            Bytes kb = r.bytes(kl);
            it.key.assign(kb.begin(), kb.end());
            it.data = r.bytes(r.u32());
            v.push_back(it);
        }
        return v;
    }

    static Bytes writeDict(const std::vector<Database::VItem> &v) {
        Bytes o;
        put16(o, 0x0100);
        for (size_t i = 0; i < v.size(); i++) {
            o.push_back(v[i].type);
            put32(o, (uint32_t)v[i].key.size());
            o.insert(o.end(), v[i].key.begin(), v[i].key.end());
            put32(o, (uint32_t)v[i].data.size());
            putBytes(o, v[i].data);
        }
        o.push_back(0);
        return o;
    }

    static Database::VItem *dictFind(std::vector<Database::VItem> &v, const char *key) {
        for (size_t i = 0; i < v.size(); i++) if (v[i].key == key) return &v[i];
        return 0;
    }

    static void interpretKdf(Database &db) {
        Database::VItem *u = dictFind(db.kdfDict_, "$UUID");
        if (!u || u->data.size() != 16) throw Error(ErrFormat, "KDF without UUID");
        KdfSettings &k = db.kdf_;
        if (!memcmp(u->data.data(), UUID_AESKDF, 16)) {
            k.kind = KdfSettings::AesKdf;
            Database::VItem *r = dictFind(db.kdfDict_, "R");
            if (!r) throw Error(ErrFormat, "AES-KDF without rounds");
            k.rounds = le(r->data);
        } else if (!memcmp(u->data.data(), UUID_ARGON2D, 16) || !memcmp(u->data.data(), UUID_ARGON2ID, 16)) {
            k.kind = !memcmp(u->data.data(), UUID_ARGON2D, 16) ? KdfSettings::Argon2d : KdfSettings::Argon2id;
            Database::VItem *i = dictFind(db.kdfDict_, "I"), *m = dictFind(db.kdfDict_, "M"),
                            *p = dictFind(db.kdfDict_, "P"), *v = dictFind(db.kdfDict_, "V");
            if (!i || !m || !p) throw Error(ErrFormat, "Argon2 parameters missing");
            if (v && le(v->data) != 0x13 && le(v->data) != 0x10) throw Error(ErrUnsupported, "unknown Argon2 version");
            k.version = v ? (uint32_t)le(v->data) : 0x13;
            k.iterations = (uint32_t)le(i->data);
            k.memoryBytes = le(m->data);
            k.lanes = (uint32_t)le(p->data);
        } else throw Error(ErrUnsupported, "unknown KDF");
        Database::VItem *s = dictFind(db.kdfDict_, "S");
        if (!s || s->data.size() != 32) throw Error(ErrFormat, "KDF salt missing or not 32 bytes");
    }

    static void buildDict(Database &db) {
        const KdfSettings &k = db.kdf_;
        std::vector<Database::VItem> v;
        Database::VItem u; u.key = "$UUID"; u.type = 0x42;
        const uint8_t *id = k.kind == KdfSettings::Argon2d ? UUID_ARGON2D : k.kind == KdfSettings::Argon2id ? UUID_ARGON2ID : UUID_AESKDF;
        u.data.assign(id, id + 16);
        v.push_back(u);
        Database::VItem s; s.key = "S"; s.type = 0x42; s.data.assign(32, 0);
        if (k.kind == KdfSettings::AesKdf) {
            Database::VItem r; r.key = "R"; r.type = 0x05; put64(r.data, k.rounds);
            v.push_back(s); v.push_back(r);
        } else {
            Database::VItem ver; ver.key = "V"; ver.type = 0x04; put32(ver.data, k.version);
            Database::VItem it; it.key = "I"; it.type = 0x05; put64(it.data, k.iterations);
            Database::VItem mem; mem.key = "M"; mem.type = 0x05; put64(mem.data, k.memoryBytes);
            Database::VItem par; par.key = "P"; par.type = 0x04; put32(par.data, k.lanes);
            v.push_back(ver); v.push_back(it); v.push_back(mem); v.push_back(par); v.push_back(s);
        }
        db.kdfDict_ = v;
    }
};

Database Database::open(const Bytes &file, const Secret &password) {
    return openWithKey(file, compositeKey(password));
}

Database Database::openWithKey(const Bytes &file, const Secret &composite) {
    Reader r(file.data(), file.size());
    if (r.u32() != 0x9AA2D903 || r.u32() != 0xB54BFB67) throw Error(ErrFormat, "not a KDBX file");
    Database db;
    db.minor_ = r.u16();
    uint16_t major = r.u16();
    if (major != 4) throw Error(ErrUnsupported, major == 3 ? "KDBX 3 is out of scope" : "unsupported KDBX version");

    Bytes cipherId, masterSeed, iv;
    uint32_t compression = 1;
    bool haveKdf = false;
    for (;;) {
        uint8_t id = r.u8();
        uint32_t len = r.u32();
        Bytes d = r.bytes(len);
        if (id == 0) break;
        switch (id) {
        case 2: cipherId = d; break;
        case 3: compression = (uint32_t)le(d); break;
        case 4: masterSeed = d; break;
        case 7: iv = d; break;
        case 11: db.kdfDict_ = Codec::readDict(d); haveKdf = true; break;
        default: db.headerFields_.push_back(std::make_pair(id, d));
        }
    }
    size_t headerEnd = r.i;
    Bytes storedHash = r.bytes(32), storedHmac = r.bytes(32);
    if (cipherId.size() != 16 || masterSeed.size() != 32 || !haveKdf) throw Error(ErrFormat, "incomplete header");
    if (!memcmp(cipherId.data(), UUID_CHACHA, 16)) db.cipherChacha_ = true;
    else if (memcmp(cipherId.data(), UUID_AES256, 16)) throw Error(ErrUnsupported, "unsupported cipher");
    if (compression > 1) throw Error(ErrUnsupported, "unknown compression");
    db.gzip_ = compression == 1;
    if (iv.size() != (db.cipherChacha_ ? 12u : 16u)) throw Error(ErrFormat, "bad IV length");
    Codec::interpretKdf(db);

    Database::VItem *salt = Codec::dictFind(db.kdfDict_, "S");
    Secret transformed = Codec::deriveTransformed(db, composite, Secret(salt->data.begin(), salt->data.end()));
    Secret masterKey = sha256(masterSeed, transformed);
    Secret hmacBase = sha512(masterSeed, transformed, View((const uint8_t *)"\x01", 1));

    if (memcmp(sha256(View(file.data(), headerEnd)).data(), storedHash.data(), 32)) throw Error(ErrFormat, "header hash mismatch");
    uint8_t ff[8]; memset(ff, 0xff, 8);
    Secret headerKey = sha512(View(ff, 8), hmacBase);
    Secret hm = hmacSha256(headerKey, View(file.data(), headerEnd));
    if (CRYPTO_memcmp(hm.data(), storedHmac.data(), 32)) throw Error(ErrWrongKey, "wrong password or damaged header");

    Bytes cipherText;
    for (uint64_t idx = 0;; idx++) {
        Bytes mac = r.bytes(32);
        uint32_t len = r.u32();
        Bytes data = r.bytes(len);
        Bytes idxb; put64(idxb, idx);
        Bytes lenb; put32(lenb, len);
        Secret bk = sha512(idxb, hmacBase);
        Secret calc = hmacSha256(bk, idxb, lenb, data);
        if (CRYPTO_memcmp(calc.data(), mac.data(), 32)) throw Error(ErrFormat, "block authentication failed");
        if (len == 0) break;
        putBytes(cipherText, data);
    }

    Secret plain;
    if (db.cipherChacha_) {
        plain.resize(cipherText.size());
        chacha20Xor(masterKey, iv, 0, cipherText.data(), plain.data(), cipherText.size());
    } else plain = aes256CbcDecrypt(masterKey, iv, cipherText);
    if (db.gzip_) { Secret u = gzipDecompress(plain); plain.swap(u); }

    Reader ir(plain.data(), plain.size());
    for (;;) {
        uint8_t t = ir.u8();
        uint32_t len = ir.u32();
        Bytes d = ir.bytes(len);
        if (t == 0) break;
        if (t == 1) db.streamId_ = (uint32_t)le(d);
        else if (t == 2) db.innerKey_.assign(d.begin(), d.end());
        else {
            db.innerFields_.push_back(std::make_pair(t, Secret(d.begin(), d.end())));
            if (t == 3) db.attachments_++;
        }
        OPENSSL_cleanse(d.data(), d.size());
    }
    if (db.streamId_ != 3) throw Error(ErrUnsupported, "inner stream is not ChaCha20");
    if (db.innerKey_.empty()) throw Error(ErrFormat, "inner stream key missing");

    db.doc_ = xmlParse(plain.data() + ir.i, plain.size() - ir.i);
    db.collectProtected();
    return db;
}

// Inner stream: ChaCha20, its key and nonce taken from the SHA-512 of the raw key.
void Database::streamXor(const Secret &raw, uint64_t offset, const uint8_t *in, uint8_t *out, size_t n) const {
    Secret nonce, key = innerStreamKey(raw, nonce);
    chacha20Xor(key, nonce, offset, in, out, n);
}

Bytes Database::saveWithKey(const Secret &composite) {
    rekey(64);

    // inner header and XML, built in a wiped buffer: no copy is left behind when it grows
    Secret inner;
    inner.push_back(1); put32(inner, 4); put32(inner, 3);
    inner.push_back(2); put32(inner, (uint32_t)innerKey_.size());
    inner.insert(inner.end(), innerKey_.begin(), innerKey_.end());
    for (size_t i = 0; i < innerFields_.size(); i++) {
        inner.push_back(innerFields_[i].first); put32(inner, (uint32_t)innerFields_[i].second.size());
        inner.insert(inner.end(), innerFields_[i].second.begin(), innerFields_[i].second.end());
    }
    inner.push_back(0); put32(inner, 0);
    xmlSerialize(*doc_, inner);

    Secret payload = inner;
    if (gzip_) {
        Bytes z = gzipCompress(inner);
        payload.assign(z.begin(), z.end());
        OPENSSL_cleanse(z.data(), z.size());
    }

    // fresh seeds
    Bytes masterSeed(32), iv(cipherChacha_ ? 12 : 16);
    randomBytes(masterSeed.data(), 32);
    randomBytes(iv.data(), iv.size());
    Database::VItem *salt = Codec::dictFind(kdfDict_, "S");
    randomBytes(salt->data.data(), 32);

    Secret transformed = Codec::deriveTransformed(*this, composite, Secret(salt->data.begin(), salt->data.end()));
    Secret masterKey = sha256(masterSeed, transformed);
    Secret hmacBase = sha512(masterSeed, transformed, View((const uint8_t *)"\x01", 1));

    Bytes out;
    put32(out, 0x9AA2D903); put32(out, 0xB54BFB67); put16(out, minor_); put16(out, 4);
    struct F { static void add(Bytes &o, uint8_t id, const Bytes &d) { o.push_back(id); put32(o, (uint32_t)d.size()); putBytes(o, d); } };
    F::add(out, 2, Bytes(cipherChacha_ ? UUID_CHACHA : UUID_AES256, (cipherChacha_ ? UUID_CHACHA : UUID_AES256) + 16));
    Bytes comp; put32(comp, gzip_ ? 1 : 0);
    F::add(out, 3, comp);
    F::add(out, 4, masterSeed);
    F::add(out, 7, iv);
    F::add(out, 11, Codec::writeDict(kdfDict_));
    for (size_t i = 0; i < headerFields_.size(); i++) F::add(out, headerFields_[i].first, headerFields_[i].second);
    Bytes endField; endField.push_back('\r'); endField.push_back('\n'); endField.push_back('\r'); endField.push_back('\n');
    F::add(out, 0, endField);

    Secret h = sha256(out);
    putBytes(out, Bytes(h.begin(), h.end()));
    uint8_t ff[8]; memset(ff, 0xff, 8);
    Secret hk = sha512(View(ff, 8), hmacBase);
    Secret hm = hmacSha256(hk, out.data() ? View(out.data(), out.size() - 32) : View(0, 0));
    putBytes(out, Bytes(hm.begin(), hm.end()));

    Bytes cipherText;
    if (cipherChacha_) {
        cipherText.resize(payload.size());
        chacha20Xor(masterKey, iv, 0, payload.data(), cipherText.data(), payload.size());
    } else cipherText = aes256CbcEncrypt(masterKey, iv, payload);

    size_t pos = 0;
    for (uint64_t idx = 0;; idx++) {
        size_t len = std::min(BLOCK_SIZE, cipherText.size() - pos);
        Bytes idxb; put64(idxb, idx);
        Bytes lenb; put32(lenb, (uint32_t)len);
        Secret bk = sha512(idxb, hmacBase);
        Secret mac = hmacSha256(bk, idxb, lenb, View(cipherText.data() + pos, len));
        putBytes(out, Bytes(mac.begin(), mac.end()));
        putBytes(out, lenb);
        out.insert(out.end(), cipherText.begin() + pos, cipherText.begin() + pos + len);
        pos += len;
        if (len == 0) break;
    }
    OPENSSL_cleanse(payload.data(), payload.size());
    return out;
}

Database Database::create(const std::string &xml, const std::vector<Bytes> &atts, const CreateOptions &o) {
    Database db;
    db.kdf_ = o.kdf;
    db.cipherChacha_ = o.chacha20Cipher;
    db.gzip_ = o.gzip;
    db.minor_ = 0;
    Codec::buildDict(db);
    db.innerKey_.assign(64, 0);
    randomBytes(db.innerKey_.data(), 64);
    for (size_t i = 0; i < atts.size(); i++) {
        Secret d(1, 0);
        d.insert(d.end(), atts[i].begin(), atts[i].end());
        db.innerFields_.push_back(std::make_pair((uint8_t)3, d));
        db.attachments_++;
    }
    db.doc_ = xmlParse(reinterpret_cast<const uint8_t *>(xml.data()), xml.size());
    db.protectPlainValues(*db.doc_);
    return db;
}

}  // namespace kdbx4
}  // namespace keeboard
