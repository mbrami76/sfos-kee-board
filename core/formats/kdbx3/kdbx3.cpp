// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "kdbx3.h"
#include "salsa20.h"
#include <algorithm>

namespace keeboard {
namespace kdbx3 {
using namespace core;
using kpxml::Node;

namespace {

const uint32_t kSignature1 = 0x9AA2D903;
const uint32_t kSignatureKdbx = 0xB54BFB67;
const uint32_t kSignatureKeePass1 = 0xB54BFB65;
const uint32_t kSignaturePreRelease = 0xB54BFB66;   // test versions of KeePass 2

const uint8_t kAes256[16] = {0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff};
const uint8_t kChaCha20[16] = {0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a};
// The fixed Salsa20 nonce of the inner stream.
const uint8_t kStreamNonce[8] = {0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a};

const uint32_t kStreamArcFour = 1, kStreamSalsa20 = 2;
const size_t kBlockSize = 1 << 20;

// Header field ids.
enum { FieldEnd = 0, FieldCipher = 2, FieldCompression = 3, FieldMasterSeed = 4, FieldTransformSeed = 5,
       FieldRounds = 6, FieldIv = 7, FieldStreamKey = 8, FieldStartBytes = 9, FieldStreamId = 10 };

struct Reader {
    const uint8_t *p;
    size_t n, i;
    Reader(const uint8_t *d, size_t len) : p(d), n(len), i(0) {}
    const uint8_t *take(size_t k)
    {
        if (k > n - i)
            throw Error(ErrFormat, "file truncated");
        const uint8_t *at = p + i;
        i += k;
        return at;
    }
    uint64_t number(size_t k)
    {
        const uint8_t *d = take(k);
        uint64_t v = 0;
        for (size_t j = 0; j < k; ++j)
            v |= uint64_t(d[j]) << (8 * j);
        return v;
    }
};

template <class C> void putNumber(C &b, uint64_t v, size_t k)
{
    for (size_t j = 0; j < k; ++j)
        b.push_back(uint8_t(v >> (8 * j)));
}

void putField(Bytes &out, uint8_t id, const uint8_t *d, size_t n)
{
    out.push_back(id);
    putNumber(out, n, 2);
    out.insert(out.end(), d, d + n);
}
void putField(Bytes &out, uint8_t id, const Bytes &d) { putField(out, id, d.data(), d.size()); }

uint64_t numberOf(const Bytes &d, size_t size)
{
    if (d.size() != size)
        throw Error(ErrFormat, "bad header field length");
    Reader r(d.data(), d.size());
    return r.number(size);
}

}  // namespace

void refuseUnsupported(const Bytes &head)
{
    if (head.size() < 8)
        return;
    Reader r(head.data(), head.size());
    if (r.number(4) != kSignature1)
        return;
    const uint64_t second = r.number(4);
    if (second == kSignatureKeePass1)
        throw Error(ErrKeePass1, "KeePass 1 files are not supported");
    if (second == kSignaturePreRelease)
        throw Error(ErrVersion, "unsupported database version");
    if (second != kSignatureKdbx || head.size() < 12)
        return;
    const uint64_t minor = r.number(2), major = r.number(2);
    if (!(major == 4 || (major == 3 && minor <= 1)))
        throw Error(ErrVersion, "unsupported database version");
}

bool isKdbx3(const Bytes &head)
{
    if (head.size() < 12)
        return false;
    Reader r(head.data(), head.size());
    if (r.number(4) != kSignature1 || r.number(4) != kSignatureKdbx)
        return false;
    const uint64_t minor = r.number(2), major = r.number(2);
    return major == 3 && minor <= 1;
}

void Database::streamXor(const Secret &raw, uint64_t offset, const uint8_t *in, uint8_t *out, size_t n) const
{
    const Secret key = sha256(raw);
    salsa20Xor(key, View(kStreamNonce, sizeof kStreamNonce), offset, in, out, n);
}

Database Database::open(const Bytes &file, const Secret &password)
{
    return openWithKey(file, compositeKey(password));
}

Database Database::openWithKey(const Bytes &file, const Secret &composite)
{
    refuseUnsupported(file);
    if (!isKdbx3(file))
        throw Error(ErrFormat, "not a KDBX 3 file");
    Database db;
    Reader r(file.data(), file.size());
    r.take(8);
    db.minor_ = uint16_t(r.number(2));
    r.take(2);

    Bytes field[FieldStreamId + 1];
    bool seen[FieldStreamId + 1] = {false};
    for (;;) {
        const uint8_t id = uint8_t(r.number(1));
        const size_t len = size_t(r.number(2));
        const uint8_t *d = r.take(len);
        if (id == FieldEnd)
            break;
        if (id >= FieldCipher && id <= FieldStreamId) {
            field[id].assign(d, d + len);
            seen[id] = true;
        } else {
            db.headerFields_.push_back(std::make_pair(id, Bytes(d, d + len)));
        }
    }
    const size_t headerEnd = r.i;
    for (int id = FieldCipher; id <= FieldStreamId; ++id)
        if (!seen[id])
            throw Error(ErrFormat, "incomplete header");

    if (field[FieldCipher].size() != 16)
        throw Error(ErrFormat, "bad cipher id");
    // ChaCha20 as the outer cipher belongs to KDBX 4; no specification or known writer defines it for KDBX 3.
    if (!memcmp(field[FieldCipher].data(), kChaCha20, 16))
        throw Error(ErrUnsupported, "ChaCha20 is not defined for this older format");
    if (memcmp(field[FieldCipher].data(), kAes256, 16))
        throw Error(ErrUnsupported, "unsupported cipher");
    const uint64_t compression = numberOf(field[FieldCompression], 4);
    if (compression > 1)
        throw Error(ErrUnsupported, "unknown compression");
    db.gzip_ = compression == 1;
    if (field[FieldMasterSeed].size() != 32 || field[FieldTransformSeed].size() != 32 ||
        field[FieldStartBytes].size() != 32 || field[FieldStreamKey].empty() ||
        field[FieldIv].size() != 16)
        throw Error(ErrFormat, "bad header field length");
    const uint64_t stream = numberOf(field[FieldStreamId], 4);
    if (stream == kStreamArcFour)
        throw Error(ErrUnsupported, "the ArcFour inner stream is not supported");
    if (stream != kStreamSalsa20)
        throw Error(ErrUnsupported, "unsupported inner stream");
    db.rounds_ = numberOf(field[FieldRounds], 8);
    if (db.rounds_ > kMaxRounds)
        throw Error(ErrKdfRounds, "too many key derivation rounds");

    const uint8_t *body = file.data() + headerEnd;
    const size_t bodySize = file.size() - headerEnd;
    // The start bytes and at least the last block of the hashed stream; AES works on whole blocks.
    if (bodySize < 32 + 40 || bodySize % 16)
        throw Error(ErrFormat, "file truncated");

    const Secret transformed = aesKdf(composite, field[FieldTransformSeed], db.rounds_);
    const Secret masterKey = sha256(field[FieldMasterSeed], transformed);
    const Bytes &iv = field[FieldIv];

    // The first 32 bytes of the plain text repeat the start bytes of the header: the test of the key,
    // made before the rest is looked at. A mismatch means a wrong password or damage to the header or to
    // the first bytes of the data; the format cannot tell them apart.
    Secret start;
    start = aes256CbcDecryptBlocks(masterKey, iv, View(body, 32));
    if (!constantTimeEqual(start, field[FieldStartBytes]))
        throw Error(ErrWrongKey, "wrong password or damaged header");

    Secret plain;
    plain = aes256CbcDecrypt(masterKey, iv, View(body, bodySize));

    // The hashed block stream: index, SHA-256 of the data, length, data; a block of length zero with a
    // hash of zeros ends it.
    Secret payload;
    payload.reserve(plain.size());
    Reader br(plain.data(), plain.size());
    br.take(32);
    for (uint64_t index = 0;; ++index) {
        if (br.number(4) != index)
            throw Error(ErrFormat, "block out of order");
        const uint8_t *hash = br.take(32);
        const size_t len = size_t(br.number(4));
        const uint8_t *data = br.take(len);
        if (len == 0) {
            if (std::count(hash, hash + 32, 0) != 32)
                throw Error(ErrFormat, "bad end block");
            break;
        }
        if (memcmp(sha256(View(data, len)).data(), hash, 32))
            throw Error(ErrFormat, "block hash mismatch");
        payload.insert(payload.end(), data, data + len);
    }
    plain = Secret();
    if (db.gzip_) {
        Secret u = gzipDecompress(payload);
        payload.swap(u);
    }

    db.doc_ = kpxml::xmlParse(payload.data(), payload.size());
    Node *kf = db.doc_->child("KeePassFile");
    if (!kf)
        throw Error(ErrFormat, "no KeePassFile element");
    // The hash of the header, kept inside the encrypted part. Files without it are accepted: the
    // element is optional.
    Node *meta = kf->child("Meta");
    if (Node *hh = meta ? meta->child("HeaderHash") : 0) {
        const std::string text = hh->text();
        if (!text.empty()) {
            const Bytes stored = base64Decode(text);
            const Secret actual = sha256(View(file.data(), headerEnd));
            if (stored.size() != 32 || memcmp(stored.data(), actual.data(), 32))
                throw Error(ErrFormat, "header hash mismatch");
        }
    }
    db.innerKey_.assign(field[FieldStreamKey].begin(), field[FieldStreamKey].end());
    wipeMem(field[FieldStreamKey].data(), field[FieldStreamKey].size());
    db.collectProtected();
    return db;
}

void Database::setHeaderHash(const std::string &text)
{
    Node *kf = doc_->child("KeePassFile");
    if (!kf)
        throw Error(ErrFormat, "no KeePassFile element");
    Node *meta = kf->child("Meta");
    if (!meta) {
        std::unique_ptr<Node> m(new Node(Node::Element));
        m->name = "Meta";
        meta = m.get();
        kpxml::appendLikeSiblings(*kf, std::move(m));
    }
    meta->selfClosed = false;
    Node *hh = meta->child("HeaderHash");
    if (!hh) {
        std::unique_ptr<Node> h(new Node(Node::Element));
        h->name = "HeaderHash";
        hh = h.get();
        kpxml::appendLikeSiblings(*meta, std::move(h));
    }
    hh->setText(text);
}

Bytes Database::saveWithKey(const Secret &composite)
{
    rekey(32);

    Bytes masterSeed(32), transformSeed(32), iv(16), startBytes(32);
    randomBytes(masterSeed.data(), masterSeed.size());
    randomBytes(transformSeed.data(), transformSeed.size());
    randomBytes(iv.data(), iv.size());
    randomBytes(startBytes.data(), startBytes.size());

    Bytes out;
    putNumber(out, kSignature1, 4);
    putNumber(out, kSignatureKdbx, 4);
    putNumber(out, minor_, 2);
    putNumber(out, 3, 2);
    putField(out, FieldCipher, kAes256, 16);
    Bytes number;
    putNumber(number, gzip_ ? 1 : 0, 4);
    putField(out, FieldCompression, number);
    putField(out, FieldMasterSeed, masterSeed);
    putField(out, FieldTransformSeed, transformSeed);
    number.clear();
    putNumber(number, rounds_, 8);
    putField(out, FieldRounds, number);
    putField(out, FieldIv, iv);
    putField(out, FieldStreamKey, innerKey_.data(), innerKey_.size());
    putField(out, FieldStartBytes, startBytes);
    number.clear();
    putNumber(number, kStreamSalsa20, 4);
    putField(out, FieldStreamId, number);
    for (size_t i = 0; i < headerFields_.size(); ++i)
        putField(out, headerFields_[i].first, headerFields_[i].second);
    const uint8_t end[4] = {'\r', '\n', '\r', '\n'};
    putField(out, FieldEnd, end, 4);

    const Secret headerHash = sha256(out);
    setHeaderHash(base64Encode(headerHash));
    Secret data;
    kpxml::xmlSerialize(*doc_, data);
    if (gzip_) {
        Bytes z = gzipCompress(data);
        data.assign(z.begin(), z.end());
        wipeMem(z.data(), z.size());
    }

    Secret payload(startBytes.begin(), startBytes.end());
    payload.reserve(data.size() + 32 + 40 * (data.size() / kBlockSize + 2));
    size_t pos = 0;
    for (uint64_t index = 0;; ++index) {
        const size_t len = std::min(kBlockSize, data.size() - pos);
        putNumber(payload, index, 4);
        if (len) {
            const Secret h = sha256(View(data.data() + pos, len));
            payload.insert(payload.end(), h.begin(), h.end());
        } else {
            payload.insert(payload.end(), 32, 0);
        }
        putNumber(payload, len, 4);
        payload.insert(payload.end(), data.begin() + pos, data.begin() + pos + len);
        pos += len;
        if (len == 0)
            break;
    }

    const Secret transformed = aesKdf(composite, transformSeed, rounds_);
    const Secret masterKey = sha256(masterSeed, transformed);
    const Bytes c = aes256CbcEncrypt(masterKey, iv, payload);
    out.insert(out.end(), c.begin(), c.end());
    return out;
}

Database Database::create(const std::string &xml, const CreateOptions &o)
{
    Database db;
    db.minor_ = o.minor;
    db.gzip_ = o.gzip;
    db.rounds_ = o.rounds;
    db.innerKey_.assign(32, 0);
    randomBytes(db.innerKey_.data(), db.innerKey_.size());
    db.doc_ = kpxml::xmlParse(reinterpret_cast<const uint8_t *>(xml.data()), xml.size());
    db.protectPlainValues(*db.doc_);
    return db;
}

}  // namespace kdbx3
}  // namespace keeboard
