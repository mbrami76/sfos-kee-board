// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// KDBX 3.0 and 3.1 (R-FMT-5): Salsa20 against known values, a file written by KeePassXC, what a save keeps
// and renews, and damaged or hostile files. Fake data only.
#include "backend.h"
#include "crypto.h"
#include "filesave.h"
#include "fixture.h"
#include "formats/kdbx3/kdbx3.h"
#include "formats/kdbx4/kdbx.h"
#include "mini.h"
#include "reference.h"
#include "salsa20.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <unistd.h>

using namespace keeboard::core;
using keeboard::kdbx3::CreateOptions;
using keeboard::kdbx3::Database;
using keeboard::kpxml::EntryView;
using keeboard::kpxml::Node;

namespace {

const char *const kPassword = "fake-kdbx3-pw";

Secret S(const std::string &s) { return Secret(s.begin(), s.end()); }
std::string str(const Secret &s) { return std::string(s.begin(), s.end()); }
bool has(const std::string &text, const std::string &part) { return text.find(part) != std::string::npos; }

Bytes fromHex(const std::string &h)
{
    Bytes out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(uint8_t(strtoul(h.substr(i, 2).c_str(), 0, 16)));
    return out;
}

// ---- the container taken apart and put together again, to make damaged files --------------------------

struct Container {
    Bytes start;                                       // signatures and version, 12 bytes
    std::vector<std::pair<uint8_t, Bytes> > fields;    // without the end field
    Bytes body;

    explicit Container(const Bytes &file)
    {
        start.assign(file.begin(), file.begin() + 12);
        size_t i = 12;
        for (;;) {
            const uint8_t id = file[i];
            const size_t n = file[i + 1] | (file[i + 2] << 8);
            const Bytes d(file.begin() + i + 3, file.begin() + i + 3 + n);
            i += 3 + n;
            if (id == 0)
                break;
            fields.push_back(std::make_pair(id, d));
        }
        body.assign(file.begin() + i, file.end());
    }
    Bytes &field(uint8_t id)
    {
        for (size_t i = 0; i < fields.size(); ++i)
            if (fields[i].first == id)
                return fields[i].second;
        fields.push_back(std::make_pair(id, Bytes()));
        return fields.back().second;
    }
    void remove(uint8_t id)
    {
        for (size_t i = 0; i < fields.size(); ++i)
            if (fields[i].first == id) {
                fields.erase(fields.begin() + i);
                return;
            }
    }
    Bytes header() const
    {
        Bytes out = start;
        std::vector<std::pair<uint8_t, Bytes> > all = fields;
        all.push_back(std::make_pair(uint8_t(0), fromHex("0d0a0d0a")));
        for (size_t i = 0; i < all.size(); ++i) {
            out.push_back(all[i].first);
            out.push_back(uint8_t(all[i].second.size()));
            out.push_back(uint8_t(all[i].second.size() >> 8));
            out.insert(out.end(), all[i].second.begin(), all[i].second.end());
        }
        return out;
    }
    Bytes file() const
    {
        Bytes out = header();
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }
    Secret masterKey()
    {
        const Bytes r = field(6);
        uint64_t rounds = 0;
        for (size_t k = 0; k < r.size(); ++k)
            rounds |= uint64_t(r[k]) << (8 * k);
        const Secret composite = Database::compositeKey(S(kPassword));
        return sha256(field(4), aesKdf(composite, field(5), rounds));
    }
    // AES files only.
    Bytes plain()
    {
        const Secret p = aes256CbcDecrypt(masterKey(), field(7), body);
        return Bytes(p.begin(), p.end());
    }
    void setPlain(const Bytes &p) { body = aes256CbcEncrypt(masterKey(), field(7), p); }
    // The plain text around the given inner data: start bytes, one block, the end block.
    void setData(const Bytes &data)
    {
        Bytes p = field(9);
        const uint8_t index0[4] = {0, 0, 0, 0}, index1[4] = {1, 0, 0, 0};
        if (!data.empty()) {
            p.insert(p.end(), index0, index0 + 4);
            const Secret h = sha256(data);
            p.insert(p.end(), h.begin(), h.end());
            for (int k = 0; k < 4; ++k)
                p.push_back(uint8_t(data.size() >> (8 * k)));
            p.insert(p.end(), data.begin(), data.end());
        }
        p.insert(p.end(), data.empty() ? index0 : index1, (data.empty() ? index0 : index1) + 4);
        p.insert(p.end(), 36, 0);
        setPlain(p);
    }
};

int codeOf(const Bytes &file, std::string *message = 0)
{
    try {
        Database::open(file, S(kPassword));
    } catch (const Error &e) {
        if (message)
            *message = e.what();
        return e.code;
    }
    return 0;
}

struct TempDir {
    std::string path;
    TempDir()
    {
        char t[] = "/tmp/keeboard-kdbx3-XXXXXX";
        path = mkdtemp(t) ? t : "/tmp";
    }
    ~TempDir()
    {
        if (system(("rm -rf " + path).c_str())) {}
    }
    std::string write(const std::string &name, const Bytes &data) const
    {
        const std::string p = path + "/" + name;
        FILE *f = fopen(p.c_str(), "wb");
        if (!data.empty())
            fwrite(data.data(), 1, data.size(), f);
        fclose(f);
        return p;
    }
};

CreateOptions options(int minor = 1, bool gzip = true)
{
    CreateOptions o;
    o.rounds = 1000;
    o.minor = uint16_t(minor);
    o.gzip = gzip;
    return o;
}

Bytes featureFile(const CreateOptions &o)
{
    Database db = Database::create(fixture::featureXml(), o);
    return db.save(S(kPassword));
}

std::string withoutHeaderHash(std::string x)
{
    const size_t a = x.find("<HeaderHash>"), b = x.find("</HeaderHash>");
    if (a != std::string::npos && b != std::string::npos)
        x.erase(a, b + 13 - a);
    // the white space the element brought with it
    std::string out;
    for (size_t i = 0; i < x.size(); ++i)
        if (x[i] != '\n' && x[i] != '\t')
            out += x[i];
    return out;
}

// ---- tests ---------------------------------------------------------------------------------------------

void testSalsa()
{
    // RFC 7914 section 8: the core with 8 rounds.
    const Bytes in = fromHex("7e879a214f3ec9867ca940e641718f26baee555b8c61c1b50df846116dcd3b1dee24f319df9b3d8514121e4b5ac5aa32"
                             "76021d2909c74829edebc68db8b8c25e");
    const Bytes want = fromHex("a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29b4393168e3c9e6bcfe6bc5b7a06d96ba"
                               "e424cc102c91745c24ad673dc7618f81");
    uint32_t a[16], b[16];
    CHECK(in.size() == 64 && want.size() == 64);
    for (int i = 0; i < 16; ++i)
        a[i] = in[4 * i] | (in[4 * i + 1] << 8) | (in[4 * i + 2] << 16) | (uint32_t(in[4 * i + 3]) << 24);
    salsa20Core(a, b, 8);
    bool same = true;
    for (int i = 0; i < 64; ++i)
        same = same && uint8_t(b[i / 4] >> (8 * (i % 4))) == want[i];
    CHECK(same);

    // 20 rounds with a key and nonce, against pycryptodome; in one piece and in pieces.
    uint8_t key[32], zero[1100] = {0}, one[1100], parts[1100];
    for (int i = 0; i < 32; ++i)
        key[i] = uint8_t(i);
    const Bytes nonce = fromHex("e830094b97205d2a");
    salsa20Xor(View(key, 32), nonce, 0, zero, one, sizeof one);
    CHECK(memcmp(one, kSalsaStart, 64) == 0 && memcmp(one + 1000, kSalsaAt1000, 64) == 0);
    for (size_t at = 0, step = 1; at < sizeof parts; at += step, step = step * 3 % 191 + 1) {
        const size_t n = step < sizeof parts - at ? step : sizeof parts - at;
        salsa20Xor(View(key, 32), nonce, at, zero + at, parts + at, n);
    }
    CHECK(memcmp(one, parts, sizeof one) == 0);
    THROWS(salsa20Xor(View(key, 31), nonce, 0, zero, one, 1), ErrFormat);
}

void testKeePassXcFile()
{
    const Bytes file(kKeePassXcFile, kKeePassXcFile + sizeof kKeePassXcFile);
    THROWS(Database::open(file, S("wrong")), ErrWrongKey);
    Database db = Database::open(file, S("fake-kpxc-pw"));
    CHECK(db.versionMinor() == 1 && db.gzip() && db.rounds() > 1000);
    CHECK(db.formatInfo().name == "KDBX 3.1" && db.formatInfo().older && db.formatInfo().kdfRounds == db.rounds());
    Node *e = db.findEntry("Feature Entry");
    CHECK(e != 0);
    if (!e)
        return;
    CHECK(str(db.field(e, "Password")) == "feature-pw-now" && str(db.field(e, "PIN")) == "feature-pin-5521");
    CHECK(has(str(db.field(e, "otp")), "GEZDGNBVGY3TQOJQ"));
    CHECK(str(db.field(db.findEntry("Work Entry"), "Password")) == "fixture-rich-pw-AAcw");
    const std::string x = db.plainXml();
    CHECK(has(x, "feature-pw-old") && has(x, "fixture-custom-value") && has(x, "<Tags>blue,web</Tags>"));   // KeePassXC separates tags with ","
    db.setField(e, "Password", S("changed"), true);
    Database again = Database::open(db.save(S("fake-kpxc-pw")), S("fake-kpxc-pw"));
    CHECK(again.versionMinor() == 1 && again.rounds() == db.rounds());
    CHECK(str(again.field(again.findEntry("Feature Entry"), "Password")) == "changed");
}

void testVariants()
{
    for (int minor = 0; minor <= 1; ++minor)
        for (int gzip = 0; gzip <= 1; ++gzip) {
                Container made(featureFile(options(minor, gzip)));
                CHECK(made.start == fromHex(minor ? "03d9a29a67fb4bb501000300" : "03d9a29a67fb4bb500000300"));
                Database db = Database::open(made.file(), S(kPassword));
                const std::string before = db.plainXml();
                const Bytes saved = db.save(S(kPassword));
                Container after(saved);
                CHECK(after.start == made.start && after.field(2) == made.field(2) && after.field(3) == made.field(3) &&
                      after.field(6) == made.field(6) && after.field(10) == made.field(10));
                for (uint8_t id = 4; id <= 9; ++id)
                    if (id != 6)
                        CHECK(after.field(id) != made.field(id));
                Database back = Database::open(saved, S(kPassword));
                CHECK(back.versionMinor() == minor && back.gzip() == bool(gzip));
                // a save without an edit changes nothing but the hash of the new header
                CHECK(withoutHeaderHash(back.plainXml()) == withoutHeaderHash(before));
                CHECK(has(before, "protected attachment body") && has(before, "UnknownEntry") && has(before, "UnknownMeta"));
                CHECK(str(back.field(back.findEntry("Second Entry"), "Password")) == "fixture-rich-pw-AAcg" &&
                      str(back.field(back.findEntry("Feature Entry"), "PIN")) == "feature-pin-5521");
            }
}

void testEditsKeepTheRest()
{
    Database db = Database::open(featureFile(options()), S(kPassword));
    const std::string before = db.plainXml();
    Node *e = db.findEntry("Feature Entry");
    db.setField(e, "Title", S("Edited"), false);
    db.setField(e, "Password", S("new-pw"), true);
    Database back = Database::open(db.save(S(kPassword)), S(kPassword));
    const std::string after = back.plainXml();
    const char *kept[] = {"<UnknownMeta keep=\"yes\">meta-unknown-value</UnknownMeta>",
                          "<UnknownEntry attr='single &quot;q&quot;'><Inner/>entry-unknown-value</UnknownEntry>",
                          "protected attachment body", "cGxhaW4gYXR0YWNobWVudCBib2R5", "fixture-custom-value",
                          "<DeletedObject><UUID>AAAAAAAAAAAAAAAAAAAAdQ==</UUID>", "feature-pw-old", "feature-pw-now",
                          "<Binary><Key>secret.bin</Key><Value Ref=\"0\"/></Binary>", "<Tags>blue;web</Tags>"};
    for (size_t i = 0; i < sizeof kept / sizeof *kept; ++i) {
        CHECK(has(before, kept[i]));
        CHECK(has(after, kept[i]));
    }
    CHECK(str(back.field(back.findEntry("Edited"), "Password")) == "new-pw");
    CHECK(back.findEntry("Edited")->child("History")->children("Entry").size() == 2);
}

void testHeaderExtras()
{
    // an unknown header field is kept
    Database db = Database::create("<KeePassFile><Root><Group><Name>R</Name></Group></Root></KeePassFile>", options());
    Container c(db.save(S(kPassword)));
    c.field(1) = fromHex("636f6d6d656e74");
    // The hash covers the header, so the element goes: a file without it is accepted.
    const std::string xml = "<KeePassFile><Root><Group><Name>R</Name></Group></Root></KeePassFile>";
    const Bytes z = gzipCompress(xml);
    c.setData(z);
    Database plain = Database::open(c.file(), S(kPassword));
    CHECK(!has(plain.plainXml(), "HeaderHash"));
    Container saved(plain.save(S(kPassword)));
    CHECK(saved.field(1) == fromHex("636f6d6d656e74"));
    // and the save wrote the hash, in a Meta it had to make
    Database back = Database::open(saved.file(), S(kPassword));
    CHECK(has(back.plainXml(), "<Meta><HeaderHash>"));
    CHECK(has(back.plainXml(), base64Encode(sha256(saved.header()))));
}

void testRecycleBin()
{
    Database db = Database::open(featureFile(options()), S(kPassword));
    db.deleteToBin(db.findEntry("Work Entry"));
    CHECK(!has(db.plainXml(), "PreviousParentGroup"));          // a KDBX 4.1 element
    std::vector<EntryView> v = db.entries();
    Node *binned = 0;
    for (size_t i = 0; i < v.size(); ++i)
        if (v[i].title == "Work Entry")
            binned = v[i].node;
    CHECK(binned != 0);
    // while the file is open the entry goes back where it came from
    db.restoreEntry(binned);
    v = db.entries();
    for (size_t i = 0; i < v.size(); ++i)
        if (v[i].title == "Work Entry")
            CHECK(v[i].groupPath == "Root/Work" && !v[i].inRecycleBin);
    // after the file was read again, to the root group
    db.deleteToBin(binned);
    Database back = Database::open(db.save(S(kPassword)), S(kPassword));
    v = back.entries();
    for (size_t i = 0; i < v.size(); ++i)
        if (v[i].title == "Work Entry")
            back.restoreEntry(v[i].node);
    v = back.entries();
    for (size_t i = 0; i < v.size(); ++i)
        if (v[i].title == "Work Entry")
            CHECK(v[i].groupPath == "Root" && !v[i].inRecycleBin);
}

void testLargePayload()
{
    std::string big(3 * (1 << 20) + 12345, 'x');
    for (size_t i = 0; i < big.size(); ++i)
        big[i] = char('a' + (i * 2654435761u >> 13) % 26);
    const std::string xml = "<KeePassFile><Meta/><Root><Group><Name>R</Name><Notes>" + big +
                            "</Notes></Group></Root></KeePassFile>";
    for (int gzip = 0; gzip <= 1; ++gzip) {
        Database db = Database::create(xml, options(1, gzip));
        Database back = Database::open(db.save(S(kPassword)), S(kPassword));
        CHECK(has(back.plainXml(), big));
    }
}

void testDamage()
{
    const Bytes good = featureFile(options());
    CHECK(codeOf(good) == 0);
    {
        const Bytes f = featureFile(options(1, false));
        // cut at every length: header, start bytes, blocks
        size_t other = 0;
        for (size_t n = 0; n < f.size(); ++n)
            other += codeOf(Bytes(f.begin(), f.begin() + n)) != ErrFormat;
        CHECK(other == 0);
    }
    THROWS(Database::open(good, S("not the password")), ErrWrongKey);

    std::string msg;
    {
        Container c(good);
        c.field(9)[0] ^= 1;
        CHECK(codeOf(c.file(), &msg) == ErrWrongKey);
    }
    {
        Container c(good);
        c.field(8)[0] ^= 1;               // not part of the key: only the header hash sees it
        CHECK(codeOf(c.file(), &msg) == ErrFormat && has(msg, "header hash"));
    }
    {
        Container c(good);
        Bytes p = c.plain();
        p[32 + 40 + 5] ^= 1;
        c.setPlain(p);
        CHECK(codeOf(c.file(), &msg) == ErrFormat && has(msg, "block hash"));
        p = c.plain();
        p[32 + 40 + 5] ^= 1;
        p[32] = 7;                        // block index
        c.setPlain(p);
        CHECK(codeOf(c.file(), &msg) == ErrFormat && has(msg, "order"));
        p[32] = 0;
        for (int k = 0; k < 4; ++k)
            p[32 + 36 + k] = 0xff;        // a length far beyond the file
        c.setPlain(p);
        CHECK(codeOf(c.file(), &msg) == ErrFormat && has(msg, "truncated"));
        p = Container(good).plain();
        p[p.size() - 10] = 1;             // hash of the end block
        c.setPlain(p);
        CHECK(codeOf(c.file(), &msg) == ErrFormat && has(msg, "end block"));
    }
    {
        Container c(good);
        c.setData(fromHex("0102030405"));     // not gzip
        CHECK(codeOf(c.file()) == ErrFormat);
        c.setData(gzipCompress(std::string("<KeePassFile><Root>")));
        CHECK(codeOf(c.file()) == ErrFormat);
        c.setData(gzipCompress(std::string("<Other/>")));
        CHECK(codeOf(c.file()) == ErrFormat);
        c.setData(gzipCompress(std::string("<KeePassFile><Value Protected=\"True\">!!</Value></KeePassFile>")));
        CHECK(codeOf(c.file()) == ErrFormat);
        c.setData(Bytes());                   // no data at all
        CHECK(codeOf(c.file()) == ErrFormat);
    }
    // every needed header field missing or of the wrong length
    for (uint8_t id = 2; id <= 10; ++id) {
        Container c(good);
        c.remove(id);
        CHECK(codeOf(c.file()) == ErrFormat);
        if (id == 8)
            continue;                         // the stream key may have any length
        Container d(good);
        d.field(id).push_back(0);
        CHECK(codeOf(d.file()) == ErrFormat);
    }
    {
        Container c(good);
        c.field(8).clear();
        CHECK(codeOf(c.file()) == ErrFormat);
        c = Container(good);
        c.field(2)[0] ^= 1;
        CHECK(codeOf(c.file()) == ErrUnsupported);
        // ChaCha20 as the outer cipher is a KDBX 4 cipher and is refused in a KDBX 3 file
        c = Container(good);
        c.field(2) = fromHex("d6038a2b8b6f4cb5a524339a31dbb59a");
        CHECK(codeOf(c.file(), &msg) == ErrUnsupported && has(msg, "ChaCha20"));
        c = Container(good);
        c.field(3)[0] = 2;
        CHECK(codeOf(c.file()) == ErrUnsupported);
        c = Container(good);
        c.field(10)[0] = 1;
        CHECK(codeOf(c.file(), &msg) == ErrUnsupported && has(msg, "ArcFour"));
        c.field(10)[0] = 3;
        CHECK(codeOf(c.file()) == ErrUnsupported);
        c.field(10)[0] = 0;
        CHECK(codeOf(c.file()) == ErrUnsupported);
    }
    // more rounds than accepted are refused before any work
    const uint64_t absurd[] = {keeboard::kdbx3::kMaxRounds + 1, 1ull << 62, ~0ull};
    for (int i = 0; i < 3; ++i) {
        Container c(good);
        for (int k = 0; k < 8; ++k)
            c.field(6)[k] = uint8_t(absurd[i] >> (8 * k));
        const std::chrono::steady_clock::time_point t = std::chrono::steady_clock::now();
        CHECK(codeOf(c.file(), &msg) == ErrKdfRounds && has(msg, "rounds"));
        CHECK(std::chrono::steady_clock::now() - t < std::chrono::seconds(1));
    }
}

void testOtherFiles()
{
    TempDir dir;
    Registry reg;
    registerBuiltinBackends(reg);
    const Credentials cred = Credentials::password(kPassword);
    const Bytes good = featureFile(options());
    CHECK(reg.open(dir.write("a.kdbx", good), cred)->backendId() == "kdbx3");
    THROWS(reg.open(dir.write("a.kdbx", Bytes(good.begin(), good.begin() + 40)), cred), ErrFormat);

    Bytes f = good;
    f[0] ^= 1;
    THROWS(reg.open(dir.write("sig.kdbx", f), cred), ErrUnsupported);
    f = good;
    f[4] = 0x65;                                        // KeePass 1
    std::string msg;
    try {
        reg.open(dir.write("old.kdb", f), cred);
    } catch (const Error &e) {
        msg = e.what();
        CHECK(e.code == ErrKeePass1);
    }
    CHECK(msg == "KeePass 1 files are not supported");
    THROWS(reg.open(dir.write("old.kdb", Bytes(f.begin(), f.begin() + 8)), cred), ErrKeePass1);
    CHECK(codeOf(f) == ErrKeePass1);
    f[4] = 0x66;
    THROWS(reg.open(dir.write("pre.kdbx", f), cred), ErrVersion);
    const char *versions[] = {"02000300", "00000500", "01000500", "00000200", "00000000"};
    for (int i = 0; i < 5; ++i) {
        f = good;
        const Bytes v = fromHex(versions[i]);
        std::copy(v.begin(), v.end(), f.begin() + 8);
        msg.clear();
        try {
            reg.open(dir.write("v.kdbx", f), cred);
        } catch (const Error &e) {
            msg = e.what();
            CHECK(e.code == ErrVersion);
        }
        CHECK(msg == "unsupported database version");
    }
    // a KDBX 4 file goes to its backend
    keeboard::kdbx4::CreateOptions o4;
    o4.kdf.kind = keeboard::kdbx4::KdfSettings::AesKdf;
    o4.kdf.rounds = 100;
    keeboard::kdbx4::Database four = keeboard::kdbx4::Database::create(
        "<KeePassFile><Root><Group><Name>R</Name></Group></Root></KeePassFile>", std::vector<Bytes>(), o4);
    const Bytes file4 = four.save(S(kPassword));
    CHECK(reg.open(dir.write("four.kdbx", file4), cred)->backendId() == "kdbx4");
    CHECK(codeOf(file4) == ErrFormat);
}

// Random damage: any answer is an Error or a clean open, never a crash or another exception. The rounds field
// is left alone (a large accepted number only costs time).
void testRandomDamage()
{
    srand(20260101);
    {
        const Bytes good = featureFile(options(1, false));
        Container c(good);
        size_t roundsAt = 12;
        for (size_t i = 0; i < c.fields.size() && c.fields[i].first != 6; ++i)
            roundsAt += 3 + c.fields[i].second.size();
        size_t bad = 0;
        for (int n = 0; n < 1500; ++n) {
            Bytes f = good;
            for (int k = 1 + rand() % 4; k > 0; --k) {
                const size_t at = rand() % 3 ? size_t(rand()) % f.size() : size_t(rand()) % c.header().size();
                if (at < roundsAt || at >= roundsAt + 11)
                    f[at] ^= uint8_t(1 + rand() % 255);
            }
            if (n % 5 == 0)
                f.resize(size_t(rand()) % (f.size() + 1));
            try {
                Database::open(f, S(kPassword)).entries();
            } catch (const Error &) {
            } catch (...) {
                ++bad;
            }
        }
        CHECK(bad == 0);
    }
    // damage inside the encrypted part with correct hashes reaches the XML parser
    const std::string xml = fixture::featureXml();
    Container c(featureFile(options(1, false)));
    size_t bad = 0;
    for (int n = 0; n < 1500; ++n) {
        Bytes data(xml.begin(), xml.end());
        for (int k = 1 + rand() % 6; k > 0; --k) {
            const char *pieces = "<>/=\"'&; ?!-[]x0";
            data[size_t(rand()) % data.size()] = uint8_t(pieces[rand() % 16]);
        }
        if (n % 4 == 0)
            data.resize(1 + size_t(rand()) % data.size());
        c.setData(data);
        try {
            Database::open(c.file(), S(kPassword)).entries();
        } catch (const Error &) {
        } catch (...) {
            ++bad;
        }
    }
    CHECK(bad == 0);
}

}  // namespace

int main()
{
    testSalsa();
    testKeePassXcFile();
    testVariants();
    testEditsKeepTheRest();
    testHeaderExtras();
    testRecycleBin();
    testLargePayload();
    testDamage();
    testOtherFiles();
    testRandomDamage();
    return mini::finish();
}
