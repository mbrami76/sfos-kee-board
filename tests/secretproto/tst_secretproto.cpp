// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The wire protocol of the daemon socket: frames, typed fields, every request and reply, malformed and
// oversized input, the caps, and the rule that a reader never goes beyond them.
#include "argcheck.h"
#include "appident.h"
#include "capture.h"
#include "keegen.h"
#include "mini.h"
#include "secretproto.h"

#include <string.h>

using namespace keeboard::core;

static std::string str(const Secret &s) { return std::string(s.begin(), s.end()); }

static bool parse(const Secret &w, Frame *f, size_t maxPayload = kMaxRequestPayload)
{
    size_t used = 0;
    return parseFrame(w.data(), w.size(), maxPayload, f, &used) == ParseOk && used == w.size();
}

static Request req(int type, const char *id = "", const char *name = "")
{
    Request r;
    r.type = type;
    r.id = id;
    r.name = name;
    return r;
}

static bool roundTrip(const Request &r, Request *out)
{
    Secret w;
    Frame f;
    return encodeRequest(r, 7, &w) && parse(w, &f) && f.type == r.type && f.seq == 7 && decodeRequest(f, out);
}

static void testFrames()
{
    Secret w;
    encodeFrame(ReqState, 0x01020304, 0, 0, &w);
    CHECK(w.size() == kFrameHeaderBytes && w[0] == 'K' && w[1] == 6 && w[2] == ReqState && w[3] == 0);
    CHECK(w[4] == 1 && w[5] == 2 && w[6] == 3 && w[7] == 4 && w[8] == 0 && w[11] == 0);
    Frame f;
    size_t used = 0;
    CHECK(parseFrame(w.data(), w.size(), 100, &f, &used) == ParseOk && f.type == ReqState && f.seq == 0x01020304 &&
          f.length == 0 && used == kFrameHeaderBytes);
    // a frame with a payload; the parser waits for every byte of it
    const uint8_t body[3] = {1, 2, 3};
    encodeFrame(MsgReply, 9, body, 3, &w);
    for (size_t n = 0; n < w.size(); ++n)
        CHECK(parseFrame(w.data(), n, 100, &f, &used) == ParseNeedMore);
    CHECK(parseFrame(w.data(), w.size(), 100, &f, &used) == ParseOk && f.length == 3 && f.payload[2] == 3);
    // bytes after the frame belong to the next one: the parser only reports what it used
    Secret two = w;
    two.insert(two.end(), w.begin(), w.end());
    CHECK(parseFrame(two.data(), two.size(), 100, &f, &used) == ParseOk && used == w.size());

    // bad magic, version, type zero, flags: bad at the first wrong byte
    Secret bad = w;
    bad[0] = 'X';
    CHECK(parseFrame(bad.data(), 1, 100, &f, &used) == ParseBad);
    bad = w; bad[1] = 1;
    CHECK(parseFrame(bad.data(), 2, 100, &f, &used) == ParseBad);
    bad = w; bad[1] = 2;       // the version before pending-conflict: refused both ways
    CHECK(parseFrame(bad.data(), 2, 100, &f, &used) == ParseBad);
    bad = w; bad[1] = 4;       // the version before the reload event and the key-changed reason
    CHECK(parseFrame(bad.data(), 2, 100, &f, &used) == ParseBad);
    bad = w; bad[1] = 3;       // the version before the app's entry requests
    CHECK(parseFrame(bad.data(), 2, 100, &f, &used) == ParseBad);
    bad = w; bad[1] = 5;       // the version before the trust of the app's connection
    CHECK(parseFrame(bad.data(), 2, 100, &f, &used) == ParseBad);
    bad = w; bad[1] = 7;
    CHECK(parseFrame(bad.data(), 2, 100, &f, &used) == ParseBad);
    bad = w; bad[2] = 0;
    CHECK(parseFrame(bad.data(), 3, 100, &f, &used) == ParseBad);
    bad = w; bad[3] = 1;
    CHECK(parseFrame(bad.data(), 4, 100, &f, &used) == ParseBad);
    // the length is judged against the cap as soon as the header is there, with no payload byte yet
    bad = w; bad[8] = 0; bad[9] = 0; bad[10] = 0; bad[11] = 101;
    CHECK(parseFrame(bad.data(), kFrameHeaderBytes, 100, &f, &used) == ParseBad);
    bad[11] = 100;
    CHECK(parseFrame(bad.data(), kFrameHeaderBytes, 100, &f, &used) == ParseNeedMore);
    bad[8] = 0xFF; bad[9] = 0xFF; bad[10] = 0xFF; bad[11] = 0xFF;      // 4 GiB
    CHECK(parseFrame(bad.data(), kFrameHeaderBytes, kMaxReplyPayload, &f, &used) == ParseBad);
    // no read beyond a short buffer
    CHECK(parseFrame(w.data(), 0, 100, &f, &used) == ParseNeedMore);
    // the text that no frame starts with, as an old client or a stranger would send
    const char *old = "KB\x01\x02\x00\x04\x00\x00none";
    CHECK(parseFrame(reinterpret_cast<const uint8_t *>(old), 12, 100, &f, &used) == ParseBad);
}

static void testFields()
{
    Secret b;
    Writer w(&b);
    w.u32(0xDEADBEEF);
    w.boolean(true);
    w.str("Caf\xC3\xA9");
    const uint8_t raw[3] = {9, 8, 7};
    w.bytes(raw, 3);
    std::vector<uint16_t> l;
    l.push_back(1);
    l.push_back(500);
    w.u16list(l);
    Reader r(b.data(), b.size());
    uint32_t u = 0;
    bool t = false;
    std::string s;
    Secret x;
    std::vector<uint16_t> ll;
    CHECK(r.u32(&u) && u == 0xDEADBEEF && r.boolean(&t) && t && r.str(&s, 10) && s == "Caf\xC3\xA9" &&
          r.bytes(&x, 3) && x.size() == 3 && x[0] == 9 && r.u16list(&ll, 2) && ll.size() == 2 && ll[1] == 500);
    CHECK(r.done());

    // a wrong type, a cap that is too small, text that is not UTF-8, a bool that is not 0 or 1
    {
        Reader q(b.data(), b.size());
        bool bb;
        CHECK(!q.boolean(&bb) && !q.ok());
        CHECK(!q.u32(&u));              // a reader that failed stays failed
    }
    {
        Reader q(b.data(), b.size());
        CHECK(q.u32(&u) && q.boolean(&t) && !q.str(&s, 4) && !q.ok());      // the string is 5 bytes
    }
    {
        Secret c;
        Writer cw(&c);
        cw.str("a\xFF");
        Reader q(c.data(), c.size());
        CHECK(!q.str(&s, 10));
        c.clear();
        cw.str(std::string("a\0b", 3));
        Reader q2(c.data(), c.size());
        CHECK(!q2.str(&s, 10));         // no NUL
        c.clear();
        cw.boolean(true);
        c[1] = 2;
        Reader q3(c.data(), c.size());
        CHECK(!q3.boolean(&t));
    }
    // every cut of a good buffer fails and never reads beyond it
    for (size_t n = 0; n < b.size(); ++n) {
        Reader q(b.data(), n);
        const bool all = q.u32(&u) && q.boolean(&t) && q.str(&s, 10) && q.bytes(&x, 3) && q.u16list(&ll, 2) && q.done();
        CHECK(!all);
    }
    // a length that claims more than the buffer holds
    {
        Secret c;
        c.push_back(4);                  // bytes: u32 length follows
        c.push_back(0x7F); c.push_back(0xFF); c.push_back(0xFF); c.push_back(0xFF);
        Reader q(c.data(), c.size());
        CHECK(!q.bytes(&x, 1u << 30));
    }
    // trailing bytes: done() is false
    {
        Secret c;
        Writer cw(&c);
        cw.u32(1);
        c.push_back(0);
        Reader q(c.data(), c.size());
        CHECK(q.u32(&u) && !q.done());
    }
}

static void testRequests()
{
    Request o;
    const int plain[] = {ReqState, ReqLock, ReqClearSelection, ReqGetSelection, ReqClearRecent, ReqRebuildIndex,
                         ReqGetInfo, ReqEntryCount, ReqSubscribe};
    for (size_t i = 0; i < sizeof plain / sizeof plain[0]; ++i)
        CHECK(roundTrip(req(plain[i]), &o) && o.type == plain[i]);

    Request s = req(ReqSearch);
    s.query = "m\xC3\xA4il";
    s.app = "harbour-mail";
    s.number = 20;
    CHECK(roundTrip(s, &o) && o.query == s.query && o.app == s.app && o.number == 20);
    s.query = std::string(kMaxQueryBytes, 'q');
    CHECK(roundTrip(s, &o));
    s.query = std::string(kMaxQueryBytes + 1, 'q');
    Secret w;
    CHECK(!encodeRequest(s, 1, &w));

    Request n = req(ReqSelect, "AAAAAAAAAAAAAAAAAAAAMQ==");
    CHECK(roundTrip(n, &o) && o.id == n.id);
    CHECK(!encodeRequest(req(ReqSelect, ""), 1, &w));
    CHECK(!encodeRequest(req(ReqSelect, std::string(kMaxIdBytes + 1, 'x').c_str()), 1, &w));
    CHECK(roundTrip(req(ReqIconPath, "builtin:19"), &o) && o.id == "builtin:19");
    Request rec = req(ReqRecent);
    rec.number = 5;
    CHECK(roundTrip(rec, &o) && o.number == 5);
    Request to = req(ReqSetTimeout);
    to.number = 120;
    CHECK(roundTrip(to, &o) && o.number == 120);
    Request p = req(ReqSetDatabasePath);
    p.path = "/data/db.kdbx";
    CHECK(roundTrip(p, &o) && o.path == p.path);
    p.path = std::string(kMaxPathBytes + 1, '/');
    CHECK(!encodeRequest(p, 1, &w));

    // the secret requests
    CHECK(roundTrip(req(ReqPassword, "id1"), &o) && o.id == "id1" && o.type == ReqPassword);
    CHECK(roundTrip(req(ReqUsername, "id1"), &o) && roundTrip(req(ReqTotp, "id1"), &o));
    CHECK(roundTrip(req(ReqField, "id1", "Account"), &o) && o.name == "Account");
    CHECK(!encodeRequest(req(ReqField, "id1", ""), 1, &w));
    Frame f;
    // a control character in an id is refused by the decoder
    Secret raw;
    Writer rw(&raw);
    rw.str("a\nb");
    encodeFrame(ReqPassword, 1, raw.data(), raw.size(), &w);
    CHECK(parse(w, &f) && !decodeRequest(f, &o));

    // unlock
    Request u = req(ReqUnlock);
    const std::string pw("fake-Pw-1");
    u.password.assign(pw.begin(), pw.end());
    CHECK(roundTrip(u, &o) && str(o.password) == pw);
    u.password.assign(1024, 'p');
    CHECK(roundTrip(u, &o));
    u.password.assign(1025, 'p');
    CHECK(!encodeRequest(u, 1, &w));
    u.password.clear();
    CHECK(!encodeRequest(u, 1, &w));
    // a password may hold any byte: the content is checked later by the service
    u.password.assign({'a', 0, 0xFF});
    CHECK(roundTrip(u, &o) && o.password.size() == 3);

    // malformed bodies: missing field, extra field, wrong type, wrong request type
    encodeFrame(ReqSearch, 1, 0, 0, &w);
    CHECK(parse(w, &f) && !decodeRequest(f, &o));
    {
        Secret b2;
        Writer ww(&b2);
        ww.str("q");
        ww.str("a");
        ww.u32(5);
        ww.u32(5);                       // one field too many
        encodeFrame(ReqSearch, 1, b2.data(), b2.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
        b2.clear();
        ww.str("q");
        ww.u32(5);                       // the app string is a number
        ww.u32(5);
        encodeFrame(ReqSearch, 1, b2.data(), b2.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
        b2.clear();
        ww.u32(1);
        encodeFrame(ReqState, 1, b2.data(), b2.size(), &w);     // state takes no field
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
    }
    encodeFrame(MsgReply, 1, 0, 0, &w);                          // a reply is not a request
    CHECK(parse(w, &f) && !decodeRequest(f, &o));
    encodeFrame(99, 1, 0, 0, &w);
    CHECK(parse(w, &f) && !decodeRequest(f, &o));
    CHECK(!encodeRequest(req(99), 1, &w));
    // a request frame over the cap is bad before its payload arrives
    Secret big(kFrameHeaderBytes, 0);
    big[0] = 'K'; big[1] = 3; big[2] = ReqSearch;
    big[10] = 0x40;                       // 16 KiB
    size_t used = 0;
    CHECK(parseFrame(big.data(), big.size(), kMaxRequestPayload, &f, &used) == ParseBad);

    // random bytes never crash the decoder and are rarely accepted
    unsigned seed = 12345;
    int accepted = 0;
    for (int i = 0; i < 20000; ++i) {
        Secret g;
        const size_t len = (seed = seed * 1103515245u + 12345u) % 40;
        for (size_t k = 0; k < len; ++k)
            g.push_back(uint8_t((seed = seed * 1103515245u + 12345u) >> 16));
        Frame gf;
        gf.type = int(seed % 42);
        gf.seq = 0;
        gf.payload = g.data();
        gf.length = g.size();
        Request go;
        if (decodeRequest(gf, &go))
            ++accepted;
    }
    CHECK(accepted < 2000);       // plain requests with an empty body are the only way in
}

static Row row(const char *id, const char *title, const char *user)
{
    Row r;
    r.id = id;
    r.title = title;
    r.username = user;
    r.icon = "builtin:19";
    r.matchField = "title";
    r.titleMarks.push_back(0);
    r.titleMarks.push_back(3);
    r.forThisApp = true;
    return r;
}

static void testReplies()
{
    Frame f;
    Secret w;
    Response r, o;
    // state
    r.state = 2;
    r.reason = 3;
    encodeReply(ReqState, 4, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && f.type == MsgReply && f.seq == 4 && decodeReply(ReqState, f, &o) &&
          o.state == 2 && o.reason == 3 && o.status == 0);
    // an error status carries nothing else
    r = Response();
    r.status = 8;
    r.rows.push_back(row("a", "b", "c"));
    encodeReply(ReqSearch, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqSearch, f, &o) && o.status == 8 && o.rows.empty());
    // rows
    r = Response();
    r.rows.push_back(row("id1", "Builtin Mail", "alex"));
    r.rows.push_back(row("id2", "Shop", "alex@example.org"));
    encodeReply(ReqSearch, 5, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqSearch, f, &o) && o.rows.size() == 2 &&
          o.rows[0].title == "Builtin Mail" && o.rows[1].username == "alex@example.org" && o.rows[0].titleMarks.size() == 2 &&
          o.rows[0].forThisApp && !o.rows[0].recent && o.rows[0].icon == "builtin:19");
    // the reply of a request that has no rows is not accepted as one
    CHECK(!decodeReply(ReqState, f, &o));
    // too many rows: cut to the cap by the encoder; a frame that claims more is refused by the decoder
    r = Response();
    for (size_t i = 0; i < kMaxRows + 20; ++i)
        r.rows.push_back(row("id", "t", "u"));
    encodeReply(ReqRecent, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqRecent, f, &o) && o.rows.size() == kMaxRows);
    {
        Secret b2;
        Writer ww(&b2);
        ww.u32(0);
        ww.u32(uint32_t(kMaxRows + 1));
        encodeFrame(MsgReply, 1, b2.data(), b2.size(), &w);
        CHECK(parse(w, &f, kMaxReplyPayload) && !decodeReply(ReqSearch, f, &o));
    }
    // the worst row: every field at its cap. 100 of them still fit in a frame.
    Row big;
    big.id = std::string(kMaxRowId, 'i');
    big.title = std::string(kMaxRowText, 't');
    big.username = std::string(kMaxRowText, 'u');
    big.icon = std::string(kMaxRowId, 'c');
    big.matchField = std::string(kMaxRowField, 'f');
    big.matchLabel = std::string(kMaxRowText, 'l');
    big.titleMarks.assign(kMaxRowMarks * 2, 1);
    big.usernameMarks.assign(kMaxRowMarks * 2, 1);
    r = Response();
    r.rows.assign(kMaxRows, big);
    encodeReply(ReqSearch, 1, r, &w);
    CHECK(w.size() <= kFrameHeaderBytes + kMaxReplyPayload);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqSearch, f, &o) && o.rows.size() == kMaxRows);
    // text over the cap is cut at a character boundary, and an odd mark is dropped
    Row longRow = row("i", "", "u");
    longRow.title = std::string(kMaxRowText - 1, 'a') + "\xC3\xA9";    // the two-byte letter straddles the cap
    longRow.titleMarks.push_back(5);
    r = Response();
    r.rows.push_back(longRow);
    encodeReply(ReqSearch, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqSearch, f, &o) && o.rows.size() == 1 &&
          o.rows[0].title.size() == kMaxRowText - 1 && o.rows[0].titleMarks.size() == 2);
    // a row that is not valid UTF-8 is refused by the decoder
    {
        Secret b2;
        Writer ww(&b2);
        ww.u32(0);
        ww.u32(1);
        ww.str("i");
        ww.str("a\xFF");
        encodeFrame(MsgReply, 1, b2.data(), b2.size(), &w);
        CHECK(parse(w, &f, kMaxReplyPayload) && !decodeReply(ReqSearch, f, &o));
    }

    // selection
    r = Response();
    r.present = true;
    r.id = "id1";
    r.title = "Builtin Mail";
    r.username = "alex";
    r.hasTotp = true;
    encodeReply(ReqGetSelection, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqGetSelection, f, &o) && o.present && o.title == "Builtin Mail" && o.hasTotp);
    r = Response();
    encodeReply(ReqGetSelection, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqGetSelection, f, &o) && !o.present && o.id.empty());
    // info, icon, count
    r = Response();
    r.text = "0.1.0";
    r.number = 60;
    r.path = "/data/db.kdbx";
    r.backend = "kdbx3";
    r.format = "KDBX 3.1";
    r.rounds = "500000000";
    encodeReply(ReqGetInfo, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqGetInfo, f, &o) && o.text == "0.1.0" && o.number == 60 &&
          o.path == r.path && o.backend == "kdbx3" && o.format == "KDBX 3.1" && o.rounds == "500000000");
    r = Response();
    r.text = "/usr/share/sfos-keeboard/icons/default.png";
    encodeReply(ReqIconPath, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqIconPath, f, &o) && o.text == r.text);
    r = Response();
    r.number = 42;
    encodeReply(ReqEntryCount, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqEntryCount, f, &o) && o.number == 42);
    // status only
    r = Response();
    r.status = 9;
    encodeReply(ReqSelect, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqSelect, f, &o) && o.status == 9);
    encodeReply(ReqUnlock, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqUnlock, f, &o) && o.status == 9);

    // secret values
    r = Response();
    r.kind = KindText;
    r.value.assign({'s', 'e', 'c', 'r', 'e', 't'});
    encodeReply(ReqPassword, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqPassword, f, &o) && o.kind == KindText && str(o.value) == "secret");
    r.kind = KindTotp;
    r.extra = 17;
    r.value.assign({'1', '2', '3', '4', '5', '6'});
    encodeReply(ReqTotp, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqTotp, f, &o) && o.kind == KindTotp && o.extra == 17 && o.value.size() == 6);
    // an error carries no value, no kind, no extra
    r.status = SecLocked;
    encodeReply(ReqTotp, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqTotp, f, &o) && o.status == SecLocked && o.value.empty() && o.kind == 0 && o.extra == 0);
    // a value over the cap is replaced by too-large, and a decoder refuses a longer one
    r.status = 0;
    r.value.assign(kMaxSecretValueBytes + 1, 'x');
    encodeReply(ReqPassword, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqPassword, f, &o) && o.status == SecTooLarge && o.value.empty());
    r.value.assign(kMaxSecretValueBytes, 'x');
    encodeReply(ReqPassword, 1, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqPassword, f, &o) && o.status == 0 && o.value.size() == kMaxSecretValueBytes);
    {
        Secret b2;
        Writer ww(&b2);
        ww.u32(0); ww.u32(1); ww.u32(0);
        std::vector<uint8_t> v(kMaxSecretValueBytes + 1, 'x');
        ww.bytes(v.data(), v.size());
        encodeFrame(MsgReply, 1, b2.data(), b2.size(), &w);
        CHECK(parse(w, &f, kMaxReplyPayload) && !decodeReply(ReqPassword, f, &o));
        b2.clear();
        ww.u32(0); ww.u32(3); ww.u32(0); ww.bytes(0, 0);       // an unknown kind
        encodeFrame(MsgReply, 1, b2.data(), b2.size(), &w);
        CHECK(parse(w, &f, kMaxReplyPayload) && !decodeReply(ReqPassword, f, &o));
    }
    // trailing bytes in a reply
    r = Response();
    encodeReply(ReqLock, 1, r, &w);
    w.push_back(0);
    w[11] = 6;        // the length now says one more byte than the status field
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeReply(ReqLock, f, &o));
    // a request frame is not a reply
    encodeFrame(ReqState, 1, 0, 0, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeReply(ReqState, f, &o));

    // random bytes in a reply never crash the decoder
    unsigned seed = 777;
    for (int i = 0; i < 20000; ++i) {
        Secret g;
        const size_t len = (seed = seed * 1103515245u + 12345u) % 60;
        for (size_t k = 0; k < len; ++k)
            g.push_back(uint8_t((seed = seed * 1103515245u + 12345u) >> 16));
        Frame gf = {MsgReply, 0, g.data(), g.size()};
        Response go;
        const int types[] = {ReqState, ReqSearch, ReqGetSelection, ReqGetInfo, ReqPassword, ReqIconPath, ReqEntryCount};
        decodeReply(types[seed % 7], gf, &go);
    }
}

static void testErrorsEventsHello()
{
    Frame f;
    Secret w;
    int s = 0;
    encodeError(3, SecNotAllowed, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && f.type == MsgError && f.seq == 3 && decodeError(f, &s) && s == SecNotAllowed);
    encodeError(3, 0, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeError(f, &s));         // an error is never ok
    encodeError(3, 77, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeError(f, &s));

    Event e, o;
    e.kind = EvState;
    e.state = 2;
    e.reason = 2;
    encodeEvent(e, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && f.type == MsgEvent && f.seq == 0 && decodeEvent(f, &o) && o.kind == EvState &&
          o.state == 2 && o.reason == 2);
    CHECK(w.size() < 32);             // small by design
    e = Event();
    e.kind = EvSelection;
    e.present = true;
    encodeEvent(e, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeEvent(f, &o) && o.kind == EvSelection && o.present && w.size() < 32);
    e.kind = 9;
    encodeEvent(e, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeEvent(f, &o));
    e = Event();
    e.kind = EvState;
    e.state = 3;                      // not a state
    encodeEvent(e, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeEvent(f, &o));

    encodeHello(&w);
    CHECK(parse(w, &f, kMaxReplyPayload) && f.type == MsgHello && decodeHello(f));
    encodeFrame(MsgHello, 1, 0, 0, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeHello(f));
}

static void testNames()
{
    CHECK(std::string(statusName(SecOk)) == "ok" && std::string(statusName(SecNotAllowed)) == "not-allowed" &&
          std::string(statusName(SecInternal)) == "internal" && std::string(statusName(99)) == "unknown");
    CHECK(std::string(reqName(ReqUnlock)) == "unlock" && std::string(reqName(ReqSubscribe)) == "subscribe" &&
          std::string(reqName(0)) == "unknown");
    CHECK(isSecretRequest(ReqPassword) && isSecretRequest(ReqField) && !isSecretRequest(ReqUnlock) && !isSecretRequest(ReqSearch));
}

// ---- drafts and capture (T9): new-draft, set-title, username-choices, keegen, set-part ------------------------

static Request setPartReq(int part, const std::string &value, bool confirm)
{
    Request q = req(ReqSetPart, "entry-1");
    q.number = uint32_t(part);
    q.value.assign(value.begin(), value.end());
    q.confirm = confirm;
    return q;
}

static void testDraftRequests()
{
    Request q, o;
    Frame f;
    Secret w;
    // round trips
    q = req(ReqNewDraft);
    q.title = "Mail \xc3\xa9";
    q.app = "harbour-mail";
    CHECK(roundTrip(q, &o) && o.title == q.title && o.app == q.app);
    q.title.clear();
    q.app.clear();
    CHECK(roundTrip(q, &o) && o.title.empty() && o.app.empty());
    q = req(ReqSetTitle, "entry-1");
    q.title = "New title";
    CHECK(roundTrip(q, &o) && o.id == "entry-1" && o.title == "New title");
    CHECK(roundTrip(req(ReqUsernameChoices), &o));
    q = req(ReqKeeGen);
    q.number = 24;
    q.flags = kKeeGenLower | kKeeGenDigits;
    q.store = true;
    q.confirm = true;
    q.id = "entry-1";
    CHECK(roundTrip(q, &o) && o.number == 24 && o.flags == 5 && o.store && o.confirm && o.id == "entry-1");
    q.store = false;
    q.id.clear();
    CHECK(roundTrip(q, &o) && !o.store && o.id.empty());
    q = setPartReq(CapPassword, "pw-fake-1", true);
    CHECK(roundTrip(q, &o) && o.id == "entry-1" && o.number == CapPassword && str(o.value) == "pw-fake-1" && o.confirm);
    // an empty value is a valid request (a password then takes the last KeeGen result)
    CHECK(roundTrip(setPartReq(CapPassword, "", false), &o) && o.value.empty());

    // what the encoder refuses
    CHECK(!encodeRequest(setPartReq(0, "x", false), 1, &w) && !encodeRequest(setPartReq(4, "x", false), 1, &w));
    CHECK(!encodeRequest(setPartReq(CapPassword, std::string(kMaxCaptureValueBytes + 1, 'a'), false), 1, &w));
    CHECK(encodeRequest(setPartReq(CapPassword, std::string(kMaxCaptureValueBytes, 'a'), false), 1, &w) && w.size() < kMaxRequestPayload);
    q = setPartReq(CapPassword, "x", false);
    q.id.clear();
    CHECK(!encodeRequest(q, 1, &w));
    q = req(ReqNewDraft);
    q.title.assign(kMaxTitleBytes + 1, 't');
    CHECK(!encodeRequest(q, 1, &w));
    q = req(ReqSetTitle, "");
    CHECK(!encodeRequest(q, 1, &w));

    // what the decoder refuses: a part outside 1..3, a missing or extra field, a mistyped field
    {
        Secret good;
        encodeRequest(setPartReq(CapTotp, "JBSWY3DPEHPK3PXP", false), 1, &good);
        CHECK(parse(good, &f) && decodeRequest(f, &o));
        Secret bad = good;
        // the part is the u32 after the id string: header 12, tag+len+id (1+2+7), tag, then the value
        const size_t partAt = kFrameHeaderBytes + 3 + 7 + 1 + 3;
        CHECK(bad[partAt] == CapTotp);
        bad[partAt] = 9;
        CHECK(parse(bad, &f) && !decodeRequest(f, &o));
        bad = good;
        bad[partAt] = 0;
        CHECK(parse(bad, &f) && !decodeRequest(f, &o));
        // a value that is too long for the wire, whatever the frame says
        Secret body;
        Writer wr(&body);
        wr.str("entry-1");
        wr.u32(CapPassword);
        const std::string big(kMaxCaptureValueBytes + 1, 'a');
        wr.bytes(reinterpret_cast<const uint8_t *>(big.data()), big.size());
        wr.boolean(false);
        encodeFrame(ReqSetPart, 1, body.data(), body.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
        // an extra field, a missing field, a mistyped field
        Secret b2;
        Writer w2(&b2);
        w2.str("entry-1");
        w2.u32(CapPassword);
        w2.bytes(reinterpret_cast<const uint8_t *>("x"), 1);
        w2.boolean(false);
        w2.boolean(false);
        encodeFrame(ReqSetPart, 1, b2.data(), b2.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
        Secret b3;
        Writer w3(&b3);
        w3.str("entry-1");
        w3.u32(CapPassword);
        w3.bytes(reinterpret_cast<const uint8_t *>("x"), 1);
        encodeFrame(ReqSetPart, 1, b3.data(), b3.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
        Secret b4;
        Writer w4(&b4);
        w4.str("entry-1");
        w4.str("password");          // the part as text
        w4.bytes(reinterpret_cast<const uint8_t *>("x"), 1);
        w4.boolean(false);
        encodeFrame(ReqSetPart, 1, b4.data(), b4.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
        // an id with a control character
        Secret b5;
        Writer w5(&b5);
        w5.str("entry\n1");
        w5.u32(CapPassword);
        w5.bytes(reinterpret_cast<const uint8_t *>("x"), 1);
        w5.boolean(false);
        encodeFrame(ReqSetPart, 1, b5.data(), b5.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
        // new-draft with a title that is not UTF-8
        Secret b6;
        b6.push_back(3); b6.push_back(0); b6.push_back(1); b6.push_back(0xFF);
        b6.push_back(3); b6.push_back(0); b6.push_back(0);
        encodeFrame(ReqNewDraft, 1, b6.data(), b6.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
        // keegen with a missing field
        Secret b7;
        Writer w7(&b7);
        w7.u32(20);
        w7.u32(15);
        w7.boolean(false);
        encodeFrame(ReqKeeGen, 1, b7.data(), b7.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
        // set-title and username-choices with a payload they do not take
        encodeFrame(ReqUsernameChoices, 1, b7.data(), 3, &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
    }

    // every cut of every new request is a bad request or an incomplete frame, never a crash
    Request all[5];
    all[0] = req(ReqNewDraft);
    all[0].title = "t";
    all[1] = req(ReqSetTitle, "entry-1");
    all[1].title = "t";
    all[2] = req(ReqKeeGen);
    all[2].number = 20;
    all[2].flags = 15;
    all[3] = setPartReq(CapUsername, "alex", false);
    all[4] = req(ReqUsernameChoices);
    for (int i = 0; i < 5; ++i) {
        encodeRequest(all[i], 1, &w);
        for (size_t n = 0; n < w.size(); ++n) {
            size_t used = 0;
            CHECK(parseFrame(w.data(), n, kMaxRequestPayload, &f, &used) == ParseNeedMore);
        }
        // the frame whole but its payload cut by one byte: the length is fixed in the header, so rebuild it
        if (w.size() > kFrameHeaderBytes) {
            Secret cut(w.begin() + kFrameHeaderBytes, w.end() - 1);
            Secret fr;
            encodeFrame(all[i].type, 1, cut.data(), cut.size(), &fr);
            CHECK(parse(fr, &f) && !decodeRequest(f, &o));
        }
    }
    // random payloads for the five types never crash and never decode into something with a bad part
    unsigned seed = 4242;
    const int types[] = {ReqNewDraft, ReqSetTitle, ReqKeeGen, ReqSetPart, ReqUsernameChoices};
    for (int i = 0; i < 20000; ++i) {
        Secret g;
        const size_t len = (seed = seed * 1103515245u + 12345u) % 48;
        for (size_t k = 0; k < len; ++k)
            g.push_back(uint8_t((seed = seed * 1103515245u + 12345u) >> 16));
        Frame gf = {types[seed % 5], 1, g.data(), g.size()};
        Request go;
        if (decodeRequest(gf, &go) && go.type == ReqSetPart)
            CHECK(go.number >= CapUsername && go.number <= CapTotp);
    }

    // replies
    Response r, x;
    r.status = SecOk;
    r.outcome = OutcomeDiffers;
    r.flags = 1;
    r.oldLen = 12;
    r.newLen = 20;
    r.oldText = "alex";
    r.newText = "alex2";
    encodeReply(ReqSetPart, 3, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqSetPart, f, &x) && x.status == SecOk && x.outcome == OutcomeDiffers &&
          x.flags == 1 && x.oldLen == 12 && x.newLen == 20 && x.oldText == "alex" && x.newText == "alex2" && x.value.empty());
    for (int oc = 0; oc <= OutcomeMoved; ++oc) {
        r = Response();
        r.outcome = uint32_t(oc);
        encodeReply(ReqSetPart, 3, r, &w);
        CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqSetPart, f, &x) && x.outcome == uint32_t(oc));
    }
    r = Response();
    r.outcome = OutcomeMoved + 1;          // not an outcome
    encodeReply(ReqSetPart, 3, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeReply(ReqSetPart, f, &x));
    // an error status carries nothing else
    r = Response();
    r.status = SecNotAuthorized;
    r.outcome = OutcomeStored;
    r.oldText = "leak";
    encodeReply(ReqSetPart, 3, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && w.size() == kFrameHeaderBytes + 5 && decodeReply(ReqSetPart, f, &x) &&
          x.status == SecNotAuthorized && x.oldText.empty());
    r = Response();
    r.status = SecBadRequest;
    r.value.assign(5, 'a');
    encodeReply(ReqKeeGen, 3, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && w.size() == kFrameHeaderBytes + 5 && decodeReply(ReqKeeGen, f, &x) && x.value.empty());
    // keegen with the value to type
    r = Response();
    r.outcome = OutcomeStored;
    r.value.assign(20, 'k');
    encodeReply(ReqKeeGen, 3, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqKeeGen, f, &x) && x.outcome == OutcomeStored && x.value.size() == 20);
    // the old and new text are cut at the row limit
    r = Response();
    r.oldText = std::string(kMaxRowText + 100, 'o');
    encodeReply(ReqSetPart, 3, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqSetPart, f, &x) && x.oldText.size() == kMaxRowText);

    // new-draft, username-choices
    r = Response();
    r.id = "draft:new";
    encodeReply(ReqNewDraft, 3, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqNewDraft, f, &x) && x.id == "draft:new");
    r = Response();
    r.status = 7;
    r.id = "draft:new";
    encodeReply(ReqNewDraft, 3, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && w.size() == kFrameHeaderBytes + 5 && decodeReply(ReqNewDraft, f, &x) && x.id.empty());
    r = Response();
    r.text = "alex";
    r.choices.push_back("a");
    r.choices.push_back("b");
    r.choices.push_back("c");
    r.choices.push_back("d");           // a fourth is not sent
    encodeReply(ReqUsernameChoices, 3, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqUsernameChoices, f, &x) && x.text == "alex" && x.choices.size() == 3 &&
          x.choices[2] == "c");
    {
        Secret body;
        Writer wr(&body);
        wr.u32(0);
        wr.str("");
        wr.u32(4);
        for (int i = 0; i < 4; ++i)
            wr.str("x");
        encodeFrame(MsgReply, 1, body.data(), body.size(), &w);
        CHECK(parse(w, &f, kMaxReplyPayload) && !decodeReply(ReqUsernameChoices, f, &x));
    }
    // get-selection with the flags
    r = Response();
    r.present = true;
    r.id = "e1";
    r.title = "T";
    r.username = "u";
    r.hasTotp = true;
    r.draft = true;
    r.saved = false;
    r.hasUsername = true;
    r.hasPassword = false;
    r.pending = true;
    r.pendingConflict = true;
    encodeReply(ReqGetSelection, 3, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqGetSelection, f, &x) && x.draft && !x.saved && x.hasUsername &&
          !x.hasPassword && x.pending && x.pendingConflict && x.hasTotp);
    r.pendingConflict = false;
    encodeReply(ReqGetSelection, 3, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqGetSelection, f, &x) && x.pending && !x.pendingConflict);
    // the reply of the version before (no pending-conflict field) does not decode: a field missing is a bad message
    {
        Secret body;
        Writer wr(&body);
        wr.u32(0);
        wr.boolean(true);
        wr.str("e1"); wr.str("T"); wr.str("u");
        wr.boolean(true); wr.boolean(true); wr.boolean(false); wr.boolean(true); wr.boolean(false); wr.boolean(true);
        encodeFrame(MsgReply, 3, body.data(), body.size(), &w);
        CHECK(parse(w, &f, kMaxReplyPayload) && !decodeReply(ReqGetSelection, f, &x));
    }
    // random bytes in the new replies never crash the decoder
    seed = 99;
    for (int i = 0; i < 20000; ++i) {
        Secret g;
        const size_t len = (seed = seed * 1103515245u + 12345u) % 60;
        for (size_t k = 0; k < len; ++k)
            g.push_back(uint8_t((seed = seed * 1103515245u + 12345u) >> 16));
        Frame gf = {MsgReply, 0, g.data(), g.size()};
        Response go;
        const int rt[] = {ReqNewDraft, ReqSetTitle, ReqUsernameChoices, ReqKeeGen, ReqSetPart};
        decodeReply(rt[seed % 5], gf, &go);
    }

    // the new event, the names, the classes
    Event e, eo;
    e.kind = EvReloaded;
    encodeEvent(e, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeEvent(f, &eo) && eo.kind == EvReloaded && w.size() < 32);
    e = Event();
    e.kind = EvState;
    e.state = uint32_t(StateLocked);
    e.reason = uint32_t(ReasonKeyChanged);
    encodeEvent(e, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeEvent(f, &eo) && eo.reason == uint32_t(ReasonKeyChanged));
    e = Event();
    e.kind = EvDraft;
    encodeEvent(e, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeEvent(f, &eo) && eo.kind == EvDraft && w.size() < 32);
    w.push_back(0);
    w[11] = 6;
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeEvent(f, &eo));
    CHECK(std::string(reqName(ReqSetPart)) == "set-part" && std::string(reqName(ReqKeeGen)) == "keegen" &&
          std::string(reqName(ReqNewDraft)) == "new-draft" && std::string(reqName(ReqSetTitle)) == "set-title" &&
          std::string(reqName(ReqUsernameChoices)) == "username-choices");
    CHECK(isSecretRequest(ReqKeeGen) && isSecretRequest(ReqSetPart) && !isSecretRequest(ReqNewDraft) &&
          !isSecretRequest(ReqSetTitle) && !isSecretRequest(ReqUsernameChoices));
}

// ---- app recognition and remembered apps (T12) ---------------------------------------------------------------

static bool replyTrip(int type, const Response &in, Response *out)
{
    Secret w;
    Frame f;
    encodeReply(type, 5, in, &w);
    return parse(w, &f, kMaxReplyPayload) && f.type == MsgReply && f.seq == 5 && decodeReply(type, f, out);
}

static void testAppRequests()
{
    Request q, o;
    Frame f;
    Secret w;
    q = req(ReqSetAppContext);
    q.number = 4242;
    q.flags = 17;
    CHECK(roundTrip(q, &o) && o.number == 4242 && o.flags == 17);
    q.number = 0;                                                   // a zero pid says "no app"
    CHECK(roundTrip(q, &o) && o.number == 0);
    q.flags = 0;                                                    // a zero sequence is never valid
    CHECK(!encodeRequest(q, 1, &w));
    {
        Secret b;
        Writer wr(&b);
        wr.u32(1);
        wr.u32(0);
        encodeFrame(ReqSetAppContext, 1, b.data(), b.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
        Secret b2;
        Writer w2(&b2);
        w2.u32(1);
        encodeFrame(ReqSetAppContext, 1, b2.data(), b2.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));                   // a missing field
    }
    CHECK(roundTrip(req(ReqNeverList), &o) && roundTrip(req(ReqRememberedApps), &o));

    // never-edit: an add names nothing, a remove names a valid command name
    q = req(ReqNeverEdit);
    q.number = kAppAdd;
    CHECK(roundTrip(q, &o) && o.number == kAppAdd && o.name.empty());
    q.name = "/usr/bin/x";
    {
        Secret b;
        Writer wr(&b);
        wr.u32(kAppAdd);
        wr.str("/usr/bin/x");
        encodeFrame(ReqNeverEdit, 1, b.data(), b.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));                // an add with a name is refused
    }
    q.number = kAppRemove;
    CHECK(roundTrip(q, &o) && o.number == kAppRemove && o.name == "/usr/bin/x");
    const char *badNames[] = {"", "a b", "/x/../y", "-rf", "/usr/bin/\xc3\xa4", "/usr/bin/{TITLE}", "x\ny"};
    for (size_t i = 0; i < sizeof badNames / sizeof badNames[0]; ++i) {
        Secret b;
        Writer wr(&b);
        wr.u32(kAppRemove);
        wr.str(badNames[i]);
        encodeFrame(ReqNeverEdit, 1, b.data(), b.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));
    }
    q.number = 0;
    CHECK(!encodeRequest(q, 1, &w));
    q.number = 3;
    CHECK(!encodeRequest(q, 1, &w));
    q.number = kAppRemove;
    q.name.assign(kMaxCommandBytes + 1, 'a');
    CHECK(!encodeRequest(q, 1, &w));

    // remember-app
    q = req(ReqRememberApp, "entry-1");
    q.number = kAppAdd;
    CHECK(roundTrip(q, &o) && o.id == "entry-1" && o.number == kAppAdd && o.name.empty());
    q.number = kAppRemove;
    q.name = "/usr/bin/harbour-fake";
    CHECK(roundTrip(q, &o) && o.number == kAppRemove && o.name == q.name);
    q.id.clear();
    CHECK(!encodeRequest(q, 1, &w));
    {
        Secret b;
        Writer wr(&b);
        wr.u32(kAppRemove);
        wr.str("entry\n1");
        wr.str("/usr/bin/x");
        encodeFrame(ReqRememberApp, 1, b.data(), b.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));                // an id with a control character
        Secret b2;
        Writer w2(&b2);
        w2.u32(kAppRemove);
        w2.str("entry-1");
        w2.str("/usr/bin/x");
        w2.boolean(true);
        encodeFrame(ReqRememberApp, 1, b2.data(), b2.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));                // an extra field
        Secret b3;
        Writer w3(&b3);
        w3.u32(kAppRemove);
        w3.str("entry-1");
        encodeFrame(ReqRememberApp, 1, b3.data(), b3.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));                // a missing field
        Secret b4;
        Writer w4(&b4);
        w4.str("entry-1");
        w4.u32(kAppAdd);
        w4.str("");
        encodeFrame(ReqRememberApp, 1, b4.data(), b4.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &o));                // fields in the wrong order
    }

    // replies
    Response a, x;
    a.present = true;
    a.text = "App Posta";
    a.neverApp = true;
    CHECK(replyTrip(ReqSetAppContext, a, &x) && x.present && x.text == "App Posta" && x.neverApp);
    a.status = ResultLocked;
    CHECK(replyTrip(ReqSetAppContext, a, &x) && x.status == ResultLocked && x.text.empty());   // nothing after a refusal
    a = Response();
    for (int i = 0; i < 250; ++i)
        a.names.push_back("/usr/bin/app" + std::to_string(i));
    CHECK(replyTrip(ReqNeverList, a, &x) && x.names.size() == kMaxNames && x.names[0] == "/usr/bin/app0");   // cut at the cap
    AppLink l;
    l.id = "id1";
    l.title = "Title \xc3\xa9";
    l.command = "/usr/bin/harbour-fake";
    l.display = "Fake";
    a = Response();
    a.number = 150;
    for (int i = 0; i < 120; ++i)
        a.links.push_back(l);
    CHECK(replyTrip(ReqRememberedApps, a, &x) && x.links.size() == kMaxLinks && x.number == 150 &&
          x.links[3].title == l.title && x.links[3].display == "Fake");
    // a reply over its cap, or with text that is too long, is refused by the reader
    {
        Secret b;
        Writer wr(&b);
        wr.u32(0);
        wr.u32(0);
        wr.u32(uint32_t(kMaxLinks + 1));
        Secret r;
        encodeFrame(MsgReply, 5, b.data(), b.size(), &r);
        Frame rf;
        CHECK(parse(r, &rf, kMaxReplyPayload) && !decodeReply(ReqRememberedApps, rf, &x));
        Secret b2;
        Writer w2(&b2);
        w2.u32(0);
        w2.u32(uint32_t(kMaxNames + 1));
        encodeFrame(MsgReply, 5, b2.data(), b2.size(), &r);
        CHECK(parse(r, &rf, kMaxReplyPayload) && !decodeReply(ReqNeverList, rf, &x));
    }
    CHECK(std::string(reqName(ReqSetAppContext)) == "set-app-context" && std::string(reqName(ReqNeverList)) == "never-list" &&
          std::string(reqName(ReqNeverEdit)) == "never-edit" && std::string(reqName(ReqRememberApp)) == "remember-app" &&
          std::string(reqName(ReqRememberedApps)) == "remembered-apps");
    CHECK(!isSecretRequest(ReqRememberApp) && !isSecretRequest(ReqSetAppContext) && !isSecretRequest(ReqNeverList));
}


// The app's entry requests (T11): every shape round trips, every wrong shape is refused, the replies are bounded.
static void testAppEntryRequests()
{
    Request out;
    Secret w;
    Frame f;
    // The type numbers are on the wire and stay.
    CHECK(ReqAppList == 31 && ReqAppGet == 32 && ReqAppGroups == 33 && ReqAppSet == 34 && ReqAppAct == 35 && ReqAppReveal == 36);
    CHECK(isAppRequest(ReqAppList) && isAppRequest(ReqAppReveal) && !isAppRequest(ReqAnswerApproval) && !isAppRequest(ReqSearch) && !isAppRequest(ReqSubscribe) &&
          !isAppRequest(ReqSetPart) && !isAppRequest(0));
    CHECK(isSecretRequest(ReqAppSet) && isSecretRequest(ReqAppReveal) && !isSecretRequest(ReqAppList) &&
          !isSecretRequest(ReqAppGet) && !isSecretRequest(ReqAppGroups) && !isSecretRequest(ReqAppAct));
    CHECK(strcmp(reqName(ReqAppList), "app-list") == 0 && strcmp(reqName(ReqAppReveal), "app-reveal") == 0);

    // app-list
    Request l = req(ReqAppList);
    l.flags = kListEntries;
    l.query = "mail";
    l.offset = 40;
    l.number = 20;
    CHECK(roundTrip(l, &out) && out.flags == kListEntries && out.query == "mail" && out.offset == 40 && out.number == 20);
    l.flags = kListBin;
    l.query.clear();
    CHECK(roundTrip(l, &out) && out.flags == kListBin);
    l.flags = 2;
    CHECK(!encodeRequest(l, 1, &w));
    l.flags = 0;
    l.number = 0;
    CHECK(!encodeRequest(l, 1, &w));
    l.number = kMaxRows + 1;
    CHECK(!encodeRequest(l, 1, &w));
    l.number = 10;
    l.query = std::string(kMaxQueryBytes + 1, 'a');
    CHECK(!encodeRequest(l, 1, &w));
    // a frame with a query that has a control character, a limit of 0, a mode of 7
    {
        Secret body, fr;
        Writer bw(&body);
        bw.u32(0); bw.str("a\nb"); bw.u32(0); bw.u32(10);
        encodeFrame(ReqAppList, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));
        body.clear(); fr.clear();
        Writer bw2(&body);
        bw2.u32(7); bw2.str("a"); bw2.u32(0); bw2.u32(10);
        encodeFrame(ReqAppList, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));
        body.clear(); fr.clear();
        Writer bw3(&body);
        bw3.u32(0); bw3.str("a"); bw3.u32(0); bw3.u32(10); bw3.u32(1);          // a field too many
        encodeFrame(ReqAppList, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));
    }

    // app-get, app-groups
    CHECK(roundTrip(req(ReqAppGet, "id-1"), &out) && out.id == "id-1");
    CHECK(!encodeRequest(req(ReqAppGet, ""), 1, &w));
    CHECK(!encodeRequest(req(ReqAppGet, std::string(kMaxIdBytes + 1, 'a').c_str()), 1, &w));
    CHECK(roundTrip(req(ReqAppGroups), &out));
    {
        Secret body, fr;
        Writer bw(&body);
        bw.str("id-1");
        encodeFrame(ReqAppGroups, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));                        // no field
    }

    // app-set: a part from 1 to 6, a value of at most kMaxAppValueBytes
    Request s = req(ReqAppSet, "id-1");
    s.number = AppNotes;
    s.value = Secret(100, 'x');
    CHECK(roundTrip(s, &out) && out.number == AppNotes && out.value == s.value && out.id == "id-1");
    s.number = 0;
    CHECK(!encodeRequest(s, 1, &w));
    s.number = AppNotes + 1;
    CHECK(!encodeRequest(s, 1, &w));
    s.number = AppTitle;
    s.value = Secret(kMaxAppValueBytes + 1, 'x');
    CHECK(!encodeRequest(s, 1, &w));
    s.value = Secret(kMaxAppValueBytes, 'x');
    CHECK(roundTrip(s, &out));
    s.id = "";
    CHECK(!encodeRequest(s, 1, &w));

    // app-act: which fields an operation has
    Request a = req(ReqAppAct, "id-1", "Vault/Work");
    a.flags = AppOpMove;
    CHECK(roundTrip(a, &out) && out.flags == AppOpMove && out.name == "Vault/Work");
    a.name = "";
    {
        Secret body, fr;
        Writer bw(&body);
        bw.u32(AppOpMove); bw.str("id-1"); bw.u32(0); bw.str("");
        encodeFrame(ReqAppAct, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));                        // a move names its group
    }
    a.flags = AppOpIcon;
    a.name = "builtin:12";
    CHECK(roundTrip(a, &out));
    a.name = "";
    CHECK(roundTrip(a, &out));                                                  // the default icon
    a.flags = AppOpAddApp;
    a.name = "/usr/bin/fake-app";
    CHECK(roundTrip(a, &out));
    a.flags = AppOpRemoveApp;
    CHECK(roundTrip(a, &out));
    a.name = "";
    {
        Secret body, fr;
        Writer bw(&body);
        bw.u32(AppOpRemoveApp); bw.str("id-1"); bw.u32(0); bw.str("");
        encodeFrame(ReqAppAct, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));                        // an app name that is not one
    }
    const int plain[] = {AppOpDelete, AppOpRestore, AppOpPurge};
    for (size_t i = 0; i < 3; ++i) {
        a = req(ReqAppAct, "id-1");
        a.flags = uint32_t(plain[i]);
        CHECK(roundTrip(a, &out) && out.flags == uint32_t(plain[i]));
        a.name = "extra";
        {
            Secret body, fr;
            Writer bw(&body);
            bw.u32(uint32_t(plain[i])); bw.str("id-1"); bw.u32(0); bw.str("extra");
            encodeFrame(ReqAppAct, 1, body.data(), body.size(), &fr);
            CHECK(parse(fr, &f) && !decodeRequest(f, &out));                    // nothing else is accepted
        }
    }
    a = req(ReqAppAct, "");
    a.flags = AppOpEmptyBin;
    CHECK(roundTrip(a, &out) && out.id.empty());
    a.id = "id-1";
    {
        Secret body, fr;
        Writer bw(&body);
        bw.u32(AppOpEmptyBin); bw.str("id-1"); bw.u32(0); bw.str("");
        encodeFrame(ReqAppAct, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));                        // emptying the bin names no entry
    }
    a = req(ReqAppAct, "id-1");
    a.flags = AppOpKeepMine;
    a.number = AppPassword;
    CHECK(roundTrip(a, &out) && out.number == AppPassword);
    a.flags = AppOpKeepTheirs;
    CHECK(roundTrip(a, &out));
    a.number = 0;
    {
        Secret body, fr;
        Writer bw(&body);
        bw.u32(AppOpKeepMine); bw.str("id-1"); bw.u32(0); bw.str("");
        encodeFrame(ReqAppAct, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));                        // a conflict answer names its part
    }
    {
        Secret body, fr;
        Writer bw(&body);
        bw.u32(99); bw.str("id-1"); bw.u32(0); bw.str("");
        encodeFrame(ReqAppAct, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));                        // no such operation
    }

    // app-reveal
    Request v = req(ReqAppReveal, "id-1");
    v.number = RevealPassword;
    CHECK(roundTrip(v, &out) && out.number == RevealPassword && out.name.empty());
    v.number = RevealTotp;
    CHECK(roundTrip(v, &out));
    v.number = RevealField;
    v.name = "PIN";
    CHECK(roundTrip(v, &out) && out.name == "PIN");
    v.name = "";
    {
        Secret body, fr;
        Writer bw(&body);
        bw.str("id-1"); bw.u32(RevealField); bw.str("");
        encodeFrame(ReqAppReveal, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));                        // a field has a name
        body.clear(); fr.clear();
        Writer bw2(&body);
        bw2.str("id-1"); bw2.u32(RevealPassword); bw2.str("PIN");
        encodeFrame(ReqAppReveal, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));                        // a password has none
        body.clear(); fr.clear();
        Writer bw3(&body);
        bw3.str("id-1"); bw3.u32(9); bw3.str("");
        encodeFrame(ReqAppReveal, 1, body.data(), body.size(), &fr);
        CHECK(parse(fr, &f) && !decodeRequest(f, &out));
    }

    // replies: the list, bounded; the detail; the groups; a change; a secret
    Response r, x;
    r.number = 2500;
    for (size_t i = 0; i < kMaxRows + 20; ++i) {
        AppRow row;
        row.id = "id-" + std::to_string(i);
        row.title = std::string(kMaxRowText + 50, 't');
        row.username = "alex";
        row.group = "Vault/Work";
        row.icon = "builtin:3";
        row.flags = FlagHasTotp | FlagInBin;
        r.appRows.push_back(row);
    }
    encodeReply(ReqAppList, 4, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqAppList, f, &x) && x.number == 2500 && x.appRows.size() == kMaxRows &&
          x.appRows[0].title.size() == kMaxRowText && x.appRows[0].flags == (FlagHasTotp | FlagInBin) && x.appRows[5].id == "id-5");
    CHECK(w.size() < kMaxReplyPayload);
    r = Response();
    r.status = ResultLocked;
    encodeReply(ReqAppList, 4, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqAppList, f, &x) && x.status == ResultLocked && x.appRows.empty());

    r = Response();
    AppDetail &d = r.detail;
    d.title = "Mail";
    d.username = "alex";
    d.url = "https://mail.example.org";
    d.notes = std::string(kMaxDetailNotes + 100, 'n');
    d.group = "Vault";
    d.icon = "builtin:5";
    d.flags = FlagHasPassword | FlagCanBin | FlagPending;
    d.pendingPart = AppPassword;
    d.historyCount = 3;
    d.modifiedHigh = 1;
    d.modifiedLow = 2;
    for (size_t i = 0; i < kMaxDetailTags + 5; ++i) d.tags.push_back("tag" + std::to_string(i));
    for (size_t i = 0; i < kMaxDetailApps + 5; ++i) d.apps.push_back("/usr/bin/app" + std::to_string(i));
    for (size_t i = 0; i < kMaxDetailAttach + 5; ++i) d.attachments.push_back("file" + std::to_string(i));
    for (size_t i = 0; i < kMaxDetailFields + 5; ++i) {
        DetailField df;
        df.name = "F" + std::to_string(i);
        df.value = (i % 2) ? "" : "v";
        df.isProtected = (i % 2) != 0;
        d.fields.push_back(df);
    }
    encodeReply(ReqAppGet, 5, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqAppGet, f, &x) && x.detail.title == "Mail" &&
          x.detail.notes.size() == kMaxDetailNotes && x.detail.tags.size() == kMaxDetailTags &&
          x.detail.apps.size() == kMaxDetailApps && x.detail.attachments.size() == kMaxDetailAttach &&
          x.detail.fields.size() == kMaxDetailFields && x.detail.fields[1].isProtected && x.detail.fields[1].value.empty() &&
          x.detail.flags == (FlagHasPassword | FlagCanBin | FlagPending) && x.detail.pendingPart == AppPassword &&
          x.detail.modifiedHigh == 1 && x.detail.modifiedLow == 2 && x.detail.historyCount == 3);
    // a reply with one field cut off is bad
    {
        Secret cut(w.begin(), w.end() - 3);
        Secret fixedHeader;
        encodeFrame(MsgReply, 5, cut.data() + kFrameHeaderBytes, cut.size() - kFrameHeaderBytes, &fixedHeader);
        CHECK(parse(fixedHeader, &f, kMaxReplyPayload) && !decodeReply(ReqAppGet, f, &x));
    }

    r = Response();
    for (size_t i = 0; i < kMaxGroupRows + 10; ++i) {
        GroupRow g;
        g.path = "Vault/G" + std::to_string(i);
        g.icon = "builtin:48";
        g.isBin = i == 3;
        r.groupRows.push_back(g);
    }
    encodeReply(ReqAppGroups, 6, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqAppGroups, f, &x) && x.groupRows.size() == kMaxGroupRows &&
          x.groupRows[3].isBin && !x.groupRows[2].isBin && x.groupRows[2].path == "Vault/G2");

    r = Response();
    r.outcome = OutcomeMoved;
    r.flags = 1;
    r.oldLen = 4;
    r.newLen = 9;
    r.oldText = "theirs";
    r.newText = "mine";
    r.number = 7;
    encodeReply(ReqAppAct, 7, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqAppAct, f, &x) && x.outcome == OutcomeMoved && x.number == 7 &&
          x.oldText == "theirs" && x.newText == "mine" && x.oldLen == 4 && x.newLen == 9 && x.flags == 1);
    encodeReply(ReqAppSet, 7, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqAppSet, f, &x) && x.outcome == OutcomeMoved && x.number == 0);
    r.outcome = OutcomeMoved + 1;
    encodeReply(ReqAppAct, 7, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeReply(ReqAppAct, f, &x));
    r = Response();
    r.status = SecNotAuthorized;
    r.outcome = OutcomeStored;
    encodeReply(ReqAppSet, 7, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqAppSet, f, &x) && x.status == SecNotAuthorized && x.outcome == 0);

    r = Response();
    r.kind = KindTotp;
    r.extra = 12;
    r.value = Secret(30, 'v');
    encodeReply(ReqAppReveal, 8, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqAppReveal, f, &x) && x.kind == KindTotp && x.extra == 12 && x.value == r.value);
    r.value = Secret(kMaxSecretValueBytes + 1, 'v');
    encodeReply(ReqAppReveal, 8, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqAppReveal, f, &x) && x.status == SecTooLarge && x.value.empty());
}

// The trust of the app's connection (R-SEC-11, R-SEC-12), protocol version 6.
static void testTrust()
{
    CHECK(kProtoVersion == 6);
    CHECK(ReqSession == 37 && ReqProve == 38 && ReqApprove == 39 && ReqAnswerApproval == 40);
    CHECK(SecNotTrusted == 10 && ResultNotTrusted == 13 && EvApprovalRequest == 5 && EvApproval == 6);
    CHECK(std::string(statusName(SecNotTrusted)) == "not-trusted" && std::string(statusName(11)) == "unknown");
    CHECK(std::string(reqName(ReqSession)) == "session" && std::string(reqName(ReqProve)) == "prove" &&
          std::string(reqName(ReqApprove)) == "approve" && std::string(reqName(ReqAnswerApproval)) == "answer-approval");
    CHECK(isAppRequest(ReqSession) && isAppRequest(ReqProve) && isAppRequest(ReqApprove) && !isAppRequest(ReqAnswerApproval));
    CHECK(isKeyboardRequest(ReqAnswerApproval) && !isKeyboardRequest(ReqApprove) && !isKeyboardRequest(ReqPassword));
    // The whole list of what an app may ask before it is trusted; every other type is closed, new ones too.
    const int open[] = {ReqState, ReqLock, ReqUnlock, ReqSearch, ReqGetSelection, ReqIconPath, ReqRecent, ReqClearRecent,
                        ReqGetInfo, ReqSetTimeout, ReqSetDatabasePath, ReqEntryCount, ReqNeverList, ReqNeverEdit,
                        ReqRememberedApps, ReqSubscribe, ReqAppList, ReqSession, ReqProve, ReqApprove};
    for (int type = 0; type < 256; ++type) {
        bool listed = false;
        for (size_t i = 0; i < sizeof open / sizeof open[0]; ++i)
            listed = listed || open[i] == type;
        CHECK(untrustedMayUse(type) == listed);
    }
    const int closed[] = {ReqSelect, ReqClearSelection, ReqRebuildIndex, ReqNewDraft, ReqSetTitle, ReqUsernameChoices,
                          ReqUsername, ReqPassword, ReqTotp, ReqField, ReqKeeGen, ReqSetPart, ReqRememberApp,
                          ReqSetAppContext, ReqAppGet, ReqAppGroups, ReqAppSet, ReqAppAct, ReqAppReveal};
    for (size_t i = 0; i < sizeof closed / sizeof closed[0]; ++i)
        CHECK(!untrustedMayUse(closed[i]));

    Secret w;
    Frame f;
    Request out;
    for (int type : {ReqSession, ReqApprove}) {
        CHECK(encodeRequest(req(type), 3, &w) && parse(w, &f) && decodeRequest(f, &out) && out.type == type);
    }
    Request p = req(ReqProve);
    CHECK(!encodeRequest(p, 1, &w));
    const char *pw = "fake master";
    p.password.assign(pw, pw + strlen(pw));
    CHECK(encodeRequest(p, 1, &w) && parse(w, &f) && decodeRequest(f, &out) && out.password == p.password);
    p.password.assign(kMaxPasswordBytes + 1, 'x');
    CHECK(!encodeRequest(p, 1, &w));
    {
        Secret b;
        Writer body(&b);
        body.bytes(0, 0);
        encodeFrame(ReqProve, 1, b.data(), b.size(), &w);
        CHECK(parse(w, &f) && !decodeRequest(f, &out));
        encodeFrame(ReqSession, 1, b.data(), b.size(), &w);        // a field where none belongs
        CHECK(parse(w, &f) && !decodeRequest(f, &out));
    }
    Request a = req(ReqAnswerApproval);
    CHECK(!encodeRequest(a, 1, &w));                               // serial 0 is no request
    a.number = 41;
    a.allow = true;
    CHECK(encodeRequest(a, 1, &w) && parse(w, &f) && decodeRequest(f, &out) && out.number == 41 && out.allow);
    a.allow = false;
    CHECK(encodeRequest(a, 1, &w) && parse(w, &f) && decodeRequest(f, &out) && !out.allow);

    Response r, x;
    r.number = 7;
    r.text = "004211";
    r.extra = 30;
    r.present = true;
    encodeReply(ReqApprove, 9, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqApprove, f, &x) && x.number == 7 && x.text == "004211" &&
          x.extra == 30 && x.present);
    r.text.clear();
    encodeReply(ReqApprove, 9, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqApprove, f, &x) && x.text.empty());
    for (const char *badCode : {"12345", "12a456", "      "}) {
        r.text = badCode;
        encodeReply(ReqApprove, 9, r, &w);
        CHECK(parse(w, &f, kMaxReplyPayload) && !decodeReply(ReqApprove, f, &x));
    }
    r.status = ResultLocked;
    encodeReply(ReqApprove, 9, r, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeReply(ReqApprove, f, &x) && x.status == ResultLocked && x.text.empty());

    int st = 0;
    encodeError(4, SecNotTrusted, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeError(f, &st) && st == SecNotTrusted);
    encodeError(4, SecNotTrusted + 1, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeError(f, &st));

    Event e, y;
    e.kind = EvApprovalRequest;
    e.serial = 3;
    e.code = "987654";
    e.seconds = 30;
    encodeEvent(e, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && decodeEvent(f, &y) && y.kind == EvApprovalRequest && y.serial == 3 &&
          y.code == "987654" && y.seconds == 30);
    e.code = "98765";
    encodeEvent(e, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeEvent(f, &y));
    e.code = "987654";
    e.serial = 0;
    encodeEvent(e, &w);
    CHECK(parse(w, &f, kMaxReplyPayload) && !decodeEvent(f, &y));
    e = Event();
    e.kind = EvApproval;
    e.serial = 8;
    for (uint32_t o = 0; o <= 6; ++o) {
        e.outcome = o;
        encodeEvent(e, &w);
        CHECK(parse(w, &f, kMaxReplyPayload) &&
              decodeEvent(f, &y) == (o >= ApprovalApproved && o <= ApprovalCancelled));
    }
}

int main()
{
    testTrust();
    testAppEntryRequests();
    testDraftRequests();
    testAppRequests();
    testFrames();
    testFields();
    testRequests();
    testReplies();
    testErrorsEventsHello();
    testNames();
    return mini::finish();
}
