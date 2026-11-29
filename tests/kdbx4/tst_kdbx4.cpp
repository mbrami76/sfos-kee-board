// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// KDBX 4 container: Argon2 known answers, round trips with every cipher and KDF combination,
// tamper detection, XML fidelity, edits with history, safe save (R-FMT-1 to R-FMT-3, R-FMT-6).
#include "formats/kdbx4/kdbx.h"
#include "crypto.h"
#include "filesave.h"
#include "mini.h"

#include <argon2.h>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <unistd.h>

using namespace keeboard::core;
using namespace keeboard::kdbx4;

static Secret S(const std::string &s) { return Secret(s.begin(), s.end()); }

// RFC 9106 section 5: password 32 x 0x01, salt 16 x 0x02, secret 8 x 0x03, associated data
// 12 x 0x04, m = 32 KiB, t = 3, p = 4, 32 byte tag. The version 0x10 tags are from the
// reference implementation's own known answer files (same inputs).
static void testArgon2Vectors() {
    struct V { int type; uint32_t ver; const char *tag; } v[] = {
        {0, 0x13, "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"},
        {1, 0x13, "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"},
        {2, 0x13, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"},
        {0, 0x10, "96a9d4e5a1734092c85e29f410a45914a5dd1f5cbf08b2670da68a0285abf32b"},
        {1, 0x10, "87aeedd6517ab830cd9765cd8231abb2e647a5dee08f7c05e02fcb763335d0fd"},
        {2, 0x10, "b64615f07789b66b645b67ee9ed3b377ae350b6bfcbb0fc95141ea8f322613c0"}};
    Secret pw(32, 1), salt(16, 2), key(8, 3), ad(12, 4);
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
        Secret out = argon2(v[i].type, pw, salt, 3, 32, 4, v[i].ver, key, ad);
        CHECK(hex(out) == v[i].tag);
    }
    // without secret and associated data the result must differ (they are really used)
    CHECK(hex(argon2(0, pw, salt, 3, 32, 4, 0x13)) != v[0].tag);
    // thread count is bounded by the lanes
    CHECK(argon2Threads(4) >= 1 && argon2Threads(4) <= 4 && argon2Threads(1) == 1);
}

static size_t g_allocSize = 0, g_freeSize = 0, g_freeNonZero = 0;
static int g_allocs = 0, g_frees = 0;
static int cbAlloc(uint8_t **mem, size_t n) {
    *mem = (uint8_t *)malloc(n);
    if (*mem) memset(*mem, 0xAA, n);
    g_allocSize = n; g_allocs++;
    return *mem ? 0 : -22;
}
static void cbFree(uint8_t *mem, size_t n) {
    g_freeSize = n; g_frees++;
    g_freeNonZero = 0;
    for (size_t i = 0; i < n; i++) if (mem[i]) g_freeNonZero++;
    free(mem);
}

// K8: the library clears its working memory before it hands it back to the allocator.
static void testArgon2Wipe() {
    Secret pw(32, 1), salt(16, 2);
    argon2SetAllocator(cbAlloc, cbFree);
    argon2(2, pw, salt, 3, 64, 2, 0x13);
    CHECK(g_allocs == 1 && g_frees == 1);
    CHECK(g_allocSize == 64 * 1024 && g_freeSize == g_allocSize);
    CHECK(g_freeNonZero == 0);
    // control: with the library switch off the same block is full of block data, so the check
    // above is able to fail. (The wrapper sets the switch again on every call.)
    argon2_context c;
    memset(&c, 0, sizeof c);
    uint8_t out[32], p[32], s[16];
    memset(p, 1, sizeof p); memset(s, 2, sizeof s);
    c.out = out; c.outlen = 32; c.pwd = p; c.pwdlen = 32; c.salt = s; c.saltlen = 16;
    c.t_cost = 3; c.m_cost = 64; c.lanes = 2; c.threads = 2; c.version = 0x13;
    c.allocate_cbk = cbAlloc; c.free_cbk = cbFree;
    c.flags = ARGON2_FLAG_CLEAR_PASSWORD;
    FLAG_clear_internal_memory = 0;
    int rc = argon2_ctx(&c, Argon2_d);
    FLAG_clear_internal_memory = 1;
    CHECK(rc == ARGON2_OK && g_freeNonZero > 1000);
    // the clear-password flag zeroes the caller's password buffer
    bool allZero = true;
    for (size_t i = 0; i < sizeof p; i++) if (p[i]) allZero = false;
    CHECK(allZero);
    argon2SetAllocator(0, 0);
    // allocation failure is an error, not a crash
    struct F { static int fail(uint8_t **m, size_t) { *m = 0; return -22; } static void rel(uint8_t *, size_t) {} };
    argon2SetAllocator(F::fail, F::rel);
    bool threw = false;
    try { argon2(0, pw, salt, 3, 64, 2, 0x13); } catch (const Error &) { threw = true; }
    CHECK(threw);
    argon2SetAllocator(0, 0);
}

static const char *kXml =
    "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile>\n\t<Meta>\n\t\t<RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAQ==</RecycleBinUUID>\n\t</Meta>\n"
    "\t<Root>\n\t\t<Group>\n\t\t\t<Name>Root</Name>\n\t\t\t<Entry>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>\n"
    "\t\t\t\t<String><Key>Title</Key><Value>Messages</Value></String>\n"
    "\t\t\t\t<String><Key>UserName</Key><Value>Alex &amp; Co</Value></String>\n"
    "\t\t\t\t<String><Key>Password</Key><Value Protected=\"True\">old-secret</Value></String>\n"
    "\t\t\t\t<String><Key>Empty</Key><Value Protected=\"True\"/></String>\n"
    "\t\t\t\t<UnknownThing foo=\"bar\"><Nested x='1'/></UnknownThing>\n"
    "\t\t\t\t<Times><LastModificationTime>2026-01-01T00:00:00Z</LastModificationTime></Times>\n"
    "\t\t\t</Entry>\n\t\t</Group>\n\t</Root>\n</KeePassFile>\n";

static void testRoundTrip(const CreateOptions &o, const char *label) {
    Database db = Database::create(kXml, std::vector<Bytes>(), o);
    Secret pw = S("fake-master-password");
    Bytes f = db.save(pw);
    Database r = Database::open(f, pw);
    std::string plain = r.plainXml();
    // plaintext of protected values is restored; everything else is as authored
    std::string expect = kXml;
    CHECK(plain == expect);
    if (plain != expect) printf("  (%s) plain xml differs\n", label);
    CHECK(r.chacha20Cipher() == o.chacha20Cipher && r.gzip() == o.gzip);
    // wrong password
    int code = 0;
    try { Database::open(f, S("wrong")); } catch (const Error &e) { code = e.code; }
    CHECK(code == ErrWrongKey);
    // tamper: flip one byte in the block area
    Bytes t = f;
    t[t.size() - 40] ^= 1;
    code = 0;
    try { Database::open(t, pw); } catch (const Error &e) { code = e.code; }
    CHECK(code == ErrFormat);
    // header tamper
    t = f; t[20] ^= 1;
    code = 0;
    try { Database::open(t, pw); } catch (const Error &e) { code = e.code; }
    CHECK(code != 0);
    // no-op re-save keeps the XML byte for byte and changes all random values
    Bytes f2 = r.save(pw);
    CHECK(f2 != f);
    Database r2 = Database::open(f2, pw);
    CHECK(r2.plainXml() == expect);
}

static void testEditAndHistory() {
    CreateOptions o;
    o.kdf.kind = KdfSettings::Argon2id; o.kdf.memoryBytes = 8ull << 20; o.kdf.iterations = 2; o.kdf.lanes = 2;
    Database db = Database::create(kXml, std::vector<Bytes>(), o);
    Secret pw = S("fake-master-password");
    Database a = Database::open(db.save(pw), pw);
    Node *e = a.findEntry("Messages");
    CHECK(e != 0);
    CHECK(a.field(e, "Password") == S("old-secret"));
    a.setField(e, "Password", S("new-secret-\303\266"), false);
    Database b = Database::open(a.save(pw), pw);
    Node *e2 = b.findEntry("Messages");
    CHECK(b.field(e2, "Password") == S("new-secret-\303\266"));
    Node *h = e2->child("History");
    CHECK(h && h->children("Entry").size() == 1);
    CHECK(b.field(h->children("Entry")[0], "Password") == S("old-secret"));
    // everything except Password, History and the modification time is unchanged
    std::string before = kXml, after = b.plainXml();
    CHECK(after.find("new-secret-\303\266") != std::string::npos);
    CHECK(after.find("<UnknownThing foo=\"bar\"><Nested x='1'/></UnknownThing>") != std::string::npos);
    CHECK(after.find("<Value Protected=\"True\"/>") != std::string::npos);
    // a new protected field
    b.setField(e2, "Recovery", S("fake-code"), true);
    Database c = Database::open(b.save(pw), pw);
    CHECK(c.field(c.findEntry("Messages"), "Recovery") == S("fake-code"));
    CHECK(c.plainXml().find("fake-code") != std::string::npos);
}

// Removes the entry with the given UUID text from a plain XML dump, whole lines only.
static std::string withoutEntry(const std::string &xml, const std::string &uuid) {
    size_t u = xml.find("<UUID>" + uuid + "</UUID>");
    if (u == std::string::npos) return xml;
    size_t b = xml.rfind("<Entry>", u);
    size_t e = xml.find("</Entry>", u);
    if (b == std::string::npos || e == std::string::npos) return xml;
    b = xml.rfind('\n', b);
    e = xml.find('\n', e);
    if (b == std::string::npos) b = 0;
    if (e == std::string::npos) e = xml.size();
    return xml.substr(0, b) + xml.substr(e);
}

// The same for an entry that has a History with copies of itself inside: the whole outer entry goes.
static std::string withoutWholeEntry(const std::string &xml, const std::string &uuid) {
    size_t u = xml.find("<UUID>" + uuid + "</UUID>");
    if (u == std::string::npos) return xml;
    size_t b = xml.rfind("<Entry>", u);
    if (b == std::string::npos) return xml;
    size_t pos = b + 7;
    int depth = 1;
    while (depth > 0) {
        size_t open = xml.find("<Entry>", pos), close = xml.find("</Entry>", pos);
        if (close == std::string::npos) return xml;
        if (open != std::string::npos && open < close) { depth++; pos = open + 7; }
        else { depth--; pos = close + 8; }
    }
    size_t lb = xml.rfind('\n', b), le = xml.find('\n', pos);
    if (lb == std::string::npos) lb = 0;
    if (le == std::string::npos) le = xml.size();
    return xml.substr(0, lb) + xml.substr(le);
}

static std::string uuidOfTitle(const std::string &xml, const std::string &title) {
    size_t t = xml.find("<Value>" + title + "</Value>");
    if (t == std::string::npos) return std::string();
    size_t u = xml.rfind("<UUID>", t);
    size_t e = xml.find("</UUID>", u);
    return xml.substr(u + 6, e - u - 6);
}

// A draft is added and saved: the rest of the tree is byte for byte what it was (R-FMT-3, R-FMT-4).
static void draftRoundTrip(const Bytes &file, const Secret &key, Bytes *out, const char *label) {
    Database a = Database::openWithKey(file, key);
    const std::string before = a.plainXml();
    std::string uuid;
    Node *n = a.createEntry("", &uuid);
    CHECK(n != 0 && !uuid.empty());
    a.setField(n, "Title", S("Draft marker title"), false);
    a.setTags(n, "draft");
    Bytes f = a.saveWithKey(key);
    a.markSaved();
    Database b = Database::openWithKey(f, key);
    const std::string after = b.plainXml();
    CHECK(withoutEntry(after, uuidOfTitle(after, "Draft marker title")) == before);
    if (withoutEntry(after, uuidOfTitle(after, "Draft marker title")) != before)
        printf("  (%s) tree differs outside the new entry\n", label);
    Node *e = b.findEntry("Draft marker title");
    CHECK(e != 0 && after.find("<Tags>draft</Tags>") != std::string::npos);
    // a second change on the saved draft keeps one history copy per save
    b.setField(e, "UserName", S("fake-user"), false);
    b.setField(e, "Password", S("fake-pw-1"), true);
    Bytes f2 = b.saveWithKey(key);
    b.markSaved();
    Database c = Database::openWithKey(f2, key);
    Node *e3 = c.findEntry("Draft marker title");
    CHECK(e3 && c.field(e3, "Password") == S("fake-pw-1"));
    CHECK(e3 && e3->child("History") && e3->child("History")->children("Entry").size() == 1);
    if (out) *out = f2;
}

// The String fields of an entry as key and value pairs (protected values revealed), in file order.
static std::vector<std::pair<std::string, std::string> > stringsOf(Database &db, Node *e) {
    std::vector<std::pair<std::string, std::string> > out;
    std::vector<Node *> s = e->children("String");
    for (size_t i = 0; i < s.size(); i++) {
        Node *k = s[i]->child("Key"), *v = s[i]->child("Value");
        if (!k || !v) continue;
        Secret val = v->prot ? db.reveal(v) : S(v->text());
        out.push_back(std::make_pair(k->text(), std::string(val.begin(), val.end())));
    }
    return out;
}

// Remembered apps (T12): a plain field is added, changed and removed on an entry that the file had. The rest of the
// tree is byte for byte what it was, the entry keeps every other field, one history copy per save (R-FMT-2).
static void appsRoundTrip(const Bytes &file, const Secret &key, const std::string &title, Bytes *out, const char *label) {
    Database a = Database::openWithKey(file, key);
    const std::string before = a.plainXml();
    Node *e0 = a.findEntry(title);
    CHECK(e0 != 0);
    if (!e0) return;
    const std::string uuid = uuidOfTitle(before, title);
    const std::vector<std::pair<std::string, std::string> > fields0 = stringsOf(a, e0);
    CHECK(!a.removeField(e0, "KeeBoard apps"));                   // nothing to remove: no change, no history
    a.setField(e0, "KeeBoard apps", S("/usr/bin/fake-app-one\n/usr/bin/fake-app-two"), false);
    Bytes f1 = a.saveWithKey(key);
    a.markSaved();
    Database b = Database::openWithKey(f1, key);
    const std::string after = b.plainXml();
    CHECK(withoutWholeEntry(after, uuid) == withoutWholeEntry(before, uuid));
    if (withoutWholeEntry(after, uuid) != withoutWholeEntry(before, uuid))
        printf("  (%s) tree differs outside the entry\n", label);
    Node *e1 = b.findEntry(title);
    std::vector<std::pair<std::string, std::string> > fields1 = stringsOf(b, e1);
    CHECK(fields1.size() == fields0.size() + 1);
    CHECK(fields1.size() && fields1.back().first == "KeeBoard apps" &&
          fields1.back().second == "/usr/bin/fake-app-one\n/usr/bin/fake-app-two");
    fields1.pop_back();
    CHECK(fields1 == fields0);
    CHECK(e1->child("History") && e1->child("History")->children("Entry").size() >= 1);
    const size_t hist1 = e1->child("History")->children("Entry").size();
    // another KeePass client sees a plain, multi-line string
    CHECK(after.find("<Key>KeeBoard apps</Key>") != std::string::npos);
    CHECK(after.find("<Key>KeeBoard apps</Key><Value Protected") == std::string::npos);
    // remove it again: every field is back, one more history copy
    CHECK(b.removeField(e1, "KeeBoard apps"));
    Bytes f2 = b.saveWithKey(key);
    b.markSaved();
    Database c = Database::openWithKey(f2, key);
    Node *e2 = c.findEntry(title);
    CHECK(stringsOf(c, e2) == fields0);
    CHECK(withoutWholeEntry(c.plainXml(), uuid) == withoutWholeEntry(before, uuid));
    CHECK(e2->child("History")->children("Entry").size() == hist1 + 1);
    CHECK(c.plainXml().find("KeeBoard apps") != std::string::npos);   // only inside the history copy
    if (out) *out = f1;
}

static void testApps() {
    CreateOptions o;
    o.kdf.kind = KdfSettings::Argon2id; o.kdf.memoryBytes = 8ull << 20; o.kdf.iterations = 2; o.kdf.lanes = 2;
    Database db = Database::create(kXml, std::vector<Bytes>(), o);
    Secret key = Database::compositeKey(S("fake-master-password"));
    appsRoundTrip(db.saveWithKey(key), key, "Messages", 0, "memory");
}

static void testDraft() {
    CreateOptions o;
    o.kdf.kind = KdfSettings::Argon2id; o.kdf.memoryBytes = 8ull << 20; o.kdf.iterations = 2; o.kdf.lanes = 2;
    Database db = Database::create(kXml, std::vector<Bytes>(), o);
    Secret pw = S("fake-master-password");
    Secret key = Database::compositeKey(pw);
    Bytes f = db.saveWithKey(key);
    // the key variants and the password variants are the same thing
    Database viaPw = Database::open(f, pw);
    CHECK(viaPw.plainXml() == std::string(kXml));
    draftRoundTrip(f, key, 0, "memory");
    // refusals
    Database a = Database::openWithKey(f, key);
    std::string u;
    int code = 0;
    try { a.createEntry("Nope", &u); } catch (const Error &e) { code = e.code; }
    CHECK(code == ErrNotFound);
    // two changes before one save give one history copy
    Node *e = a.findEntry("Messages");
    a.setField(e, "UserName", S("one"), false);
    a.setField(e, "UserName", S("two"), false);
    Database b = Database::openWithKey(a.saveWithKey(key), key);
    CHECK(b.findEntry("Messages")->child("History")->children("Entry").size() == 1);
}

// A fake test database, when the environment names a copy of it (never the original).
static void testOwnerFile() {
    const char *src = getenv("TESTDB"), *pwv = getenv("TESTDB_PW"), *out = getenv("T9_OUT");
    if (!src || !pwv) return;
    Bytes file = readFile(src);
    Secret key = Database::compositeKey(S(pwv));
    Bytes saved;
    draftRoundTrip(file, key, &saved, "test database");
    if (const char *title = getenv("T12_ENTRY")) {
        Bytes apps;
        appsRoundTrip(file, key, title, &apps, "test database");
        if (const char *ao = getenv("T12_OUT")) {
            FILE *fp = fopen(ao, "wb");
            if (fp) { fwrite(apps.data(), 1, apps.size(), fp); fclose(fp); }
            else CHECK(false);
        }
    }
    if (out) {
        FILE *fp = fopen(out, "wb");
        if (fp) { fwrite(saved.data(), 1, saved.size(), fp); fclose(fp); }
        else CHECK(false);
    }
}

// ---- structure and the recycle bin (T11) --------------------------------------------------------------------
// The whole decrypted tree is flattened to lines "path=text" where an entry or a group is addressed by its UUID,
// not by where it sits, and its parent is a line of its own. The lines before and after an operation are compared
// as multisets: what changed must be inside the prefixes the operation is allowed to touch (R-FMT-2).
static std::string textOf(Node *n, const std::string &name) {
    Node *c = n->child(name);
    return c ? c->text() : std::string();
}

static void flatten(const Node &n, const std::string &path, const std::string &parentGroup, std::map<std::string, int> &out) {
    std::map<std::string, int> seen;
    for (size_t i = 0; i < n.kids.size(); i++) {
        const Node &k = *n.kids[i];
        if (k.type != Node::Element) continue;
        std::string p;
        std::string pg = parentGroup;
        if (k.name == "Entry" || k.name == "Group") {
            const std::string u = textOf(const_cast<Node *>(&k), "UUID");
            if (path.find("/History") != std::string::npos || (k.name == "Entry" && n.name == "History")) {
                p = path + "/Entry#" + std::to_string(seen["Entry"]++);
            } else {
                p = (k.name == "Entry" ? "E:" : "G:") + u;
                out["P:" + u + "=" + parentGroup]++;
            }
            if (k.name == "Group") pg = u;
        } else if (k.name == "String") {
            p = path + "/String:" + textOf(const_cast<Node *>(&k), "Key");
        } else {
            p = path + "/" + k.name + (n.children(k.name).size() > 1 ? "#" + std::to_string(seen[k.name]++) : std::string());
        }
        bool leaf = true;
        for (size_t j = 0; j < k.kids.size(); j++) if (k.kids[j]->type == Node::Element) leaf = false;
        if (leaf) out[p + "=" + k.text()]++;
        else flatten(k, p, pg, out);
    }
}

static std::map<std::string, int> flatOf(const std::string &plain) {
    std::unique_ptr<Node> t = xmlParse(reinterpret_cast<const uint8_t *>(plain.data()), plain.size());
    std::map<std::string, int> out;
    flatten(*t, "", "", out);
    return out;
}

// Lines that differ ("-" only before, "+" only after).
static std::vector<std::string> diffLines(const std::map<std::string, int> &a, const std::map<std::string, int> &b) {
    std::vector<std::string> d;
    for (std::map<std::string, int>::const_iterator it = a.begin(); it != a.end(); ++it) {
        std::map<std::string, int>::const_iterator j = b.find(it->first);
        if (j == b.end() || j->second < it->second) d.push_back("-" + it->first);
    }
    for (std::map<std::string, int>::const_iterator it = b.begin(); it != b.end(); ++it) {
        std::map<std::string, int>::const_iterator j = a.find(it->first);
        if (j == a.end() || j->second < it->second) d.push_back("+" + it->first);
    }
    return d;
}

// True when every differing line is inside one of the prefixes; prints the ones that are not.
static bool insideOnly(const std::vector<std::string> &d, const std::vector<std::string> &allowed, const char *what) {
    bool ok = true;
    for (size_t i = 0; i < d.size(); i++) {
        bool in = false;
        for (size_t j = 0; j < allowed.size(); j++)
            if (d[i].compare(1, allowed[j].size(), allowed[j]) == 0) in = true;
        if (!in) {
            ok = false;
            std::string shown = d[i].substr(0, d[i].find('='));    // the path only: no value in any output
            printf("  (%s) outside the allowed part: %s\n", what, shown.c_str());
        }
    }
    return ok;
}

static bool hasLine(const std::vector<std::string> &d, const std::string &prefix) {
    for (size_t i = 0; i < d.size(); i++)
        if (d[i].compare(1, prefix.size(), prefix) == 0) return true;
    return false;
}

static std::string binUuid(Database &db) {
    Node *kf = db.root().child("KeePassFile");
    Node *m = kf ? kf->child("Meta") : 0;
    return m ? textOf(m, "RecycleBinUUID") : std::string();
}

// Applies `op` to a fresh copy of the file, saves, reopens and returns the flattened tree.
template <class F>
static std::map<std::string, int> afterOp(const Bytes &file, const Secret &key, F op, Bytes *saved = 0) {
    Database a = Database::openWithKey(file, key);
    op(a);
    Bytes f = a.saveWithKey(key);
    Database b = Database::openWithKey(f, key);
    if (saved) *saved = f;
    return flatOf(b.plainXml());
}

static void treeRoundTrip(const Bytes &file, const Secret &key, const char *label, Bytes *out) {
    Database base = Database::openWithKey(file, key);
    const std::string plain = base.plainXml();
    const std::map<std::string, int> before = flatOf(plain);
    std::vector<EntryView> ev = base.entries();
    std::string uuid, binEntry;
    std::string otherGroup, ownGroup;
    for (size_t i = 0; i < ev.size(); i++)
        if (!ev[i].inRecycleBin && uuid.empty()) { uuid = ev[i].uuid; ownGroup = ev[i].groupPath; }
    CHECK(!uuid.empty());
    std::vector<Database::GroupView> gv = base.groups();
    bool hadBin = !binUuid(base).empty();
    for (size_t i = 0; i < gv.size(); i++)
        if (!gv[i].isBin && gv[i].path != ownGroup && otherGroup.empty()) otherGroup = gv[i].path;
    const std::string E = "E:" + uuid + "/";
    std::vector<std::string> fieldsOk;
    fieldsOk.push_back(E + "String:");
    fieldsOk.push_back(E + "Times/LastModificationTime");
    fieldsOk.push_back(E + "History");
    const std::string tag = label;

    // each kind of edit alone: the entry's own field, its time and its history, nothing else
    struct Edit { const char *name; const char *key; bool prot; };
    Edit edits[] = {{"title", "Title", false}, {"user name", "UserName", false}, {"password", "Password", true},
                    {"url", "URL", false}, {"notes", "Notes", false}};
    for (size_t i = 0; i < sizeof edits / sizeof edits[0]; i++) {
        std::map<std::string, int> after = afterOp(file, key, [&](Database &d) {
            Node *n = 0;
            std::vector<EntryView> v = d.entries();
            for (size_t k = 0; k < v.size(); k++) if (v[k].uuid == uuid) n = v[k].node;
            d.setField(n, edits[i].key, S("fake-edit-value"), edits[i].prot);
        });
        std::vector<std::string> d = diffLines(before, after);
        CHECK(insideOnly(d, fieldsOk, edits[i].name) && hasLine(d, E + "String:" + edits[i].key));
        CHECK(hasLine(d, E + "History"));            // one history copy of the earlier state
    }
    {   // the TOTP value, as a Base32 secret, kept as KeePassXC reads it
        std::map<std::string, int> after = afterOp(file, key, [&](Database &d) {
            std::vector<EntryView> v = d.entries();
            for (size_t k = 0; k < v.size(); k++) if (v[k].uuid == uuid) d.setField(v[k].node, "otp", S("otpauth://totp/fake?secret=GEZDGNBVGY3TQOJQ"), true);
        });
        CHECK(insideOnly(diffLines(before, after), fieldsOk, "totp"));
    }
    {   // icon: the id and the history, nothing else
        std::vector<std::string> ok = fieldsOk;
        ok.push_back(E + "IconID");
        ok.push_back(E + "CustomIconUUID");
        std::map<std::string, int> after = afterOp(file, key, [&](Database &d) {
            std::vector<EntryView> v = d.entries();
            for (size_t k = 0; k < v.size(); k++) if (v[k].uuid == uuid) d.setIcon(v[k].node, "builtin:12");
        });
        std::vector<std::string> d = diffLines(before, after);
        CHECK(insideOnly(d, ok, "icon") && after.count(E + "IconID=12"));
    }
    if (!otherGroup.empty()) {   // a move: the parent line and the location time, no history
        std::vector<std::string> ok;
        ok.push_back("P:" + uuid);
        ok.push_back(E + "Times/LocationChanged");
        std::map<std::string, int> after = afterOp(file, key, [&](Database &d) {
            std::vector<EntryView> v = d.entries();
            for (size_t k = 0; k < v.size(); k++) if (v[k].uuid == uuid) d.moveEntry(v[k].node, otherGroup);
        });
        std::vector<std::string> d = diffLines(before, after);
        CHECK(insideOnly(d, ok, "move") && hasLine(d, "P:" + uuid));
        CHECK(!hasLine(d, E + "History"));
    }
    // delete to the bin, restore, delete for good
    Bytes deleted;
    std::string newBin;
    {
        std::map<std::string, int> after = afterOp(file, key, [&](Database &d) {
            std::vector<EntryView> v = d.entries();
            for (size_t k = 0; k < v.size(); k++) if (v[k].uuid == uuid) d.deleteToBin(v[k].node);
        }, &deleted);
        Database chk = Database::openWithKey(deleted, key);
        newBin = binUuid(chk);
        CHECK(!newBin.empty());
        std::vector<std::string> ok;
        ok.push_back("P:" + uuid);
        ok.push_back(E + "PreviousParentGroup");
        ok.push_back(E + "Times/LocationChanged");
        ok.push_back("/KeePassFile/Meta/RecycleBin");
        ok.push_back("G:" + newBin);
        ok.push_back("P:" + newBin);
        std::vector<std::string> d = diffLines(before, after);
        CHECK(insideOnly(d, ok, "delete"));
        CHECK(after.count("P:" + uuid + "=" + newBin) == 1);
        if (hadBin) CHECK(!hasLine(d, "G:"));                 // the bin of the file is used, none is made
        else CHECK(hasLine(d, "G:" + newBin));
        CHECK(!hasLine(d, E + "History"));                    // KeePass keeps no copy for a move
        // restore: the entry is where it was; the one thing that stays is its location time
        std::vector<EntryView> v = chk.entries();
        std::map<std::string, int> back = afterOp(deleted, key, [&](Database &r) {
            std::vector<EntryView> w = r.entries();
            for (size_t k = 0; k < w.size(); k++) if (w[k].uuid == uuid) r.restoreEntry(w[k].node);
        });
        std::vector<std::string> d2 = diffLines(before, back);
        std::vector<std::string> ok2;     // PreviousParentGroup and the parent are as before: they must not differ
        ok2.push_back(E + "Times/LocationChanged");
        ok2.push_back("/KeePassFile/Meta/RecycleBin");
        ok2.push_back("G:" + newBin);
        ok2.push_back("P:" + newBin);
        CHECK(insideOnly(d2, ok2, "restore"));
        CHECK(!hasLine(d2, "P:" + uuid) && !hasLine(d2, E + "PreviousParentGroup"));
        // permanent delete
        std::map<std::string, int> gone = afterOp(deleted, key, [&](Database &r) {
            std::vector<EntryView> w = r.entries();
            for (size_t k = 0; k < w.size(); k++) if (w[k].uuid == uuid) r.deletePermanently(w[k].node);
        });
        std::vector<std::string> d3 = diffLines(before, gone);
        std::vector<std::string> ok3 = ok;
        ok3.push_back("E:" + uuid);
        ok3.push_back("/KeePassFile/Root/DeletedObjects");
        CHECK(insideOnly(d3, ok3, "delete for good"));
        CHECK(gone.count("/KeePassFile/Root/DeletedObjects/DeletedObject/UUID=" + uuid) == 1);
        // the entry is gone from the tree
        bool still = false;
        for (std::map<std::string, int>::const_iterator it = gone.begin(); it != gone.end(); ++it)
            if (it->first.compare(0, E.size(), E) == 0) still = true;
        CHECK(!still);
    }
    // empty the bin of the file (when it has entries)
    {
        Database d = Database::openWithKey(file, key);
        std::vector<EntryView> v = d.entries();
        std::vector<std::string> inBin;
        for (size_t k = 0; k < v.size(); k++) if (v[k].inRecycleBin) inBin.push_back(v[k].uuid);
        size_t n = 0;
        std::map<std::string, int> after = afterOp(file, key, [&](Database &e) { n = e.emptyBin(); });
        CHECK(n == inBin.size());
        std::vector<std::string> ok;
        for (size_t k = 0; k < inBin.size(); k++) { ok.push_back("E:" + inBin[k]); ok.push_back("P:" + inBin[k]); }
        ok.push_back("/KeePassFile/Root/DeletedObjects");
        CHECK(insideOnly(diffLines(before, after), ok, "empty bin"));
    }
    // all of it together, in the file that is opened in KeePassXC by hand
    if (out) {
        Database d = Database::openWithKey(file, key);
        std::vector<EntryView> v = d.entries();
        Node *first = 0, *second = 0;
        for (size_t k = 0; k < v.size(); k++)
            if (!v[k].inRecycleBin) { if (!first) first = v[k].node; else if (!second) second = v[k].node; }
        CHECK(first != 0);
        if (first) {
            d.setField(first, "Title", S("T11 edited title"), false);
            d.setField(first, "UserName", S("alex"), false);
            d.setField(first, "Password", S("fake-t11-password"), true);
            d.setField(first, "URL", S("https://example.org/t11"), false);
            d.setField(first, "Notes", S("T11 note"), false);
            d.setIcon(first, "builtin:12");
            if (!otherGroup.empty()) d.moveEntry(first, otherGroup);
        }
        if (second) d.deleteToBin(second);
        *out = d.saveWithKey(key);
    }
    (void)tag;
}

static void testStructure() {
    // a file without a recycle bin and with a second group: the bin is created on the first delete
    const char *xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile>\n\t<Meta>\n\t\t<Generator>fake</Generator>\n\t\t<RecycleBinEnabled>True</RecycleBinEnabled>\n\t</Meta>\n"
        "\t<Root>\n\t\t<Group>\n\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAABA==</UUID>\n\t\t\t<Name>Root</Name>\n"
        "\t\t\t<Entry>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>\n\t\t\t\t<IconID>3</IconID>\n\t\t\t\t<Tags>keep</Tags>\n"
        "\t\t\t\t<String><Key>Title</Key><Value>Messages</Value></String>\n"
        "\t\t\t\t<String><Key>UserName</Key><Value>alex</Value></String>\n"
        "\t\t\t\t<String><Key>Password</Key><Value Protected=\"True\">old-secret</Value></String>\n"
        "\t\t\t\t<String><Key>Custom</Key><Value Protected=\"True\">keep-me</Value></String>\n"
        "\t\t\t\t<UnknownThing foo=\"bar\"><Nested x='1'/></UnknownThing>\n"
        "\t\t\t\t<Times><CreationTime>2026-01-01T00:00:00Z</CreationTime><LastModificationTime>2026-01-01T00:00:00Z</LastModificationTime></Times>\n"
        "\t\t\t</Entry>\n"
        "\t\t\t<Entry>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID>\n"
        "\t\t\t\t<String><Key>Title</Key><Value>Bank</Value></String>\n"
        "\t\t\t\t<String><Key>Password</Key><Value Protected=\"True\">pw-bank</Value></String>\n"
        "\t\t\t\t<Times><CreationTime>2026-01-01T00:00:00Z</CreationTime><LastModificationTime>2026-01-01T00:00:00Z</LastModificationTime></Times>\n"
        "\t\t\t</Entry>\n"
        "\t\t\t<Group>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAABg==</UUID>\n\t\t\t\t<Name>Work</Name>\n\t\t\t</Group>\n"
        "\t\t</Group>\n\t</Root>\n</KeePassFile>\n";
    CreateOptions o;
    o.kdf.kind = KdfSettings::AesKdf; o.kdf.rounds = 1000;
    Database db = Database::create(xml, std::vector<Bytes>(), o);
    Secret key = Database::compositeKey(S("fake-master-password"));
    Bytes f = db.saveWithKey(key);
    treeRoundTrip(f, key, "memory, no bin", 0);
    {   // the same file with a bin that holds an entry: the bin of the file is used, and emptied
        std::string withBin = xml;
        withBin.replace(withBin.find("<RecycleBinEnabled>"), 0, "<RecycleBinUUID>AAAAAAAAAAAAAAAAAAAABw==</RecycleBinUUID>\n\t\t");
        withBin.replace(withBin.find("\t\t</Group>\n\t</Root>"), 0,
            "\t\t\t<Group>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAABw==</UUID>\n\t\t\t\t<Name>Recycle Bin</Name>\n"
            "\t\t\t\t<Entry>\n\t\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAACA==</UUID>\n"
            "\t\t\t\t\t<String><Key>Title</Key><Value>Old</Value></String>\n"
            "\t\t\t\t\t<Times><CreationTime>2026-01-01T00:00:00Z</CreationTime><LastModificationTime>2026-01-01T00:00:00Z</LastModificationTime></Times>\n"
            "\t\t\t\t</Entry>\n\t\t\t</Group>\n");
        Database wb = Database::create(withBin, std::vector<Bytes>(), o);
        Bytes fb = wb.saveWithKey(key);
        treeRoundTrip(fb, key, "memory, bin", 0);
    }
    // the entry's other fields, tags and unknown elements survive a delete and a restore untouched
    Database a = Database::openWithKey(f, key);
    std::vector<EntryView> v = a.entries();
    Node *e = v[0].node;
    a.deleteToBin(e);
    Database b = Database::openWithKey(a.saveWithKey(key), key);
    std::vector<EntryView> w = b.entries();
    size_t binned = 0;
    for (size_t i = 0; i < w.size(); i++) binned += w[i].inRecycleBin ? 1 : 0;
    CHECK(binned == 1);
    const std::string px = b.plainXml();
    CHECK(px.find("<UnknownThing foo=\"bar\"><Nested x='1'/></UnknownThing>") != std::string::npos);
    CHECK(px.find("<Tags>keep</Tags>") != std::string::npos && px.find("keep-me") != std::string::npos);
    CHECK(px.find("<RecycleBinEnabled>True</RecycleBinEnabled>") != std::string::npos);
    int code = 0;
    try { b.deleteToBin(w[0].node); } catch (const Error &er) { code = er.code; }
    CHECK(code == ErrUsage);
    // a file that turned the bin off keeps it off: delete says so, nothing is changed
    std::string off = xml;
    off.replace(off.find("True</RecycleBinEnabled>"), 4, "False");
    Database c = Database::create(off, std::vector<Bytes>(), o);
    Database d = Database::openWithKey(c.saveWithKey(key), key);
    code = 0;
    try { d.deleteToBin(d.entries()[0].node); } catch (const Error &er) { code = er.code; }
    CHECK(code == ErrUnsupported);
    // a group name that is not there, a move into the bin and an unknown custom icon
    code = 0;
    try { d.moveEntry(d.entries()[0].node, "Root/Nope"); } catch (const Error &er) { code = er.code; }
    CHECK(code == ErrNotFound);
    code = 0;
    try { d.setIcon(d.entries()[0].node, "custom:AAAAAAAAAAAAAAAAAAAAAQ=="); } catch (const Error &er) { code = er.code; }
    CHECK(code == ErrNotFound);
}

// The fake test database, a copy named by the environment.
static void testStructureOwnerFile() {
    const char *src = getenv("TESTDB"), *pwv = getenv("TESTDB_PW"), *out = getenv("T11_OUT");
    if (!src || !pwv) return;
    Bytes file = readFile(src);
    Secret key = Database::compositeKey(S(pwv));
    Bytes saved;
    treeRoundTrip(file, key, "test database", &saved);
    if (out && !saved.empty()) {
        FILE *fp = fopen(out, "wb");
        if (fp) { fwrite(saved.data(), 1, saved.size(), fp); fclose(fp); }
        else CHECK(false);
    }
}

static void testSafeSave() {
    char dirt[] = "/tmp/kdbx-unit-XXXXXX";
    if (!mkdtemp(dirt)) { CHECK(false); return; }
    std::string dir = dirt, path = dir + "/a.kdbx";
    CreateOptions o; o.kdf.kind = KdfSettings::AesKdf; o.kdf.rounds = 1000;
    Secret pw = S("fake-master-password");
    Database db = Database::create(kXml, std::vector<Bytes>(), o);
    Bytes f = db.save(pw);
    FILE *fp = fopen(path.c_str(), "wb"); fwrite(f.data(), 1, f.size(), fp); fclose(fp);
    FileStamp st = stampOf(path);
    Database r = Database::open(readFile(path), pw);
    safeSave(path, r.save(pw), st);
    CHECK(readFile(path + ".bak") == f);
    // stale stamp: file changed after open
    int code = 0;
    try { safeSave(path, r.save(pw), st); } catch (const Error &e) { code = e.code; }
    CHECK(code == ErrChanged);
    std::string cmd = "rm -rf " + dir;
    if (system(cmd.c_str())) {}
}

int main()
{
    testArgon2Vectors();
    testArgon2Wipe();
    struct P { KdfSettings::Kind k; bool chacha; bool gz; const char *name; } combos[] = {
        {KdfSettings::Argon2d, false, true, "argon2d/aes/gzip"}, {KdfSettings::Argon2id, true, true, "argon2id/chacha/gzip"},
        {KdfSettings::AesKdf, false, false, "aeskdf/aes/none"}, {KdfSettings::AesKdf, true, true, "aeskdf/chacha/gzip"},
        {KdfSettings::Argon2id, false, false, "argon2id/aes/none"}, {KdfSettings::Argon2d, true, false, "argon2d/chacha/none"}};
    for (size_t i = 0; i < sizeof combos / sizeof combos[0]; i++) {
        CreateOptions o;
        o.kdf.kind = combos[i].k; o.kdf.memoryBytes = 8ull << 20; o.kdf.rounds = 2000;
        o.chacha20Cipher = combos[i].chacha; o.gzip = combos[i].gz;
        testRoundTrip(o, combos[i].name);
    }
    testEditAndHistory();
    testSafeSave();
    testDraft();
    testApps();
    testOwnerFile();
    testStructure();
    testStructureOwnerFile();
    return mini::finish();
}
