// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The contract every backend must pass (R-FMT-11): probe, open, list, search fields, secrets,
// edit, save, change detection, interrupted save, lock. It runs for the KDBX 4 backend, for the KDBX 3
// backend (a 3.1 and a 3.0 file) and for the in-memory test backend, with the same checks.
#include "backend.h"
#include "crypto.h"
#include "filesave.h"
#include "formats/kdbx3/kdbx3.h"
#include "formats/kdbx4/kdbx.h"
#include "memvault.h"
#include "mini.h"
#include "searchindex.h"

#include <cstdio>
#include <cstdlib>
#include <sys/wait.h>
#include <unistd.h>

using namespace keeboard::core;

namespace {

const char *kOtp = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";   // Base32 of "12345678901234567890"

Secret S(const std::string &s) { return Secret(s.begin(), s.end()); }

struct Fixture {
    std::string path;
    Credentials good, wrong;
};

// The same three entries in every format: "Mail" (every kind of value), "Bank", and "Old" in the
// recycle bin.
std::string kdbxXml()
{
    return std::string(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile>\n"
        "<Meta><RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAQ==</RecycleBinUUID></Meta>\n<Root>\n<Group>\n"
        "<UUID>AAAAAAAAAAAAAAAAAAAABA==</UUID><Name>Vault</Name>\n"
        "<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><IconID>5</IconID><Tags>web;mail</Tags>\n"
        "<Times><LastModificationTime>2026-01-01T00:00:00Z</LastModificationTime></Times>\n"
        "<String><Key>Title</Key><Value>Mail</Value></String>\n"
        "<String><Key>UserName</Key><Value>alex</Value></String>\n"
        "<String><Key>Password</Key><Value Protected=\"True\">pw-mail-1</Value></String>\n"
        "<String><Key>URL</Key><Value>https://mail.example.org</Value></String>\n"
        "<String><Key>Notes</Key><Value>recovery hint</Value></String>\n"
        "<String><Key>otp</Key><Value Protected=\"True\">otpauth://totp/Mail:alex?secret=") + kOtp +
        "&amp;digits=6</Value></String>\n"
        "<String><Key>PIN</Key><Value Protected=\"True\">4711</Value></String>\n"
        "<String><Key>Site</Key><Value>web</Value></String>\n</Entry>\n"
        "<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID>\n"
        "<Times><LastModificationTime>2026-01-01T00:00:00Z</LastModificationTime></Times>\n"
        "<String><Key>Title</Key><Value>Bank</Value></String>\n"
        "<String><Key>UserName</Key><Value>alex</Value></String>\n"
        "<String><Key>Password</Key><Value Protected=\"True\">pw-bank</Value></String></Entry>\n"
        "<Group><UUID>AAAAAAAAAAAAAAAAAAAABg==</UUID><Name>Work</Name><IconID>48</IconID></Group>\n"
        "<Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Recycle Bin</Name>\n"
        "<Entry><UUID>AAAAAAAAAAAAAAAAAAAABQ==</UUID>\n"
        "<Times><LastModificationTime>2026-01-01T00:00:00Z</LastModificationTime></Times>\n"
        "<String><Key>Title</Key><Value>Old</Value></String>\n"
        "<String><Key>UserName</Key><Value>old-user</Value></String>\n"
        "<String><Key>Password</Key><Value Protected=\"True\">pw-old</Value></String></Entry>\n"
        "</Group>\n</Group>\n</Root>\n</KeePassFile>\n";
}

Fixture makeKdbx(const std::string &dir)
{
    using namespace keeboard::kdbx4;
    CreateOptions o;
    o.kdf.kind = KdfSettings::AesKdf;
    o.kdf.rounds = 1000;
    Database db = Database::create(kdbxXml(), std::vector<Bytes>(), o);
    const Bytes file = db.save(S("fake-master"));
    Fixture f;
    f.path = dir + "/test.kdbx";
    FILE *fp = fopen(f.path.c_str(), "wb");
    fwrite(file.data(), 1, file.size(), fp);
    fclose(fp);
    f.good = Credentials::password("fake-master");
    f.wrong = Credentials::password("not-the-master");
    return f;
}

Fixture makeKdbx3(const std::string &dir, int minor)
{
    using namespace keeboard::kdbx3;
    CreateOptions o;
    o.rounds = 1000;
    o.minor = uint16_t(minor);
    Database db = Database::create(kdbxXml(), o);
    const Bytes file = db.save(S("fake-master"));
    Fixture f;
    f.path = dir + "/test.kdbx";
    FILE *fp = fopen(f.path.c_str(), "wb");
    fwrite(file.data(), 1, file.size(), fp);
    fclose(fp);
    f.good = Credentials::password("fake-master");
    f.wrong = Credentials::password("not-the-master");
    return f;
}
Fixture makeKdbx31(const std::string &dir) { return makeKdbx3(dir, 1); }
Fixture makeKdbx30(const std::string &dir) { return makeKdbx3(dir, 0); }

Fixture makeMem(const std::string &dir)
{
    using namespace memvault;
    std::vector<Item> v(3);
    v[0].title = "Mail"; v[0].username = "alex"; v[0].password = "pw-mail-1";
    v[0].url = "https://mail.example.org"; v[0].notes = "recovery hint";
    v[0].totp = std::string("otpauth://totp/Mail:alex?secret=") + kOtp + "&digits=6";
    Rec pin; pin.name = "PIN"; pin.value = "4711"; pin.isProtected = true;
    Rec site; site.name = "Site"; site.value = "web";
    v[0].fields.push_back(pin); v[0].fields.push_back(site);
    v[1].title = "Bank"; v[1].username = "alex"; v[1].password = "pw-bank";
    v[2].title = "Old"; v[2].username = "old-user"; v[2].password = "pw-old"; v[2].trash = true;
    Fixture f;
    f.path = dir + "/test.mem";
    writeFile(f.path, "fake-master", v);
    f.good = Credentials::password("fake-master");
    f.wrong = Credentials::password("not-the-master");
    return f;
}

EntryId byTitle(const Vault &v, const std::string &title)
{
    std::vector<EntryId> ids = v.list();
    for (size_t i = 0; i < ids.size(); ++i)
        if (v.info(ids[i]).title == title)
            return ids[i];
    return "";
}

std::string str(const Secret &s) { return std::string(s.begin(), s.end()); }

void contract(const char *name, const Registry &reg, const Backend &backend, Fixture (*make)(const std::string &))
{
    printf("contract: %s\n", name);
    char tmpl[] = "/tmp/keeboard-contract-XXXXXX";
    if (!mkdtemp(tmpl)) { CHECK(false); return; }
    const std::string dir = tmpl;
    const Fixture fx = make(dir);

    // probing recognises the file by content and nothing else
    CHECK(reg.probe(fx.path) == &backend);
    FILE *fp = fopen((dir + "/other.kdbx").c_str(), "wb");
    fputs("this is not a vault", fp);
    fclose(fp);
    CHECK(reg.probe(dir + "/other.kdbx") == 0);
    THROWS(reg.open(dir + "/other.kdbx", fx.good), ErrUnsupported);
    THROWS(reg.open(dir + "/missing", fx.good), ErrIo);
    THROWS(reg.open(fx.path, fx.wrong), ErrWrongKey);
    THROWS(reg.open(fx.path, Credentials()), ErrUsage);

    std::unique_ptr<Vault> v = reg.open(fx.path, fx.good);
    CHECK(v->backendId() == backend.id());
    CHECK(v->capabilities().writable && backend.capabilities().writable);
    CHECK(v->capabilities().totp == backend.capabilities().totp);

    // list and info
    CHECK(v->list().size() == 3);
    const EntryId mail = byTitle(*v, "Mail"), bank = byTitle(*v, "Bank"), old = byTitle(*v, "Old");
    CHECK(!mail.empty() && !bank.empty() && !old.empty());
    EntryInfo im = v->info(mail);
    CHECK(im.title == "Mail" && im.username == "alex" && im.url == "https://mail.example.org");
    CHECK(im.notes == "recovery hint" && im.hasTotp && !im.inTrash);
    CHECK(v->info(old).inTrash && !v->info(bank).inTrash && !v->info(bank).hasTotp);
    bool sawPin = false, sawSite = false;
    for (size_t i = 0; i < im.fields.size(); ++i) {
        if (im.fields[i].name == "PIN") { sawPin = true; CHECK(im.fields[i].isProtected && im.fields[i].value.empty()); }
        if (im.fields[i].name == "Site") { sawSite = true; CHECK(!im.fields[i].isProtected && im.fields[i].value == "web"); }
        CHECK(im.fields[i].name != "otp" && im.fields[i].name != "Password");   // tier 1 and 2 are not extras
    }
    CHECK(sawPin && sawSite);
    THROWS(v->info("no-such-id"), ErrNotFound);

    // secrets are revealed on request only
    CHECK(str(v->password(mail)) == "pw-mail-1");
    CHECK(str(v->fieldValue(mail, "PIN")) == "4711");
    TotpParams tp;
    CHECK(v->totp(mail, tp) && tp.digits == 6 && tp.period == 30 && tp.secret.size() == 20);
    CHECK(totpCode(tp, 59) == "287082");
    CHECK(!v->totp(bank, tp));

    // search: only searchable text is found
    SearchIndex idx;
    idx.build(*v);
    CHECK(idx.size() == 2);                              // the recycle bin is left out
    std::vector<SearchHit> h = idx.search("mail");
    CHECK(!h.empty() && h[0].id == mail && h[0].field == MatchTitle);
    CHECK(idx.search("hint").size() == 1 && idx.search("hint")[0].field == MatchNotes);
    CHECK(idx.search("4711").empty() && idx.search("pw-mail").empty() && idx.search(kOtp).empty());
    CHECK(idx.search("old-user").empty() && idx.search("Old").empty());
    CHECK(idx.search("alex mail").size() == 1 && idx.search("alex").size() == 2);

    // edit and save, then read back through a fresh open
    CHECK(!v->isDirty());
    v->setPart(mail, PartPassword, S("pw-mail-2"));
    v->setPart(mail, PartTitle, S("Mail account"));
    v->setField(mail, "Recovery", S("fake-code-1"), true);
    CHECK(v->isDirty() && str(v->password(mail)) == "pw-mail-2");
    THROWS(v->setPart(mail, PartTotp, S("123456")), ErrFormat);   // a code is not a secret
    THROWS(v->setPart("no-such-id", PartTitle, S("x")), ErrNotFound);
    v->save();
    CHECK(!v->isDirty() && !v->changedOnDisk());
    {
        std::unique_ptr<Vault> r = reg.open(fx.path, fx.good);
        const EntryId m2 = byTitle(*r, "Mail account");
        CHECK(!m2.empty() && str(r->password(m2)) == "pw-mail-2");
        CHECK(str(r->fieldValue(m2, "Recovery")) == "fake-code-1");
        CHECK(str(r->fieldValue(m2, "PIN")) == "4711");                     // untouched values survive
        CHECK(r->info(m2).url == "https://mail.example.org" && r->info(m2).hasTotp);
        CHECK(str(r->password(byTitle(*r, "Bank"))) == "pw-bank");
    }

    // change detection: a second handle sees the first one's save and may not overwrite it
    std::unique_ptr<Vault> a = reg.open(fx.path, fx.good), b = reg.open(fx.path, fx.good);
    a->setPart(byTitle(*a, "Bank"), PartUsername, S("alex2"));
    a->save();
    CHECK(b->changedOnDisk() && !a->changedOnDisk());
    b->setPart(byTitle(*b, "Bank"), PartUsername, S("alex3"));
    THROWS(b->save(), ErrChanged);
    CHECK(b->isDirty());
    b->lock();
    {
        std::unique_ptr<Vault> r = reg.open(fx.path, fx.good);
        CHECK(r->info(byTitle(*r, "Bank")).username == "alex2");
    }

    // interrupted save: the process ends in the middle of writing; the file stays whole
    const Bytes before = readFile(fx.path);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        std::unique_ptr<Vault> c = reg.open(fx.path, fx.good);
        c->setPart(byTitle(*c, "Bank"), PartPassword, S("pw-never-written"));
        setSaveFaultAfter(10);
        c->save();
        _exit(0);            // not reached: the hook ends the process
    }
    int status = 0;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 9);
    CHECK(readFile(fx.path) == before);
    {
        std::unique_ptr<Vault> r = reg.open(fx.path, fx.good);
        CHECK(str(r->password(byTitle(*r, "Bank"))) == "pw-bank");
        r->setPart(byTitle(*r, "Bank"), PartPassword, S("pw-bank-3"));
        r->save();                                       // the next save works and cleans up
    }

    // new entries, tags, history, reopen (T9): the same checks on every backend; a backend without tags,
    // groups or history says so by the capability and by ErrUnsupported or ErrUsage, never silently
    {
        const Capabilities caps = backend.capabilities();
        std::unique_ptr<Vault> w = reg.open(fx.path, fx.good);
        const size_t before = w->list().size();
        const EntryId n1 = w->createEntry(""), n2 = w->createEntry("");
        CHECK(!n1.empty() && !n2.empty() && n1 != n2 && w->list().size() == before + 2);
        EntryInfo e = w->info(n1);
        CHECK(e.id == n1 && e.title.empty() && e.username.empty() && !e.inTrash && !e.hasTotp && e.historyCount == 0);
        CHECK(w->password(n1).empty() && w->isDirty());
        w->setPart(n1, PartTitle, S("Draft site"));
        w->setPart(n1, PartUsername, S("newuser"));
        w->setPart(n1, PartPassword, S("pw-new-1"));
        CHECK(w->info(n1).title == "Draft site" && w->info(n1).username == "newuser" && str(w->password(n1)) == "pw-new-1");
        if (caps.group) {
            THROWS(w->createEntry("No such group"), ErrNotFound);
            const EntryId n3 = w->createEntry("Vault");
            CHECK(w->info(n3).group == "Vault" && !w->info(n3).inTrash);
        } else {
            THROWS(w->createEntry("No such group"), ErrUsage);
        }
        THROWS(w->createEntry("Vault/Recycle Bin"), ErrUsage);        // never into the recycle bin
        if (caps.tags) {
            w->addTag(n1, "draft");
            w->addTag(n1, "draft");                                    // again: no change
            CHECK(w->info(n1).tags.size() == 1 && w->info(n1).tags[0] == "draft");
            w->addTag(n1, "other");
            w->removeTag(n1, "not-there");
            CHECK(w->info(n1).tags.size() == 2);
            w->removeTag(n1, "draft");
            CHECK(w->info(n1).tags.size() == 1 && w->info(n1).tags[0] == "other");
            THROWS(w->addTag(n1, ""), ErrUsage);
            THROWS(w->addTag(n1, "a;b"), ErrUsage);
            THROWS(w->addTag(n1, "a,b"), ErrUsage);
            THROWS(w->addTag("no-such-id", "draft"), ErrNotFound);
            w->addTag(n1, "draft");
            // the tags of an entry the file had are kept when one is added
            w->addTag(mail, "draft");
            CHECK(w->info(mail).tags.size() == 3 && w->info(mail).tags[0] == "web" && w->info(mail).tags[2] == "draft");
        } else {
            THROWS(w->addTag(n1, "draft"), ErrUnsupported);
            THROWS(w->removeTag(n1, "draft"), ErrUnsupported);
        }
        w->save();
        CHECK(!w->isDirty() && !w->changedOnDisk());
        {
            std::unique_ptr<Vault> r = w->reopen();
            CHECK(r->list().size() == before + 2 + (caps.group ? 1 : 0));
            CHECK(r->info(n1).title == "Draft site" && r->info(n1).username == "newuser" && str(r->password(n1)) == "pw-new-1");
            CHECK(r->info(n1).historyCount == 0);      // a new entry has no earlier state to keep
            if (caps.tags)
                CHECK(r->info(n1).tags.size() == 2 && r->info(n1).tags[1] == "draft");
            // two changes, one save: one history copy, which keeps the state before them (R-NEW-5)
            r->setPart(n1, PartPassword, S("pw-new-2"));
            r->setPart(n1, PartUsername, S("newuser2"));
            r->save();
            CHECK(r->info(n1).historyCount == (caps.history ? 1u : 0u));
            r->setPart(n1, PartTitle, S("Third"));
            r->save();
            CHECK(r->info(n1).historyCount == (caps.history ? 2u : 0u));
            // the new entry is found by a fresh open with the master password, too
            std::unique_ptr<Vault> o = reg.open(fx.path, fx.good);
            CHECK(o->info(n1).title == "Third" && str(o->password(n1)) == "pw-new-2");
        }
        // reopen picks up what somebody else saved and drops what this handle has not saved
        std::unique_ptr<Vault> stale = reg.open(fx.path, fx.good);
        stale->setPart(n1, PartTitle, S("Never saved"));
        {
            std::unique_ptr<Vault> other = reg.open(fx.path, fx.good);
            other->setPart(n2, PartTitle, S("Elsewhere"));
            other->save();
        }
        CHECK(stale->changedOnDisk());
        std::unique_ptr<Vault> fresh = stale->reopen();
        CHECK(!fresh->changedOnDisk() && fresh->info(n1).title == "Third" && fresh->info(n2).title == "Elsewhere");
        CHECK(stale->isDirty() && !fresh->isDirty());
        // the proof of the master password (R-SEC-11): right or wrong, the file is not read for it
        CHECK(fresh->matchesPassword(*fx.good.find("password")));
        CHECK(!fresh->matchesPassword(S("not the password")) && !fresh->matchesPassword(S("")));
        {
            Secret longer = *fx.good.find("password");
            longer.push_back('x');
            CHECK(!fresh->matchesPassword(longer));
        }
        CHECK(stale->matchesPassword(*fx.good.find("password")) && stale->changedOnDisk());
        // a handle that was locked cannot create, tag or reopen
        stale->lock();
        THROWS(stale->matchesPassword(*fx.good.find("password")), ErrLocked);
        THROWS(stale->createEntry(""), ErrLocked);
        if (caps.tags)
            THROWS(stale->addTag(n1, "x"), ErrLocked);
        THROWS(stale->reopen(), ErrLocked);
        CHECK(!fresh->isLocked());
    }

    // remembered apps (T12): list, add, remove on one plain field; a backend without named fields says so
    {
        const Capabilities caps = backend.capabilities();
        std::unique_ptr<Vault> w = reg.open(fx.path, fx.good);
        const EntryId bk = byTitle(*w, "Bank");
        CHECK(!bk.empty());
        if (caps.namedFields) {
            CHECK(w->rememberedApps(bk).empty());
            w->removeRememberedApp(bk, "/usr/bin/none");             // nothing there: no change
            CHECK(!w->isDirty());
            w->addRememberedApp(bk, "/usr/bin/fake-one");
            w->addRememberedApp(bk, "/usr/bin/fake-two");
            w->addRememberedApp(bk, "/usr/bin/fake-one");            // again: no change
            std::vector<std::string> apps = w->rememberedApps(bk);
            CHECK(apps.size() == 2 && apps[0] == "/usr/bin/fake-one" && apps[1] == "/usr/bin/fake-two");
            THROWS(w->addRememberedApp(bk, ""), ErrUsage);
            THROWS(w->addRememberedApp(bk, "a\nb"), ErrUsage);
            THROWS(w->rememberedApps("no-such-id"), ErrNotFound);
            // a plain field, searchable (R-SRC-2), shown as an extra, never typed
            bool plain = false;
            const EntryInfo bi = w->info(bk);
            for (size_t i = 0; i < bi.fields.size(); ++i)
                if (bi.fields[i].name == kRememberedAppsField)
                    plain = !bi.fields[i].isProtected && bi.fields[i].value == "/usr/bin/fake-one\n/usr/bin/fake-two";
            CHECK(plain);
            w->save();
            std::unique_ptr<Vault> r = w->reopen();
            CHECK(r->rememberedApps(bk).size() == 2);
            CHECK(str(r->password(bk)) == "pw-bank" || str(r->password(bk)) == "pw-bank-3");   // the rest is untouched
            SearchIndex ix;
            ix.build(*r);
            SearchContext ctx;
            ctx.app = "/usr/bin/fake-two";
            const std::vector<SearchHit> hits = ix.rank("", ctx, 10);
            CHECK(!hits.empty() && hits[0].id == bk && hits[0].forThisApp);
            CHECK(ix.search("fake-one").size() == 1 && ix.search("fake-one")[0].field == MatchApp);
            r->removeRememberedApp(bk, "/usr/bin/fake-one");
            CHECK(r->rememberedApps(bk).size() == 1 && r->rememberedApps(bk)[0] == "/usr/bin/fake-two");
            r->removeRememberedApp(bk, "/usr/bin/fake-two");
            CHECK(r->rememberedApps(bk).empty());
            bool left = false;
            const EntryInfo ri = r->info(bk);
            for (size_t i = 0; i < ri.fields.size(); ++i)
                left = left || ri.fields[i].name == kRememberedAppsField;
            CHECK(!left);                                            // the empty field is removed, not left behind
            r->removeField(bk, "never-there");                       // no change
            THROWS(r->removeField(bk, ""), ErrUsage);
            // a protected field of the same name is not touched
            r->setField(bk, kRememberedAppsField, S("secret"), true);
            if (backend.id() != "memvault") {
                THROWS(r->addRememberedApp(bk, "/usr/bin/x"), ErrUsage);
                CHECK(str(r->fieldValue(bk, kRememberedAppsField)) == "secret");
            }
            r->lock();
            THROWS(r->addRememberedApp(bk, "/usr/bin/x"), ErrLocked);
        } else {
            THROWS(w->rememberedApps(bk), ErrUnsupported);
            THROWS(w->addRememberedApp(bk, "/usr/bin/fake-one"), ErrUnsupported);
            THROWS(w->removeField(bk, "x"), ErrUnsupported);
        }
    }

    // structure and the recycle bin (T11): the same checks on every backend; a backend without groups, icons or a
    // bin says so by the capability and by ErrUnsupported, never silently
    {
        const Capabilities caps = backend.capabilities();
        CHECK(caps.recycleBin);
        std::unique_ptr<Vault> w = reg.open(fx.path, fx.good);
        const EntryId bk = byTitle(*w, "Bank"), oldId = byTitle(*w, "Old");
        CHECK(!bk.empty() && !oldId.empty() && w->info(oldId).inTrash);
        const size_t total = w->list().size();
        THROWS(w->deleteToBin(oldId), ErrUsage);                      // already there
        THROWS(w->restoreEntry(bk), ErrUsage);                        // not in the bin
        THROWS(w->deletePermanently(bk), ErrUsage);                   // only the bin is deleted for good
        THROWS(w->deleteToBin("no-such-id"), ErrNotFound);
        CHECK(!w->isDirty());
        w->deleteToBin(bk);
        CHECK(w->isDirty() && w->info(bk).inTrash && w->list().size() == total);
        w->save();
        {
            std::unique_ptr<Vault> r = w->reopen();
            CHECK(r->info(bk).inTrash && r->info(bk).title == "Bank" && str(r->password(bk)) == str(w->password(bk)));
            SearchIndex ix;
            ix.build(*r);
            CHECK(ix.search("bank").empty());                         // the bin is not searched
            r->restoreEntry(bk);
            CHECK(!r->info(bk).inTrash);
            if (caps.group)
                CHECK(r->info(bk).group == "Vault");                  // back where it came from
            r->save();
            std::unique_ptr<Vault> r2 = r->reopen();
            CHECK(!r2->info(bk).inTrash);
        }
        // a second delete after the restore (the file moved on: take it up), then permanent delete and empty
        w = w->reopen();
        CHECK(!w->info(bk).inTrash);
        w->deleteToBin(bk);
        const EntryId mailId = byTitle(*w, "Mail account");
        w->deletePermanently(bk);
        CHECK(byTitle(*w, "Bank").empty() && w->list().size() == total - 1);
        const EntryId m2 = byTitle(*w, "Mail account");
        CHECK(!m2.empty() && (backend.id() == "memvault" || m2 == mailId));
        size_t inBin = 0;
        std::vector<EntryId> all = w->list();
        for (size_t i = 0; i < all.size(); ++i)
            inBin += w->info(all[i]).inTrash ? 1 : 0;
        CHECK(inBin >= 1);
        CHECK(w->emptyBin() == inBin);
        CHECK(w->emptyBin() == 0);
        CHECK(byTitle(*w, "Old").empty());
        w->save();
        {
            std::unique_ptr<Vault> r = w->reopen();
            CHECK(r->list().size() == total - 1 - inBin && !byTitle(*r, "Mail account").empty());
            // delete again after a restore, and back
            const EntryId t = byTitle(*r, "Mail account");
            r->deleteToBin(t);
            CHECK(r->info(t).inTrash);
            r->save();
            std::unique_ptr<Vault> r3 = r->reopen();
            CHECK(r3->info(t).inTrash);
            if (caps.group) {
                bool bin = false;
                std::vector<GroupInfo> g = r3->groups();
                for (size_t i = 0; i < g.size(); ++i)
                    bin = bin || (g[i].isBin && r3->info(t).group == g[i].path);
                CHECK(bin);
            }
            r3->restoreEntry(t);
            r3->save();
        }

        if (caps.group) {
            std::unique_ptr<Vault> g = reg.open(fx.path, fx.good);
            const EntryId e = byTitle(*g, "Mail account");
            std::vector<GroupInfo> groups = g->groups();
            bool work = false, bin = false, root = false;
            for (size_t i = 0; i < groups.size(); ++i) {
                work = work || (groups[i].path == "Vault/Work" && groups[i].icon == "builtin:48" && !groups[i].isBin);
                bin = bin || (groups[i].isBin && groups[i].path.find("Recycle Bin") != std::string::npos);
                root = root || (groups[i].path == "Vault" && !groups[i].isBin);
            }
            CHECK(work && bin && root);
            CHECK(g->info(e).group == "Vault");
            g->moveEntry(e, "Vault");                                 // already there: no change
            CHECK(!g->isDirty());
            THROWS(g->moveEntry(e, "Vault/Nope"), ErrNotFound);
            THROWS(g->moveEntry(e, "Vault/Recycle Bin"), ErrUsage);
            THROWS(g->moveEntry("no-such-id", "Vault"), ErrNotFound);
            THROWS(g->moveEntry(byTitle(*g, "Third"), "Vault/Nope"), ErrNotFound);
            g->moveEntry(e, "Vault/Work");
            CHECK(g->isDirty() && g->info(e).group == "Vault/Work" && g->info(e).title == "Mail account");
            g->save();
            std::unique_ptr<Vault> r = g->reopen();
            CHECK(r->info(e).group == "Vault/Work" && str(r->password(e)) == "pw-mail-2" && r->info(e).hasTotp);
            r->deleteToBin(e);
            THROWS(r->moveEntry(e, "Vault"), ErrUsage);               // restore first
            r->restoreEntry(e);
            CHECK(r->info(e).group == "Vault/Work");                  // the previous parent, not the root
        } else {
            std::unique_ptr<Vault> g = reg.open(fx.path, fx.good);
            THROWS(g->moveEntry(byTitle(*g, "Mail account"), "Vault"), ErrUnsupported);
            CHECK(g->groups().empty());
        }

        if (caps.icon) {
            std::unique_ptr<Vault> g = reg.open(fx.path, fx.good);
            const EntryId e = byTitle(*g, "Mail account");
            const size_t h0 = g->info(e).historyCount;
            g->setIcon(e, "builtin:5");
            CHECK(!g->isDirty());                                     // it is that one already
            g->setIcon(e, "builtin:12");
            CHECK(g->isDirty() && g->info(e).icon == "builtin:12");
            g->setIcon(e, "builtin:13");
            g->save();
            std::unique_ptr<Vault> r = g->reopen();
            CHECK(r->info(e).icon == "builtin:13" && r->info(e).historyCount == h0 + (caps.history ? 1u : 0u));
            THROWS(r->setIcon(e, "builtin:99"), ErrUsage);
            THROWS(r->setIcon(e, "builtin:x"), ErrUsage);
            THROWS(r->setIcon(e, "other:1"), ErrUsage);
            THROWS(r->setIcon(e, "custom:no-such-icon"), ErrNotFound);
            THROWS(r->setIcon("no-such-id", "builtin:1"), ErrNotFound);
            r->setIcon(e, "");
            CHECK(r->info(e).icon == "builtin:0");
        } else {
            std::unique_ptr<Vault> g = reg.open(fx.path, fx.good);
            THROWS(g->setIcon(byTitle(*g, "Mail account"), "builtin:1"), ErrUnsupported);
        }
        w->lock();
        THROWS(w->deleteToBin(bk), ErrLocked);
        THROWS(w->emptyBin(), ErrLocked);
    }

    // lock wipes: nothing can be read afterwards
    idx.clear();
    CHECK(idx.size() == 0 && idx.search("mail").empty());
    v->lock();
    CHECK(v->isLocked());
    THROWS(v->list(), ErrLocked);
    THROWS(v->info(mail), ErrLocked);
    THROWS(v->password(mail), ErrLocked);
    THROWS(v->setPart(mail, PartTitle, S("x")), ErrLocked);
    THROWS(v->save(), ErrLocked);
    v->lock();                                           // locking twice is fine

    std::string cmd = "rm -rf " + dir;
    if (system(cmd.c_str())) {}
}

} // namespace

int main()
{
    Registry reg;
    registerBuiltinBackends(reg);
    CHECK(reg.find("kdbx4") != 0);
    reg.add(memvault::makeBackend());
    CHECK(reg.find("kdbx3") != 0);
    CHECK(reg.backends().size() == 3 && reg.find("memvault") != 0 && reg.find("nothing") == 0);
    contract("kdbx4", reg, *reg.find("kdbx4"), makeKdbx);
    contract("kdbx3.1", reg, *reg.find("kdbx3"), makeKdbx31);
    contract("kdbx3.0", reg, *reg.find("kdbx3"), makeKdbx30);
    contract("memvault", reg, *reg.find("memvault"), makeMem);
    return mini::finish();
}
