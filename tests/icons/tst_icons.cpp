// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Icon references and their fallbacks (R-ICN-1, R-FMT-9), the thumbnail cache (R-ICN-3), the recent
// list (R-SRC-4) and the icon accessors of the KDBX backend (R-ICN-5).
#include "backend.h"
#include "formats/kdbx4/kdbx.h"
#include "icons.h"
#include "memvault.h"
#include "mini.h"
#include "recentlist.h"
#include "searchindex.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace keeboard::core;

namespace {

mode_t modeOf(const std::string &p)
{
    struct stat st;
    return stat(p.c_str(), &st) == 0 ? (st.st_mode & 0777) : 0xFFFF;
}

size_t countFiles(const std::string &dir)
{
    size_t n = 0;
    DIR *d = opendir(dir.c_str());
    while (d) {
        struct dirent *e = readdir(d);
        if (!e)
            break;
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
            ++n;
    }
    if (d)
        closedir(d);
    return n;
}

std::string readAll(const std::string &p)
{
    std::string out;
    FILE *f = fopen(p.c_str(), "rb");
    char buf[512];
    size_t n;
    while (f && (n = fread(buf, 1, sizeof buf, f)) > 0)
        out.append(buf, n);
    if (f)
        fclose(f);
    return out;
}

std::vector<EntryId> idList(int n)
{
    std::vector<EntryId> v;
    for (int i = 0; i < n; ++i)
        v.push_back("id" + std::to_string(i));
    return v;
}

void testReferences()
{
    IconRef r;
    CHECK(parseIconRef("default", r) && r.kind == IconDefault);
    CHECK(parseIconRef("builtin:0", r) && r.kind == IconBuiltin && r.index == 0 && !r.fromGroup);
    CHECK(parseIconRef("builtin:68", r) && r.index == 68);
    CHECK(!parseIconRef("builtin:69", r) && r.kind == IconDefault);       // only 69 icons exist
    CHECK(!parseIconRef("builtin:", r) && !parseIconRef("builtin:-1", r) && !parseIconRef("builtin:1x", r));
    CHECK(!parseIconRef("builtin:0001", r));
    CHECK(parseIconRef("custom:AAAAAAAAAAAAAAAAAAAAAg==", r) && r.kind == IconCustom && r.id == "AAAAAAAAAAAAAAAAAAAAAg==");
    CHECK(!parseIconRef("custom:", r) && !parseIconRef("custom:../../etc/passwd", r) && !parseIconRef("custom:a b", r));
    CHECK(parseIconRef("group:builtin:48", r) && r.kind == IconBuiltin && r.index == 48 && r.fromGroup);
    CHECK(parseIconRef("group:custom:abc", r) && r.kind == IconCustom && r.fromGroup);
    CHECK(!parseIconRef("group:group:builtin:1", r) && !parseIconRef("group:default", r) && !parseIconRef("", r));
    CHECK(!parseIconRef("file:/etc/passwd", r));

    // R-ICN-1: custom, else built-in, else group, else default
    CHECK(iconReference("custom:abc", "builtin:48", true) == "custom:abc");
    CHECK(iconReference("builtin:5", "builtin:48", true) == "builtin:5");
    CHECK(iconReference("", "builtin:48", true) == "group:builtin:48");
    CHECK(iconReference("", "custom:grp", true) == "group:custom:grp");
    CHECK(iconReference("", "", true) == "default");
    CHECK(iconReference("builtin:99", "builtin:48", true) == "group:builtin:48");   // malformed entry icon
    CHECK(iconReference("builtin:99", "", true) == "default");
    // R-FMT-9: a backend without icons gives the default, whatever the strings say
    CHECK(iconReference("builtin:5", "builtin:48", false) == "default");
}

void testCache(const std::string &base)
{
    const std::string dir = base + "/run/it.michelebrami/sfos-keeboard/icons";
    ThumbCache c(dir);
    CHECK(!c.enabled() && !c.has("k") && !c.store("k", Bytes(3, 1)));      // not usable before prepare()
    CHECK(c.prepare() && c.enabled());
    CHECK(modeOf(dir) == 0700 && modeOf(base + "/run/it.michelebrami") == 0700);
    Bytes png(10, 0x89);
    const std::string key = "custom:AAAAAAAAAAAAAAAAAAAAAg==";
    CHECK(!c.has(key) && c.store(key, png) && c.has(key));
    const std::string p = c.pathFor(key);
    CHECK(modeOf(p) == 0600 && readAll(p) == std::string(png.begin(), png.end()));
    // the name hides the key and ends in .png, and is stable inside one cache
    CHECK(p.find("AAAA") == std::string::npos && p.find("custom") == std::string::npos);
    CHECK(p.size() > 4 && p.substr(p.size() - 4) == ".png" && p == c.pathFor(key) && p != c.pathFor("custom:other"));
    ThumbCache other(dir);
    CHECK(other.pathFor(key) != p);                                       // the salt differs per start
    CHECK(c.store("two", png) && countFiles(dir) == 2);                   // no stray temporary file
    CHECK(!c.store("empty", Bytes()));
    c.clear();
    CHECK(countFiles(dir) == 0 && !c.has(key) && modeOf(dir) == 0700);    // emptied, directory stays
    // a start finds old files and removes them; a loose mode is tightened
    CHECK(c.store("three", png));
    chmod(dir.c_str(), 0755);
    ThumbCache again(dir);
    CHECK(again.prepare() && countFiles(dir) == 0 && modeOf(dir) == 0700);
    // a link in the cache is removed, not followed
    const std::string target = base + "/target.txt";
    FILE *f = fopen(target.c_str(), "w"); fputs("keep", f); fclose(f);
    CHECK(symlink(target.c_str(), (dir + "/link.png").c_str()) == 0);
    again.clear();
    CHECK(countFiles(dir) == 0 && readAll(target) == "keep");
    // a cache directory that is a file or a link is refused
    ThumbCache bad(target + "/x");
    CHECK(!bad.prepare() && !bad.enabled());
    const std::string linkdir = base + "/linkdir";
    CHECK(symlink(base.c_str(), linkdir.c_str()) == 0);
    ThumbCache viaLink(linkdir);
    CHECK(!viaLink.prepare());
    ThumbCache rel("relative/path");
    CHECK(!rel.prepare());
}

void testRecent(const std::string &base)
{
    RecentList l;
    for (int i = 0; i < 60; ++i)
        l.touch("id" + std::to_string(i), 1000 + i);
    CHECK(l.items().size() == RecentList::kMaxItems && l.items()[0].id == "id59" && l.items()[49].id == "id10");
    l.touch("id30", 5000);                                             // moves to the front, no duplicate
    CHECK(l.items().size() == 50 && l.items()[0].id == "id30" && l.items()[0].time == 5000 && l.ids()[1] == "id59");
    size_t n30 = 0;
    for (size_t i = 0; i < l.items().size(); ++i) n30 += l.items()[i].id == "id30";
    CHECK(n30 == 1);
    l.touch("bad\nid", 1);
    l.touch("", 1);
    CHECK(l.items().size() == 50 && l.items()[0].id == "id30");

    const std::string dir = base + "/data/it.michelebrami/sfos-keeboard";
    const std::string path = dir + "/recent";
    CHECK(l.save(path) && modeOf(path) == 0600 && modeOf(dir) == 0700);
    CHECK(countFiles(dir) == 1);                                       // the temporary file is gone
    // what the file reveals: a salt, times and salted hashes; no id
    const std::string text = readAll(path);
    size_t lines = 0, bad = 0;
    for (size_t i = 0; i < text.size(); ++i) lines += text[i] == '\n';
    CHECK(lines == 51);                                                // salt line and 50 items
    CHECK(text.compare(0, 5, "salt ") == 0 && text.find("id3") == std::string::npos && text.find("id5") == std::string::npos);
    CHECK(text.compare(text.find('\n') + 1, 5, "5000 ") == 0);
    for (size_t i = 5; i < text.size(); ++i)
        if (!((text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f') || text[i] == ' ' || text[i] == '\n'))
            ++bad;
    CHECK(bad == 0);
    const std::string salt1 = text.substr(5, text.find('\n') - 5);
    CHECK(salt1.size() == 32);
    // the same list saved again keeps its salt; a cleared list gets a new one; two lists never share one
    CHECK(l.save(path) && readAll(path).substr(5, 32) == salt1);
    RecentList l2 = l;
    l2.clear();
    l2.touch("id1", 1);
    CHECK(l2.save(dir + "/recent2") && readAll(dir + "/recent2").substr(5, 32) != salt1);
    RecentList::remove(dir + "/recent2");
    // the hash of one id differs between salts, so the same entry looks different in another file
    CHECK(readAll(path).substr(readAll(path).find('\n') + 1, 5) == "5000 ");

    RecentList r;
    CHECK(r.load(path, idList(60)) && r.items().size() == 50 && r.items()[0].id == "id30" && r.items()[0].time == 5000);
    // ids that no longer exist are dropped on load
    RecentList some;
    CHECK(some.load(path, std::vector<EntryId>{"id59", "id11"}));
    CHECK(some.items().size() == 2 && some.items()[0].id == "id59" && some.items()[1].id == "id11");
    // missing file: empty list, not an error; malformed lines and duplicates are skipped
    RecentList none;
    none.touch("x", 1);
    CHECK(none.load(dir + "/nothing", idList(60)) && none.items().empty());
    const std::string messy = dir + "/messy";
    FILE *f = fopen(messy.c_str(), "w");
    // a file in the plain-id format of the first version has no salt line: ignored, not an error
    fputs("12 good\n13 other\n", f);
    fclose(f);
    CHECK(none.load(messy, std::vector<EntryId>{"good", "other"}) && none.items().empty());
    // wrong salt line
    f = fopen(messy.c_str(), "w");
    fputs("salt xyz\n12 00000000000000000000000000000000\n", f);
    fclose(f);
    CHECK(none.load(messy, idList(60)) && none.items().empty());
    // a hand-made file: a good salt, then nonsense, a line whose hash matches nothing, a duplicate
    {
        RecentList mk;
        mk.touch("good", 12);
        mk.touch("other", 16);
        CHECK(mk.save(messy));
        std::string t = readAll(messy);
        const std::string goodLine = t.substr(t.find('\n') + 1);          // "16 <other>\n12 <good>\n"
        f = fopen(messy.c_str(), "w");
        fputs((t.substr(0, t.find('\n') + 1) + "nonsense\n-5 negative\n13\n 14 spaced\n99 0123456789abcdef0123456789abcdef\n" +
               goodLine + goodLine.substr(0, goodLine.find('\n') + 1)).c_str(), f);
        fclose(f);
    }
    CHECK(none.load(messy, std::vector<EntryId>{"good", "other", "unused"}) && none.items().size() == 2 &&
          none.items()[0].id == "other" && none.items()[1].id == "good" && none.items()[0].time == 16);
    // ids that are not in the vault are dropped
    CHECK(none.load(messy, std::vector<EntryId>{"good"}) && none.items().size() == 1 && none.items()[0].id == "good");
    // clearing the file
    CHECK(RecentList::remove(path) && modeOf(path) == 0xFFFF && RecentList::remove(path));
    // a long file is cut at the cap
    {
        RecentList big;
        for (int i = 0; i < 50; ++i)
            big.touch("id" + std::to_string(i), 100 + i);
        CHECK(big.save(messy));
        std::string t = readAll(messy);
        FILE *g = fopen(messy.c_str(), "w");
        fputs(t.c_str(), g);
        for (int i = 50; i < 80; ++i) fprintf(g, "%d 0123456789abcdef0123456789abc%03d\n", 100 + i, i);
        fclose(g);
        CHECK(none.load(messy, idList(80)) && none.items().size() == 50);
    }
    // unusable directory
    CHECK(!l.save("/proc/nope/recent"));
}

// The same entries as the contract test, with groups and icons.
std::string iconXml()
{
    return std::string(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile>\n"
        "<Meta><RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAQ==</RecycleBinUUID>\n"
        "<CustomIcons><Icon><UUID>AAAAAAAAAAAAAAAAAAAAGg==</UUID><Data>aGVsbG8gaWNvbg==</Data></Icon>\n"
        "<Icon><UUID>AAAAAAAAAAAAAAAAAAAAGw==</UUID><Data>c2Vjb25k</Data></Icon></CustomIcons></Meta>\n<Root>\n"
        "<Group><UUID>AAAAAAAAAAAAAAAAAAAABA==</UUID><Name>Vault</Name><IconID>48</IconID>\n"
        "<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><IconID>5</IconID>\n"
        "<String><Key>Title</Key><Value>Builtin</Value></String></Entry>\n"
        "<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID><IconID>0</IconID><CustomIconUUID>AAAAAAAAAAAAAAAAAAAAGg==</CustomIconUUID>\n"
        "<String><Key>Title</Key><Value>Custom</Value></String></Entry>\n"
        "<Entry><UUID>AAAAAAAAAAAAAAAAAAAABw==</UUID>\n"
        "<String><Key>Title</Key><Value>No icon</Value></String></Entry>\n"
        "<Entry><UUID>AAAAAAAAAAAAAAAAAAAACA==</UUID><IconID>7</IconID><CustomIconUUID>AAAAAAAAAAAAAAAAAAAAAA==</CustomIconUUID>\n"
        "<String><Key>Title</Key><Value>Zero custom</Value></String></Entry>\n"
        "<Group><UUID>AAAAAAAAAAAAAAAAAAAABg==</UUID><Name>Inner</Name><IconID>1</IconID><CustomIconUUID>AAAAAAAAAAAAAAAAAAAAGw==</CustomIconUUID>\n"
        "<Entry><UUID>AAAAAAAAAAAAAAAAAAAACQ==</UUID>\n"
        "<String><Key>Title</Key><Value>In inner group</Value></String></Entry></Group>\n"
        "<Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Recycle Bin</Name>\n"
        "<Entry><UUID>AAAAAAAAAAAAAAAAAAAABQ==</UUID><String><Key>Title</Key><Value>Old</Value></String></Entry>\n"
        "</Group></Group>\n</Root>\n</KeePassFile>\n");
}

void testKdbxIcons(const std::string &base)
{
    using namespace keeboard::kdbx4;
    CreateOptions o;
    o.kdf.kind = KdfSettings::AesKdf;
    o.kdf.rounds = 1000;
    Database db = Database::create(iconXml(), std::vector<Bytes>(), o);
    const std::string master = "fake-master";
    const Bytes file = db.save(Secret(master.begin(), master.end()));
    const std::string path = base + "/icons.kdbx";
    FILE *fp = fopen(path.c_str(), "wb");
    fwrite(file.data(), 1, file.size(), fp);
    fclose(fp);

    Registry reg;
    registerBuiltinBackends(reg);
    std::unique_ptr<Vault> v = reg.open(path, Credentials::password(master));
    CHECK(v->capabilities().icon);
    std::map<std::string, EntryInfo> byTitle;
    const std::vector<EntryId> ids = v->list();
    for (size_t i = 0; i < ids.size(); ++i) {
        EntryInfo e = v->info(ids[i]);
        byTitle[e.title] = e;
    }
    CHECK(byTitle["Builtin"].icon == "builtin:5" && byTitle["Builtin"].groupIcon == "builtin:48");
    CHECK(byTitle["Custom"].icon == "custom:AAAAAAAAAAAAAAAAAAAAGg==");              // custom wins over IconID
    CHECK(byTitle["No icon"].icon.empty() && byTitle["No icon"].groupIcon == "builtin:48");
    CHECK(byTitle["Zero custom"].icon == "builtin:7");                                // the all-zero UUID is "none"
    CHECK(byTitle["In inner group"].groupIcon == "custom:AAAAAAAAAAAAAAAAAAAAGw==");   // the nearest group
    const Bytes data = v->customIcon("AAAAAAAAAAAAAAAAAAAAGg==");
    CHECK(std::string(data.begin(), data.end()) == "hello icon");
    CHECK(v->customIcon("AAAAAAAAAAAAAAAAAAAAGw==").size() == 6);
    CHECK(v->customIcon("unknown").empty() && v->customIcon("").empty());

    // references through the search index (R-ICN-1)
    SearchIndex idx;
    idx.build(*v);
    SearchContext ctx;
    std::map<std::string, std::string> iconOf;
    std::vector<SearchHit> rows = idx.rank("", ctx, 100);
    for (size_t i = 0; i < rows.size(); ++i)
        iconOf[rows[i].title] = rows[i].icon;
    CHECK(rows.size() == 5);
    CHECK(iconOf["Builtin"] == "builtin:5");
    CHECK(iconOf["Custom"] == "custom:AAAAAAAAAAAAAAAAAAAAGg==");
    CHECK(iconOf["No icon"] == "group:builtin:48");
    CHECK(iconOf["Zero custom"] == "builtin:7");
    CHECK(iconOf["In inner group"] == "group:custom:AAAAAAAAAAAAAAAAAAAAGw==");

    v->lock();
    THROWS(v->customIcon("AAAAAAAAAAAAAAAAAAAAGg=="), ErrLocked);

    // a backend without icons: default for everything, no data
    const std::string mp = base + "/plain.mem";
    std::vector<memvault::Item> items(1);
    items[0].title = "Plain"; items[0].username = "alex"; items[0].password = "pw";
    memvault::writeFile(mp, "fake", items);
    Registry reg2;
    reg2.add(memvault::makeBackend());
    std::unique_ptr<Vault> m = reg2.open(mp, Credentials::password("fake"));
    CHECK(!m->capabilities().icon && m->customIcon("custom:x").empty());
    SearchIndex idx2;
    idx2.build(*m);
    rows = idx2.rank("", ctx, 10);
    CHECK(rows.size() == 1 && rows[0].icon == "default");
}

}  // namespace

int main()
{
    char tmpl[] = "/tmp/keeboard-icons-XXXXXX";
    if (!mkdtemp(tmpl))
        return 2;
    const std::string base = tmpl;
    testReferences();
    testCache(base);
    testRecent(base);
    testKdbxIcons(base);
    const std::string cmd = "rm -rf " + base;
    if (system(cmd.c_str())) {}
    return mini::finish();
}
