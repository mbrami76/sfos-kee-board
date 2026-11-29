// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Search (R-SRC-2, R-SRC-3, R-SRC-6) on the neutral model, and the username count.
#include "backend.h"
#include "keegen.h"
#include "memvault.h"
#include "mini.h"
#include "searchindex.h"

#include <cstdio>
#include <cstdlib>

using namespace keeboard::core;

namespace {

memvault::Item item(const char *title, const char *user, const char *url = "", const char *notes = "")
{
    memvault::Item m;
    m.title = title; m.username = user; m.url = url; m.notes = notes; m.password = "pw";
    return m;
}

std::string titleOf(const Vault &v, const EntryId &id) { return v.info(id).title; }

} // namespace

int main()
{
    // folding: case and diacritics (UTF-8 written as escapes to keep the file plain ASCII)
    CHECK(foldText("Caf\303\251") == "cafe");
    CHECK(foldText("\303\234BER Stra\303\237e") == "uber strasse");
    CHECK(foldText("\305\201\303\263d\305\272") == "lodz");
    CHECK(foldText("\320\234\320\236\320\241\320\232\320\222\320\220") == "\320\274\320\276\321\201\320\272\320\262\320\260");
    CHECK(foldText("") == "" && foldText("plain-text 42") == "plain-text 42");
    CHECK(foldText("broken \303") == "broken \303");                 // invalid UTF-8 does not crash

    char tmpl[] = "/tmp/keeboard-search-XXXXXX";
    if (!mkdtemp(tmpl)) return 2;
    const std::string path = std::string(tmpl) + "/s.mem";
    std::vector<memvault::Item> items;
    items.push_back(item("Mail", "zed", "https://example.org", "mentions bank once"));       // 0
    items.push_back(item("Bank", "alex", "https://bank.example.org"));                        // 1
    items.push_back(item("Webbank", "alex"));                                                  // 2
    items.push_back(item("Caf\303\251 Paris", "alex"));                                        // 3
    items.push_back(item("Shop", "alex", "", "bank transfer reminder"));                       // 4
    items.push_back(item("Forum", "banker"));                                                  // 5
    memvault::Item hidden = item("Secret thing", "alex");
    hidden.password = "bank-password";
    memvault::Rec prot; prot.name = "Code"; prot.value = "bank-code"; prot.isProtected = true;
    memvault::Rec plain; plain.name = "Site"; plain.value = "bank-site";
    hidden.fields.push_back(prot); hidden.fields.push_back(plain);
    items.push_back(hidden);                                                                   // 6
    memvault::Item trashed = item("Bank archive", "alex");
    trashed.trash = true;
    items.push_back(trashed);                                                                  // 7
    memvault::writeFile(path, "fake", items);

    Registry reg;
    reg.add(memvault::makeBackend());
    std::unique_ptr<Vault> v = reg.open(path, Credentials::password("fake"));
    SearchIndex idx;
    idx.build(*v);
    CHECK(idx.size() == 7);

    // ranking: field weight first, word start above substring inside one field
    std::vector<SearchHit> h = idx.search("bank");
    std::vector<std::string> t;
    for (size_t i = 0; i < h.size(); ++i) t.push_back(titleOf(*v, h[i].id));
    CHECK(t.size() == 6);
    CHECK(t.size() == 6 && t[0] == "Bank" && h[0].field == MatchTitle);   // whole title match
    // a word match in the title (50 + 2) beats a substring in the title (50 + 1)
    CHECK(h[0].score > h[1].score);
    // title (weight 5) > URL (4) > custom field (3) > username (2) > notes (1)
    std::vector<std::string> expect;
    expect.push_back("Bank"); expect.push_back("Webbank");     // title: word start, then substring
    expect.push_back("Secret thing");                          // custom field "bank-site"
    expect.push_back("Forum");                                 // username "banker"
    expect.push_back("Mail"); expect.push_back("Shop");        // notes, equal score: alphabetical
    CHECK(t == expect);
    if (t != expect) for (size_t i = 0; i < t.size(); ++i) printf("  got %s (%d)\n", t[i].c_str(), h[i].score);
    for (size_t i = 0; i < h.size(); ++i) {
        if (t[i] == "Secret thing") CHECK(h[i].field == MatchCustom);
        if (t[i] == "Forum") CHECK(h[i].field == MatchUsername);
        if (t[i] == "Shop" || t[i] == "Mail") CHECK(h[i].field == MatchNotes);
    }

    // URL match
    h = idx.search("example");
    CHECK(h.size() == 2 && titleOf(*v, h[0].id) == "Bank" && h[0].field == MatchUrl);
    // protected values and passwords are never found
    CHECK(idx.search("bank-code").empty() && idx.search("bank-password").empty());
    // diacritics and case are ignored in both directions
    CHECK(idx.search("CAFE").size() == 1 && idx.search("caf\303\251").size() == 1);
    // all terms must match; the score adds up
    h = idx.search("alex paris");
    CHECK(h.size() == 1 && titleOf(*v, h[0].id) == "Caf\303\251 Paris");
    CHECK(idx.search("alex zzz").empty() && idx.search("").empty() && idx.search("   ").empty());
    // a longer first term does not match a shorter field
    CHECK(idx.search("webbankk").empty());

    // username frequency
    std::vector<UsernameCount> u = usernameFrequency(*v);
    CHECK(u.size() == 3);
    CHECK(u.size() == 3 && u[0].username == "alex" && u[0].count == 5);      // the recycle bin is not counted
    CHECK(u.size() == 3 && u[1].username == "banker" && u[2].username == "zed");

    // ---- ranking with the context of the query (R-SRC-4, R-SRC-5) -------------------------------
    {
        const std::string p2 = std::string(tmpl) + "/r.mem";
        std::vector<memvault::Item> it2;
        memvault::Rec apps; apps.name = kRememberedAppsField; apps.value = "other-app\n harbour-mail ";
        memvault::Rec acct; acct.name = "Account"; acct.value = "zzz-token";
        memvault::Rec pin; pin.name = "Pin"; pin.value = "hidden-pin"; pin.isProtected = true;
        it2.push_back(item("Aaa", "same"));
        it2.push_back(item("Bbb", "same"));
        memvault::Item c = item("Ccc", "same"); c.fields.push_back(apps);
        it2.push_back(c);
        memvault::Item d = item("Ddd", "other"); d.fields.push_back(acct); d.fields.push_back(pin);
        it2.push_back(d);
        memvault::Item e = item("Same Title", "x");      // beats the tie-breaks with a better field
        it2.push_back(e);
        memvault::Item tr = item("Zzz trashed", "same"); tr.trash = true;
        it2.push_back(tr);
        memvault::writeFile(p2, "fake", it2);
        std::unique_ptr<Vault> v2 = reg.open(p2, Credentials::password("fake"));
        SearchIndex ix;
        ix.build(*v2);
        EntryId aaa, bbb, ccc, ddd, same;
        const std::vector<EntryId> all = v2->list();
        for (size_t i = 0; i < all.size(); ++i) {
            const std::string tt = v2->info(all[i]).title;
            if (tt == "Aaa") aaa = all[i];
            if (tt == "Bbb") bbb = all[i];
            if (tt == "Ccc") ccc = all[i];
            if (tt == "Ddd") ddd = all[i];
            if (tt == "Same Title") same = all[i];
        }
        SearchContext ctx;
        std::vector<SearchHit> r = ix.rank("same", ctx, 100);
        // Same Title scores in the title; the rest tie on the username and go alphabetical.
        CHECK(r.size() == 4 && r[0].title == "Same Title" && r[1].title == "Aaa" && r[2].title == "Bbb" && r[3].title == "Ccc");
        ctx.app = "harbour-mail";
        r = ix.rank("same", ctx, 100);
        CHECK(r.size() == 4 && r[0].title == "Same Title" && r[1].title == "Ccc" && r[2].title == "Aaa" && r[3].title == "Bbb");
        CHECK(r.size() == 4 && r[1].forThisApp && !r[2].forThisApp && !r[0].forThisApp);
        ctx.app = "harbour-mai";                                           // exact names only
        r = ix.rank("same", ctx, 100);
        CHECK(r.size() == 4 && !r[3].forThisApp && r[3].title == "Ccc");
        ctx.app = "";
        ctx.recent.push_back(bbb);
        r = ix.rank("same", ctx, 100);
        CHECK(r.size() == 4 && r[1].title == "Bbb" && r[1].recent && !r[2].recent && r[2].title == "Aaa");
        ctx.app = "harbour-mail";
        ctx.recent.clear(); ctx.recent.push_back(aaa); ctx.recent.push_back(bbb);
        r = ix.rank("same", ctx, 100);          // for the app, then recency order, then alphabetical
        CHECK(r.size() == 4 && r[1].title == "Ccc" && r[2].title == "Aaa" && r[3].title == "Bbb");
        ctx.recent.clear(); ctx.recent.push_back(bbb); ctx.recent.push_back(aaa);
        r = ix.rank("same", ctx, 100);
        CHECK(r.size() == 4 && r[1].title == "Ccc" && r[2].title == "Bbb" && r[3].title == "Aaa");
        // a better score is never overruled by the app or the recent list
        ctx.app = "harbour-mail";
        r = ix.rank("same", ctx, 1);
        CHECK(r.size() == 1 && r[0].title == "Same Title");

        // empty query: for this app, recently used (recency order), then A to Z; the recycle bin stays out
        ctx.app = "harbour-mail";
        ctx.recent.clear(); ctx.recent.push_back(same); ctx.recent.push_back(bbb);
        r = ix.rank("", ctx, 100);
        std::vector<std::string> order;
        for (size_t i = 0; i < r.size(); ++i) order.push_back(r[i].title);
        const char *want[] = {"Ccc", "Same Title", "Bbb", "Aaa", "Ddd"};
        CHECK(order == std::vector<std::string>(want, want + 5));
        CHECK(r.size() == 5 && r[0].forThisApp && r[1].recent && r[3].titleMarks.empty());
        ctx.app = "";
        r = ix.rank("   ", ctx, 2);
        CHECK(r.size() == 2 && r[0].title == "Same Title" && r[1].title == "Bbb");

        // what a row says about the match (R-SRC-6): a label for custom fields, never a snippet
        r = ix.rank("token", ctx, 10);
        CHECK(r.size() == 1 && r[0].title == "Ddd" && r[0].field == MatchCustom && r[0].label == "Account");
        CHECK(std::string(matchFieldName(r[0].field)) == "custom");
        CHECK(ix.rank("hidden-pin", ctx, 10).empty());                        // protected: never found
        r = ix.rank("harbour", ctx, 10);                                      // the app field is its own class
        CHECK(r.size() == 1 && r[0].title == "Ccc" && r[0].field == MatchApp && r[0].label.empty());
        r = ix.rank("recovery", ctx, 10);
        CHECK(r.empty());
        // rows by id (the recent list), unknown ids skipped
        std::vector<EntryId> ask; ask.push_back("missing"); ask.push_back(ddd); ask.push_back(aaa);
        r = ix.rows(ask, ctx, 10);
        CHECK(r.size() == 2 && r[0].title == "Ddd" && r[1].title == "Aaa");
        CHECK(ix.contains(aaa) && !ix.contains("missing"));
        ix.clear();
        CHECK(ix.size() == 0 && ix.rank("same", ctx, 10).empty() && !ix.contains(aaa));
    }

    // ---- highlight ranges: UTF-16 code units of the original text -------------------------------
    {
        typedef std::vector<int> V;
        const int a1[] = {0, 4};
        CHECK(highlightRanges("Caf\303\251 Paris", "cafe") == V(a1, a1 + 2));                 // accent folded
        const int a2[] = {5, 5};
        CHECK(highlightRanges("Caf\303\251 Paris", "PARIS") == V(a2, a2 + 2));
        const int a3[] = {0, 6};
        CHECK(highlightRanges("Stra\303\237e", "strasse") == V(a3, a3 + 2));                  // one letter for "ss"
        const int a4[] = {4, 1};
        CHECK(highlightRanges("Stra\303\237e", "ss") == V(a4, a4 + 2));
        const int a5[] = {3, 4};
        CHECK(highlightRanges("\360\237\224\221 Bank", "bank") == V(a5, a5 + 2));         // key emoji counts 2 units
        const int a6[] = {0, 2, 3, 4};
        CHECK(highlightRanges("\360\237\224\221 Bank", "\360\237\224\221 bank").size() == 4);
        CHECK(highlightRanges("\360\237\224\221 Bank", "\360\237\224\221 bank") == V(a6, a6 + 4));
        const int a7[] = {0, 4, 5, 4};
        CHECK(highlightRanges("Alex Mail", "mail alex") == V(a7, a7 + 4));                      // sorted, multi-term
        const int a8[] = {0, 3};
        CHECK(highlightRanges("Bank", "ba an") == V(a8, a8 + 2));                               // overlaps merge
        const int a9[] = {0, 1};
        CHECK(highlightRanges("\303\206b", "ae") == V(a9, a9 + 2));                              // "ae" from one letter
        CHECK(highlightRanges("nothing", "zzz").empty() && highlightRanges("", "a").empty() && highlightRanges("a", "").empty());
        CHECK(highlightRanges("broken \303 bank", "bank").size() == 2);                          // invalid UTF-8 does not crash
    }

    // ---- ranking table for the focused app (R-SEL-7, T12) ----------------------------------------------
    // Rows: entries that remember the app come first, with the mark; among them and among the others the order is
    // by title (case and accents folded), then by id. The app is only an input of the ranking: it never removes an
    // entry, and an app that no entry remembers changes nothing.
    {
        const std::string p3 = std::string(tmpl) + "/rank.mem";
        std::vector<memvault::Item> it3;
        const char *const titles[] = {"delta", "Alpha", "\303\211clair", "Charlie", "bravo", "Echo"};
        for (size_t i = 0; i < 6; ++i)
            it3.push_back(item(titles[i], "alex"));
        memvault::Rec one, two, other, near;
        one.name = kRememberedAppsField; one.value = "/usr/bin/harbour-one";
        two.name = kRememberedAppsField; two.value = "/usr/bin/harbour-two\n/usr/bin/harbour-one";
        other.name = kRememberedAppsField; other.value = "/usr/bin/harbour-other";
        near.name = kRememberedAppsField; near.value = "/usr/bin/harbour-one-more";
        it3[0].fields.push_back(one);      // delta
        it3[2].fields.push_back(two);      // Eclair: two apps, the focused one is the second
        it3[4].fields.push_back(other);    // bravo: another app
        it3[5].fields.push_back(near);     // Echo: a name that only starts like the focused one
        memvault::writeFile(p3, "fake", it3);
        std::unique_ptr<Vault> v3 = reg.open(p3, Credentials::password("fake"));
        SearchIndex ix3;
        ix3.build(*v3);
        SearchContext c3;
        std::vector<SearchHit> r3 = ix3.rank("", c3, 100);                          // no app: A to Z
        CHECK(r3.size() == 6 && r3[0].title == "Alpha" && r3[1].title == "bravo" && r3[2].title == "Charlie" &&
              r3[3].title == "delta" && r3[4].title == "Echo" && r3[5].title == "\303\211clair");
        bool any = false;
        for (size_t i = 0; i < r3.size(); ++i)
            any = any || r3[i].forThisApp;
        CHECK(!any);
        c3.app = "/usr/bin/harbour-one";                                             // two entries remember it
        r3 = ix3.rank("", c3, 100);
        CHECK(r3.size() == 6 && r3[0].title == "delta" && r3[1].title == "\303\211clair" && r3[0].forThisApp && r3[1].forThisApp);
        CHECK(r3[2].title == "Alpha" && r3[3].title == "bravo" && r3[4].title == "Charlie" && r3[5].title == "Echo");
        CHECK(!r3[2].forThisApp && !r3[3].forThisApp && !r3[5].forThisApp);          // another app, a similar name: no mark
        c3.app = "/usr/bin/harbour-unknown";                                         // nobody remembers it: as without
        r3 = ix3.rank("", c3, 100);
        CHECK(r3.size() == 6 && r3[0].title == "Alpha" && !r3[0].forThisApp);
        c3.app = "/usr/bin/harbour-one";
        r3 = ix3.rank("", c3, 3);                                                    // the limit cuts the tail, not the head
        CHECK(r3.size() == 3 && r3[0].title == "delta" && r3[2].title == "Alpha");
        const std::vector<SearchIndex::AppEntry> ae = ix3.appEntries();              // the list of the settings page
        CHECK(ae.size() == 4 && ae[0].title == "bravo" && ae[1].title == "delta" && ae[2].title == "Echo" &&
              ae[3].title == "\303\211clair" && ae[3].apps.size() == 2);
    }

    std::string cmd = std::string("rm -rf ") + tmpl;
    if (system(cmd.c_str())) {}
    return mini::finish();
}
