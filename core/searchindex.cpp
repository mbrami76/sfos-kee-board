// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "searchindex.h"

#include "icons.h"

#include <algorithm>
#include <limits>

namespace keeboard {
namespace core {

namespace {

// Base letters of U+00C0..U+00FF; '1' stands for "ae", '2' for "ss", '?' keeps the character.
const char kLatin1[] = "aaaaaa1ceeeeiiii" "dnooooo?ouuuuy?2" "aaaaaa1ceeeeiiii" "dnooooo?ouuuuy?y";
// Base letters of U+0100..U+017F.
const char kLatinA[] =
    "aaaaaa" "cccccccc" "dddd" "eeeeeeeeee" "gggggggg" "hhhh" "iiiiiiiiii" "ii" "jj" "kkk"
    "llllllllll" "nnnnnnnnn" "oooooo" "oo" "rrrrrr" "ssssssss" "tttttt" "uuuuuuuuuuuu" "ww"
    "yyy" "zzzzzz" "s";

void put(std::string &out, uint32_t cp)
{
    if (cp < 0x80) {
        out += char(cp);
    } else if (cp < 0x800) {
        out += char(0xC0 | (cp >> 6));
        out += char(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        out += char(0xE0 | (cp >> 12));
        out += char(0x80 | ((cp >> 6) & 0x3F));
        out += char(0x80 | (cp & 0x3F));
    } else {
        out += char(0xF0 | (cp >> 18));
        out += char(0x80 | ((cp >> 12) & 0x3F));
        out += char(0x80 | ((cp >> 6) & 0x3F));
        out += char(0x80 | (cp & 0x3F));
    }
}

void fold1(std::string &out, uint32_t cp)
{
    if (cp >= 'A' && cp <= 'Z') {
        out += char(cp + 32);
    } else if (cp >= 0xC0 && cp <= 0xFF) {
        char c = kLatin1[cp - 0xC0];
        if (c == '1') out += "ae";
        else if (c == '2') out += "ss";
        else if (c == '?') put(out, cp);
        else out += c;
    } else if (cp >= 0x100 && cp <= 0x17F) {
        out += kLatinA[cp - 0x100];
    } else if (cp >= 0x391 && cp <= 0x3A9) {         // Greek capitals
        put(out, cp + 32);
    } else if (cp >= 0x410 && cp <= 0x42F) {         // Cyrillic capitals
        put(out, cp + 32);
    } else if (cp >= 0x400 && cp <= 0x40F) {
        put(out, cp + 80);
    } else {
        put(out, cp);
    }
}

bool isWordChar(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c >= 0x80;
}

// 2: a word starts with the term, or the field equals it; 1: the term is inside a word; 0: absent.
int matchKind(const std::string &field, const std::string &term)
{
    int best = 0;
    for (size_t at = field.find(term); at != std::string::npos; at = field.find(term, at + 1)) {
        if (at == 0 || !isWordChar((unsigned char)field[at - 1]))
            return 2;
        best = 1;
    }
    return best;
}

std::vector<std::string> words(const std::string &folded)
{
    std::vector<std::string> out;
    std::string cur;
    for (size_t i = 0; i <= folded.size(); ++i) {
        if (i == folded.size() || folded[i] == ' ' || folded[i] == '\t') {
            if (!cur.empty())
                out.push_back(cur);
            cur.clear();
        } else {
            cur += folded[i];
        }
    }
    return out;
}

// Weights by field, R-SRC-3: title, URL, custom fields / group / tags, username, notes.
const int kWeight[MatchFieldCount] = {5, 4, 3, 3, 3, 2, 1, 4};   // the app weighs like the URL

} // namespace

namespace {

// Folded text with, for every folded byte, where the character it came from starts and ends in the
// original text, counted in UTF-16 code units.
struct Folded {
    std::string text;
    std::vector<int> from, to;
};

void foldInto(const std::string &s, Folded &out, bool map)
{
    int unit = 0;
    for (size_t i = 0; i < s.size();) {
        unsigned char c = (unsigned char)s[i];
        uint32_t cp = c;
        size_t n = 1;
        bool valid = true;
        if (c < 0x80) { n = 1; }
        else if ((c >> 5) == 6) { cp = c & 0x1F; n = 2; }
        else if ((c >> 4) == 14) { cp = c & 0x0F; n = 3; }
        else if ((c >> 3) == 30) { cp = c & 0x07; n = 4; }
        else { valid = false; }                // invalid byte, kept
        if (valid && i + n > s.size()) {       // cut sequence at the end, kept as it is
            for (; i < s.size(); ++i) {
                out.text += s[i];
                if (map) { out.from.push_back(unit); out.to.push_back(unit + 1); }
                ++unit;
            }
            break;
        }
        const size_t before = out.text.size();
        int width = 1;
        if (!valid) {
            out.text += char(c);
        } else {
            for (size_t k = 1; k < n; ++k)
                cp = (cp << 6) | ((unsigned char)s[i + k] & 0x3F);
            fold1(out.text, cp);
            width = cp >= 0x10000 ? 2 : 1;
        }
        if (map)
            for (size_t k = before; k < out.text.size(); ++k) {
                out.from.push_back(unit);
                out.to.push_back(unit + width);
            }
        unit += width;
        i += valid ? n : 1;
    }
}

} // namespace

std::string foldText(const std::string &s)
{
    Folded f;
    foldInto(s, f, false);
    return f.text;
}

std::vector<int> highlightRanges(const std::string &utf8, const std::string &query)
{
    std::vector<int> out;
    const std::vector<std::string> terms = words(foldText(query));
    if (terms.empty() || utf8.empty())
        return out;
    Folded f;
    foldInto(utf8, f, true);
    std::vector<std::pair<int, int> > spans;    // start, end
    for (size_t t = 0; t < terms.size(); ++t)
        for (size_t at = f.text.find(terms[t]); at != std::string::npos; at = f.text.find(terms[t], at + 1))
            spans.push_back(std::make_pair(f.from[at], f.to[at + terms[t].size() - 1]));
    std::sort(spans.begin(), spans.end());
    for (size_t i = 0; i < spans.size(); ++i) {
        if (!out.empty() && spans[i].first <= out[out.size() - 2] + out[out.size() - 1]) {
            const int end = std::max(spans[i].second, out[out.size() - 2] + out[out.size() - 1]);
            out[out.size() - 1] = end - out[out.size() - 2];
        } else {
            out.push_back(spans[i].first);
            out.push_back(spans[i].second - spans[i].first);
        }
    }
    return out;
}

const char *matchFieldName(MatchField f)
{
    static const char *const names[MatchFieldCount] = {"title", "url", "custom", "group", "tags", "username", "notes", "app"};
    return f >= 0 && f < MatchFieldCount ? names[f] : "";
}

std::vector<EntryId> SearchIndex::ids() const
{
    std::vector<EntryId> out;
    for (size_t i = 0; i < rows_.size(); ++i)
        out.push_back(rows_[i].id);
    return out;
}

void SearchIndex::clear()
{
    for (size_t i = 0; i < rows_.size(); ++i)
        wipeRow(rows_[i]);
    rows_.clear();
    byId_.clear();
}

namespace {

std::vector<std::string> splitLines(const std::string &v)
{
    std::vector<std::string> out;
    std::string cur;
    for (size_t i = 0; i <= v.size(); ++i) {
        if (i == v.size() || v[i] == '\n') {
            size_t b = cur.find_first_not_of(" \t\r"), e = cur.find_last_not_of(" \t\r");
            if (b != std::string::npos)
                out.push_back(cur.substr(b, e - b + 1));
            cur.clear();
        } else {
            cur += v[i];
        }
    }
    return out;
}

} // namespace

SearchIndex::Row SearchIndex::makeRow(const EntryInfo &e, bool icons)
{
    Row r;
    r.id = e.id;
    r.rawTitle = e.title;
    r.rawUsername = e.username;
    r.icon = iconReference(e.icon, e.groupIcon, icons);
    r.title = foldText(e.title);
    r.text[MatchTitle] = r.title;
    r.text[MatchUrl] = foldText(e.url);
    r.text[MatchGroup] = foldText(e.group);
    std::string tags;
    for (size_t k = 0; k < e.tags.size(); ++k)
        tags += (k ? " " : "") + foldText(e.tags[k]);
    r.text[MatchTags] = tags;
    std::string custom;
    for (size_t k = 0; k < e.fields.size(); ++k) {
        if (e.fields[k].isProtected)
            continue;
        if (e.fields[k].name == kRememberedAppsField) {
            // Not a custom field for ranking: it counts as the app, next to the URL.
            r.apps = splitLines(e.fields[k].value);
            std::string joined;
            for (size_t a = 0; a < r.apps.size(); ++a)
                joined += (a ? " " : "") + foldText(r.apps[a]);
            r.text[MatchApp] = joined;
            continue;
        }
        std::string folded = foldText(e.fields[k].value);
        custom += (custom.empty() ? "" : " ") + folded;
        r.custom.push_back(std::make_pair(e.fields[k].name, folded));
        wipeString(folded);
    }
    r.text[MatchCustom] = custom;
    wipeString(custom);
    wipeString(tags);
    r.text[MatchUsername] = foldText(e.username);
    r.text[MatchNotes] = foldText(e.notes);
    return r;
}

void SearchIndex::wipeRow(Row &r)
{
    wipeString(r.rawTitle);
    wipeString(r.rawUsername);
    wipeString(r.title);
    for (int k = 0; k < MatchFieldCount; ++k)
        wipeString(r.text[k]);
    for (size_t k = 0; k < r.custom.size(); ++k) {
        wipeString(r.custom[k].first);
        wipeString(r.custom[k].second);
    }
    wipeStrings(r.apps);
}

void SearchIndex::build(const Vault &vault)
{
    clear();
    const bool icons = vault.capabilities().icon;
    const std::vector<EntryId> ids = vault.list();
    for (size_t i = 0; i < ids.size(); ++i) {
        const EntryInfo e = vault.info(ids[i]);
        if (e.inTrash)
            continue;
        Row r = makeRow(e, icons);
        byId_[r.id] = rows_.size();
        rows_.push_back(r);
        // r goes out of scope next: its copy in the vector is the one that stays.
        wipeRow(r);
    }
}

void SearchIndex::upsert(const Vault &vault, const EntryId &id)
{
    const EntryInfo e = vault.info(id);
    std::map<EntryId, size_t>::iterator it = byId_.find(id);
    if (e.inTrash) {
        if (it == byId_.end())
            return;
        // Swap with the last row, so the other positions stay valid.
        const size_t at = it->second, last = rows_.size() - 1;
        wipeRow(rows_[at]);
        if (at != last) {
            rows_[at] = rows_[last];
            byId_[rows_[at].id] = at;
        }
        wipeRow(rows_[last]);
        rows_.pop_back();
        byId_.erase(id);
        return;
    }
    Row r = makeRow(e, vault.capabilities().icon);
    if (it != byId_.end()) {
        wipeRow(rows_[it->second]);
        rows_[it->second] = r;
    } else {
        byId_[id] = rows_.size();
        rows_.push_back(r);
    }
    wipeRow(r);
}

namespace {

struct Cand {
    size_t row;
    int score;
    MatchField field;
    std::string label;
    bool forApp;
    size_t recentRank;
};

} // namespace

SearchHit SearchIndex::fill(const Row &r, const SearchContext &ctx, const std::string &query) const
{
    SearchHit h;
    h.id = r.id;
    h.title = r.rawTitle;
    h.username = r.rawUsername;
    h.icon = r.icon;
    h.titleMarks = highlightRanges(r.rawTitle, query);
    h.usernameMarks = highlightRanges(r.rawUsername, query);
    h.forThisApp = !ctx.app.empty() && std::find(r.apps.begin(), r.apps.end(), ctx.app) != r.apps.end();
    h.recent = std::find(ctx.recent.begin(), ctx.recent.end(), r.id) != ctx.recent.end();
    return h;
}

std::vector<SearchHit> SearchIndex::search(const std::string &query) const
{
    if (words(foldText(query)).empty())
        return std::vector<SearchHit>();
    return rank(query, SearchContext(), std::numeric_limits<size_t>::max());
}

std::vector<SearchHit> SearchIndex::rank(const std::string &query, const SearchContext &ctx, size_t limit) const
{
    const std::vector<std::string> terms = words(foldText(query));
    const size_t none = std::numeric_limits<size_t>::max();
    std::map<EntryId, size_t> recentRank;
    for (size_t i = 0; i < ctx.recent.size(); ++i)
        recentRank.insert(std::make_pair(ctx.recent[i], i));

    std::vector<Cand> cands;
    for (size_t r = 0; r < rows_.size(); ++r) {
        const Row &row = rows_[r];
        Cand c;
        c.row = r;
        c.score = 0;
        c.field = MatchTitle;
        int bestOne = -1;
        bool all = true;
        for (size_t t = 0; t < terms.size() && all; ++t) {
            int best = 0;
            MatchField bf = MatchTitle;
            std::string bestTerm;
            for (int f = 0; f < MatchFieldCount; ++f) {
                const int kind = matchKind(row.text[f], terms[t]);
                if (kind && kWeight[f] * 10 + kind > best) {
                    best = kWeight[f] * 10 + kind;
                    bf = MatchField(f);
                }
            }
            if (!best) {
                all = false;
            } else {
                c.score += best;
                if (best > bestOne) {
                    bestOne = best;
                    c.field = bf;
                    c.label.clear();
                    if (bf == MatchCustom)
                        for (size_t k = 0; k < row.custom.size(); ++k)
                            if (matchKind(row.custom[k].second, terms[t])) {
                                c.label = row.custom[k].first;
                                break;
                            }
                }
            }
        }
        if (!all)
            continue;
        c.forApp = !ctx.app.empty() && std::find(row.apps.begin(), row.apps.end(), ctx.app) != row.apps.end();
        std::map<EntryId, size_t>::const_iterator it = recentRank.find(row.id);
        c.recentRank = it == recentRank.end() ? none : it->second;
        cands.push_back(c);
    }
    struct Less {
        const std::vector<Row> &rows;
        bool operator()(const Cand &a, const Cand &b) const
        {
            if (a.score != b.score) return a.score > b.score;
            if (a.forApp != b.forApp) return a.forApp;
            if (a.recentRank != b.recentRank) return a.recentRank < b.recentRank;
            const Row &ra = rows[a.row], &rb = rows[b.row];
            if (ra.title != rb.title) return ra.title < rb.title;
            return ra.id < rb.id;
        }
    } less = {rows_};
    const size_t n = std::min(limit, cands.size());
    std::partial_sort(cands.begin(), cands.begin() + n, cands.end(), less);

    std::vector<SearchHit> out;
    for (size_t i = 0; i < n; ++i) {
        SearchHit h = fill(rows_[cands[i].row], ctx, query);
        h.score = cands[i].score;
        h.field = cands[i].field;
        h.label = cands[i].label;
        out.push_back(h);
    }
    return out;
}

std::vector<SearchIndex::AppEntry> SearchIndex::appEntries() const
{
    // By folded title, then id: the order of the list rows.
    std::vector<size_t> at;
    for (size_t i = 0; i < rows_.size(); ++i)
        if (!rows_[i].apps.empty())
            at.push_back(i);
    std::sort(at.begin(), at.end(), [this](size_t x, size_t y) {
        return rows_[x].title != rows_[y].title ? rows_[x].title < rows_[y].title : rows_[x].id < rows_[y].id;
    });
    std::vector<AppEntry> out;
    for (size_t k = 0; k < at.size(); ++k) {
        AppEntry a;
        a.id = rows_[at[k]].id;
        a.title = rows_[at[k]].rawTitle;
        a.apps = rows_[at[k]].apps;
        out.push_back(a);
    }
    return out;
}

std::vector<SearchHit> SearchIndex::rows(const std::vector<EntryId> &ids, const SearchContext &ctx, size_t limit) const
{
    std::vector<SearchHit> out;
    for (size_t i = 0; i < ids.size() && out.size() < limit; ++i) {
        std::map<EntryId, size_t>::const_iterator it = byId_.find(ids[i]);
        if (it != byId_.end())
            out.push_back(fill(rows_[it->second], ctx, std::string()));
    }
    return out;
}

} // namespace core
} // namespace keeboard
