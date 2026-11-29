// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Search over the neutral model (R-SRC-2, R-SRC-3). Only text that may be searched is indexed:
// password, TOTP and protected named fields never reach the index, and entries in the recycle bin
// are left out.
#ifndef KEEBOARD_SEARCHINDEX_H
#define KEEBOARD_SEARCHINDEX_H

#include <stddef.h>
#include <map>
#include <string>
#include <vector>
#include "vault.h"

namespace keeboard {
namespace core {

// Lower case without diacritics, UTF-8 in and out (R-SRC-3).
std::string foldText(const std::string &utf8);

// Where the terms of a query occur in a text shown to the user: pairs of start and length, in UTF-16
// code units of the original text (the unit of a QML string, so a character outside the Basic
// Multilingual Plane counts 2), sorted, merged and not overlapping. Case and diacritics are ignored.
std::vector<int> highlightRanges(const std::string &utf8, const std::string &query);

enum MatchField {
    MatchTitle, MatchUrl, MatchCustom, MatchGroup, MatchTags, MatchUsername, MatchNotes, MatchApp, MatchFieldCount
};
// Stable names for the interface: "title", "url", "custom", "group", "tags", "username", "notes", "app".
const char *matchFieldName(MatchField f);

// What the ranking knows about the moment of the query.
struct SearchContext {
    std::string app;                    // command name of the focused app, empty when unknown
    std::vector<EntryId> recent;        // most recently used first
};

struct SearchHit {
    EntryId id;
    int score;
    MatchField field;   // the field of the best match, for the label of R-SRC-6
    std::string label;  // the name of the custom field that matched, else empty
    std::string title, username;
    std::string icon;   // reference of R-ICN-1, see icons.h
    std::vector<int> titleMarks, usernameMarks;   // highlightRanges of the query in each
    bool forThisApp, recent;
    SearchHit() : score(0), field(MatchTitle), forThisApp(false), recent(false) {}
    ~SearchHit()
    {
        wipeString(label);
        wipeString(title);
        wipeString(username);
    }
    SearchHit(const SearchHit &) = default;
    SearchHit &operator=(const SearchHit &) = default;
};

class SearchIndex {
public:
    ~SearchIndex() { clear(); }
    // Replaces the content with the entries of the vault.
    void build(const Vault &vault);
    // Adds or refreshes the row of one entry after a change (a new entry, a new title), or drops it
    // when the entry is in the recycle bin now. The order of the other rows does not matter.
    void upsert(const Vault &vault, const EntryId &id);
    // Overwrites and drops everything, for lock.
    void clear();
    size_t size() const { return rows_.size(); }
    // The ids of every entry in the index (the recent list matches its hashes against them).
    std::vector<EntryId> ids() const;
    bool contains(const EntryId &id) const { return byId_.find(id) != byId_.end(); }

    // Every term must match; the score of an entry is the sum of its best matches. Highest score
    // first; equal scores by title. An empty query matches nothing.
    std::vector<SearchHit> search(const std::string &query) const;

    // The ranked rows for a query, at most `limit` (R-SRC-3, R-SRC-4). Equal scores: remembered for
    // the app, then recently used, then alphabetical. An empty query lists every entry: remembered
    // for the app first, then recently used, then A to Z (R-SRC-5).
    std::vector<SearchHit> rank(const std::string &query, const SearchContext &ctx, size_t limit) const;
    // The entries that remember at least one app, with their command names, by title then id (the app's
    // settings page lists them). Titles and names are copies the caller must wipe.
    struct AppEntry {
        EntryId id;
        std::string title;
        std::vector<std::string> apps;
        ~AppEntry() { wipeString(title); wipeStrings(apps); }
        AppEntry() {}
        AppEntry(const AppEntry &) = default;
        AppEntry &operator=(const AppEntry &) = default;
    };
    std::vector<AppEntry> appEntries() const;
    // Rows without a match, for the ids in the given order; unknown ids are skipped.
    std::vector<SearchHit> rows(const std::vector<EntryId> &ids, const SearchContext &ctx, size_t limit) const;

private:
    struct Row {
        EntryId id;
        std::string rawTitle, rawUsername, icon;
        std::string title;                // folded, also the tie-break
        std::string text[MatchFieldCount];   // folded, indexed by MatchField
        std::vector<std::pair<std::string, std::string> > custom;   // name, folded value
        std::vector<std::string> apps;    // remembered app command names, as written
    };
    static Row makeRow(const EntryInfo &e, bool icons);
    static void wipeRow(Row &r);
    SearchHit fill(const Row &r, const SearchContext &ctx, const std::string &query) const;
    std::vector<Row> rows_;
    std::map<EntryId, size_t> byId_;
};

}  // namespace core
}  // namespace keeboard

#endif
