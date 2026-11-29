// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The list of recently used entries (R-SRC-4, R-SRC-5): ids and times only, never a title or any
// other data. It is kept in a small file so that it survives a restart of the daemon. The file holds
// no entry id: each line carries a salted hash of the id, so a process that reads the file (any
// process of the user can) learns neither which entries exist nor can confirm a known id.
#ifndef KEEBOARD_RECENTLIST_H
#define KEEBOARD_RECENTLIST_H

#include <stdint.h>
#include <functional>
#include <string>
#include <vector>
#include "model.h"

namespace keeboard {
namespace core {

class RecentList {
public:
    struct Item {
        EntryId id;
        int64_t time;       // Unix seconds
    };
    static const size_t kMaxItems = 50;

    // Puts the entry first; an older item with the same id goes away; the list keeps 50 items.
    void touch(const EntryId &id, int64_t unixTime);
    const std::vector<Item> &items() const { return items_; }
    std::vector<EntryId> ids() const;
    // Also forgets the salt: the next file gets a new one.
    void clear() { items_.clear(); salt_.clear(); }

    // File format: a first line "salt <32 hex digits>" (16 random bytes, made when the file is first
    // written), then one line per item, "<unix seconds> <32 hex digits>", most recent first. The
    // digits are the first 16 bytes of SHA-256(salt, id). A missing file, a file without a valid
    // salt line (including the plain-id format of an earlier version) and malformed lines give an
    // empty list or are skipped. Items whose hash matches none of `existing` (the ids of the open
    // vault) are dropped. Returns false only when the file exists and cannot be read.
    bool load(const std::string &path, const std::vector<EntryId> &existing);
    // Writes the file atomically with mode 0600; its directory is created with mode 0700.
    bool save(const std::string &path) const;
    // Deletes the file; true when it is gone afterwards.
    static bool remove(const std::string &path);

private:
    std::vector<Item> items_;
    std::string salt_;      // 16 raw bytes, empty until the first save
};

}  // namespace core
}  // namespace keeboard

#endif
