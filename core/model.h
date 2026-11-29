// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The neutral model of an entry in three tiers (R-FMT-13) and the declarations a backend makes
// about it (R-FMT-9). Nothing here knows a file format.
#ifndef KEEBOARD_MODEL_H
#define KEEBOARD_MODEL_H

#include <string>
#include <vector>
#include "secret.h"

namespace keeboard {
namespace core {

// Stable identity of an entry inside one vault. The backend decides the spelling.
typedef std::string EntryId;

// The extra field that holds the command names of the apps an entry is remembered for, one name per
// line (R-SEL-9). It is a plain named field, so it survives in any backend that has named fields;
// search reads it to rank the entry for the focused app.
const char kRememberedAppsField[] = "KeeBoard apps";

// The tag a new entry carries until it has a title, a user name and a password (R-NEW-7, R-NEW-9).
const char kDraftTag[] = "draft";

// What a backend offers. Tier 1 (identity, title, username, password) is always present and is
// not listed.
struct Capabilities {
    bool writable;
    bool needsNetwork;
    bool totp;            // tier 2
    // tier 3 well-known extras
    bool url, notes, group, tags, icon, times, history, attachments;
    bool namedFields;     // any number of free named fields
    bool recycleBin;      // delete moves to a bin that can be listed, restored and emptied (T11)
    Capabilities()
        : writable(false), needsNetwork(false), totp(false), url(false), notes(false), group(false),
          tags(false), icon(false), times(false), history(false), attachments(false),
          namedFields(false), recycleBin(false) {}
};

// Credentials are an opaque typed bundle (R-FMT-10): the storage that keeps them does not know
// what is inside, the backend interprets the parts it understands.
struct Credentials {
    struct Part {
        std::string type;    // for example "password"
        Secret data;
    };
    std::vector<Part> parts;

    static Credentials password(const std::string &pw) {
        Credentials c;
        Part p;
        p.type = "password";
        p.data.assign(pw.begin(), pw.end());
        c.parts.push_back(p);
        return c;
    }
    const Secret *find(const std::string &type) const {
        for (size_t i = 0; i < parts.size(); ++i)
            if (parts[i].type == type)
                return &parts[i].data;
        return 0;
    }
};

// A free named field of tier 3. The value of a protected field is never part of the view; it is
// revealed one at a time with Vault::fieldValue.
struct Field {
    std::string name;
    std::string value;        // empty when isProtected
    bool isProtected;
    Field() : isProtected(false) {}
    ~Field() { wipeString(name); wipeString(value); }
    Field(const Field &) = default;
    Field &operator=(const Field &) = default;
};

// A view of one entry without any secret: password, TOTP secret and protected fields stay in the
// backend until asked for. Extras the backend does not offer are empty.
struct EntryInfo {
    EntryId id;
    // tier 1
    std::string title, username;
    // tier 2
    bool hasTotp;
    // tier 3, well-known extras
    std::string url, notes;
    std::string group;                   // path, parts separated by "/"
    std::vector<std::string> tags;
    std::string icon;                    // "builtin:<n>" or "custom:<id>", empty for the default
    std::string groupIcon;               // the same spelling, for the group the entry is in
    int64_t modified;                    // Unix time, 0 when unknown
    size_t historyCount;
    std::vector<std::string> attachments;   // names only
    bool inTrash;                        // in the recycle bin or an equivalent
    // tier 3, free named fields
    std::vector<Field> fields;
    EntryInfo() : hasTotp(false), modified(0), historyCount(0), inTrash(false) {}
    // Every copy wipes the text it holds when it is destroyed: titles, user names, notes and plain
    // field values do not outlive the call that asked for them (R-SEC-5).
    ~EntryInfo()
    {
        wipeString(title);
        wipeString(username);
        wipeString(url);
        wipeString(notes);
        wipeString(group);
        wipeStrings(tags);
        wipeStrings(attachments);
        fields.clear();
    }
    EntryInfo(const EntryInfo &) = default;
    EntryInfo &operator=(const EntryInfo &) = default;
};

// One group of a vault, for a picker: a flat list with the path as text. The recycle bin is marked
// and is never a place to move an entry to.
struct GroupInfo {
    std::string path;        // parts separated by "/", the first one the name of the root group
    std::string icon;        // "builtin:<n>" or "custom:<id>", empty for the default
    bool isBin;
    GroupInfo() : isBin(false) {}
};

// The format of an open vault, for the page that describes the database.
struct FormatInfo {
    std::string name;       // for example "KDBX 3.1"; empty for a backend without a file format
    uint64_t kdfRounds;     // rounds of AES-KDF, 0 when the key derivation is of another kind
    bool older;             // an older generation of the format, saved as it is
    FormatInfo() : kdfRounds(0), older(false) {}
};

// Values a caller can change on an entry (tier 1, tier 2 and the editable extras).
enum Part { PartTitle, PartUsername, PartPassword, PartTotp, PartUrl, PartNotes, PartTags };

}  // namespace core
}  // namespace keeboard

#endif
