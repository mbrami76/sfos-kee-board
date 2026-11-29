// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Icon references (R-ICN-1) and the thumbnail cache of custom icons (R-ICN-3). Pure logic and POSIX
// file calls: decoding and scaling images is the daemon's job.
#ifndef KEEBOARD_ICONS_H
#define KEEBOARD_ICONS_H

#include <stdint.h>
#include <string>
#include "secret.h"

namespace keeboard {
namespace core {

// The 69 built-in KeePass icons have the indexes 0 to 68.
const int kBuiltinIconCount = 69;

enum IconKind { IconDefault, IconBuiltin, IconCustom };

// A reference as the daemon hands it out: "builtin:<index>", "custom:<id>", "group:<inner>" where
// inner is one of the first two (the icon of the entry's group), or "default".
struct IconRef {
    IconKind kind;
    int index;           // IconBuiltin
    std::string id;      // IconCustom
    bool fromGroup;
    IconRef() : kind(IconDefault), index(0), fromGroup(false) {}
};

// False for anything that is not a well-formed reference; `out` is then the default icon.
bool parseIconRef(const std::string &ref, IconRef &out);

// R-ICN-1: the entry's custom icon, else its built-in icon, else its group's icon, else the
// default. A backend without icons (R-FMT-9) always gives "default". Both arguments are in the
// spelling of EntryInfo::icon, which may be empty.
std::string iconReference(const std::string &entryIcon, const std::string &groupIcon, bool backendHasIcons);

// A directory of files that exist only until the vault locks. Names are a salted hash of the key,
// so a name does not reveal the entry or the icon it came from; the salt lives in memory only.
class ThumbCache {
public:
    // `dir` is the full path of the cache directory; its parents are created with mode 0700 too.
    explicit ThumbCache(const std::string &dir);
    // Creates the directory (0700) and removes whatever is in it. False when that fails or the
    // directory is not ours, in which case the cache stays off.
    bool prepare();
    // Removes the files; the directory stays.
    void clear();
    bool enabled() const { return enabled_; }
    const std::string &dir() const { return dir_; }
    // Path of the file for `key`, whether or not it exists.
    std::string pathFor(const std::string &key) const;
    bool has(const std::string &key) const;
    // Writes the file (mode 0600) atomically. False on failure.
    bool store(const std::string &key, const Bytes &png);

private:
    std::string dir_;
    bool enabled_;
    uint8_t salt_[16];
};

// Creates `path` and every missing parent with mode 0700. False when a part exists and is not a
// directory owned by the caller.
bool makePrivateDirs(const std::string &path);

}  // namespace core
}  // namespace keeboard

#endif
