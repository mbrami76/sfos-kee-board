// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The list of apps the user marked "never remember" (R-SEL-10): command names only, in one small file of the
// user's configuration directory. It holds no entry data and works while the vault is locked. No Qt.
//
// File: first line "keeboard-never-list 1", then one command name per line. At most 200 names, 16 KiB, names as
// validCommandName. Mode 0600 in a directory of mode 0700; every write goes to a new file and is renamed.
//
// A file that is not what it should be, and what happens (decided, tested in tests/neverlist):
//  - missing: an empty list.
//  - wrong mode (group or others may read or write): repaired to 0600 when it is the user's own plain file.
//  - a link, not a plain file, or owned by somebody else: refused. The list reads as empty, a change fails.
//  - over the size limit, wrong first line, or lines that are not names: the bad part is ignored (a file over
//    the limit as a whole), and the next change writes a clean file.
#ifndef KEEBOARD_NEVERLIST_H
#define KEEBOARD_NEVERLIST_H

#include <string>
#include <sys/types.h>
#include <vector>

namespace keeboard {
namespace core {

const size_t kMaxNeverNames = 200;
const size_t kMaxNeverFileBytes = 16 * 1024;

enum NeverResult {
    NeverOk = 0,
    NeverUnchanged,     // add of a name that is there, remove of one that is not
    NeverBadName,
    NeverFull,
    NeverRefused,       // the file or its directory is not the user's own plain file
    NeverIoError
};

class NeverList {
public:
    // `path` is the file; its directory is made (mode 0700, the last part only) at the first change.
    // `uid` is the user the file must belong to (tests may differ from the real one).
    NeverList(const std::string &path, uid_t uid);

    // Reads the file now. `refused` tells a refusal apart from an empty list.
    std::vector<std::string> names(bool *refused = 0) const;
    bool contains(const std::string &name) const;
    NeverResult add(const std::string &name);
    NeverResult remove(const std::string &name);

    // The text of a list (the first line included) and the names a text holds; used by the tests too.
    static std::string serialize(const std::vector<std::string> &names);
    static std::vector<std::string> parse(const std::string &text);

private:
    NeverResult write(const std::vector<std::string> &names);
    std::string path_;
    uid_t uid_;
};

}  // namespace core
}  // namespace keeboard

#endif
