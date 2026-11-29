// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Argument validation of the daemon's requests (R-SEC-3): reject, never repair. Plain C++ so
// it is tested on the host.
#ifndef KEEBOARD_ARGCHECK_H
#define KEEBOARD_ARGCHECK_H

#include <stddef.h>
#include <string>

namespace keeboard {
namespace core {

// The result codes of the daemon's socket protocol (docs/daemon-api.md). The numbers are fixed.
enum Result {
    ResultOk = 0,
    ResultWrongPassword = 1,
    ResultFileMissing = 2,
    ResultFileUnreadable = 3,
    ResultUnsupported = 4,
    ResultChangedOnDisk = 5,
    ResultBusy = 6,
    ResultBadArgument = 7,
    ResultLocked = 8,
    ResultNotFound = 9,      // an id or reference that names nothing
    ResultNotAllowed = 10,   // the caller check refused (R-SEC-6)
    ResultUnavailable = 11,  // not used any more (named the secret channel)
    ResultSaveFailed = 12,   // the file could not be written; it is as it was
    ResultNotTrusted = 13,   // the connection of the app has not been trusted yet (R-SEC-11)
    // a file that is refused for a stated reason (R-FMT-17)
    ResultKeePass1 = 14,         // a KeePass 1 (.kdb) file
    ResultUnsupportedVersion = 15,
    ResultTooManyRounds = 16     // more key derivation rounds than are accepted
};

const size_t kMaxPasswordBytes = 1024;
const size_t kMaxPathBytes = 4096;
const int kMaxTimeoutSeconds = 86400;
const size_t kMaxQueryBytes = 256;
const size_t kMaxAppBytes = 256;
const size_t kMaxIdBytes = 256;
const size_t kMaxIconRefBytes = 256;
const int kMaxSearchLimit = 100;

// Strict UTF-8: no overlong forms, no surrogates, nothing above U+10FFFF, no NUL.
bool validUtf8(const char *p, size_t n);

// ResultOk or ResultBadArgument.
Result checkPassword(const char *p, size_t n);
Result checkTimeout(int seconds);
// ResultBadArgument for a malformed string; otherwise ResultOk, ResultFileMissing or
// ResultFileUnreadable after looking at the file.
Result checkDatabasePath(const std::string &path);
// Search arguments: a query of at most 256 bytes (may be empty), an app command name of at most 256
// bytes (may be empty), a limit of 1 to 100. Text must be valid UTF-8 without control characters;
// a query may hold spaces and tabs. ResultOk or ResultBadArgument.
Result checkSearchArgs(const std::string &query, const std::string &app, int limit);
// An entry id or an icon reference: 1 to 256 bytes of valid UTF-8 without control characters.
Result checkEntryId(const std::string &id);
Result checkIconRef(const std::string &ref);
// An entry title: at most 512 bytes (kMaxTitleBytes) of valid UTF-8 without control characters; empty
// only when allowed. Surrounding blanks are the caller's to trim.
Result checkTitle(const std::string &title, bool allowEmpty);

}  // namespace core
}  // namespace keeboard

#endif
