// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Atomic save with backup and change detection (R-FMT-3), shared by every file based backend.
#ifndef KEEBOARD_FILESAVE_H
#define KEEBOARD_FILESAVE_H

#include "secret.h"

namespace keeboard {
namespace core {

// Reads a file fully.
Bytes readFile(const std::string &path);
// Reads at most n bytes from the start of a file.
Bytes readHead(const std::string &path, size_t n);

struct FileStamp {
    int64_t mtimeNs;
    int64_t size;
    std::string sha256Hex;
    FileStamp() : mtimeNs(0), size(0) {}
};

FileStamp stampOf(const std::string &path);   // throws ErrIo
bool sameStamp(const FileStamp &a, const FileStamp &b);

// Writes `data` to a temporary file in the same folder, flushes it, keeps the previous file
// as `<path>.bak`, and renames the new file over `path`. Refuses (ErrChanged) when the file
// no longer matches `opened`. Leftover temporary files of earlier crashed saves are removed.
void safeSave(const std::string &path, const Bytes &data, const FileStamp &opened);

// Test hook: the process ends after n bytes of the next save were written (-1 switches it off).
void setSaveFaultAfter(long n);

}  // namespace core
}  // namespace keeboard

#endif
