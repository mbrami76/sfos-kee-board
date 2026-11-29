// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "argcheck.h"

#include <errno.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

namespace keeboard {
namespace core {

bool validUtf8(const char *p, size_t n)
{
    const uint8_t *s = reinterpret_cast<const uint8_t *>(p);
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        if (c == 0)
            return false;
        if (c < 0x80) {
            ++i;
            continue;
        }
        size_t len;
        uint32_t cp, min;
        if (c >= 0xC2 && c <= 0xDF) { len = 2; cp = c & 0x1F; min = 0x80; }
        else if (c >= 0xE0 && c <= 0xEF) { len = 3; cp = c & 0x0F; min = 0x800; }
        else if (c >= 0xF0 && c <= 0xF4) { len = 4; cp = c & 0x07; min = 0x10000; }
        else return false;
        if (i + len > n)
            return false;
        for (size_t k = 1; k < len; ++k) {
            if ((s[i + k] & 0xC0) != 0x80)
                return false;
            cp = (cp << 6) | (s[i + k] & 0x3F);
        }
        if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
            return false;
        i += len;
    }
    return true;
}

Result checkPassword(const char *p, size_t n)
{
    if (n == 0 || n > kMaxPasswordBytes || !validUtf8(p, n))
        return ResultBadArgument;
    return ResultOk;
}

Result checkTimeout(int seconds)
{
    return seconds < 0 || seconds > kMaxTimeoutSeconds ? ResultBadArgument : ResultOk;
}

namespace {

bool hasDotDotComponent(const std::string &path)
{
    size_t i = 0;
    while (i <= path.size()) {
        size_t j = path.find('/', i);
        if (j == std::string::npos)
            j = path.size();
        if (path.compare(i, j - i, "..") == 0)
            return true;
        i = j + 1;
    }
    return false;
}

}  // namespace

namespace {

bool plainText(const std::string &s, size_t max, bool allowTab)
{
    if (s.size() > max || !validUtf8(s.data(), s.size()))
        return false;
    for (size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = (unsigned char)s[i];
        if ((c < 0x20 && !(allowTab && c == '\t')) || c == 0x7F)
            return false;
    }
    return true;
}

}  // namespace

Result checkSearchArgs(const std::string &query, const std::string &app, int limit)
{
    if (!plainText(query, kMaxQueryBytes, true) || !plainText(app, kMaxAppBytes, false) || limit < 1 ||
        limit > kMaxSearchLimit)
        return ResultBadArgument;
    return ResultOk;
}

Result checkEntryId(const std::string &id)
{
    return id.empty() || !plainText(id, kMaxIdBytes, false) ? ResultBadArgument : ResultOk;
}

Result checkTitle(const std::string &title, bool allowEmpty)
{
    if ((title.empty() && !allowEmpty) || !plainText(title, 512, false))
        return ResultBadArgument;
    return ResultOk;
}

Result checkIconRef(const std::string &ref)
{
    return ref.empty() || !plainText(ref, kMaxIconRefBytes, false) ? ResultBadArgument : ResultOk;
}

Result checkDatabasePath(const std::string &path)
{
    if (path.empty() || path.size() > kMaxPathBytes || path[0] != '/' ||
        !validUtf8(path.data(), path.size()) || hasDotDotComponent(path))
        return ResultBadArgument;
    struct stat st;
    if (stat(path.c_str(), &st) != 0)
        return errno == ENOENT || errno == ENOTDIR ? ResultFileMissing : ResultFileUnreadable;
    if (!S_ISREG(st.st_mode) || access(path.c_str(), R_OK) != 0)
        return ResultFileUnreadable;
    return ResultOk;
}

}  // namespace core
}  // namespace keeboard
