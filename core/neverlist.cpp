// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "neverlist.h"
#include "appident.h"

#include <algorithm>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace keeboard {
namespace core {

namespace {

const char kHeader[] = "keeboard-never-list 1";

std::string dirOf(const std::string &p)
{
    const size_t s = p.rfind('/');
    return s == std::string::npos ? std::string(".") : (s == 0 ? std::string("/") : p.substr(0, s));
}

// Looks at the file: 0 absent, 1 usable (repaired when needed), -1 refused.
int checkFile(const std::string &path, uid_t uid)
{
    struct stat st;
    if (lstat(path.c_str(), &st) != 0)
        return errno == ENOENT ? 0 : -1;
    if (!S_ISREG(st.st_mode) || st.st_uid != uid)
        return -1;
    if ((st.st_mode & 07777) != 0600 && chmod(path.c_str(), 0600) != 0)
        return -1;
    return 1;
}

}  // namespace

NeverList::NeverList(const std::string &path, uid_t uid) : path_(path), uid_(uid) {}

std::string NeverList::serialize(const std::vector<std::string> &names)
{
    std::string out = std::string(kHeader) + "\n";
    for (size_t i = 0; i < names.size(); ++i)
        out += names[i] + "\n";
    return out;
}

std::vector<std::string> NeverList::parse(const std::string &text)
{
    std::vector<std::string> out;
    if (text.size() > kMaxNeverFileBytes)
        return out;
    size_t pos = 0;
    bool first = true;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos)
            eol = text.size();
        const std::string line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (first) {
            first = false;
            if (line != kHeader)
                return std::vector<std::string>();
            continue;
        }
        if (!validCommandName(line) || out.size() >= kMaxNeverNames)
            continue;
        if (std::find(out.begin(), out.end(), line) == out.end())
            out.push_back(line);
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::vector<std::string> NeverList::names(bool *refused) const
{
    if (refused)
        *refused = false;
    // Only an absolute path: a relative one would be the daemon's working directory.
    if (path_.empty() || path_[0] != '/') {
        if (refused)
            *refused = true;
        return std::vector<std::string>();
    }
    const int state = checkFile(path_, uid_);
    if (state < 0) {
        if (refused)
            *refused = true;
        return std::vector<std::string>();
    }
    if (state == 0)
        return std::vector<std::string>();
    // The directory too: a file in somebody else's directory is not trusted.
    struct stat dst;
    if (stat(dirOf(path_).c_str(), &dst) != 0 || dst.st_uid != uid_ || (dst.st_mode & 022) != 0) {
        if (refused)
            *refused = true;
        return std::vector<std::string>();
    }
    int fd = open(path_.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return std::vector<std::string>();
    std::string text;
    char buf[4096];
    ssize_t n;
    while (text.size() <= kMaxNeverFileBytes && (n = read(fd, buf, sizeof buf)) > 0)
        text.append(buf, size_t(n));
    close(fd);
    return parse(text);
}

bool NeverList::contains(const std::string &name) const
{
    const std::vector<std::string> v = names();
    return std::find(v.begin(), v.end(), name) != v.end();
}

NeverResult NeverList::write(const std::vector<std::string> &list)
{
    const std::string dir = dirOf(path_);
    struct stat dst;
    if (lstat(dir.c_str(), &dst) != 0) {
        if (errno != ENOENT)
            return NeverIoError;
        // The directories that are missing are made, each 0700; the ones that exist are not touched.
        for (size_t at = dir.find('/', 1); ; at = dir.find('/', at + 1)) {
            const std::string part = dir.substr(0, at);
            if (mkdir(part.c_str(), 0700) != 0 && errno != EEXIST)
                return NeverIoError;
            if (at == std::string::npos)
                break;
        }
    } else if (!S_ISDIR(dst.st_mode) || dst.st_uid != uid_) {
        return NeverRefused;
    } else if ((dst.st_mode & 07777) != 0700 && chmod(dir.c_str(), 0700) != 0) {
        return NeverRefused;
    }
    if (checkFile(path_, uid_) < 0)
        return NeverRefused;
    const std::string tmp = path_ + ".tmp" + std::to_string(long(getpid()));
    unlink(tmp.c_str());
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return NeverIoError;
    const std::string text = serialize(list);
    size_t done = 0;
    bool ok = true;
    while (ok && done < text.size()) {
        const ssize_t w = ::write(fd, text.data() + done, text.size() - done);
        ok = w > 0;
        done += ok ? size_t(w) : 0;
    }
    ok = ok && fsync(fd) == 0;
    close(fd);
    if (!ok || rename(tmp.c_str(), path_.c_str()) != 0) {
        unlink(tmp.c_str());
        return NeverIoError;
    }
    return NeverOk;
}

NeverResult NeverList::add(const std::string &name)
{
    if (!validCommandName(name))
        return NeverBadName;
    bool refused = false;
    std::vector<std::string> v = names(&refused);
    if (refused)
        return NeverRefused;
    if (std::find(v.begin(), v.end(), name) != v.end())
        return NeverUnchanged;
    if (v.size() >= kMaxNeverNames)
        return NeverFull;
    v.push_back(name);
    std::sort(v.begin(), v.end());
    return write(v);
}

NeverResult NeverList::remove(const std::string &name)
{
    if (!validCommandName(name))
        return NeverBadName;
    bool refused = false;
    std::vector<std::string> v = names(&refused);
    if (refused)
        return NeverRefused;
    std::vector<std::string>::iterator it = std::find(v.begin(), v.end(), name);
    if (it == v.end())
        return NeverUnchanged;
    v.erase(it);
    return write(v);
}

}  // namespace core
}  // namespace keeboard
