// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "icons.h"
#include "crypto.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

namespace keeboard {
namespace core {

namespace {

bool idChar(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' ||
           c == '=' || c == '-' || c == '_';
}

bool parseInner(const std::string &s, IconRef &out)
{
    if (s.compare(0, 8, "builtin:") == 0) {
        const std::string n = s.substr(8);
        if (n.empty() || n.size() > 3)
            return false;
        int v = 0;
        for (size_t i = 0; i < n.size(); ++i) {
            if (n[i] < '0' || n[i] > '9')
                return false;
            v = v * 10 + (n[i] - '0');
        }
        if (v >= kBuiltinIconCount)
            return false;
        out.kind = IconBuiltin;
        out.index = v;
        return true;
    }
    if (s.compare(0, 7, "custom:") == 0) {
        const std::string id = s.substr(7);
        if (id.empty() || id.size() > 64)
            return false;
        for (size_t i = 0; i < id.size(); ++i)
            if (!idChar(id[i]))
                return false;
        out.kind = IconCustom;
        out.id = id;
        return true;
    }
    return false;
}

}  // namespace

bool parseIconRef(const std::string &ref, IconRef &out)
{
    out = IconRef();
    if (ref == "default")
        return true;
    if (ref.compare(0, 6, "group:") == 0) {
        if (parseInner(ref.substr(6), out)) {
            out.fromGroup = true;
            return true;
        }
    } else if (parseInner(ref, out)) {
        return true;
    }
    out = IconRef();
    return false;
}

std::string iconReference(const std::string &entryIcon, const std::string &groupIcon, bool backendHasIcons)
{
    if (!backendHasIcons)
        return "default";
    IconRef r;
    if (parseInner(entryIcon, r))
        return entryIcon;
    if (parseInner(groupIcon, r))
        return "group:" + groupIcon;
    return "default";
}

bool makePrivateDirs(const std::string &path)
{
    if (path.empty() || path[0] != '/')
        return false;
    for (size_t pos = 1; pos != std::string::npos;) {
        const size_t j = path.find('/', pos);
        const std::string cur = path.substr(0, j);
        pos = j == std::string::npos ? j : j + 1;
        if (cur.empty())
            continue;
        struct stat st;
        // Parents may be links (for example /run); the last part must not be.
        if (stat(cur.c_str(), &st) != 0) {
            if (errno != ENOENT || mkdir(cur.c_str(), 0700) != 0)
                return false;
        } else if (!S_ISDIR(st.st_mode)) {
            return false;
        }
    }
    // The last part is ours alone; the parents may be shared system directories and stay as they are.
    struct stat st;
    if (lstat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid())
        return false;
    if ((st.st_mode & 0777) != 0700 && chmod(path.c_str(), 0700) != 0)
        return false;
    return true;
}

ThumbCache::ThumbCache(const std::string &dir) : dir_(dir), enabled_(false)
{
    randomBytes(salt_, sizeof salt_);
}

bool ThumbCache::prepare()
{
    enabled_ = false;
    if (!makePrivateDirs(dir_))
        return false;
    enabled_ = true;
    clear();
    return true;
}

void ThumbCache::clear()
{
    DIR *d = opendir(dir_.c_str());
    if (!d)
        return;
    while (struct dirent *e = readdir(d)) {
        const std::string n = e->d_name;
        if (n == "." || n == "..")
            continue;
        const std::string p = dir_ + "/" + n;
        struct stat st;
        // Never follow a link: only regular files and links themselves are removed.
        if (lstat(p.c_str(), &st) == 0 && !S_ISDIR(st.st_mode))
            unlink(p.c_str());
    }
    closedir(d);
}

std::string ThumbCache::pathFor(const std::string &key) const
{
    Bytes in(salt_, salt_ + sizeof salt_);
    in.insert(in.end(), key.begin(), key.end());
    const Secret h = sha256(View(in));
    return dir_ + "/" + hex(View(h.data(), 16)) + ".png";
}

bool ThumbCache::has(const std::string &key) const
{
    struct stat st;
    return enabled_ && lstat(pathFor(key).c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

bool ThumbCache::store(const std::string &key, const Bytes &png)
{
    if (!enabled_ || png.empty())
        return false;
    const std::string final = pathFor(key);
    const std::string tmp = final + ".tmp";
    unlink(tmp.c_str());
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0)
        return false;
    size_t done = 0;
    while (done < png.size()) {
        ssize_t n = write(fd, png.data() + done, png.size() - done);
        if (n <= 0) {
            close(fd);
            unlink(tmp.c_str());
            return false;
        }
        done += size_t(n);
    }
    close(fd);
    if (rename(tmp.c_str(), final.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

}  // namespace core
}  // namespace keeboard
