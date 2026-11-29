// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "recentlist.h"
#include "icons.h"

#include <openssl/rand.h>
#include <openssl/sha.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <map>

namespace keeboard {
namespace core {

namespace {

const size_t kSaltBytes = 16;

std::string toHex(const unsigned char *p, size_t n)
{
    static const char d[] = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < n; ++i) {
        out += d[p[i] >> 4];
        out += d[p[i] & 15];
    }
    return out;
}

bool fromHex(const std::string &s, std::string *out)
{
    out->clear();
    if (s.size() % 2)
        return false;
    for (size_t i = 0; i < s.size(); i += 2) {
        int v[2];
        for (int k = 0; k < 2; ++k) {
            const char c = s[i + k];
            v[k] = c >= '0' && c <= '9' ? c - '0' : (c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1);
            if (v[k] < 0)
                return false;
        }
        out->push_back(char(v[0] * 16 + v[1]));
    }
    return true;
}

// First 16 bytes of SHA-256(salt, id), as 32 hex digits.
std::string hashId(const std::string &salt, const EntryId &id)
{
    unsigned char d[SHA256_DIGEST_LENGTH];
    SHA256_CTX c;
    SHA256_Init(&c);
    SHA256_Update(&c, salt.data(), salt.size());
    SHA256_Update(&c, id.data(), id.size());
    SHA256_Final(d, &c);
    return toHex(d, 16);
}

}  // namespace

void RecentList::touch(const EntryId &id, int64_t unixTime)
{
    if (id.empty() || id.find('\n') != std::string::npos || id.find('\r') != std::string::npos)
        return;     // would not survive the line format
    for (size_t i = 0; i < items_.size(); ++i) {
        if (items_[i].id == id) {
            items_.erase(items_.begin() + i);
            break;
        }
    }
    Item it;
    it.id = id;
    it.time = unixTime;
    items_.insert(items_.begin(), it);
    if (items_.size() > kMaxItems)
        items_.resize(kMaxItems);
}

std::vector<EntryId> RecentList::ids() const
{
    std::vector<EntryId> out;
    for (size_t i = 0; i < items_.size(); ++i)
        out.push_back(items_[i].id);
    return out;
}

bool RecentList::load(const std::string &path, const std::vector<EntryId> &existing)
{
    items_.clear();
    salt_.clear();
    FILE *f = fopen(path.c_str(), "r");
    if (!f)
        return errno == ENOENT;
    char line[1024];
    // The first line is the salt; without a valid one the file is not ours (or an old format).
    std::string salt;
    if (!fgets(line, sizeof line, f) || strncmp(line, "salt ", 5) != 0) {
        fclose(f);
        return true;
    }
    std::string hex = line + 5;
    while (!hex.empty() && (hex[hex.size() - 1] == '\n' || hex[hex.size() - 1] == '\r'))
        hex.erase(hex.size() - 1);
    if (hex.size() != kSaltBytes * 2 || !fromHex(hex, &salt)) {
        fclose(f);
        return true;
    }
    std::map<std::string, EntryId> byHash;
    for (size_t i = 0; i < existing.size(); ++i)
        byHash[hashId(salt, existing[i])] = existing[i];
    while (items_.size() < kMaxItems && fgets(line, sizeof line, f)) {
        std::string l = line;
        while (!l.empty() && (l[l.size() - 1] == '\n' || l[l.size() - 1] == '\r'))
            l.erase(l.size() - 1);
        const size_t sp = l.find(' ');
        if (sp == std::string::npos || sp == 0 || sp + 1 >= l.size())
            continue;
        char *end = 0;
        const long long t = strtoll(l.c_str(), &end, 10);
        if (end != l.c_str() + sp || t < 0)
            continue;
        const std::map<std::string, EntryId>::const_iterator m = byHash.find(l.substr(sp + 1));
        if (m == byHash.end())
            continue;
        bool dup = false;
        for (size_t i = 0; i < items_.size(); ++i)
            dup = dup || items_[i].id == m->second;
        if (dup)
            continue;
        Item it;
        it.id = m->second;
        it.time = t;
        items_.push_back(it);
    }
    fclose(f);
    salt_ = salt;
    return true;
}

bool RecentList::save(const std::string &path) const
{
    // The salt is made with the first file and kept while the list lives; clear() drops it.
    RecentList *self = const_cast<RecentList *>(this);
    if (salt_.empty()) {
        unsigned char r[kSaltBytes];
        if (RAND_bytes(r, int(sizeof r)) != 1)
            return false;
        self->salt_.assign(reinterpret_cast<const char *>(r), sizeof r);
    }
    const size_t slash = path.rfind('/');
    if (slash == std::string::npos || slash == 0 || !makePrivateDirs(path.substr(0, slash)))
        return false;
    const std::string tmp = path + ".tmp";
    unlink(tmp.c_str());
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0)
        return false;
    std::string out = "salt " + toHex(reinterpret_cast<const unsigned char *>(salt_.data()), salt_.size()) + "\n";
    for (size_t i = 0; i < items_.size(); ++i)
        out += std::to_string((long long)items_[i].time) + " " + hashId(salt_, items_[i].id) + "\n";
    bool ok = true;
    size_t done = 0;
    while (ok && done < out.size()) {
        ssize_t n = write(fd, out.data() + done, out.size() - done);
        if (n <= 0)
            ok = false;
        else
            done += size_t(n);
    }
    ok = (close(fd) == 0) && ok;
    if (!ok || rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

bool RecentList::remove(const std::string &path)
{
    return unlink(path.c_str()) == 0 || errno == ENOENT;
}

}  // namespace core
}  // namespace keeboard
