// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "keegen.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <fcntl.h>
#include <map>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif

namespace keeboard {
namespace core {

namespace {

const char kLower[] = "abcdefghijklmnopqrstuvwxyz";
const char kUpper[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const char kDigits[] = "0123456789";
const char kSymbols[] = "!#$%&()*+-./:;<=>?@[]^_{|}~";

std::string withoutLookAlike(const std::string &s, bool on)
{
    if (!on)
        return s;
    std::string out;
    for (size_t i = 0; i < s.size(); ++i)
        if (std::string("0Oo1lI|").find(s[i]) == std::string::npos)
            out += s[i];
    return out;
}

// Uniform number in [0, n), n <= 256, by rejection of the biased tail.
size_t uniform(size_t n, RandomFn rnd)
{
    const unsigned limit = 256 - (256 % (unsigned)n);
    for (;;) {
        uint8_t b;
        rnd(&b, 1);
        if (b < limit)
            return b % n;
    }
}

std::vector<std::string> classes(const KeeGenOptions &o)
{
    std::vector<std::string> c;
    if (o.lower) c.push_back(withoutLookAlike(kLower, o.noLookAlike));
    if (o.upper) c.push_back(withoutLookAlike(kUpper, o.noLookAlike));
    if (o.digits) c.push_back(withoutLookAlike(kDigits, o.noLookAlike));
    if (o.symbols) c.push_back(withoutLookAlike(kSymbols, o.noLookAlike));
    return c;
}

} // namespace

void osRandom(uint8_t *out, size_t n)
{
    size_t done = 0;
#if defined(__linux__) && defined(SYS_getrandom)
    while (done < n) {
        long r = syscall(SYS_getrandom, out + done, n - done, 0);
        if (r < 0)
            break;
        done += (size_t)r;
    }
#endif
    if (done == n)
        return;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
        throw Error(ErrIo, "no random source");
    while (done < n) {
        ssize_t r = read(fd, out + done, n - done);
        if (r <= 0) {
            close(fd);
            throw Error(ErrIo, "random source failed");
        }
        done += (size_t)r;
    }
    close(fd);
}

Secret generatePassword(const KeeGenOptions &o, RandomFn random)
{
    if (o.length < 8 || o.length > 64)
        throw Error(ErrUsage, "length must be 8 to 64");
    const std::vector<std::string> cls = classes(o);
    if (cls.empty())
        throw Error(ErrUsage, "choose at least one character class");
    if (!random)
        random = osRandom;
    std::string all;
    for (size_t i = 0; i < cls.size(); ++i)
        all += cls[i];
    Secret out;
    for (size_t i = 0; i < cls.size(); ++i)
        out.push_back((uint8_t)cls[i][uniform(cls[i].size(), random)]);
    while ((int)out.size() < o.length)
        out.push_back((uint8_t)all[uniform(all.size(), random)]);
    // Fisher-Yates, so the guaranteed characters do not sit at the start.
    for (size_t i = out.size() - 1; i > 0; --i)
        std::swap(out[i], out[uniform(i + 1, random)]);
    return out;
}

double entropyBits(const KeeGenOptions &o)
{
    size_t n = 0;
    const std::vector<std::string> cls = classes(o);
    for (size_t i = 0; i < cls.size(); ++i)
        n += cls[i].size();
    return n ? o.length * std::log((double)n) / std::log(2.0) : 0.0;
}

bool keeGenOptionsFromWire(uint32_t length, uint32_t flags, KeeGenOptions *out)
{
    if (length < 8 || length > 64 || (flags & ~uint32_t(31)) != 0 || (flags & 15) == 0)
        return false;
    KeeGenOptions o;
    o.length = int(length);
    o.lower = (flags & kKeeGenLower) != 0;
    o.upper = (flags & kKeeGenUpper) != 0;
    o.digits = (flags & kKeeGenDigits) != 0;
    o.symbols = (flags & kKeeGenSymbols) != 0;
    o.noLookAlike = (flags & kKeeGenNoLookAlike) != 0;
    *out = o;
    return true;
}

uint32_t keeGenFlags(const KeeGenOptions &o)
{
    return (o.lower ? kKeeGenLower : 0) | (o.upper ? kKeeGenUpper : 0) | (o.digits ? kKeeGenDigits : 0) |
           (o.symbols ? kKeeGenSymbols : 0) | (o.noLookAlike ? kKeeGenNoLookAlike : 0);
}

std::vector<std::string> topUsernames(const Vault &vault, size_t n)
{
    const std::vector<UsernameCount> all = usernameFrequency(vault);
    std::vector<std::string> out;
    for (size_t i = 0; i < all.size() && out.size() < n; ++i)
        out.push_back(all[i].username);
    return out;
}

std::vector<UsernameCount> usernameFrequency(const Vault &vault)
{
    std::map<std::string, int> counts;
    const std::vector<EntryId> ids = vault.list();
    for (size_t i = 0; i < ids.size(); ++i) {
        const EntryInfo e = vault.info(ids[i]);
        if (!e.inTrash && !e.username.empty())
            ++counts[e.username];
    }
    std::vector<UsernameCount> out;
    for (std::map<std::string, int>::const_iterator it = counts.begin(); it != counts.end(); ++it) {
        UsernameCount u;
        u.username = it->first;
        u.count = it->second;
        out.push_back(u);
    }
    std::stable_sort(out.begin(), out.end(), [](const UsernameCount &a, const UsernameCount &b) {
        return a.count > b.count;
    });
    return out;
}

} // namespace core
} // namespace keeboard
