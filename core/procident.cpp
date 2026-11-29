// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "procident.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace keeboard {
namespace core {

bool endsWith(const std::string &s, const char *suffix)
{
    const size_t sl = strlen(suffix);
    return s.size() >= sl && s.compare(s.size() - sl, sl, suffix) == 0;
}

namespace {

// The target of /proc/<pid>/fd/1 when it is a socket ("socket:[inode]"), else empty.
std::string stdoutSocket(long pid)
{
    char path[64], buf[128];
    snprintf(path, sizeof path, "/proc/%ld/fd/1", pid);
    const ssize_t n = readlink(path, buf, sizeof buf - 1);
    if (n <= 0)
        return std::string();
    const std::string t(buf, size_t(n));
    return t.compare(0, 8, "socket:[") == 0 ? t : std::string();
}

bool isDir(const std::string &p)
{
    struct stat st;
    return stat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

}  // namespace

std::string findLaunchingUnit(pid_t pid, const std::string &cgroup, const std::string &root)
{
    const std::string mine = stdoutSocket(long(pid));
    const size_t slash = cgroup.rfind('/');
    if (mine.empty() || slash == std::string::npos || slash == 0)
        return std::string();
    const std::string parent = cgroup.substr(0, slash);
    // Where the group tree is mounted: pure v2, or the unified part of a hybrid layout.
    const char *const mounts[] = {"/sys/fs/cgroup/unified", "/sys/fs/cgroup", "/sys/fs/cgroup/systemd"};
    std::string dir;
    for (size_t i = 0; i < sizeof mounts / sizeof mounts[0] && dir.empty(); ++i)
        if (isDir(root + mounts[i] + parent))
            dir = root + mounts[i] + parent;
    if (dir.empty())
        return std::string();
    DIR *d = opendir(dir.c_str());
    if (!d)
        return std::string();
    std::string found;
    while (struct dirent *e = readdir(d)) {
        const std::string name = e->d_name;
        if (!endsWith(name, ".service") || cgroup.compare(slash + 1, std::string::npos, name) == 0)
            continue;
        FILE *f = fopen((dir + "/" + name + "/cgroup.procs").c_str(), "rb");
        if (!f)
            continue;
        long other = 0;
        while (found.empty() && fscanf(f, "%ld", &other) == 1)
            if (other != long(pid) && stdoutSocket(other) == mine)
                found = name;
        fclose(f);
        if (!found.empty())
            break;
    }
    closedir(d);
    return found;
}

std::vector<std::string> executableImages(const std::string &text)
{
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < text.size() && out.size() < 16) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos)
            eol = text.size();
        const std::string line = text.substr(pos, eol - pos);
        pos = eol + 1;
        // address perms offset dev inode path: the path starts after the fifth blank-separated field.
        size_t i = 0;
        std::string perms;
        for (int field = 0; field < 5 && i < line.size(); ++field) {
            const size_t b = i;
            while (i < line.size() && line[i] != ' ')
                ++i;
            if (field == 1)
                perms = line.substr(b, i - b);
            while (i < line.size() && line[i] == ' ')
                ++i;
        }
        if (perms.size() != 4 || perms[2] != 'x' || i >= line.size())
            continue;
        const std::string path = line.substr(i);
        if (path.compare(0, 9, "/usr/bin/") != 0 || endsWith(path, " (deleted)"))
            continue;
        bool have = false;
        for (size_t k = 0; k < out.size(); ++k)
            have = have || out[k] == path;
        if (!have)
            out.push_back(path);
    }
    return out;
}

std::vector<std::string> readExecutableImages(pid_t pid)
{
    std::vector<std::string> out;
    if (pid <= 0)
        return out;
    char path[64];
    snprintf(path, sizeof path, "/proc/%ld/maps", long(pid));
    FILE *f = fopen(path, "rb");
    if (!f)
        return out;
    // Bounded read: a map listing is some tens of kilobytes, a keyboard host's some hundreds.
    std::string maps;
    char chunk[4096];
    size_t k;
    while (maps.size() < (1u << 20) && (k = fread(chunk, 1, sizeof chunk, f)) > 0)
        maps.append(chunk, k);
    fclose(f);
    return executableImages(maps);
}

ProcessIdentity readProcessIdentity(pid_t pid)
{
    ProcessIdentity id;
    if (pid <= 0)
        return id;
    char path[64];
    char buf[4096];
    snprintf(path, sizeof path, "/proc/%ld/exe", long(pid));
    const ssize_t n = readlink(path, buf, sizeof buf - 1);
    if (n > 0) {
        id.exe.assign(buf, size_t(n));
    } else if (!(n < 0 && (errno == EACCES || errno == EPERM))) {
        return id;
    }
    // A process that is not dumpable (the daemon is not: R-SEC-5) hides its executable from every other
    // process of its user: the executable stays empty, which no row of any table matches, and the
    // group and the rest are still read.
    snprintf(path, sizeof path, "/proc/%ld/cmdline", long(pid));
    FILE *f = fopen(path, "rb");
    if (!f)
        return id;
    const size_t got = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[got] = 0;
    id.argv0.assign(buf, strlen(buf));    // up to the first NUL
    // The unified hierarchy line is "0::<path>". A process cannot move itself into another group of
    // the user's slice, so this is a property the system gives it.
    snprintf(path, sizeof path, "/proc/%ld/cgroup", long(pid));
    f = fopen(path, "rb");
    if (f) {
        char line[1024];
        while (fgets(line, sizeof line, f)) {
            if (strncmp(line, "0::", 3) == 0) {
                id.cgroup.assign(line + 3, strcspn(line + 3, "\r\n"));
                break;
            }
        }
        fclose(f);
    }
    // Programs started through a booster share a group with every other booster program, so the group
    // alone cannot say who started them.
    const size_t slash = id.cgroup.rfind('/');
    if (slash != std::string::npos && id.cgroup.compare(slash + 1, 8, "booster-") == 0)
        id.launchedBy = findLaunchingUnit(pid, id.cgroup);
    id.valid = true;
    return id;
}

}  // namespace core
}  // namespace keeboard
