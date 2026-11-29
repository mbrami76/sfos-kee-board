// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "debuglog.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

namespace keeboard {
namespace core {

namespace {

// Creates every missing folder of `path`'s parent, private to the user.
void makeParents(const std::string &path)
{
    for (size_t i = 1; i < path.size(); ++i) {
        if (path[i] == '/') {
            std::string d = path.substr(0, i);
            mkdir(d.c_str(), 0700);
        }
    }
}

}  // namespace

DebugLog::DebugLog(const std::string &path, size_t maxBytes) : path_(path), maxBytes_(maxBytes), enabled_(false) {}

std::string DebugLog::defaultPath()
{
    const char *home = getenv("HOME");
    return std::string(home && *home ? home : "/tmp") + "/.cache/it.michelebrami/sfos-keeboard/debug.log";
}

void DebugLog::log(const char *event, const std::string &detail)
{
    if (!enabled_)
        return;
    struct stat st;
    if (stat(path_.c_str(), &st) == 0 && size_t(st.st_size) >= maxBytes_)
        rename(path_.c_str(), (path_ + ".1").c_str());
    makeParents(path_);
    int fd = open(path_.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0)
        return;
    struct timeval tv;
    gettimeofday(&tv, 0);
    char line[512];
    int n = snprintf(line, sizeof line, "%lld%03d %s%s%s\n", (long long)tv.tv_sec, int(tv.tv_usec / 1000), event,
                     detail.empty() ? "" : " ", detail.c_str());
    if (n > 0) {
        ssize_t w = write(fd, line, size_t(n) < sizeof line ? size_t(n) : sizeof line - 1);
        (void)w;
    }
    close(fd);
}

}  // namespace core
}  // namespace keeboard
