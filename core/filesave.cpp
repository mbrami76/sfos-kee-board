// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "filesave.h"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "crypto.h"
#include <fstream>
#include <sstream>

namespace keeboard {
namespace core {

static long g_faultAfter = -1;
void setSaveFaultAfter(long n) { g_faultAfter = n; }

Bytes readFile(const std::string &path) {
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f) throw Error(ErrIo, "cannot open " + path);
    std::ostringstream ss;
    ss << f.rdbuf();
    std::string s = ss.str();
    return Bytes(s.begin(), s.end());
}

static std::string dirOf(const std::string &p) {
    size_t s = p.rfind('/');
    return s == std::string::npos ? "." : (s == 0 ? "/" : p.substr(0, s));
}
static std::string baseOf(const std::string &p) {
    size_t s = p.rfind('/');
    return s == std::string::npos ? p : p.substr(s + 1);
}

Bytes readHead(const std::string &path, size_t n) {
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f) throw Error(ErrIo, "cannot open " + path);
    Bytes b(n);
    f.read(reinterpret_cast<char *>(b.data()), (std::streamsize)n);
    b.resize((size_t)f.gcount());
    return b;
}

FileStamp stampOf(const std::string &path) {
    struct stat st;
    if (stat(path.c_str(), &st) != 0) throw Error(ErrIo, "cannot stat " + path);
    FileStamp f;
    f.mtimeNs = (int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
    f.size = st.st_size;
    Bytes b = readFile(path);
    f.sha256Hex = hex(sha256(b));
    return f;
}

bool sameStamp(const FileStamp &a, const FileStamp &b) {
    return a.mtimeNs == b.mtimeNs && a.size == b.size && a.sha256Hex == b.sha256Hex;
}

static void writeAll(int fd, const Bytes &d, const std::string &what, bool hook) {
    long fault = hook ? g_faultAfter : -1;
    size_t done = 0;
    while (done < d.size()) {
        size_t chunk = d.size() - done;
        if (fault >= 0) {
            if ((size_t)fault <= done) _exit(9);
            if (chunk > (size_t)fault - done) chunk = (size_t)fault - done;
        }
        ssize_t w = write(fd, d.data() + done, chunk);
        if (w < 0) { if (errno == EINTR) continue; throw Error(ErrIo, "write failed: " + what); }
        done += (size_t)w;
        if (fault >= 0 && done >= (size_t)fault) _exit(9);
    }
}

static void syncDir(const std::string &dir) {
    int fd = open(dir.c_str(), O_RDONLY);
    if (fd >= 0) { fsync(fd); close(fd); }
}

static void writeFileAtomic(const std::string &path, const Bytes &data, mode_t mode, const char *tag) {
    char suffix[48];
    snprintf(suffix, sizeof suffix, ".%s-%ld.tmp", tag, (long)getpid());
    std::string tmp = path + suffix;
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL, mode);
    if (fd < 0) throw Error(ErrIo, "cannot create temporary file");
    try {
        writeAll(fd, data, tmp, strcmp(tag, "new") == 0);
        if (fsync(fd) != 0) throw Error(ErrIo, "fsync failed");
    } catch (...) { close(fd); unlink(tmp.c_str()); throw; }
    close(fd);
    if (rename(tmp.c_str(), path.c_str()) != 0) { unlink(tmp.c_str()); throw Error(ErrIo, "rename failed"); }
}

static void removeStale(const std::string &path) {
    std::string dir = dirOf(path), base = baseOf(path);
    DIR *d = opendir(dir.c_str());
    if (!d) return;
    while (struct dirent *e = readdir(d)) {
        std::string n = e->d_name;
        if (n.size() > base.size() + 1 && n.compare(0, base.size() + 1, base + ".") == 0 &&
            n.compare(n.size() - 4, 4, ".tmp") == 0 && n.find('-', base.size()) != std::string::npos)
            unlink((dir + "/" + n).c_str());
    }
    closedir(d);
}

void safeSave(const std::string &path, const Bytes &data, const FileStamp &opened) {
    FileStamp now = stampOf(path);
    if (!sameStamp(now, opened)) throw Error(ErrChanged, "the file changed on disk since it was opened");
    struct stat st;
    stat(path.c_str(), &st);
    removeStale(path);
    Bytes old = readFile(path);
    writeFileAtomic(path + ".bak", old, st.st_mode & 0777, "bak");
    writeFileAtomic(path, data, st.st_mode & 0777, "new");
    syncDir(dirOf(path));
}

}  // namespace core
}  // namespace keeboard
