// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The never-remember list (R-SEL-10): the file format, the limits, and what happens to a file that is not
// what it should be (documented in core/neverlist.h).
#include "mini.h"
#include "neverlist.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>

using namespace keeboard::core;

namespace {

std::string slurp(const std::string &p)
{
    std::string s;
    FILE *f = fopen(p.c_str(), "rb");
    if (!f)
        return s;
    char b[1024];
    size_t n;
    while ((n = fread(b, 1, sizeof b, f)) > 0)
        s.append(b, n);
    fclose(f);
    return s;
}

void put(const std::string &p, const std::string &t)
{
    FILE *f = fopen(p.c_str(), "wb");
    fwrite(t.data(), 1, t.size(), f);
    fclose(f);
}

int modeOf(const std::string &p)
{
    struct stat st;
    return stat(p.c_str(), &st) == 0 ? int(st.st_mode & 07777) : -1;
}

}  // namespace

int main()
{
    char tmpl[] = "/tmp/kb-never-XXXXXX";
    if (!mkdtemp(tmpl))
        return 2;
    const std::string root = tmpl, dir = root + "/cfg", file = dir + "/never-list";
    const uid_t me = getuid();
    NeverList l(file, me);

    // missing: empty; the first change makes the directory (0700) and the file (0600)
    CHECK(l.names().empty() && !l.contains("/usr/bin/a"));
    CHECK(l.add("/usr/bin/b") == NeverOk);
    CHECK(modeOf(dir) == 0700 && modeOf(file) == 0600);
    CHECK(l.add("/usr/bin/a") == NeverOk);
    CHECK(l.add("/usr/bin/a") == NeverUnchanged);
    std::vector<std::string> v = l.names();
    CHECK(v.size() == 2 && v[0] == "/usr/bin/a" && v[1] == "/usr/bin/b");         // sorted
    CHECK(slurp(file) == "keeboard-never-list 1\n/usr/bin/a\n/usr/bin/b\n");
    CHECK(l.contains("/usr/bin/b"));
    CHECK(l.remove("/usr/bin/b") == NeverOk && l.remove("/usr/bin/b") == NeverUnchanged && l.names().size() == 1);
    // names are checked
    CHECK(l.add("") == NeverBadName && l.add("a b") == NeverBadName && l.add("/x/../y") == NeverBadName);
    CHECK(l.add(std::string(300, 'a')) == NeverBadName && l.remove("a\nb") == NeverBadName);
    // no temporary file is left behind
    int extra = 0;
    {
        const std::string probe = "ls " + dir + " | wc -l > " + root + "/n";
        if (system(probe.c_str())) {}
        extra = atoi(slurp(root + "/n").c_str());
    }
    CHECK(extra == 1);

    // limits: at most 200 names
    NeverList big(root + "/cfg/big", me);
    for (size_t i = 0; i < kMaxNeverNames; ++i)
        CHECK(big.add("/usr/bin/app" + std::to_string(i)) == NeverOk);
    CHECK(big.add("/usr/bin/one-too-many") == NeverFull && big.names().size() == kMaxNeverNames);
    CHECK(big.add("/usr/bin/app1") == NeverUnchanged);

    // wrong mode: repaired
    chmod(file.c_str(), 0666);
    CHECK(l.names().size() == 1 && modeOf(file) == 0600);
    chmod(dir.c_str(), 0755);
    CHECK(l.add("/usr/bin/c") == NeverOk && modeOf(dir) == 0700);

    // corrupt: wrong first line, bad lines, duplicates; the good lines of a file with the right header are kept
    put(file, "not the header\n/usr/bin/a\n");
    CHECK(l.names().empty());
    CHECK(l.add("/usr/bin/z") == NeverOk && slurp(file) == "keeboard-never-list 1\n/usr/bin/z\n");   // rewritten clean
    put(file, "keeboard-never-list 1\n/usr/bin/ok\nbad line\n\n/usr/bin/ok\n/usr/bin/../x\n/usr/bin/\303\244\n");
    v = l.names();
    CHECK(v.size() == 1 && v[0] == "/usr/bin/ok");
    put(file, std::string("keeboard-never-list 1\n/usr/bin/a\0b\n", 35));
    CHECK(l.names().empty());                              // a NUL line is not a name
    // oversized: ignored as a whole, and replaced by the next change
    std::string huge = "keeboard-never-list 1\n";
    while (huge.size() <= kMaxNeverFileBytes + 10)
        huge += "/usr/bin/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    put(file, huge);
    CHECK(l.names().empty());
    CHECK(l.add("/usr/bin/fresh") == NeverOk && slurp(file) == "keeboard-never-list 1\n/usr/bin/fresh\n");

    // refused: a link, a directory in place of the file, a file of somebody else (not testable without root: the
    // holder check is on the uid the list was made with)
    unlink(file.c_str());
    put(root + "/target", "keeboard-never-list 1\n/usr/bin/evil\n");
    if (symlink((root + "/target").c_str(), file.c_str()) != 0) {}
    bool refused = false;
    CHECK(l.names(&refused).empty() && refused);
    CHECK(l.add("/usr/bin/a") == NeverRefused && l.remove("/usr/bin/a") == NeverRefused);
    CHECK(slurp(root + "/target") == "keeboard-never-list 1\n/usr/bin/evil\n");     // the target is not written
    unlink(file.c_str());
    mkdir(file.c_str(), 0700);
    CHECK(l.names(&refused).empty() && refused && l.add("/usr/bin/a") == NeverRefused);
    rmdir(file.c_str());
    NeverList stranger(file, me + 1);
    put(file, "keeboard-never-list 1\n/usr/bin/a\n");
    CHECK(stranger.names(&refused).empty() && refused && stranger.add("/usr/bin/a") == NeverRefused);
    NeverList deep(root + "/missing/deeper/never", me);
    CHECK(deep.add("/usr/bin/a") == NeverOk && modeOf(root + "/missing/deeper") == 0700 &&
          modeOf(root + "/missing") == 0700);                                        // missing directories are made, 0700
    NeverList relative("never-list", me);
    CHECK(relative.add("/usr/bin/a") == NeverRefused && relative.names().empty());   // never the working directory

    // parse and serialize
    CHECK(NeverList::parse(NeverList::serialize(std::vector<std::string>(1, "/usr/bin/q"))).size() == 1);
    CHECK(NeverList::parse("").empty());

    const std::string cmd = "rm -rf " + root;
    if (system(cmd.c_str())) {}
    return mini::finish();
}
