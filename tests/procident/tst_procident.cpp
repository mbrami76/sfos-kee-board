// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// What the system says about a process, and the launcher rule: which unit started a program that was
// loaded by a booster. The booster programs and their invokers are child processes that share (or do
// not share) a standard output socket, with a fake tree of groups in a temporary directory.
#include "mini.h"
#include "procident.h"

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <string>

using namespace keeboard::core;

namespace {

void mkdirs(const std::string &p)
{
    std::string cur;
    for (size_t i = 0; i < p.size(); ++i) {
        cur += p[i];
        if (p[i] == '/' || i + 1 == p.size())
            mkdir(cur.c_str(), 0700);
    }
}

// A child whose standard output is `fd`; it waits until it is killed.
pid_t child(int fd)
{
    const pid_t p = fork();
    if (p == 0) {
        dup2(fd, 1);
        for (;;)
            pause();
    }
    return p;
}

void listIn(const std::string &dir, pid_t pid)
{
    mkdirs(dir);
    FILE *f = fopen((dir + "/cgroup.procs").c_str(), "w");
    if (f) {
        fprintf(f, "%ld\n", long(pid));
        fclose(f);
    }
}

void testLauncher()
{
    char tmpl[] = "/tmp/kbprocXXXXXX";
    const std::string root = mkdtemp(tmpl);
    const std::string parent = "/user.slice/user@1.service";
    const std::string base = root + "/sys/fs/cgroup/unified" + parent;
    int a[2], b[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, b) == 0);
    // the keyboard host (loaded by the booster) and the invoker that the unit started share socket a
    const pid_t host = child(a[0]), invoker = child(a[0]);
    // another program of the booster, started by somebody's own invoker, shares socket b with it
    const pid_t helper = child(b[0]), otherInvoker = child(b[0]);
    // a booster program that has no socket as standard output
    const pid_t quiet = child(open("/dev/null", 1));
    usleep(200000);
    listIn(base + "/booster-qt5.service", host);
    {
        FILE *f = fopen((base + "/booster-qt5.service/cgroup.procs").c_str(), "a");
        fprintf(f, "%ld\n%ld\n", long(helper), long(quiet));
        fclose(f);
    }
    listIn(base + "/maliit-server.service", invoker);
    listIn(base + "/run-u1.service", otherInvoker);
    const std::string group = parent + "/booster-qt5.service";

    CHECK(findLaunchingUnit(host, group, root) == "maliit-server.service");
    CHECK(findLaunchingUnit(helper, group, root) == "run-u1.service");
    CHECK(findLaunchingUnit(quiet, group, root).empty());
    CHECK(findLaunchingUnit(2147483647, group, root).empty());
    CHECK(findLaunchingUnit(host, "/no/such/booster-qt5.service", root).empty());
    CHECK(findLaunchingUnit(host, "", root).empty() && findLaunchingUnit(host, "/x", root).empty());
    // the unit of the program itself does not count: the invoker finds the booster that holds the same socket
    CHECK(findLaunchingUnit(invoker, parent + "/maliit-server.service", root) == "booster-qt5.service");
    // the real tree of this machine has none of the fake processes
    CHECK(findLaunchingUnit(host, group).empty());

    const pid_t all[] = {host, invoker, helper, otherInvoker, quiet};
    for (size_t i = 0; i < sizeof all / sizeof all[0]; ++i) {
        kill(all[i], SIGKILL);
        waitpid(all[i], 0, 0);
    }
    // best effort cleanup
    std::string cmd = "rm -rf '" + root + "'";
    if (system(cmd.c_str()) != 0)
        printf("note: %s failed\n", cmd.c_str());
}

void testSelf()
{
    const ProcessIdentity id = readProcessIdentity(getpid());
    CHECK(id.valid && !id.exe.empty() && id.exe[0] == '/' && !id.argv0.empty() && !id.cgroup.empty() && id.cgroup[0] == '/');
    CHECK(id.launchedBy.empty());                     // not started through a booster
    CHECK(!readProcessIdentity(0).valid && !readProcessIdentity(-4).valid && !readProcessIdentity(2147483647).valid);
    CHECK(endsWith("/a/b.service", ".service") && endsWith("x", "") && !endsWith("a", "bb") && !endsWith("/a/xb.service", "/b.service"));
    ProcessIdentity a = id, b = id;
    CHECK(a == b);
    b.launchedBy = "x.service";
    CHECK(a != b);
}

void testImages()
{
    const std::string maps =
        "00434000-00437000 r--p 00000000 08:01 12292      /usr/libexec/mapplauncherd/booster-silica-qt5\n"
        "63147000-6314d000 r--p 00000000 08:01 12844      /usr/bin/sfos-keeboard\n"
        "6314d000-6316a000 r-xp 00006000 08:01 12844      /usr/bin/sfos-keeboard\n"
        "6316a000-63172000 r--p 00023000 08:01 12844      /usr/bin/sfos-keeboard\n"
        "63173000-63174000 r-xp 0002c000 08:01 12844      /usr/bin/sfos-keeboard\n"
        "b6000000-b6100000 r-xp 00000000 08:01 20001      /usr/lib/libQt5Core.so.5.6.3\n"
        "b6100000-b6200000 rwxp 00000000 00:00 0          [heap]\n"
        "b6300000-b6400000 r-xp 00000000 08:01 20002      /usr/bin/old (deleted)\n"
        "b6500000-b6600000 --xp 00000000 08:01 20003      /usr/bin/helper tool\n"
        "b6700000-b6800000 rw-p 00000000 08:01 20004      /usr/bin/data-only\n"
        "garbage line\n"
        "\n";
    const std::vector<std::string> v = executableImages(maps);
    CHECK(v.size() == 2 && v[0] == "/usr/bin/sfos-keeboard" && v[1] == "/usr/bin/helper tool");
    CHECK(executableImages("").empty() && executableImages("\n\n").empty());
    // at most 16 names, each once
    std::string many;
    for (int i = 0; i < 40; ++i) {
        char l[160];
        snprintf(l, sizeof l, "1000-2000 r-xp 00000000 08:01 %d      /usr/bin/prog%d\n", i, i);
        many += l;
    }
    CHECK(executableImages(many).size() == 16);
    // the process itself maps its own executable; a test binary is not under /usr/bin, so only the format is checked
    const ProcessIdentity self = readProcessIdentity(getpid());
    CHECK(self.valid && self.images.empty());              // not read unless asked
    CHECK(readExecutableImages(getpid()).size() <= 16 && readExecutableImages(2147483647).empty() && readExecutableImages(0).empty());
    ProcessIdentity a = self, b = self;
    b.images.push_back("/usr/bin/x");
    CHECK(a != b);
}

}  // namespace

int main()
{
    testImages();
    testSelf();
    testLauncher();
    return mini::finish();
}
