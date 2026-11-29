// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The client library: the decision on who the daemon is, nothing sent to a process that fails it (the
// squatter case), and a hostile or broken server (garbage, oversized frames, early close, floods, silence).
// The fake servers are child processes, so that the hello really comes from another process.
#include "argcheck.h"
#include "kbclient.h"
#include "mini.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace keeboard;
using namespace keeboard::core;
using namespace keeboard::client;

namespace {

ProcessIdentity ident(const char *exe, const char *cgroup)
{
    ProcessIdentity i;
    i.valid = true;
    i.exe = exe;
    i.cgroup = cgroup;
    return i;
}

const char *const kDaemonGroup = "/user.slice/user-100000.slice/user@100000.service/sfos-keeboard-daemon.service";
const char *const kInitGroup = "/user.slice/user-100000.slice/user@100000.service/init.scope";
const char *const kSystemd = "/usr/lib/systemd/systemd";

struct Accept : PeerChecker {
    bool trusted(pid_t, uid_t, pid_t) const override { return true; }
};
struct Reject : PeerChecker {
    bool trusted(pid_t, uid_t, pid_t) const override { return false; }
};

void testIdentityTable()
{
    const uid_t me = 1000;
    const ProcessIdentity daemon = ident("/usr/bin/sfos-keeboard-daemon", kDaemonGroup);
    const ProcessIdentity init = ident(kSystemd, kInitGroup);
    // the daemon bound the path itself (a run without the socket unit)
    CHECK(daemonIdentityOk(daemon, daemon, 10, 10, me, me));
    // socket activation: the user's service manager made the socket, the daemon holds the connection
    CHECK(daemonIdentityOk(daemon, init, 10, 3, me, me));
    // the daemon is not dumpable: its executable cannot be read by its user, and the unit's group decides
    CHECK(daemonIdentityOk(ident("", kDaemonGroup), init, 10, 3, me, me));
    CHECK(daemonIdentityOk(ident("", kDaemonGroup), ident("", kDaemonGroup), 10, 10, me, me));
    CHECK(!daemonIdentityOk(ident("", kInitGroup), init, 10, 3, me, me));
    CHECK(!daemonIdentityOk(ident("", ""), init, 10, 3, me, me));
    CHECK(!daemonIdentityOk(ident("", "/user.slice/session-2.scope"), init, 10, 3, me, me));
    // another user
    CHECK(!daemonIdentityOk(daemon, daemon, 10, 10, me + 1, me));
    CHECK(!daemonIdentityOk(daemon, daemon, 10, 10, 0, me));
    // the squatter: it made the socket file and is the sender: wrong program
    CHECK(!daemonIdentityOk(ident("/tmp/squatter", kInitGroup), ident("/tmp/squatter", kInitGroup), 5, 5, me, me));
    CHECK(!daemonIdentityOk(ident("/usr/bin/kbctl", kDaemonGroup), ident("/usr/bin/kbctl", kDaemonGroup), 5, 5, me, me));
    // the daemon's executable, started by hand: not in the unit's group
    CHECK(!daemonIdentityOk(ident("/usr/bin/sfos-keeboard-daemon", "/user.slice/user-100000.slice/session-2.scope"), daemon, 5, 5, me, me));
    CHECK(!daemonIdentityOk(ident("/usr/bin/sfos-keeboard-daemon", ""), daemon, 5, 5, me, me));
    // a group that only ends like the unit's is not the unit's
    CHECK(!daemonIdentityOk(ident("/usr/bin/sfos-keeboard-daemon", "/user.slice/x-sfos-keeboard-daemon.service.scope"), daemon, 5, 5, me, me));
    // the socket was made by somebody else and the connection handed to the real daemon: refused
    CHECK(!daemonIdentityOk(daemon, ident("/tmp/squatter", kInitGroup), 10, 7, me, me));
    CHECK(!daemonIdentityOk(daemon, ident(kSystemd, "/user.slice/session-2.scope"), 10, 7, me, me));     // a "systemd" started elsewhere
    CHECK(!daemonIdentityOk(daemon, ident("/tmp/systemd", kInitGroup), 10, 7, me, me));
    // unreadable processes
    CHECK(!daemonIdentityOk(ProcessIdentity(), daemon, 10, 10, me, me));
    CHECK(!daemonIdentityOk(daemon, ProcessIdentity(), 10, 7, me, me));
    // this test is not the daemon, and the system checker says so
    SystemPeerChecker sys;
    CHECK(!sys.trusted(getpid(), geteuid(), getpid()));
    CHECK(!sys.trusted(1, 0, 1) && !sys.trusted(0, geteuid(), 0) && !sys.trusted(2147483647, geteuid(), 2147483647));
    CHECK(statusFromError(ReqSearch, SecNotAllowed) == ResultNotAllowed && statusFromError(ReqUnlock, SecBusy) == ResultBusy &&
          statusFromError(ReqPassword, SecNotAllowed) == SecNotAllowed && statusFromError(ReqSearch, SecBadRequest) == ResultBadArgument);
}

// ---- fake servers as child processes ----------------------------------------------------------------
enum Mode {
    ModeReply = 0,         // hello, read a request, answer state
    ModeCount,             // hello, count the bytes that arrive in 400 ms, report them
    ModeGarbage,           // hello, then bytes that are no frame
    ModeOversize,          // hello, then a header that announces 4 GiB
    ModeCloseAfterHello,
    ModeWrongSeq,
    ModeSilent,            // hello, then nothing
    ModeErrorFirst,        // no hello: an error frame
    ModeFlood,             // hello, then 100 events at once
    ModeBadRows,           // hello, read a request, answer a search with a row count of a million
    ModeReplyFirst,        // no hello: a reply frame
    ModeNoHelloSilent,     // nothing at all
    ModeOldVersion         // a daemon of the version before pending-conflict: its hello carries version 2
};

bool sendAll(int fd, const Secret &s)
{
    size_t done = 0;
    while (done < s.size()) {
        const ssize_t w = send(fd, s.data() + done, s.size() - done, MSG_NOSIGNAL);
        if (w <= 0)
            return false;
        done += size_t(w);
    }
    return true;
}

void readRequest(int fd, uint32_t *seq)
{
    uint8_t b[256];
    size_t got = 0;
    *seq = 0;
    struct pollfd pf = {fd, POLLIN, 0};
    while (got < 12 && poll(&pf, 1, 1500) > 0) {
        const ssize_t n = recv(fd, b + got, sizeof b - got, 0);
        if (n <= 0)
            break;
        got += size_t(n);
    }
    if (got >= 8)
        *seq = (uint32_t(b[4]) << 24) | (uint32_t(b[5]) << 16) | (uint32_t(b[6]) << 8) | b[7];
}

struct Server {
    pid_t pid;
    int report;          // read end of the pipe of mode count
    std::string path;
    Server() : pid(0), report(-1) {}
};

Server startServer(const std::string &path, Mode mode)
{
    Server s;
    s.path = path;
    unlink(path.c_str());
    const int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof a.sun_path, "%s", path.c_str());
    if (bind(lfd, reinterpret_cast<struct sockaddr *>(&a), sizeof a) != 0 || listen(lfd, 4) != 0) {
        perror("bind");
        exit(2);
    }
    int pipefd[2];
    if (pipe(pipefd) != 0)
        exit(2);
    s.pid = fork();
    if (s.pid == 0) {
        close(pipefd[0]);
        const int fd = accept(lfd, 0, 0);
        if (fd < 0)
            _exit(1);
        Secret out;
        if (mode != ModeErrorFirst && mode != ModeReplyFirst && mode != ModeNoHelloSilent) {
            encodeHello(&out);
            if (mode == ModeOldVersion)
                out[1] = 2;
            sendAll(fd, out);
        }
        uint32_t seq = 0;
        long counted = 0;
        switch (mode) {
        case ModeReply: {
            readRequest(fd, &seq);
            Response r;
            r.state = 2;
            r.reason = 2;
            encodeReply(ReqState, seq, r, &out);
            sendAll(fd, out);
            break;
        }
        case ModeCount: {
            struct pollfd pf = {fd, POLLIN, 0};
            uint8_t b[256];
            while (poll(&pf, 1, 400) > 0) {
                const ssize_t n = recv(fd, b, sizeof b, 0);
                if (n <= 0)
                    break;
                counted += n;
            }
            break;
        }
        case ModeGarbage: {
            Secret g;
            for (int i = 0; i < 40; ++i)
                g.push_back(uint8_t('A' + i % 7));
            sendAll(fd, g);
            usleep(300000);
            break;
        }
        case ModeOversize: {
            Secret g;
            encodeFrame(MsgReply, 1, 0, 0, &g);
            g[8] = 0xFF; g[9] = 0xFF; g[10] = 0xFF; g[11] = 0xFF;
            sendAll(fd, g);
            usleep(300000);
            break;
        }
        case ModeCloseAfterHello:
            break;
        case ModeWrongSeq: {
            readRequest(fd, &seq);
            Response r;
            encodeReply(ReqState, seq + 1, r, &out);
            sendAll(fd, out);
            break;
        }
        case ModeSilent:
            usleep(1500000);
            break;
        case ModeErrorFirst:
            encodeError(0, SecNotAllowed, &out);
            sendAll(fd, out);
            break;
        case ModeFlood: {
            Event e;
            e.kind = EvSelection;
            e.present = true;
            Secret one;
            encodeEvent(e, &one);
            Secret all;
            for (int i = 0; i < 100; ++i)
                all.insert(all.end(), one.begin(), one.end());
            sendAll(fd, all);
            usleep(300000);
            break;
        }
        case ModeBadRows: {
            readRequest(fd, &seq);
            Secret b2;
            Writer w(&b2);
            w.u32(0);
            w.u32(1000000);
            encodeFrame(MsgReply, seq, b2.data(), b2.size(), &out);
            sendAll(fd, out);
            break;
        }
        case ModeReplyFirst: {
            Response r;
            encodeReply(ReqState, 1, r, &out);
            sendAll(fd, out);
            usleep(300000);
            break;
        }
        case ModeNoHelloSilent:
            usleep(1500000);
            break;
        case ModeOldVersion:
            break;
        }
        const long c = counted;
        if (write(pipefd[1], &c, sizeof c) < 0)
            _exit(1);
        _exit(0);
    }
    close(lfd);
    close(pipefd[1]);
    s.report = pipefd[0];
    return s;
}

long finishServer(Server &s)
{
    long counted = -1;
    struct pollfd pf = {s.report, POLLIN, 0};
    if (poll(&pf, 1, 3000) > 0 && read(s.report, &counted, sizeof counted) != ssize_t(sizeof counted))
        counted = -1;
    kill(s.pid, SIGKILL);
    int st = 0;
    waitpid(s.pid, &st, 0);
    close(s.report);
    unlink(s.path.c_str());
    return counted;
}

std::string tmpPath(const char *name)
{
    char dir[] = "/tmp/kbclientXXXXXX";
    if (!mkdtemp(dir))
        exit(2);
    return std::string(dir) + "/" + name;
}

int stateCall(const std::string &path, const PeerChecker *c, Response *resp, int ms = 3000)
{
    Request r;
    r.type = ReqState;
    return call(path, r, ms, resp, c);
}

void testServers()
{
    Accept ok;
    Reject no;
    Response r;
    // a good exchange; the listener (this process) and the sender of the hello (the child) differ, as with socket activation
    {
        Server s = startServer(tmpPath("a.sock"), ModeReply);
        CHECK(stateCall(s.path, &ok, &r) == CliOk && r.status == 0 && r.state == 2 && r.reason == 2);
        finishServer(s);
    }
    // the squatter: the daemon check fails, and not one byte goes out, whatever the request
    {
        Server s = startServer(tmpPath("b.sock"), ModeCount);
        CHECK(stateCall(s.path, &no, &r) == CliPeerRejected);
        CHECK(finishServer(s) == 0);
    }
    {
        Server s = startServer(tmpPath("b2.sock"), ModeCount);
        Request u;
        u.type = ReqUnlock;
        u.password.assign({'f', 'a', 'k', 'e', '-', 'P', 'w'});
        CHECK(call(s.path, u, 3000, &r, &no) == CliPeerRejected);
        CHECK(finishServer(s) == 0);
    }
    // the system checker refuses this very setup (a child of the test is not the daemon)
    {
        Server s = startServer(tmpPath("c.sock"), ModeCount);
        CHECK(stateCall(s.path, 0, &r) == CliPeerRejected);
        CHECK(finishServer(s) == 0);
    }
    // a server that does not say hello first
    {
        Server s = startServer(tmpPath("d.sock"), ModeReplyFirst);
        CHECK(stateCall(s.path, &ok, &r) == CliBadReply);
        finishServer(s);
    }
    // an error frame instead of the hello is a refusal with its status, still after the identity check
    {
        Server s = startServer(tmpPath("e.sock"), ModeErrorFirst);
        CHECK(stateCall(s.path, &ok, &r) == CliOk && r.status == ResultNotAllowed);
        finishServer(s);
        Server s2 = startServer(tmpPath("e2.sock"), ModeErrorFirst);
        CHECK(stateCall(s2.path, &no, &r) == CliPeerRejected);
        finishServer(s2);
    }
    // garbage, an oversized frame, a closed connection, a wrong sequence, silence, a bad row count
    {
        Server s = startServer(tmpPath("f.sock"), ModeGarbage);
        CHECK(stateCall(s.path, &ok, &r) == CliBadReply);
        finishServer(s);
    }
    {
        Server s = startServer(tmpPath("g.sock"), ModeOversize);
        CHECK(stateCall(s.path, &ok, &r) == CliBadReply);
        finishServer(s);
    }
    // a daemon of another protocol version is no daemon this client can talk to: bad reply, and nothing was sent
    {
        Server s = startServer(tmpPath("v2.sock"), ModeOldVersion);
        CHECK(stateCall(s.path, &ok, &r) == CliBadReply);
        finishServer(s);
    }
    {
        Server s = startServer(tmpPath("h.sock"), ModeCloseAfterHello);
        CHECK(stateCall(s.path, &ok, &r) == CliClosedEarly);
        finishServer(s);
    }
    {
        Server s = startServer(tmpPath("i.sock"), ModeWrongSeq);
        CHECK(stateCall(s.path, &ok, &r) == CliBadReply);
        finishServer(s);
    }
    {
        Server s = startServer(tmpPath("j.sock"), ModeSilent);
        CHECK(stateCall(s.path, &ok, &r, 300) == CliTimeout);
        finishServer(s);
    }
    {
        Server s = startServer(tmpPath("j2.sock"), ModeNoHelloSilent);
        CHECK(stateCall(s.path, &ok, &r, 300) == CliTimeout);
        finishServer(s);
    }
    {
        Server s = startServer(tmpPath("k.sock"), ModeBadRows);
        Request q;
        q.type = ReqSearch;
        q.query = "x";
        q.number = 5;
        CHECK(call(s.path, q, 3000, &r, &ok) == CliBadReply);
        finishServer(s);
    }
    // no socket, a file that is no socket, a directory
    CHECK(stateCall("/tmp/kbclient-no-such-socket", &ok, &r) == CliNoDaemon);
    CHECK(stateCall("", &ok, &r) == CliNoDaemon);
    CHECK(stateCall(std::string(200, 'x'), &ok, &r) == CliNoDaemon);
    {
        const std::string p = tmpPath("plain");
        FILE *f = fopen(p.c_str(), "w");
        if (f) fclose(f);
        CHECK(stateCall(p, &ok, &r) == CliRefused);
        unlink(p.c_str());
    }
    // a request that cannot be built is not sent
    {
        Request bad;
        bad.type = ReqSelect;            // no id
        Server s = startServer(tmpPath("l.sock"), ModeCount);
        CHECK(call(s.path, bad, 1000, &r, &ok) == CliBadReply);
        finishServer(s);
    }
}

// A flood of events is cut off: the connection fails instead of queueing without limit.
void testFlood()
{
    Accept ok;
    Server s = startServer(tmpPath("m.sock"), ModeFlood);
    Connection c(&ok);
    CHECK(c.open(s.path) == CliOk);
    int status = CliOk;
    for (int i = 0; i < 100 && status == CliOk; ++i) {
        struct pollfd pf = {c.fd(), POLLIN, 0};
        if (c.fd() < 0 || poll(&pf, 1, 300) <= 0)
            break;
        status = c.onReadable();
    }
    CHECK(status == CliBadReply && !c.isOpen());
    finishServer(s);
}

// Frames that arrive in small pieces, and two frames in one read, are put together right.
void testFragments()
{
    Accept ok;
    const std::string path = tmpPath("n.sock");
    unlink(path.c_str());
    const int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof a.sun_path, "%s", path.c_str());
    CHECK(bind(lfd, reinterpret_cast<struct sockaddr *>(&a), sizeof a) == 0 && listen(lfd, 2) == 0);
    Connection c(&ok);
    CHECK(c.open(path) == CliOk);
    const int fd = accept(lfd, 0, 0);
    Secret hello, ev;
    encodeHello(&hello);
    Event e;
    e.kind = EvState;
    e.state = 2;
    encodeEvent(e, &ev);
    Secret all = hello;
    all.insert(all.end(), ev.begin(), ev.end());
    all.insert(all.end(), ev.begin(), ev.end());
    int got = 0;
    for (size_t i = 0; i < all.size(); ++i) {
        CHECK(send(fd, all.data() + i, 1, MSG_NOSIGNAL) == 1);
        usleep(1000);
        CHECK(c.onReadable() == CliOk);
        Message m;
        while (c.takeMessage(&m)) {
            Event o;
            CHECK(m.type == MsgEvent && decodeEvent(m.frame(), &o) && o.state == 2);
            ++got;
        }
    }
    CHECK(got == 2 && c.verified());
    close(fd);
    close(lfd);
    unlink(path.c_str());
}

}  // namespace

int main()
{
    testIdentityTable();
    testServers();
    testFlood();
    testFragments();
    return mini::finish();
}
