// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "kbclient.h"
#include "argcheck.h"

#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

namespace keeboard {
namespace client {

using namespace core;

const char *kDaemonExe() { return "/usr/bin/sfos-keeboard-daemon"; }
const char *kDaemonCgroupSuffix() { return "/sfos-keeboard-daemon.service"; }

namespace {

const char *const kSystemdExe = "/usr/lib/systemd/systemd";

int64_t nowMs()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return int64_t(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

}  // namespace

bool daemonIdentityOk(const ProcessIdentity &sender, const ProcessIdentity &listener, pid_t senderPid,
                      pid_t listenerPid, uid_t senderUid, uid_t ownUid)
{
    if (!sender.valid || senderUid != ownUid)
        return false;
    // The daemon is not dumpable (R-SEC-5), so its executable is hidden from the user's own processes:
    // an executable that is empty is the expected case and the unit's group decides (only the service
    // manager can put a process into it); an executable that can be read must be the daemon's.
    if (!(sender.exe.empty() || sender.exe == kDaemonExe()) || !endsWith(sender.cgroup, kDaemonCgroupSuffix()))
        return false;
    // The socket was made by the daemon itself (it bound the path), or by the user's service manager
    // (socket activation). Anyone else made the socket file and passed the connection on: refuse.
    if (listenerPid == senderPid)
        return true;
    return listener.valid && listener.exe == kSystemdExe && endsWith(listener.cgroup, "/init.scope");
}

bool SystemPeerChecker::trusted(pid_t sender, uid_t senderUid, pid_t listener) const
{
    const ProcessIdentity s = readProcessIdentity(sender);
    const ProcessIdentity l = listener == sender ? s : readProcessIdentity(listener);
    return daemonIdentityOk(s, l, sender, listener, senderUid, geteuid());
}

Connection::Connection(const PeerChecker *checker)
    : checker_(checker ? checker : &system_), fd_(-1), listener_(0), verified_(false), eof_(false),
      haveCreds_(false), requestSent_(false), senderPid_(0), sent_(0)
{
}

Connection::~Connection()
{
    close();
}

void Connection::close()
{
    if (fd_ >= 0)
        ::close(fd_);
    fd_ = -1;
    verified_ = eof_ = haveCreds_ = requestSent_ = false;
    wipeMem(in_.data(), in_.size());
    wipeMem(out_.data(), out_.size());
    in_.clear();
    out_.clear();
    sent_ = 0;
    messages_.clear();
}

int Connection::open(const std::string &path)
{
    close();
    struct sockaddr_un addr;
    if (path.empty() || path.size() >= sizeof addr.sun_path)
        return CliNoDaemon;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path.data(), path.size());
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return CliRefused;
    // Before the connect: the daemon's hello must carry its credentials.
    const int on = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &on, sizeof on) != 0) {
        ::close(fd);
        return CliRefused;
    }
    if (connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof addr) != 0) {
        const int e = errno;
        ::close(fd);
        return e == ENOENT || e == ENOTDIR ? CliNoDaemon : CliRefused;
    }
    struct ucred cred;
    socklen_t len = sizeof cred;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        ::close(fd);
        return CliRefused;
    }
    fd_ = fd;
    listener_ = cred.pid;
    return CliOk;
}

void Connection::queue(const Secret &bytes)
{
    out_.insert(out_.end(), bytes.begin(), bytes.end());
}

int Connection::fail(int status)
{
    close();
    return status;
}

int Connection::onWritable()
{
    if (fd_ < 0)
        return CliClosedEarly;
    if (!verified_)
        return CliOk;
    // The process that was verified must still be the one on the other end of the socket.
    if (sent_ == 0 && !out_.empty()) {
        const ProcessIdentity now = readProcessIdentity(senderPid_);
        if (now.valid && now != senderId_)
            return fail(CliPeerRejected);
        if (!now.valid) {
            // The daemon is gone: nothing is written to a connection that nobody holds; what it said
            // before it left is still read.
            wipeMem(out_.data(), out_.size());
            out_.clear();
            return CliOk;
        }
    }
    while (sent_ < out_.size()) {
        const ssize_t w = send(fd_, out_.data() + sent_, out_.size() - sent_, MSG_NOSIGNAL);
        if (w > 0) {
            sent_ += size_t(w);
            continue;
        }
        if (w < 0 && errno == EINTR)
            continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return CliOk;
        // The daemon may have refused and closed before it read the request: what it said first is still
        // there to read. The rest of the request is dropped; the read side ends the exchange.
        break;
    }
    if (!out_.empty() && sent_ == out_.size())
        requestSent_ = true;
    // What was sent is overwritten at once: it may be a master password.
    wipeMem(out_.data(), out_.size());
    out_.clear();
    sent_ = 0;
    return CliOk;
}

int Connection::verifyFirst(pid_t sender, uid_t uid)
{
    if (!checker_->trusted(sender, uid, listener_))
        return CliPeerRejected;
    senderPid_ = sender;
    senderId_ = readProcessIdentity(sender);
    verified_ = true;
    return CliOk;
}

int Connection::onReadable()
{
    if (fd_ < 0)
        return CliClosedEarly;
    for (;;) {
        uint8_t buf[4096];
        struct iovec iov = {buf, sizeof buf};
        char control[CMSG_SPACE(sizeof(struct ucred))];
        struct msghdr msg;
        memset(&msg, 0, sizeof msg);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof control;
        const ssize_t n = recvmsg(fd_, &msg, MSG_CMSG_CLOEXEC);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        if (n < 0)
            return fail(CliClosedEarly);
        if (n == 0) {
            eof_ = true;
            break;
        }
        if (!verified_) {
            pid_t pid = 0;
            uid_t uid = 0;
            bool have = false;
            for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
                if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS &&
                    c->cmsg_len >= CMSG_LEN(sizeof(struct ucred))) {
                    struct ucred cred;
                    memcpy(&cred, CMSG_DATA(c), sizeof cred);
                    pid = cred.pid;
                    uid = cred.uid;
                    have = true;
                }
            }
            if (!have || verifyFirst(pid, uid) != CliOk) {
                wipeMem(buf, sizeof buf);
                return fail(CliPeerRejected);
            }
        }
        if (in_.size() + size_t(n) > kFrameHeaderBytes + kMaxReplyPayload) {
            wipeMem(buf, sizeof buf);
            return fail(CliBadReply);
        }
        in_.insert(in_.end(), buf, buf + n);
        wipeMem(buf, sizeof buf);
        // Whole frames out of the buffer. The first one is the hello or an error frame.
        for (;;) {
            Frame f;
            size_t used = 0;
            const ParseResult r = parseFrame(in_.data(), in_.size(), kMaxReplyPayload, &f, &used);
            if (r == ParseNeedMore)
                break;
            if (r == ParseBad)
                return fail(CliBadReply);
            if (!haveCreds_) {
                haveCreds_ = true;
                if (f.type == MsgHello) {
                    if (!decodeHello(f))
                        return fail(CliBadReply);
                    in_.erase(in_.begin(), in_.begin() + used);
                    continue;
                }
                if (f.type != MsgError)
                    return fail(CliBadReply);
            }
            if (messages_.size() >= kMaxPendingMessages)
                return fail(CliBadReply);
            Message m;
            m.type = f.type;
            m.seq = f.seq;
            m.payload.assign(f.payload, f.payload + f.length);
            messages_.push_back(m);
            wipeMem(in_.data(), used);
            in_.erase(in_.begin(), in_.begin() + used);
        }
    }
    if (eof_ && !haveCreds_ && messages_.empty())
        return fail(CliClosedEarly);
    return CliOk;
}

bool Connection::takeMessage(Message *m)
{
    if (messages_.empty())
        return false;
    *m = messages_.front();
    messages_.pop_front();
    return true;
}

int statusFromError(int reqType, int secretStatus)
{
    if (isSecretRequest(reqType))
        return secretStatus;
    switch (secretStatus) {
    case SecBusy: return ResultBusy;
    case SecNotAllowed: return ResultNotAllowed;
    case SecLocked: return ResultLocked;
    case SecBadRequest: return ResultBadArgument;
    case SecNotTrusted: return ResultNotTrusted;
    default: return ResultUnsupported;
    }
}

namespace {

// Moves bytes until a whole message is there, the daemon closes, or the time `end` is reached.
int waitMessage(Connection &c, int64_t end, Message *m)
{
    for (;;) {
        if (c.takeMessage(m))
            return CliOk;
        if (!c.isOpen() || c.closedByPeer())
            return CliClosedEarly;
        const int64_t left = end - nowMs();
        if (left <= 0)
            return CliTimeout;
        struct pollfd pf;
        pf.fd = c.fd();
        pf.events = POLLIN | (c.wantsWrite() ? POLLOUT : 0);
        pf.revents = 0;
        const int pr = poll(&pf, 1, int(left));
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr <= 0)
            return CliTimeout;
        int s = CliOk;
        if (pf.revents & POLLOUT)
            s = c.onWritable();
        if (s == CliOk && (pf.revents & (POLLIN | POLLHUP | POLLERR)))
            s = c.onReadable();
        // The verified connection may now have something to send although the socket did not report it.
        if (s == CliOk && c.wantsWrite())
            s = c.onWritable();
        if (s != CliOk)
            return s;
    }
}

// The answer a message holds for the request `type` sent as `seq`; false for anything else.
bool answerOf(const Message &m, int type, uint32_t seq, Response *resp)
{
    // A refusal before a request was read carries sequence 0.
    if (m.seq != seq && !(m.type == MsgError && m.seq == 0))
        return false;
    const Frame f = m.frame();
    if (f.type == MsgError) {
        int s = 0;
        if (!decodeError(f, &s))
            return false;
        *resp = Response();
        resp->status = statusFromError(type, s);
        return true;
    }
    Response r;
    if (!decodeReply(type, f, &r))
        return false;
    *resp = r;
    return true;
}

int sendRequest(Connection &c, const Request &req, uint32_t seq)
{
    Secret frame;
    if (!encodeRequest(req, seq, &frame))
        return CliBadReply;
    c.queue(frame);
    wipeMem(frame.data(), frame.size());
    // A connection that is verified already writes at once; a new one waits for the hello.
    return c.wantsWrite() ? c.onWritable() : int(CliOk);
}

}  // namespace

int call(const std::string &path, const Request &req, int timeoutMs, Response *resp, const PeerChecker *checker)
{
    Connection c(checker);
    const int o = c.open(path);
    if (o != CliOk)
        return o;
    const int s = sendRequest(c, req, 1);
    if (s != CliOk)
        return s;
    Message m;
    const int w = waitMessage(c, nowMs() + timeoutMs, &m);
    if (w != CliOk)
        return w;
    return answerOf(m, req.type, 1, resp) ? int(CliOk) : int(CliBadReply);
}

int Session::open(const std::string &path, int timeoutMs, int *status)
{
    events_.clear();
    seq_ = 0;
    const int o = conn_.open(path);
    if (o != CliOk)
        return o;
    Request req;
    req.type = ReqSession;
    Response r;
    const int s = call(req, timeoutMs, &r);
    if (s != CliOk)
        return s;
    *status = r.status;
    return CliOk;
}

int Session::call(const Request &req, int timeoutMs, Response *resp)
{
    if (!conn_.isOpen())
        return CliClosedEarly;
    const uint32_t seq = ++seq_;
    const int s = sendRequest(conn_, req, seq);
    if (s != CliOk)
        return s;
    const int64_t end = nowMs() + timeoutMs;
    for (;;) {
        Message m;
        const int w = waitMessage(conn_, end, &m);
        if (w != CliOk) {
            conn_.close();      // a reply that may still come would be taken for the next one
            return w;
        }
        if (m.type == MsgEvent) {
            Event e;
            if (!decodeEvent(m.frame(), &e)) {
                conn_.close();
                return CliBadReply;
            }
            events_.push_back(e);
            continue;
        }
        if (!answerOf(m, req.type, seq, resp)) {
            conn_.close();
            return CliBadReply;
        }
        return CliOk;
    }
}

int Session::nextEvent(int timeoutMs, Event *e)
{
    if (!events_.empty()) {
        *e = events_.front();
        events_.pop_front();
        return CliOk;
    }
    Message m;
    const int w = waitMessage(conn_, nowMs() + timeoutMs, &m);
    if (w != CliOk)
        return w;
    if (m.type != MsgEvent || !decodeEvent(m.frame(), e)) {
        conn_.close();
        return CliBadReply;
    }
    return CliOk;
}

}  // namespace client
}  // namespace keeboard
