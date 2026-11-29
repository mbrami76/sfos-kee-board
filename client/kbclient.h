// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The client of the daemon's private socket (docs/daemon-api.md). Plain C++11, no Qt: the layout plugin,
// kbctl, the app and the tests all use it, and Qt wrappers on top stay thin.
//
// The client verifies the daemon before it sends anything. The daemon starts with a hello frame; the
// kernel attaches the credentials of the sender to it (SO_PASSCRED), so the process id in them is the
// process that really holds the connection, whatever process created the socket file. With socket
// activation the listening socket is made by the user's service manager, so the pid that SO_PEERCRED
// shows is the service manager, not the daemon: both are checked. A process that bound the path while
// the unit was stopped fails the check, and nothing (above all no master password) is written to it.
#ifndef KEEBOARD_CLIENT_KBCLIENT_H
#define KEEBOARD_CLIENT_KBCLIENT_H

#include "procident.h"
#include "secretproto.h"

#include <deque>
#include <string>
#include <sys/types.h>

namespace keeboard {
namespace client {

// Statuses of the client itself; the daemon's keep their numbers (docs/daemon-api.md).
enum ClientStatus {
    CliOk = 0,
    CliNoDaemon = 100,        // no socket file
    CliRefused = 101,         // a socket file nobody serves, or a connection that cannot start
    CliTimeout = 102,
    CliBadReply = 103,        // not a frame, over the cap, wrong shape, or a flood of events
    CliClosedEarly = 104,     // the daemon closed before a whole reply
    CliPeerRejected = 105     // the other end is not the daemon: nothing was sent
};

const char *kDaemonExe();          // "/usr/bin/sfos-keeboard-daemon"
const char *kDaemonCgroupSuffix(); // "/sfos-keeboard-daemon.service"

// The decision, pure: `sender` is the process the kernel says sent the hello, `listener` the process
// that created the listening socket (SO_PEERCRED). Same user as `ownUid`; the sender runs the daemon
// executable inside the daemon's unit; the listener is the sender itself or the user's service manager.
bool daemonIdentityOk(const core::ProcessIdentity &sender, const core::ProcessIdentity &listener, pid_t senderPid,
                      pid_t listenerPid, uid_t senderUid, uid_t ownUid);

class PeerChecker {
public:
    virtual ~PeerChecker() {}
    // True when the process that sent the hello (`sender`, uid `senderUid`) may be the daemon.
    virtual bool trusted(pid_t sender, uid_t senderUid, pid_t listener) const = 0;
};

// Reads /proc and applies daemonIdentityOk.
class SystemPeerChecker : public PeerChecker {
public:
    bool trusted(pid_t sender, uid_t senderUid, pid_t listener) const override;
};

struct Message {
    int type;
    uint32_t seq;
    core::Secret payload;
    Message() : type(0), seq(0) {}
    // The frame view of the message, valid while the message lives.
    core::Frame frame() const
    {
        core::Frame f = {type, seq, payload.data(), payload.size()};
        return f;
    }
};

// One connection, non-blocking. The caller waits for readiness (poll, QSocketNotifier) on fd() and calls
// onReadable() and onWritable(). Bytes queued with queue() leave only after the daemon is verified.
class Connection {
public:
    // The checker is not owned and must outlive the connection; null uses the system one.
    explicit Connection(const PeerChecker *checker = 0);
    ~Connection();

    // CliOk, CliNoDaemon or CliRefused. The socket is created close-on-exec.
    int open(const std::string &path);
    void close();
    bool isOpen() const { return fd_ >= 0; }
    int fd() const { return fd_; }

    void queue(const core::Secret &bytes);
    bool wantsWrite() const { return verified_ && sent_ < out_.size(); }
    bool verified() const { return verified_; }
    // CliOk or an error. After an error the connection is closed.
    int onWritable();
    int onReadable();
    // The next frame that came after the hello, or false. An error frame and the reply are returned alike.
    bool takeMessage(Message *m);
    // The daemon closed its end (everything it sent was read before this became true).
    bool closedByPeer() const { return eof_; }
    // True once the whole request has been written to the daemon. From then on the daemon may act on it
    // whether or not a reply ever comes; before that it cannot have.
    bool requestSent() const { return requestSent_; }

    static const size_t kMaxPendingMessages = 64;

private:
    int fail(int status);
    int verifyFirst(pid_t sender, uid_t uid);

    const PeerChecker *checker_;
    SystemPeerChecker system_;
    int fd_;
    pid_t listener_;
    bool verified_, eof_, haveCreds_, requestSent_;
    core::ProcessIdentity senderId_;
    pid_t senderPid_;
    core::Secret in_, out_;
    size_t sent_;
    std::deque<Message> messages_;
};

// The daemon status that an error frame stands for, in the status space of the request.
int statusFromError(int reqType, int secretStatus);

// One request and its reply, blocking, with an overall timeout. For kbctl and the tests. On success
// *status is 0 and *resp is filled; resp->status is the daemon's own status (0 or not). A failure of
// the client gives its status (100 and up) and leaves resp alone.
int call(const std::string &path, const core::Request &req, int timeoutMs, core::Response *resp,
         const PeerChecker *checker = 0);

// A session of the app (R-SEC-11): one connection that stays open, takes one request after another and
// carries the trust the user gave it. Blocking, for the tools and the tests; the app drives a Connection
// from its event loop. Closing it ends the trust.
class Session {
public:
    // The checker is not owned and must outlive the session; null uses the system one.
    explicit Session(const PeerChecker *checker = 0) : conn_(checker), seq_(0) {}
    // CliOk when the daemon answered `session`; *status is its answer (0: the session is open).
    int open(const std::string &path, int timeoutMs, int *status);
    // One request and its reply. Events that arrive meanwhile are kept for nextEvent().
    int call(const core::Request &req, int timeoutMs, core::Response *resp);
    // The next event of this session; CliTimeout when none comes in time.
    int nextEvent(int timeoutMs, core::Event *e);
    void close() { conn_.close(); }
    bool isOpen() const { return conn_.isOpen(); }

private:
    Connection conn_;
    uint32_t seq_;
    std::deque<core::Event> events_;
};

}  // namespace client
}  // namespace keeboard

#endif
