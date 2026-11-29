// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The daemon's only interface (R-SEC-3, R-SEC-6): one private Unix stream socket. Every request, reply
// and event goes over it; the daemon offers no D-Bus name and exports no object. Protocol and limits:
// docs/daemon-api.md, core/secretproto.h.
//
// The trust of an app connection (R-SEC-11, R-SEC-12) lives here and nowhere else: a flag of the accepted
// connection, set by the master password (an unlock or a proof on that connection) or by the keyboard's
// approval, gone when the connection closes, when the vault locks and with the daemon.
//
// The listening socket normally comes from the user's service manager (socket activation, LISTEN_FDS),
// so the path survives a restart of the daemon and nobody can bind it first. Each accepted peer is
// identified from its credentials and /proc against the caller policy; the daemon says hello first, and
// the kernel attaches its own credentials to that frame, so the client can check who answers.
#ifndef KEEBOARD_SOCKETSERVER_H
#define KEEBOARD_SOCKETSERVER_H

#include "approval.h"
#include "callerpolicy.h"
#include "secretproto.h"

#include <QHash>
#include <QObject>
#include <QString>

class QSocketNotifier;
class QTimer;

namespace keeboard {

class VaultService;

class SocketServer : public QObject {
    Q_OBJECT
public:
    // The policy and the source are not owned and must outlive the server.
    SocketServer(VaultService *service, const CallerPolicy *policy, const ProcessSource *source,
                 QObject *parent = 0);
    ~SocketServer();

    // Serves an already listening socket (the one of the socket unit). Takes the descriptor.
    bool start(int listenFd);
    // Makes the socket itself: directory 0700, socket 0600. For the tests; the daemon never binds.
    bool listenAt(const QString &path);
    // Closes every connection; the listening socket is closed, and removed when listenAt made it.
    void stop();
    bool listening() const { return listenFd_ >= 0; }
    QString socketPath() const { return path_; }

    // The back-off of the service (1 s, doubling to 30 s), fed by wrong passwords, a refused caller, a
    // malformed or unfinished request and a connection whose program changed. It holds back the unlock
    // and the secret requests; the others are not held back. Cleared only by a successful unlock or a
    // value that was handed out.
    bool blocked() const;
    void setReadTimeoutMs(int ms) { readTimeoutMs_ = ms; }
    // Size of the send buffer of every accepted connection, in bytes; 0 keeps the system default. A test
    // makes it small so that a subscriber that never reads falls behind quickly.
    void setSendBufferBytes(int n) { sendBuf_ = n; }
    int connectionCount() const { return conns_.size(); }
    int subscriberCount() const;

    int sessionCount() const;
    // The connections that are trusted now (for the tests).
    int trustedCount() const;

    static const int kMaxConnections = 16;
    // One session, one subscription and a few single requests of one program.
    static const int kMaxPerPeer = 5;
    static const int kMaxSubscribers = 4;
    static const int kMaxSessions = 4;

public slots:
    // Ends a pending approval whose time is over. The timer calls it; tests call it with a fake clock.
    void checkApproval();

private slots:
    void onAccept();
    void onUnlockFinished(quint64 ticket, int result);
    void onSaveFinished(quint64 ticket, int status, const core::Response &answer);
    void onReloadFinished(quint64 ticket);
    void onReloaded();
    void onStateChanged();
    void onSelectionChanged(const QString &id);
    void onCurrentChanged();
    void onTrustRevoked();

private:
    struct Conn {
        int fd;
        pid_t pid;
        ProcessIdentity identity;
        core::Secret buf;       // the request; an unlock holds the master password
        QSocketNotifier *notifier;
        QTimer *timer;
        quint64 ticket;         // an unlock or a save waiting for the key derivation, else 0
        int ticketType;         // the request type a save was started by (the reply carries it), 0 for an unlock
        uint32_t seq;
        bool served;            // a value was handed out
        bool subscribed;
        core::Request *parked;  // a request that waits for a reload of the changed database file
        quint64 reloadTicket;
        quint64 id;             // never used twice, unlike the descriptor
        bool session;           // stays open and takes one request after another
        bool trusted;           // an app connection that the user allowed
    };
    enum Outcome { Neutral, Failure, Success };

    void onReadable(int fd);
    void drop(int fd, Outcome outcome);
    // The request of the connection is answered: a session waits for the next one, any other connection closes.
    void finish(Conn *c, Outcome outcome);
    // An error frame instead of the reply.
    void refuse(Conn *c, int status, Outcome outcome);
    // afterReload: the file was already read again for this request; do not look at it a second time.
    void dispatch(Conn *c, core::Request *req, bool afterReload = false);
    void serveUnlock(Conn *c, core::Request *req);
    void serveProve(Conn *c, core::Request *req);
    void serveApprove(Conn *c);
    void serveAnswer(Conn *c, const core::Request &req);
    Conn *byId(quint64 id) const;
    bool keyboardListening() const;
    // The end of an approval request, to the keyboards and, when given, to the app that asked.
    void endApproval(uint32_t serial, uint32_t outcome, Conn *app);
    void sendEvent(Conn *c, const core::Event &e);
    void sendToKeyboards(const core::Event &e);
    void holdForSave(Conn *c, int type, quint64 ticket);
    void reply(Conn *c, int type, const core::Response &r);
    void sendError(int fd, uint32_t seq, int status);
    void broadcast(const core::Event &e);
    static bool sendAll(int fd, const void *p, size_t n, int timeoutMs);

    VaultService *service_;
    const CallerPolicy *policy_;
    const ProcessSource *source_;
    int listenFd_;
    QSocketNotifier *acceptNotifier_;
    QString path_;
    bool ownsPath_;
    int readTimeoutMs_;
    int sendBuf_;
    QHash<int, Conn *> conns_;
    quint64 nextId_;
    core::ApprovalSlot approval_;
    QTimer *approvalTimer_;
};

}  // namespace keeboard

#endif
