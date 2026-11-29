// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "socketserver.h"
#include "appident.h"
#include "argcheck.h"
#include "vaultservice.h"

#include <QDir>
#include <QFileInfo>
#include <QSocketNotifier>
#include <QTimer>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <memory>

#include <openssl/crypto.h>

namespace keeboard {

using namespace core;

namespace {

// Creates `path` and the parents that are missing, each 0700.
bool makePrivateDir(const QString &path)
{
    QStringList parts = path.split(QLatin1Char('/'), QString::SkipEmptyParts);
    QString cur;
    for (int i = 0; i < parts.size(); ++i) {
        cur += QLatin1Char('/') + parts[i];
        // Only the last two levels are ours; the ones above (/run/user/<uid>) exist already.
        if (QFileInfo(cur).isDir() && i < parts.size() - 2)
            continue;
        if (mkdir(cur.toLocal8Bit().constData(), 0700) != 0 && errno != EEXIST)
            return false;
        if (i >= parts.size() - 2 && chmod(cur.toLocal8Bit().constData(), 0700) != 0)
            return false;
    }
    return true;
}

// The text of a row, cut at a character boundary to what the wire allows, with the marks that still
// fall inside it. Marks are pairs of UTF-16 start and length.
std::string clipText(const QString &text, size_t maxBytes, const QVariantList &marks, std::vector<uint16_t> *out)
{
    QByteArray u = text.toUtf8();
    int utf16 = text.size();
    if (size_t(u.size()) > maxBytes) {
        int n = int(maxBytes);
        while (n > 0 && (static_cast<unsigned char>(u[n]) & 0xC0) == 0x80)
            --n;
        u.truncate(n);
        utf16 = QString::fromUtf8(u).size();
    }
    out->clear();
    for (int i = 0; i + 1 < marks.size(); i += 2) {
        const int start = marks[i].toInt(), len = marks[i + 1].toInt();
        if (start >= 0 && len > 0 && start + len <= utf16 && start <= 65535 && len <= 65535)
            out->push_back(uint16_t(start)), out->push_back(uint16_t(len));
    }
    return std::string(u.constData(), size_t(u.size()));
}

Row toRow(const QVariantMap &m)
{
    Row r;
    std::vector<uint16_t> none;
    r.id = clipText(m.value(QStringLiteral("id")).toString(), kMaxRowId, QVariantList(), &none);
    r.title = clipText(m.value(QStringLiteral("title")).toString(), kMaxRowText,
                       m.value(QStringLiteral("titleMarks")).toList(), &r.titleMarks);
    r.username = clipText(m.value(QStringLiteral("username")).toString(), kMaxRowText,
                          m.value(QStringLiteral("usernameMarks")).toList(), &r.usernameMarks);
    r.icon = clipText(m.value(QStringLiteral("icon")).toString(), kMaxRowId, QVariantList(), &none);
    r.matchField = clipText(m.value(QStringLiteral("matchField")).toString(), kMaxRowField, QVariantList(), &none);
    r.matchLabel = clipText(m.value(QStringLiteral("matchLabel")).toString(), kMaxRowText, QVariantList(), &none);
    r.forThisApp = m.value(QStringLiteral("forThisApp")).toBool();
    r.recent = m.value(QStringLiteral("recent")).toBool();
    return r;
}

void toRows(const QList<QVariantMap> &in, std::vector<Row> *out)
{
    out->clear();
    for (int i = 0; i < in.size() && out->size() < kMaxRows; ++i)
        out->push_back(toRow(in[i]));
}

}  // namespace

SocketServer::SocketServer(VaultService *service, const CallerPolicy *policy, const ProcessSource *source,
                           QObject *parent)
    : QObject(parent), service_(service), policy_(policy), source_(source), listenFd_(-1),
      acceptNotifier_(0), ownsPath_(false), readTimeoutMs_(2000), sendBuf_(0), nextId_(0),
      approval_(service->clock()), approvalTimer_(new QTimer(this))
{
    approvalTimer_->setSingleShot(true);
    connect(approvalTimer_, &QTimer::timeout, this, &SocketServer::checkApproval);
    connect(service, &VaultService::trustRevoked, this, &SocketServer::onTrustRevoked);
    connect(service, SIGNAL(unlockFinished(quint64, int)), this, SLOT(onUnlockFinished(quint64, int)));
    connect(service, &VaultService::saveFinished, this, &SocketServer::onSaveFinished);
    connect(service, &VaultService::reloadFinished, this, &SocketServer::onReloadFinished);
    connect(service, &VaultService::reloaded, this, &SocketServer::onReloaded);
    connect(service, SIGNAL(stateChanged(QString, QString)), this, SLOT(onStateChanged()));
    connect(service, SIGNAL(selectionChanged(QString)), this, SLOT(onSelectionChanged(QString)));
    connect(service, SIGNAL(currentChanged()), this, SLOT(onCurrentChanged()));
}

SocketServer::~SocketServer()
{
    stop();
}

bool SocketServer::blocked() const
{
    return service_->backoff().blocked();
}

int SocketServer::subscriberCount() const
{
    int n = 0;
    for (QHash<int, Conn *>::const_iterator it = conns_.begin(); it != conns_.end(); ++it)
        n += it.value()->subscribed ? 1 : 0;
    return n;
}

int SocketServer::sessionCount() const
{
    int n = 0;
    for (QHash<int, Conn *>::const_iterator it = conns_.begin(); it != conns_.end(); ++it)
        n += it.value()->session ? 1 : 0;
    return n;
}

int SocketServer::trustedCount() const
{
    int n = 0;
    for (QHash<int, Conn *>::const_iterator it = conns_.begin(); it != conns_.end(); ++it)
        n += it.value()->trusted ? 1 : 0;
    return n;
}

bool SocketServer::start(int listenFd)
{
    stop();
    if (listenFd < 0)
        return false;
    const int fl = fcntl(listenFd, F_GETFL);
    if (fl < 0 || fcntl(listenFd, F_SETFL, fl | O_NONBLOCK) != 0 || fcntl(listenFd, F_SETFD, FD_CLOEXEC) != 0) {
        close(listenFd);
        return false;
    }
    listenFd_ = listenFd;
    ownsPath_ = false;
    acceptNotifier_ = new QSocketNotifier(listenFd_, QSocketNotifier::Read, this);
    connect(acceptNotifier_, SIGNAL(activated(int)), this, SLOT(onAccept()));
    return true;
}

bool SocketServer::listenAt(const QString &path)
{
    stop();
    const int slash = path.lastIndexOf(QLatin1Char('/'));
    if (slash <= 0 || !makePrivateDir(path.left(slash)))
        return false;
    const QByteArray p = path.toLocal8Bit();
    struct sockaddr_un addr;
    if (size_t(p.size()) >= sizeof addr.sun_path)
        return false;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, p.constData(), size_t(p.size()));
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    unlink(p.constData());
    const mode_t old = umask(0177);
    const int b = bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof addr);
    umask(old);
    if (b != 0 || chmod(p.constData(), 0600) != 0 || listen(fd, 8) != 0) {
        close(fd);
        unlink(p.constData());
        return false;
    }
    if (!start(fd))
        return false;
    path_ = path;
    ownsPath_ = true;
    return true;
}

void SocketServer::stop()
{
    const QList<int> fds = conns_.keys();
    for (int i = 0; i < fds.size(); ++i)
        drop(fds[i], Neutral);
    if (acceptNotifier_) {
        delete acceptNotifier_;
        acceptNotifier_ = 0;
    }
    if (listenFd_ >= 0) {
        close(listenFd_);
        listenFd_ = -1;
        if (ownsPath_)
            unlink(path_.toLocal8Bit().constData());
    }
    ownsPath_ = false;
}

void SocketServer::sendError(int fd, uint32_t seq, int status)
{
    Secret out;
    encodeError(seq, status, &out);
    sendAll(fd, out.data(), out.size(), 200);
}

void SocketServer::onAccept()
{
    for (;;) {
        const int fd = accept4(listenFd_, 0, 0, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0)
            return;
        struct ucred cred;
        socklen_t len = sizeof cred;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
            close(fd);
            continue;
        }
        if (sendBuf_ > 0)
            setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sendBuf_, sizeof sendBuf_);
        int perPeer = 0;
        for (QHash<int, Conn *>::const_iterator it = conns_.begin(); it != conns_.end(); ++it)
            perPeer += it.value()->pid == cred.pid ? 1 : 0;
        if (conns_.size() >= kMaxConnections || perPeer >= kMaxPerPeer) {
            sendError(fd, 0, SecBusy);
            close(fd);
            continue;
        }
        // Who is calling: the same user and a program of the table. The identity is read now and
        // again before the answer; a pid that was reused in between gives another identity.
        const ProcessIdentity id = source_->read(cred.pid);
        if (!policy_->allowed(id, cred.uid, geteuid())) {
            sendError(fd, 0, SecNotAllowed);
            close(fd);
            service_->backoff().failure();
            continue;
        }
        // The hello: the kernel attaches this process's credentials to it, which is how the client
        // checks that it is talking to the daemon and not to whoever made the socket file.
        Secret hello;
        encodeHello(&hello);
        if (!sendAll(fd, hello.data(), hello.size(), 200)) {
            close(fd);
            continue;
        }
        Conn *c = new Conn;
        c->fd = fd;
        c->pid = cred.pid;
        c->identity = id;
        c->ticket = 0;
        c->ticketType = 0;
        c->seq = 0;
        c->served = false;
        c->subscribed = false;
        c->parked = 0;
        c->reloadTicket = 0;
        c->id = ++nextId_;
        c->session = false;
        c->trusted = false;
        c->notifier = new QSocketNotifier(fd, QSocketNotifier::Read, this);
        c->timer = new QTimer(this);
        c->timer->setSingleShot(true);
        conns_.insert(fd, c);
        connect(c->notifier, &QSocketNotifier::activated, this, [this](int f) { onReadable(f); });
        connect(c->timer, &QTimer::timeout, this, [this, fd] { drop(fd, Failure); });
        c->timer->start(readTimeoutMs_);
    }
}

void SocketServer::onReadable(int fd)
{
    QHash<int, Conn *>::iterator it = conns_.find(fd);
    if (it == conns_.end())
        return;
    Conn *c = it.value();
    const size_t cap = kFrameHeaderBytes + kMaxRequestPayload + 1;
    uint8_t chunk[kFrameHeaderBytes + kMaxRequestPayload + 1];
    const ssize_t n = recv(fd, chunk, cap, 0);
    struct Wipe {
        uint8_t *p;
        size_t n;
        ~Wipe() { OPENSSL_cleanse(p, n); }
    } wipeChunk = {chunk, cap};
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    if (n <= 0) {
        // A subscriber or an idle session that leaves is normal; a connection that closes before a whole
        // request is not.
        drop(fd, c->subscribed || (c->session && c->buf.empty()) ? Neutral : Failure);
        return;
    }
    if (c->subscribed) {
        drop(fd, Failure);      // a subscriber sends nothing after its request
        return;
    }
    c->buf.insert(c->buf.end(), chunk, chunk + n);
    OPENSSL_cleanse(chunk, size_t(n));
    Frame f;
    size_t used = 0;
    const ParseResult r = parseFrame(c->buf.data(), c->buf.size(), kMaxRequestPayload, &f, &used);
    if (r == ParseNeedMore) {
        // An idle session has no time limit; a request that has begun does.
        if (c->session && !c->timer->isActive())
            c->timer->start(readTimeoutMs_);
        return;
    }
    Request req;
    if (r == ParseBad || used != c->buf.size() || f.type == MsgReply || !decodeRequest(f, &req)) {
        sendError(fd, r == ParseOk ? f.seq : 0, SecBadRequest);
        drop(fd, Failure);
        return;
    }
    c->seq = f.seq;
    c->notifier->setEnabled(false);
    c->timer->stop();
    // The password, if any, is in `req` now; the frame buffer is overwritten at once.
    OPENSSL_cleanse(c->buf.data(), c->buf.size());
    c->buf.clear();
    // The program must still be the one that connected.
    // No answer at all: neither a value nor a status leaks to whoever holds the pid now.
    if (source_->read(c->pid) != c->identity) {
        drop(fd, Failure);
        return;
    }
    dispatch(c, &req);
}

void SocketServer::reply(Conn *c, int type, const Response &r)
{
    Secret out;
    encodeReply(type, c->seq, r, &out);
    sendAll(c->fd, out.data(), out.size(), readTimeoutMs_);
    // Overwritten once the write has returned, whatever it said; the buffer also wipes on release.
    OPENSSL_cleanse(out.data(), out.size());
}

namespace {

// The requests that read vault content: the file is compared with the open copy before they are served. The
// requests that write (set-title, set-part, keegen, remember-app, app-set, app-act) are not listed: their save
// reads the file again itself, merges what does not clash and answers a clash with the conflict outcomes, which a
// reload before them would hide.
bool readsVault(int type)
{
    switch (type) {
    case ReqSearch: case ReqSelect: case ReqGetSelection: case ReqRecent: case ReqRebuildIndex: case ReqEntryCount:
    case ReqUsernameChoices: case ReqRememberedApps:
    case ReqUsername: case ReqPassword: case ReqTotp: case ReqField: case ReqEntryFields:
    case ReqAppList: case ReqAppGet: case ReqAppGroups: case ReqAppReveal:
        return true;
    default:
        return false;
    }
}

}  // namespace

void SocketServer::dispatch(Conn *c, Request *req, bool afterReload)
{
    const int fd = c->fd;
    const int type = req->type;
    Response r;
    // The app's entry requests are for the app's caller row alone (T11): the keyboard host, a debug tool and any
    // other caller are refused each of them, and the refusal feeds the back-off like a refused caller.
    // The answer to an approval request is the keyboard's alone (R-SEC-12).
    if ((isAppRequest(type) && !policy_->isApp(c->identity)) ||
        (isKeyboardRequest(type) && !policy_->isKeyboard(c->identity))) {
        sendError(fd, c->seq, SecNotAllowed);
        drop(fd, Failure);
        return;
    }
    // A proof and an approval belong to a connection that stays; a session is one already.
    if (((type == ReqProve || type == ReqApprove) && !c->session) ||
        (c->session && (type == ReqSession || type == ReqSubscribe))) {
        sendError(fd, c->seq, SecBadRequest);
        drop(fd, Failure);
        return;
    }
    // Back-off: wrong passwords and refused callers hold back the requests that could be guessed at.
    if ((type == ReqUnlock || type == ReqProve || isSecretRequest(type)) && service_->backoff().blocked()) {
        refuse(c, SecBusy, Neutral);
        return;
    }
    // R-SEC-11: an app connection that the user has not allowed gets no value and changes nothing in the
    // vault. A request that waited for a reload comes through here again, so a lock in between counts.
    if (policy_->isApp(c->identity) && !c->trusted && !untrustedMayUse(type)) {
        refuse(c, service_->state() == StateUnlocked ? SecNotTrusted : SecLocked, Neutral);
        return;
    }
    // One stat per request. A changed file is read again on a worker; the request waits and then goes on with
    // the fresh copy (a reload that fails leaves the old copy, or locks, and the request is answered as usual).
    if (!afterReload && readsVault(type)) {
        quint64 ticket = 0;
        if (service_->startReloadIfChanged(&ticket)) {
            c->parked = new Request(*req);
            c->reloadTicket = ticket;
            c->timer->start(60000);
            return;
        }
    }
    switch (type) {
    case ReqUnlock:
        serveUnlock(c, req);
        return;
    case ReqProve:
        serveProve(c, req);
        return;
    case ReqApprove:
        serveApprove(c);
        return;
    case ReqAnswerApproval:
        serveAnswer(c, *req);
        return;
    case ReqSession:
        if (sessionCount() >= kMaxSessions) {
            sendError(fd, c->seq, SecBusy);
            drop(fd, Neutral);
            return;
        }
        c->session = true;
        reply(c, type, r);
        finish(c, Neutral);
        return;
    case ReqSubscribe:
        if (subscriberCount() >= kMaxSubscribers) {
            sendError(fd, c->seq, SecBusy);
            drop(fd, Neutral);
            return;
        }
        c->subscribed = true;
        c->notifier->setEnabled(true);    // to see the peer leave
        reply(c, type, r);
        // A keyboard that arrives while an app waits for an answer hears of the request.
        if (approval_.pending() && policy_->isKeyboard(c->identity)) {
            Event e;
            e.kind = EvApprovalRequest;
            e.serial = approval_.serial();
            e.code = approval_.code();
            e.seconds = approval_.secondsLeft();
            sendEvent(c, e);
        }
        return;
    case ReqState:
        r.state = uint32_t(service_->state());
        r.reason = uint32_t(service_->machine().reason());
        break;
    case ReqLock:
        service_->lock();
        break;
    case ReqSearch: {
        QList<QVariantMap> rows;
        r.status = service_->search(QString::fromUtf8(req->query.c_str(), int(req->query.size())),
                                    // The app that ranks the rows is the one the daemon recognised, not what the
                                    // request says (R-SEL-7): the field stays on the wire and is ignored.
                                    service_->appCommand(),
                                    int(std::min<uint32_t>(req->number, 1000)), &rows);
        toRows(rows, &r.rows);
        break;
    }
    case ReqRecent: {
        QList<QVariantMap> rows;
        r.status = service_->recent(int(std::min<uint32_t>(req->number, 1000)), &rows);
        toRows(rows, &r.rows);
        break;
    }
    case ReqSelect:
        r.status = service_->select(QString::fromUtf8(req->id.c_str(), int(req->id.size())));
        break;
    case ReqClearSelection:
        service_->clearSelection();
        break;
    case ReqGetSelection: {
        const QVariantMap m = service_->selection();
        r.present = !m.isEmpty();
        if (r.present) {
            std::vector<uint16_t> none;
            r.id = clipText(m.value(QStringLiteral("id")).toString(), kMaxRowId, QVariantList(), &none);
            r.title = clipText(m.value(QStringLiteral("title")).toString(), kMaxRowText, QVariantList(), &none);
            r.username = clipText(m.value(QStringLiteral("username")).toString(), kMaxRowText, QVariantList(), &none);
            r.hasTotp = m.value(QStringLiteral("hasTotp")).toBool();
            r.draft = m.value(QStringLiteral("draft")).toBool();
            r.saved = m.value(QStringLiteral("saved")).toBool();
            r.hasUsername = m.value(QStringLiteral("hasUsername")).toBool();
            r.hasPassword = m.value(QStringLiteral("hasPassword")).toBool();
            r.pending = m.value(QStringLiteral("pending")).toBool();
            r.pendingConflict = m.value(QStringLiteral("pendingConflict")).toBool();
        }
        break;
    }
    case ReqNewDraft: {
        QString id;
        r.status = service_->newDraft(QString::fromUtf8(req->title.c_str(), int(req->title.size())),
                                      QString::fromUtf8(req->app.c_str(), int(req->app.size())), &id);
        r.id = id.toUtf8().toStdString();
        break;
    }
    case ReqSetTitle: {
        quint64 ticket = 0;
        r.status = service_->startSetTitle(QString::fromUtf8(req->id.c_str(), int(req->id.size())),
                                           QString::fromUtf8(req->title.c_str(), int(req->title.size())), &ticket);
        if (ticket) {
            holdForSave(c, type, ticket);
            return;
        }
        break;
    }
    case ReqUsernameChoices: {
        QString def;
        QStringList frequent;
        r.status = service_->usernameChoices(&def, &frequent);
        r.text = def.toUtf8().toStdString();
        for (int i = 0; i < frequent.size(); ++i)
            r.choices.push_back(frequent[i].toUtf8().toStdString());
        break;
    }
    case ReqSetPart: case ReqKeeGen: {
        // The value stays in wiping buffers: from the request to the vault, and from the generator to the
        // reply. A value that is handed out here (a generated password) does not clear the back-off: it is
        // not a vault secret, and the clearing is for a guesser's penalty.
        quint64 ticket = 0;
        const int st = type == ReqSetPart ? service_->startCapture(*req, &r, &ticket)
                                          : service_->startKeegen(*req, &r, &ticket);
        r.status = st;
        if (ticket) {
            // A save: the key derivation runs on a worker and the connection waits for its end, while the
            // daemon goes on serving the others.
            holdForSave(c, type, ticket);
            return;
        }
        break;
    }
    case ReqSetAppContext: {
        bool recognised = false, never = false;
        QString display;
        r.status = service_->setAppContext(long(req->number), req->flags, &recognised, &display, &never);
        r.present = recognised;
        r.neverApp = never;
        const QByteArray u = display.toUtf8();
        r.text.assign(u.constData(), size_t(u.size()));
        break;
    }
    case ReqNeverList: {
        QStringList names;
        r.status = service_->neverList(&names);
        for (int i = 0; i < names.size() && r.names.size() < kMaxNames; ++i)
            r.names.push_back(names[i].toUtf8().toStdString());
        break;
    }
    case ReqNeverEdit:
        r.status = req->number == kAppAdd ? service_->neverAdd()
                                          : service_->neverRemove(QString::fromUtf8(req->name.c_str(), int(req->name.size())));
        break;
    case ReqRememberApp: {
        quint64 ticket = 0;
        r.status = service_->startRememberApp(req->number, QString::fromUtf8(req->id.c_str(), int(req->id.size())),
                                              QString::fromUtf8(req->name.c_str(), int(req->name.size())), &ticket);
        if (ticket) {
            holdForSave(c, type, ticket);
            return;
        }
        break;
    }
    case ReqRememberedApps: {
        int total = 0;
        r.status = service_->rememberedApps(int(kMaxLinks), &r.links, &total);
        r.number = uint32_t(total);
        break;
    }
    case ReqAppList: {
        uint32_t total = 0;
        r.status = service_->appList(req->flags, QString::fromUtf8(req->query.c_str(), int(req->query.size())),
                                     req->offset, req->number, &r.appRows, &total);
        r.number = total;
        break;
    }
    case ReqAppGet:
        r.status = service_->appGet(req->id, &r.detail);
        break;
    case ReqAppGroups:
        r.status = service_->appGroups(&r.groupRows);
        break;
    case ReqAppSet: {
        quint64 ticket = 0;
        r.status = service_->startAppSet(*req, &r, &ticket);
        if (ticket) {
            holdForSave(c, type, ticket);
            return;
        }
        break;
    }
    case ReqAppAct: {
        quint64 ticket = 0;
        r.status = service_->startAppAct(*req, &r, &ticket);
        if (ticket) {
            holdForSave(c, type, ticket);
            return;
        }
        break;
    }
    case ReqAppReveal: {
        int kind = KindNone;
        unsigned extra = 0;
        r.status = service_->appReveal(*req, &r.value, &kind, &extra);
        r.kind = uint32_t(kind);
        r.extra = extra;
        c->served = r.status == SecOk;
        break;
    }
    case ReqIconPath:
        r.text = service_->iconPath(QString::fromUtf8(req->id.c_str(), int(req->id.size()))).toUtf8().toStdString();
        break;
    case ReqClearRecent:
        service_->clearRecent();
        break;
    case ReqRebuildIndex:
        r.status = service_->rebuildIndex();
        break;
    case ReqGetInfo:
        r.text = service_->version().toStdString();
        r.number = uint32_t(service_->timeoutSeconds());
        r.path = service_->databasePath().toUtf8().toStdString();
        r.backend = service_->backendId().toStdString();
        {
            const FormatInfo f = service_->formatInfo();
            r.format = f.name;
            if (f.kdfRounds)
                r.rounds = std::to_string(static_cast<unsigned long long>(f.kdfRounds));
        }
        break;
    case ReqSetTimeout:
        r.status = req->number > uint32_t(kMaxTimeoutSeconds) ? int(ResultBadArgument)
                                                              : service_->setTimeoutSeconds(int(req->number));
        break;
    case ReqSetDatabasePath:
        r.status = service_->setDatabasePath(QString::fromUtf8(req->path.c_str(), int(req->path.size())));
        break;
    case ReqEntryCount: {
        int count = -1;
        r.status = service_->entryCount(&count);
        r.number = count < 0 ? 0 : uint32_t(count);
        break;
    }
    case ReqUsername: case ReqPassword: case ReqTotp: case ReqField: {
        int kind = KindNone;
        unsigned extra = 0;
        r.status = service_->secretValue(*req, &r.value, &kind, &extra);
        r.kind = uint32_t(kind);
        r.extra = extra;
        c->served = r.status == SecOk;
        break;
    }
    case ReqEntryFields:
        r.status = service_->entryFields(*req, &r.fields);
        break;
    default:
        sendError(fd, c->seq, SecBadRequest);
        drop(fd, Failure);
        return;
    }
    reply(c, type, r);
    // Names of apps and entries in the reply: overwritten here, and the stack below is scrubbed (short strings
    // live inside the objects).
    wipeString(r.text);
    wipeString(r.id);
    wipeString(r.title);
    wipeStrings(r.names);
    for (size_t i = 0; i < r.fields.size(); ++i) {
        wipeString(r.fields[i].name);
        wipeString(r.fields[i].value);
    }
    if (type == ReqEntryFields)
        scrubStack();
    for (size_t i = 0; i < r.links.size(); ++i) {
        wipeString(r.links[i].title);
        wipeString(r.links[i].command);
        wipeString(r.links[i].display);
    }
    if (isAppRequest(type)) {
        // Titles, user names, groups, URLs, notes and field values of the app's replies.
        for (size_t i = 0; i < r.appRows.size(); ++i) {
            wipeString(r.appRows[i].id);
            wipeString(r.appRows[i].title);
            wipeString(r.appRows[i].username);
            wipeString(r.appRows[i].group);
        }
        for (size_t i = 0; i < r.groupRows.size(); ++i)
            wipeString(r.groupRows[i].path);
        AppDetail &d = r.detail;
        wipeString(d.title);
        wipeString(d.username);
        wipeString(d.url);
        wipeString(d.notes);
        wipeString(d.group);
        wipeStrings(d.tags);
        wipeStrings(d.apps);
        wipeStrings(d.attachments);
        for (size_t i = 0; i < d.fields.size(); ++i) {
            wipeString(d.fields[i].name);
            wipeString(d.fields[i].value);
        }
        wipeString(r.oldText);
        wipeString(r.newText);
        scrubStack();
    }
    if (type == ReqSetAppContext || type == ReqNeverList || type == ReqNeverEdit || type == ReqRememberedApps)
        scrubStack();
    // The value was handed out: that clears the back-off.
    const bool served = c->served;
    finish(c, served ? Success : Neutral);
}

void SocketServer::serveUnlock(Conn *c, Request *req)
{
    // The password goes from the request into the buffer of the worker; both wipe on release.
    Secret pw;
    pw.swap(req->password);
    int code = checkPassword(reinterpret_cast<const char *>(pw.data()), pw.size());
    quint64 ticket = 0;
    if (code == ResultOk)
        code = service_->startUnlock(pw, &ticket);
    if (code != ResultOk || ticket == 0) {
        Response r;
        r.status = code;
        reply(c, ReqUnlock, r);
        finish(c, Neutral);
        return;
    }
    // The key derivation takes about a second: the connection waits for the result. A wrong password
    // feeds the back-off inside the service, not here.
    c->ticket = ticket;
    c->timer->start(60000);
}

void SocketServer::holdForSave(Conn *c, int type, quint64 ticket)
{
    c->ticket = ticket;
    c->ticketType = type;
    c->timer->start(60000);
}

// The save of a set-part, keegen or set-title ended. A connection that is gone (the client gave up) has no
// reply to get; the change is in the file all the same.
void SocketServer::onSaveFinished(quint64 ticket, int status, const Response &answer)
{
    const QList<int> fds = conns_.keys();
    for (int i = 0; i < fds.size(); ++i) {
        Conn *c = conns_.value(fds[i]);
        if (c && c->ticket == ticket && c->ticketType != 0) {
            Response r = answer;
            r.status = status;
            reply(c, c->ticketType, r);
            finish(c, Neutral);
            return;
        }
    }
}

void SocketServer::onReloadFinished(quint64 ticket)
{
    const QList<int> fds = conns_.keys();
    for (int i = 0; i < fds.size(); ++i) {
        Conn *c = conns_.value(fds[i]);
        if (!c || !c->parked || c->reloadTicket != ticket)
            continue;
        std::unique_ptr<Request> req(c->parked);
        c->parked = 0;
        c->timer->stop();
        dispatch(c, req.get(), true);      // may drop the connection
    }
}

void SocketServer::onReloaded()
{
    if (subscriberCount() == 0)
        return;
    Event e;
    e.kind = EvReloaded;
    broadcast(e);
}

void SocketServer::onUnlockFinished(quint64 ticket, int result)
{
    const QList<int> fds = conns_.keys();
    for (int i = 0; i < fds.size(); ++i) {
        Conn *c = conns_.value(fds[i]);
        if (c && c->ticket == ticket && c->ticketType == 0) {
            // R-SEC-11: the connection whose password opened the vault is trusted. An unlock of an open
            // vault never comes here (it answers at once and checks no password).
            if (result == ResultOk && service_->state() == StateUnlocked && policy_->isApp(c->identity))
                c->trusted = true;
            Response r;
            r.status = result;
            reply(c, ReqUnlock, r);
            finish(c, Neutral);
            return;
        }
    }
}

void SocketServer::serveProve(Conn *c, Request *req)
{
    Secret pw;
    pw.swap(req->password);
    Response r;
    r.status = checkPassword(reinterpret_cast<const char *>(pw.data()), pw.size());
    if (r.status == ResultOk)
        r.status = service_->provePassword(pw);
    if (r.status == ResultOk)
        c->trusted = true;
    reply(c, ReqProve, r);
    finish(c, Neutral);
}

void SocketServer::serveApprove(Conn *c)
{
    checkApproval();
    Response r;
    if (service_->state() != StateUnlocked) {
        r.status = ResultLocked;
    } else if (!c->trusted) {
        uint32_t serial = 0;
        uint64_t other = 0;
        ApprovalSlot::Asked asked;
        try {
            asked = approval_.request(c->id, &serial, &other);
        } catch (const Error &) {
            r.status = ResultBusy;      // no random source: no code, no request
            reply(c, ReqApprove, r);
            finish(c, Neutral);
            return;
        }
        if (asked == ApprovalSlot::Paused) {
            r.status = ResultBusy;
            reply(c, ReqApprove, r);
            service_->logEvent("approval", QStringLiteral("paused"));
            finish(c, Neutral);
            return;
        }
        if (asked == ApprovalSlot::Collision) {
            // Neither is approved (R-SEC-12): both apps and the keyboard are told. A serial and no code is
            // the answer to the second one; the event follows.
            r.number = serial;
            Conn *first = byId(other);
            reply(c, ReqApprove, r);
            if (first && first != c) {
                Event two;
                two.kind = EvApproval;
                two.serial = serial;
                two.outcome = ApprovalTwoRequests;
                sendEvent(first, two);
            }
            endApproval(serial, ApprovalTwoRequests, c);
            service_->logEvent("approval", QStringLiteral("two-requests"));
            finish(c, Neutral);
            return;
        }
        r.number = serial;
        r.text = approval_.code();
        r.extra = approval_.secondsLeft();
        r.present = keyboardListening();
        reply(c, ReqApprove, r);
        Event e;
        e.kind = EvApprovalRequest;
        e.serial = serial;
        e.code = r.text;
        e.seconds = r.extra;
        approvalTimer_->start(int(approval_.msLeft()) + 1);
        sendToKeyboards(e);
        service_->logEvent("approval", QStringLiteral("asked keyboard=%1").arg(r.present ? 1 : 0));
        finish(c, Neutral);
        return;
    }
    // Locked, or trusted already: there is nothing to ask.
    reply(c, ReqApprove, r);
    finish(c, Neutral);
}

void SocketServer::serveAnswer(Conn *c, const Request &req)
{
    checkApproval();
    Response r;
    uint64_t who = 0;
    Conn *app = 0;
    uint32_t outcome = ApprovalDenied;
    if (service_->state() != StateUnlocked) {
        r.status = ResultLocked;
    } else if (!approval_.answer(req.number, &who) || !(app = byId(who))) {
        r.status = ResultNotFound;
    } else if (req.allow) {
        // The program that is allowed must still be the one that asked.
        if (source_->read(app->pid) == app->identity) {
            app->trusted = true;
            outcome = ApprovalApproved;
            service_->noteActivity();
        } else {
            outcome = ApprovalCancelled;
            r.status = ResultNotFound;
        }
    }
    reply(c, ReqAnswerApproval, r);
    if (app) {
        endApproval(req.number, outcome, app);
        service_->logEvent("approval", QStringLiteral("outcome=%1").arg(outcome));
        if (outcome == ApprovalCancelled)
            drop(app->fd, Failure);
    }
    finish(c, Neutral);
}

void SocketServer::checkApproval()
{
    uint32_t serial = 0;
    uint64_t who = 0;
    if (approval_.expire(&serial, &who)) {
        endApproval(serial, ApprovalExpired, byId(who));
        service_->logEvent("approval", QStringLiteral("expired"));
    } else if (approval_.pending() && !approvalTimer_->isActive()) {
        approvalTimer_->start(int(approval_.msLeft()) + 1);
    }
}

SocketServer::Conn *SocketServer::byId(quint64 id) const
{
    for (QHash<int, Conn *>::const_iterator it = conns_.begin(); it != conns_.end(); ++it)
        if (it.value()->id == id)
            return it.value();
    return 0;
}

bool SocketServer::keyboardListening() const
{
    for (QHash<int, Conn *>::const_iterator it = conns_.begin(); it != conns_.end(); ++it)
        if (it.value()->subscribed && policy_->isKeyboard(it.value()->identity))
            return true;
    return false;
}

void SocketServer::endApproval(uint32_t serial, uint32_t outcome, Conn *app)
{
    approvalTimer_->stop();
    Event e;
    e.kind = EvApproval;
    e.serial = serial;
    e.outcome = outcome;
    // The app first: sending to the keyboards may close connections.
    if (app)
        sendEvent(app, e);
    sendToKeyboards(e);
}

void SocketServer::sendEvent(Conn *c, const Event &e)
{
    Secret out;
    encodeEvent(e, &out);
    // A peer that cannot take a small event is not waited for. It is shut down and not deleted here: the
    // caller may hold the connection; the read side sees the end.
    const ssize_t w = send(c->fd, out.data(), out.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
    if (w != ssize_t(out.size()))
        shutdown(c->fd, SHUT_RDWR);
}

void SocketServer::sendToKeyboards(const Event &e)
{
    for (QHash<int, Conn *>::const_iterator it = conns_.begin(); it != conns_.end(); ++it)
        if (it.value()->subscribed && policy_->isKeyboard(it.value()->identity))
            sendEvent(it.value(), e);
}

// Every lock: no connection is trusted any more and nothing waits for an answer.
void SocketServer::onTrustRevoked()
{
    for (QHash<int, Conn *>::iterator it = conns_.begin(); it != conns_.end(); ++it)
        it.value()->trusted = false;
    uint32_t serial = 0;
    uint64_t who = 0;
    if (approval_.cancel(&serial, &who))
        endApproval(serial, ApprovalCancelled, 0);
}

void SocketServer::finish(Conn *c, Outcome outcome)
{
    if (!c->session) {
        drop(c->fd, outcome);
        return;
    }
    if (outcome == Failure)
        service_->backoff().failure();
    else if (outcome == Success)
        service_->backoff().success();
    c->ticket = 0;
    c->ticketType = 0;
    c->served = false;
    c->timer->stop();
    c->notifier->setEnabled(true);
}

void SocketServer::refuse(Conn *c, int status, Outcome outcome)
{
    sendError(c->fd, c->seq, status);
    finish(c, outcome);
}

void SocketServer::broadcast(const Event &e)
{
    Secret out;
    encodeEvent(e, &out);
    const QList<int> fds = conns_.keys();
    for (int i = 0; i < fds.size(); ++i) {
        Conn *c = conns_.value(fds[i]);
        if (!c || !c->subscribed)
            continue;
        // Never waits: a subscriber that cannot take a small event right now is slow, and is closed.
        const ssize_t w = send(c->fd, out.data(), out.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w != ssize_t(out.size()))
            drop(fds[i], Neutral);
    }
}

void SocketServer::onStateChanged()
{
    if (subscriberCount() == 0)
        return;
    Event e;
    e.kind = EvState;
    e.state = uint32_t(service_->state());
    e.reason = uint32_t(service_->machine().reason());
    broadcast(e);
}

void SocketServer::onCurrentChanged()
{
    if (subscriberCount() == 0)
        return;
    Event e;
    e.kind = EvDraft;
    broadcast(e);
}

void SocketServer::onSelectionChanged(const QString &id)
{
    if (subscriberCount() == 0)
        return;
    Event e;
    e.kind = EvSelection;
    e.present = !id.isEmpty();
    broadcast(e);
}

bool SocketServer::sendAll(int fd, const void *p, size_t n, int timeoutMs)
{
    const char *s = static_cast<const char *>(p);
    size_t done = 0;
    while (done < n) {
        const ssize_t w = send(fd, s + done, n - done, MSG_NOSIGNAL);
        if (w > 0) {
            done += size_t(w);
            continue;
        }
        if (w < 0 && errno == EINTR)
            continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pf = {fd, POLLOUT, 0};
            if (poll(&pf, 1, timeoutMs) > 0)
                continue;
        }
        return false;
    }
    return true;
}

void SocketServer::drop(int fd, Outcome outcome)
{
    QHash<int, Conn *>::iterator it = conns_.find(fd);
    if (it == conns_.end())
        return;
    Conn *c = it.value();
    conns_.erase(it);
    c->notifier->setEnabled(false);
    c->notifier->deleteLater();
    c->timer->stop();
    c->timer->deleteLater();
    OPENSSL_cleanse(c->buf.data(), c->buf.size());
    close(c->fd);
    delete c->parked;
    // A request for approval ends with the connection that made it.
    uint32_t serial = 0;
    const bool asked = approval_.drop(c->id, &serial);
    delete c;
    if (asked)
        endApproval(serial, ApprovalCancelled, 0);
    if (outcome == Failure)
        service_->backoff().failure();
    else if (outcome == Success)
        service_->backoff().success();
}

}  // namespace keeboard
