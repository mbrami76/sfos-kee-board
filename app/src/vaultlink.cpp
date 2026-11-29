// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "vaultlink.h"

#include "argcheck.h"
#include "secretinput.h"

#include <QDir>
#include <QFileInfo>
#include <QSocketNotifier>
#include <QStandardPaths>

#include <unistd.h>

using namespace keeboard;
using namespace keeboard::core;

namespace {
const char *const kStateNames[] = {"locked", "unlocking", "unlocked"};

QString defaultSocketPath()
{
    QString dir = QString::fromLocal8Bit(qgetenv("XDG_RUNTIME_DIR"));
    if (dir.isEmpty())
        dir = QStringLiteral("/run/user/%1").arg(int(getuid()));
    return dir + QStringLiteral("/it.michelebrami/sfos-keeboard/daemon.sock");
}
}  // namespace

struct VaultLink::Item {
    Item() : type(0), timeoutMs(0), wire(0) {}
    Request req;
    int type, timeoutMs;
    quint32 wire;
    Done callback;
};

struct VaultLink::Pending {
    Pending(const client::PeerChecker *c) : conn(c), rn(0), wn(0), timer(0), wire(0), done(false) {}
    client::Connection conn;
    QSocketNotifier *rn, *wn;
    QTimer *timer;
    Request req;
    quint32 wire;
    Done callback;
    bool done;
};

VaultLink::VaultLink(QObject *parent)
    : QObject(parent), m_socket(defaultSocketPath()), m_state(QStringLiteral("unknown")), m_reason(0), m_error(0),
      m_count(0), m_timeout(0), m_older(false), m_unlocking(false), m_wantEvents(false), m_requestMs(5000), m_unlockMs(70000),
      m_wire(0), m_checker(0), m_sub(0), m_subRn(0), m_subWn(0), m_subReady(false), m_backoffMs(500)
{
    m_ses = 0;
    m_sesRn = m_sesWn = 0;
    m_sesReady = false;
    m_sesWire = 0;
    m_sesGeneration = 0;
    m_current = 0;
    m_trusted = m_proving = m_keyboard = false;
    m_approval = QStringLiteral("none");
    m_seconds = m_approvalError = 0;
    m_serial = 0;
    m_round = 0;
    m_sesTimer.setSingleShot(true);
    connect(&m_sesTimer, SIGNAL(timeout()), this, SLOT(onSessionTimeout()));
    m_countdown.setInterval(1000);
    connect(&m_countdown, SIGNAL(timeout()), this, SLOT(onCountdown()));
    m_listsState = QStringLiteral("none");
    m_linksTotal = 0;
    m_listsToken = 0;
    m_reconnect.setSingleShot(true);
    connect(&m_reconnect, SIGNAL(timeout()), this, SLOT(onReconnect()));
}

VaultLink::~VaultLink()
{
    m_wantEvents = false;
    closeSubscription();
    // Nothing is called back while the object goes.
    delete m_sesRn;
    delete m_sesWn;
    delete m_ses;
    delete m_current;
    qDeleteAll(m_queue);
    const QList<Pending *> all = m_pending.toList();
    for (int i = 0; i < all.size(); ++i) {
        Pending *p = all[i];
        m_pending.remove(p);
        delete p->rn;
        delete p->wn;
        delete p->timer;
        delete p;
    }
}

QString VaultLink::fileName() const
{
    // The name of the file only: the cover and the page never show the folder.
    return m_path.isEmpty() ? QString() : QFileInfo(m_path).fileName();
}

void VaultLink::setSocketPath(const QString &p)
{
    if (p == m_socket)
        return;
    m_socket = p;
    emit socketPathChanged();
}

void VaultLink::setState(const QString &s, int reason, int error)
{
    if (s == m_state && reason == m_reason && error == m_error)
        return;
    const bool wasUnlocked = m_state == QLatin1String("unlocked");
    m_state = s;
    m_reason = reason;
    m_error = error;
    if (s != QLatin1String("unlocked"))
        clearAppLists();
    // The daemon ends the trust at every lock. Only a change away from "unlocked" says so here: after an
    // unlock of this app the events "unlocking" and "unlocked" can arrive later than its answer.
    if (wasUnlocked && s != QLatin1String("unlocked")) {
        setTrusted(false);
        setApproval(QStringLiteral("none"));
    }
    if (s != QLatin1String("unlocked") && (wasUnlocked || s == QLatin1String("unreachable"))) {
        // What belongs to an open vault is not shown for a closed one.
        if (m_count != 0 || !m_format.isEmpty()) {
            m_count = 0;
            m_format.clear();
            m_rounds.clear();
            m_older = false;
            emit infoChanged();
        }
    }
    emit stateChanged();
}

void VaultLink::clearAppLists()
{
    ++m_listsToken;                 // an answer still on its way is dropped
    if (m_listsState == QLatin1String("none") && m_never.isEmpty() && m_links.isEmpty())
        return;
    m_listsState = QStringLiteral("none");
    m_never.clear();
    m_links.clear();
    m_linksTotal = 0;
    emit appListsChanged();
}

void VaultLink::loadAppLists()
{
    if (m_state != QLatin1String("unlocked")) {
        clearAppLists();
        return;
    }
    const int token = ++m_listsToken;
    m_listsState = QStringLiteral("loading");
    emit appListsChanged();
    Request nl;
    submit(ReqNeverList, nl, m_requestMs, [this, token](int s, const Response *r) {
        if (token != m_listsToken)
            return;
        if (s != client::CliOk || !r || r->status != 0) {
            m_listsState = QStringLiteral("error");
            emit appListsChanged();
            return;
        }
        QStringList names;
        for (size_t i = 0; i < r->names.size(); ++i)
            names << QString::fromUtf8(r->names[i].data(), int(r->names[i].size()));
        Request ra;
        submit(ReqRememberedApps, ra, m_requestMs, [this, token, names](int s2, const Response *r2) {
            if (token != m_listsToken)
                return;
            if (s2 != client::CliOk || !r2 || r2->status != 0) {
                m_listsState = QStringLiteral("error");
                emit appListsChanged();
                return;
            }
            QVariantList links;
            for (size_t i = 0; i < r2->links.size(); ++i) {
                QVariantMap m;
                m[QStringLiteral("id")] = QString::fromUtf8(r2->links[i].id.data(), int(r2->links[i].id.size()));
                m[QStringLiteral("title")] = QString::fromUtf8(r2->links[i].title.data(), int(r2->links[i].title.size()));
                m[QStringLiteral("command")] = QString::fromUtf8(r2->links[i].command.data(), int(r2->links[i].command.size()));
                m[QStringLiteral("display")] = QString::fromUtf8(r2->links[i].display.data(), int(r2->links[i].display.size()));
                links << m;
            }
            m_never = names;
            m_links = links;
            m_linksTotal = int(r2->number);
            m_listsState = QStringLiteral("ready");
            emit appListsChanged();
        });
    });
}

void VaultLink::removeNever(const QString &name)
{
    Request req;
    req.number = keeboard::core::kAppRemove;
    req.name = name.toUtf8().toStdString();
    submit(ReqNeverEdit, req, m_requestMs, [this](int s, const Response *r) {
        const int code = s != client::CliOk ? s : (r ? r->status : int(BadReply));
        emit appActionDone(code);
        if (code == 0)
            loadAppLists();
    });
}

void VaultLink::forgetApp(const QString &entryId, const QString &command)
{
    Request req;
    req.number = keeboard::core::kAppRemove;
    req.id = entryId.toUtf8().toStdString();
    req.name = command.toUtf8().toStdString();
    // A save: the key derivation takes about a second, a few on a slow device.
    submit(ReqRememberApp, req, qMax(m_requestMs, 15000), [this](int s, const Response *r) {
        const int code = s != client::CliOk ? s : (r ? r->status : int(BadReply));
        emit appActionDone(code);
        if (code == 0 || code == int(NotFound))
            loadAppLists();
    });
}

void VaultLink::setInfo(const QString &path, int timeout, int count, const QString &format, const QString &rounds,
                        bool older)
{
    if (path == m_path && timeout == m_timeout && count == m_count && format == m_format && rounds == m_rounds &&
        older == m_older)
        return;
    m_format = format;
    m_rounds = rounds;
    m_older = older;
    m_path = path;
    m_timeout = timeout;
    m_count = count;
    emit infoChanged();
}

void VaultLink::markUnreachable(int code)
{
    setState(QStringLiteral("unreachable"), 0, code);
}

// ---- requests ---------------------------------------------------------------------------------------------
void VaultLink::submit(int type, const Request &requestIn, int timeoutMs, Done done)
{
    if (needsSession(type)) {
        Item *item = new Item;
        item->req = requestIn;
        item->req.type = item->type = type;
        item->timeoutMs = timeoutMs;
        item->callback = done;
        submitSession(item);
        return;
    }
    Pending *p = new Pending(checker());
    p->req = requestIn;
    p->req.type = type;
    p->callback = done;
    p->wire = ++m_wire;
    m_pending.insert(p);
    emit busyChanged();
    Secret frame;
    if (!encodeRequest(p->req, p->wire, &frame)) {
        QTimer::singleShot(0, this, [this, p]() { if (m_pending.contains(p)) finish(p, BadArgument, 0); });
        return;
    }
    const int s = p->conn.open(m_socket.toLocal8Bit().constData());
    if (s != client::CliOk) {
        wipeMem(frame.data(), frame.size());
        QTimer::singleShot(0, this, [this, p, s]() { if (m_pending.contains(p)) finish(p, s, 0); });
        return;
    }
    p->conn.queue(frame);
    wipeMem(frame.data(), frame.size());
    p->rn = new QSocketNotifier(p->conn.fd(), QSocketNotifier::Read, this);
    connect(p->rn, &QSocketNotifier::activated, this, [this, p]() { pump(p, true, false); });
    p->wn = new QSocketNotifier(p->conn.fd(), QSocketNotifier::Write, this);
    p->wn->setEnabled(false);       // nothing is written before the daemon is verified
    connect(p->wn, &QSocketNotifier::activated, this, [this, p]() { pump(p, false, true); });
    p->timer = new QTimer(this);
    p->timer->setSingleShot(true);
    connect(p->timer, &QTimer::timeout, this, [this, p]() { finish(p, Timeout, 0); });
    p->timer->start(timeoutMs);
}

void VaultLink::pump(Pending *p, bool readable, bool writable)
{
    if (!m_pending.contains(p) || p->done)
        return;
    int s = client::CliOk;
    if (writable)
        s = p->conn.onWritable();
    if (s == client::CliOk && readable)
        s = p->conn.onReadable();
    if (s == client::CliOk && p->conn.wantsWrite())
        s = p->conn.onWritable();
    client::Message m;
    while (s == client::CliOk && p->conn.takeMessage(&m)) {
        const Frame f = m.frame();
        if (m.seq != p->wire && !(m.type == MsgError && m.seq == 0)) {
            s = BadReply;
            break;
        }
        Response r;
        if (f.type == MsgError) {
            int e = 0;
            if (!decodeError(f, &e)) {
                s = BadReply;
                break;
            }
            r.status = client::statusFromError(p->req.type, e);
            finish(p, client::CliOk, &r);
            return;
        }
        if (!decodeReply(p->req.type, f, &r)) {
            s = BadReply;
            break;
        }
        finish(p, client::CliOk, &r);
        return;
    }
    if (s == client::CliOk && p->conn.closedByPeer())
        s = ClosedEarly;
    if (s != client::CliOk) {
        finish(p, s, 0);
        return;
    }
    if (p->wn)
        p->wn->setEnabled(p->conn.wantsWrite());
}

void VaultLink::finish(Pending *p, int status, const Response *r)
{
    if (!m_pending.contains(p) || p->done)
        return;
    p->done = true;
    m_pending.remove(p);
    if (p->rn)
        p->rn->setEnabled(false);
    if (p->wn)
        p->wn->setEnabled(false);
    const Done cb = p->callback;
    // The request (and with it the password) goes away before anything else happens.
    p->req = Request();
    p->conn.close();
    if (p->rn)
        p->rn->deleteLater();
    if (p->wn)
        p->wn->deleteLater();
    if (p->timer)
        p->timer->deleteLater();
    delete p;
    if (cb)
        cb(status, r);
    emit busyChanged();
}

// ---- the session ------------------------------------------------------------------------------------------

bool VaultLink::needsSession(int type)
{
    // What only a trusted connection may do, and what makes a connection trusted.
    return type == ReqUnlock || type == ReqProve || type == ReqApprove || !untrustedMayUse(type);
}

void VaultLink::submitSession(Item *item)
{
    m_queue.enqueue(item);
    emit busyChanged();
    nextOnSession();
}

void VaultLink::nextOnSession()
{
    if (m_current || m_queue.isEmpty())
        return;
    if (!m_ses) {
        openSession();
        return;
    }
    if (!m_sesReady)
        return;
    Item *item = m_queue.dequeue();
    m_current = item;
    item->wire = ++m_wire;
    Secret frame;
    const bool encoded = encodeRequest(item->req, item->wire, &frame);
    // The request (and with it a password) goes away before anything else happens.
    item->req = Request();
    if (!encoded) {
        m_current = 0;
        const Done cb = item->callback;
        delete item;
        QTimer::singleShot(0, this, [this, cb]() {
            if (cb)
                cb(BadArgument, 0);
            nextOnSession();
            emit busyChanged();
        });
        return;
    }
    m_ses->queue(frame);
    wipeMem(frame.data(), frame.size());
    m_sesTimer.start(item->timeoutMs);
    pumpSession(false, true);
}

void VaultLink::openSession()
{
    ++m_sesGeneration;
    m_sesReady = false;
    m_ses = new client::Connection(checker());
    const int s = m_ses->open(m_socket.toLocal8Bit().constData());
    if (s != client::CliOk) {
        const int generation = m_sesGeneration;
        QTimer::singleShot(0, this, [this, s, generation]() {
            if (generation == m_sesGeneration)
                closeSession(s);
        });
        return;
    }
    Request req;
    req.type = ReqSession;
    Secret frame;
    m_sesWire = ++m_wire;
    encodeRequest(req, m_sesWire, &frame);
    m_ses->queue(frame);
    wipeMem(frame.data(), frame.size());
    m_sesRn = new QSocketNotifier(m_ses->fd(), QSocketNotifier::Read, this);
    connect(m_sesRn, &QSocketNotifier::activated, this, [this]() { pumpSession(true, false); });
    m_sesWn = new QSocketNotifier(m_ses->fd(), QSocketNotifier::Write, this);
    m_sesWn->setEnabled(false);
    connect(m_sesWn, &QSocketNotifier::activated, this, [this]() { pumpSession(false, true); });
    m_sesTimer.start(m_requestMs);
}

void VaultLink::pumpSession(bool readable, bool writable)
{
    if (!m_ses || !m_ses->isOpen())
        return;
    const int generation = m_sesGeneration;
    int s = client::CliOk;
    if (writable)
        s = m_ses->onWritable();
    if (s == client::CliOk && readable)
        s = m_ses->onReadable();
    if (s == client::CliOk && m_ses->wantsWrite())
        s = m_ses->onWritable();
    client::Message m;
    // A callback may close the session: the generation says whether this one is still there.
    while (s == client::CliOk && generation == m_sesGeneration && m_ses && m_ses->takeMessage(&m)) {
        const Frame f = m.frame();
        if (!m_sesReady) {
            Response r;
            int e = 0;
            if (f.type == MsgError) {
                s = decodeError(f, &e) ? (e == SecBusy ? int(DaemonBusy) : int(NotAllowed)) : int(BadReply);
                break;
            }
            if (m.seq != m_sesWire || !decodeReply(ReqSession, f, &r) || r.status != 0) {
                s = BadReply;
                break;
            }
            m_sesReady = true;
            m_sesTimer.stop();
            nextOnSession();
            continue;
        }
        if (f.type == MsgEvent) {
            Event e;
            if (!decodeEvent(f, &e)) {
                s = BadReply;
                break;
            }
            sessionEvent(e);
            continue;
        }
        if (!m_current || (m.seq != m_current->wire && !(m.type == MsgError && m.seq == 0))) {
            s = BadReply;
            break;
        }
        Response r;
        if (f.type == MsgError) {
            int e = 0;
            if (!decodeError(f, &e)) {
                s = BadReply;
                break;
            }
            r.status = client::statusFromError(m_current->type, e);
        } else if (!decodeReply(m_current->type, f, &r)) {
            s = BadReply;
            break;
        }
        Item *item = m_current;
        m_current = 0;
        m_sesTimer.stop();
        const bool refused = r.status == (isSecretRequest(item->type) ? int(SecNotTrusted) : int(ResultNotTrusted));
        const Done cb = item->callback;
        delete item;
        if (refused)
            setTrusted(false);
        if (cb)
            cb(client::CliOk, &r);
        if (refused)
            emit proofNeeded();
        emit busyChanged();
        nextOnSession();
    }
    if (generation != m_sesGeneration || !m_ses)
        return;
    if (s == client::CliOk && m_ses->closedByPeer())
        s = ClosedEarly;
    if (s != client::CliOk) {
        closeSession(s);
        return;
    }
    if (m_sesWn)
        m_sesWn->setEnabled(m_ses->wantsWrite());
}

// The connection goes, and the trust with it. Whatever waited for it is answered with `code`.
void VaultLink::closeSession(int code)
{
    ++m_sesGeneration;
    if (m_sesRn) {
        m_sesRn->setEnabled(false);
        m_sesRn->deleteLater();
    }
    if (m_sesWn) {
        m_sesWn->setEnabled(false);
        m_sesWn->deleteLater();
    }
    m_sesRn = m_sesWn = 0;
    delete m_ses;
    m_ses = 0;
    m_sesReady = false;
    m_sesTimer.stop();
    QList<Item *> waiting;
    if (m_current)
        waiting << m_current;
    waiting << m_queue;
    m_current = 0;
    m_queue.clear();
    setTrusted(false);
    if (m_approval == QLatin1String("waiting"))
        setApproval(QStringLiteral("failed"), QString(), 0, code);
    for (int i = 0; i < waiting.size(); ++i) {
        const Done cb = waiting[i]->callback;
        delete waiting[i];
        if (cb)
            cb(code, 0);
    }
    if (!waiting.isEmpty())
        emit busyChanged();
}

void VaultLink::onSessionTimeout()
{
    closeSession(Timeout);
}

void VaultLink::setTrusted(bool trusted)
{
    if (trusted == m_trusted)
        return;
    m_trusted = trusted;
    emit trustedChanged();
}

// ---- approval on the keyboard -------------------------------------------------------------------------------

void VaultLink::setApproval(const QString &state, const QString &code, int seconds, int error)
{
    if (state != QLatin1String("waiting")) {
        m_countdown.stop();
        m_serial = 0;
    }
    if (seconds != m_seconds) {
        m_seconds = seconds;
        emit approvalSecondsChanged();
    }
    if (state == m_approval && code == m_code && error == m_approvalError)
        return;
    m_approval = state;
    m_code = code;
    m_approvalError = error;
    emit approvalChanged();
}

int VaultLink::askApproval()
{
    if (m_state != QLatin1String("unlocked") || m_approval == QLatin1String("waiting"))
        return m_round;
    const int round = ++m_round;
    setApproval(QStringLiteral("waiting"));
    Request req;
    submit(ReqApprove, req, m_requestMs, [this, round](int s, const Response *r) {
        // Cancelled meanwhile, perhaps with a newer request made since.
        if (round != m_round || m_approval != QLatin1String("waiting"))
            return;
        const int code = s != client::CliOk ? s : (r ? r->status : int(BadReply));
        // The daemon's own "busy": the pause after two requests.
        if (s == client::CliOk && code == int(DaemonBusy)) {
            setApproval(QStringLiteral("paused"));
            return;
        }
        if (code != 0) {
            setApproval(QStringLiteral("failed"), QString(), 0, code);
            return;
        }
        if (r->text.empty() && r->number == 0) {
            setTrusted(true);                       // it was trusted already
            setApproval(QStringLiteral("approved"));
            return;
        }
        m_serial = r->number;
        if (r->text.empty())
            return;                                 // cancelled by another request: the event follows
        m_keyboard = r->present;
        setApproval(QStringLiteral("waiting"), QString::fromLatin1(r->text.data(), int(r->text.size())), int(r->extra));
        m_countdown.start();
        emit approvalChanged();
    });
    return round;
}

void VaultLink::cancelApproval(int request)
{
    if (request >= 0 && request != m_round)
        return;
    const bool waiting = m_approval == QLatin1String("waiting");
    setApproval(QStringLiteral("none"));
    // The daemon ends a request with its connection. An untrusted connection loses nothing by closing.
    if (waiting && !m_trusted)
        closeSession(ClosedEarly);
}

void VaultLink::onCountdown()
{
    if (m_seconds > 0) {
        --m_seconds;
        emit approvalSecondsChanged();
    }
}

void VaultLink::sessionEvent(const Event &e)
{
    if (e.kind != EvApproval || m_approval != QLatin1String("waiting") || e.serial != m_serial)
        return;
    switch (e.outcome) {
    case ApprovalApproved:
        setTrusted(true);
        setApproval(QStringLiteral("approved"));
        break;
    case ApprovalDenied: setApproval(QStringLiteral("denied")); break;
    case ApprovalExpired: setApproval(QStringLiteral("expired")); break;
    case ApprovalTwoRequests: setApproval(QStringLiteral("two")); break;
    default: setApproval(QStringLiteral("none")); break;
    }
}

bool VaultLink::proveWith(QObject *input)
{
    SecretInput *in = qobject_cast<SecretInput *>(input);
    if (m_proving) {
        QTimer::singleShot(0, this, [this]() { emit proofFinished(ClientBusy); });
        return false;
    }
    if (!in || in->length() == 0) {
        QTimer::singleShot(0, this, [this]() { emit proofFinished(NoPassword); });
        return false;
    }
    Request req;
    req.password = in->take();
    m_proving = true;
    emit busyChanged();
    submit(ReqProve, req, m_requestMs, [this](int s, const Response *r) {
        m_proving = false;
        const int code = s != client::CliOk ? s : (r ? r->status : int(BadReply));
        if (code == 0)
            setTrusted(true);
        emit busyChanged();
        emit proofFinished(code);
    });
    wipeMem(req.password.data(), req.password.size());
    return true;
}

// ---- the event connection ---------------------------------------------------------------------------------
void VaultLink::start()
{
    m_wantEvents = true;
    if (!m_sub && !m_reconnect.isActive())
        openSubscription();
}

void VaultLink::stop()
{
    m_wantEvents = false;
    m_reconnect.stop();
    closeSubscription();
    closeSession(ClosedEarly);
}

void VaultLink::retry()
{
    m_backoffMs = 500;
    m_reconnect.stop();
    m_wantEvents = true;
    if (m_sub)
        closeSubscription();
    openSubscription();
}

void VaultLink::onReconnect()
{
    if (m_wantEvents && !m_sub)
        openSubscription();
}

void VaultLink::closeSubscription()
{
    delete m_subRn;
    delete m_subWn;
    m_subRn = m_subWn = 0;
    delete m_sub;
    m_sub = 0;
    m_subReady = false;
}

void VaultLink::subscriptionClosed(int code)
{
    closeSubscription();
    markUnreachable(code);
    if (m_wantEvents) {
        m_reconnect.start(m_backoffMs);
        m_backoffMs = m_backoffMs * 2 > 5000 ? 5000 : m_backoffMs * 2;
    }
}

void VaultLink::openSubscription()
{
    m_sub = new client::Connection(checker());
    const int s = m_sub->open(m_socket.toLocal8Bit().constData());
    if (s != client::CliOk) {
        subscriptionClosed(s);
        return;
    }
    Request req;
    req.type = ReqSubscribe;
    Secret frame;
    encodeRequest(req, ++m_wire, &frame);
    m_sub->queue(frame);
    wipeMem(frame.data(), frame.size());
    m_subRn = new QSocketNotifier(m_sub->fd(), QSocketNotifier::Read, this);
    connect(m_subRn, &QSocketNotifier::activated, this, [this]() { pumpSubscription(true, false); });
    m_subWn = new QSocketNotifier(m_sub->fd(), QSocketNotifier::Write, this);
    m_subWn->setEnabled(false);
    connect(m_subWn, &QSocketNotifier::activated, this, [this]() { pumpSubscription(false, true); });
}

void VaultLink::pumpSubscription(bool readable, bool writable)
{
    if (!m_sub)
        return;
    int s = client::CliOk;
    if (writable)
        s = m_sub->onWritable();
    if (s == client::CliOk && readable)
        s = m_sub->onReadable();
    if (s == client::CliOk && m_sub->wantsWrite())
        s = m_sub->onWritable();
    client::Message m;
    while (s == client::CliOk && m_sub && m_sub->takeMessage(&m)) {
        const Frame f = m.frame();
        if (!m_subReady) {
            Response r;
            if (f.type == MsgError || !decodeReply(ReqSubscribe, f, &r) || r.status != 0) {
                s = ClosedEarly;
                break;
            }
            m_subReady = true;
            m_backoffMs = 500;
            // Events carry changes only: ask for the state the daemon is in now.
            refresh();
            continue;
        }
        Event e;
        if (!decodeEvent(f, &e)) {
            s = BadReply;
            break;
        }
        if (e.kind == EvState) {
            const QString st = QString::fromLatin1(e.state <= 2 ? kStateNames[e.state] : "locked");
            // An unlock this app started reports its own end; the events keep the state right either way.
            setState(st, int(e.reason), 0);
            if (st == QLatin1String("unlocked") || st == QLatin1String("locked"))
                readInfo();
        } else if (e.kind == EvSelection && e.present) {
            emit selectionEvent();
        } else if (e.kind == EvReloaded) {
            emit reloaded();
        } else if (e.kind == EvDraft) {
            emit selectionEvent();
        }
    }
    if (s == client::CliOk && m_sub && m_sub->closedByPeer())
        s = ClosedEarly;
    if (s != client::CliOk) {
        subscriptionClosed(s);
        return;
    }
    if (m_subWn && m_sub)
        m_subWn->setEnabled(m_sub->wantsWrite());
}

// ---- what the daemon knows ----------------------------------------------------------------------------------
void VaultLink::refresh()
{
    Request st;
    submit(ReqState, st, m_requestMs, [this](int s, const Response *r) {
        if (s != client::CliOk || !r || r->status != 0) {
            if (s != client::CliOk)
                markUnreachable(s);
            return;
        }
        const QString name = QString::fromLatin1(r->state <= 2 ? kStateNames[r->state] : "locked");
        setState(name, int(r->reason), 0);
        readInfo();
    });
}

void VaultLink::readInfo()
{
    Request gi;
    submit(ReqGetInfo, gi, m_requestMs, [this](int s, const Response *r) {
        if (s != client::CliOk || !r || r->status != 0)
            return;
        const QString path = QString::fromUtf8(r->path.c_str());
        const int timeout = int(r->number);
        if (m_state != QLatin1String("unlocked")) {
            setInfo(path, timeout, 0);
            return;
        }
        const QString format = QString::fromLatin1(r->format.c_str());
        const QString rounds = QString::fromLatin1(r->rounds.c_str());
        const bool older = r->backend == "kdbx3";
        Request ec;
        submit(ReqEntryCount, ec, m_requestMs, [this, path, timeout, format, rounds, older](int s2, const Response *r2) {
            const int n = (s2 == client::CliOk && r2 && r2->status == 0) ? int(r2->number) : 0;
            if (m_state == QLatin1String("unlocked"))
                setInfo(path, timeout, n, format, rounds, older);
            else
                setInfo(path, timeout, 0);
        });
    });
}

void VaultLink::lockVault()
{
    Request lk;
    submit(ReqLock, lk, m_requestMs, [this](int s, const Response *) {
        if (s != client::CliOk)
            markUnreachable(s);
        else
            refresh();
    });
}

bool VaultLink::unlockWith(QObject *input)
{
    SecretInput *in = qobject_cast<SecretInput *>(input);
    if (m_unlocking || m_state == QLatin1String("unlocking")) {
        // Never a second request while one runs: the typed bytes stay where they are.
        QTimer::singleShot(0, this, [this]() { emit unlockFinished(ClientBusy); });
        return false;
    }
    if (!in || in->length() == 0) {
        QTimer::singleShot(0, this, [this]() { emit unlockFinished(NoPassword); });
        return false;
    }
    Request req;
    req.password = in->take();
    m_unlocking = true;
    emit busyChanged();
    // An unlock that opens the vault makes this session trusted; one of an open vault does not (and the
    // daemon says so at the first request that needs it).
    const bool opens = m_state != QLatin1String("unlocked");
    submit(ReqUnlock, req, m_unlockMs, [this, opens](int s, const Response *r) {
        m_unlocking = false;
        const int code = s != client::CliOk ? s : (r ? r->status : int(BadReply));
        if (code == 0 && opens)
            setTrusted(true);
        if (s != client::CliOk && s != Timeout)
            markUnreachable(s);
        else
            refresh();
        emit unlockFinished(code);
    });
    // The request holds its own copy; the one that was taken out of the input is wiped now.
    wipeMem(req.password.data(), req.password.size());
    return true;
}

void VaultLink::setDatabasePath(const QString &path)
{
    Request req;
    req.path = path.toUtf8().toStdString();
    submit(ReqSetDatabasePath, req, m_requestMs, [this](int s, const Response *r) {
        const int code = s != client::CliOk ? s : (r ? r->status : int(BadReply));
        if (s != client::CliOk)
            markUnreachable(s);
        else
            refresh();
        emit pathSet(code);
    });
}
