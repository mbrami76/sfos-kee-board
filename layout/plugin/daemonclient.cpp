// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "daemonclient.h"
#include "argcheck.h"
#include "capture.h"
#include "secretbuffer.h"

#include <QByteArray>
#include <QClipboard>
#include <QFile>
#include <QGuiApplication>
#include <QMimeData>
#include <QProcess>
#include <QMetaObject>
#include <QSocketNotifier>
#include <openssl/crypto.h>
#include <algorithm>
#include <cctype>
#include <time.h>
#include <unistd.h>

using namespace keeboard;
using namespace keeboard::core;

namespace {

QString defaultPath()
{
    const QByteArray rt = qgetenv("XDG_RUNTIME_DIR");
    return (rt.isEmpty() ? QStringLiteral("/run/user/%1").arg(getuid()) : QString::fromLocal8Bit(rt.constData()))
        + QStringLiteral("/it.michelebrami/sfos-keeboard/daemon.sock");
}

// Overwrites the characters of a string in place (also the copies that share the buffer).
void wipeQString(QString &s)
{
    if (s.size() > 0)
        OPENSSL_cleanse(const_cast<QChar *>(s.constData()), size_t(s.size()) * sizeof(QChar));
}

// Length of the UTF-8 sequence that starts at p, 0 when it is not a well-formed one.
int utf8Length(const uint8_t *p, size_t left)
{
    const uint8_t c = p[0];
    int n = c < 0x80 ? 1 : (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
    if (n == 0 || size_t(n) > left)
        return 0;
    for (int i = 1; i < n; ++i)
        if ((p[i] & 0xC0) != 0x80)
            return 0;
    return n;
}

const char *const kStateNames[] = {"locked", "unlocking", "unlocked"};

// The platform clipboard of the keyboard process. The text is read as a copy that is overwritten after it was
// converted to bytes; the platform's own copy is the clipboard's and goes with clear().
class PlatformClipboard : public ClipboardSource {
public:
    int read(Secret *out) override
    {
        QClipboard *cb = QGuiApplication::clipboard();
        if (!cb)
            return Unavailable;
        const QMimeData *md = cb->mimeData(QClipboard::Clipboard);
        if (!md)
            return Unavailable;
        if (!md->hasText())
            return NoText;
        QString t = md->text();
        t.detach();                      // a private copy: overwriting it must not touch the clipboard's own
        QByteArray u = t.toUtf8();
        int kind = Text;
        if (u.size() > int(kMaxCaptureValueBytes))
            kind = TooLarge;
        else if (u.isEmpty())
            kind = NoText;
        else
            out->assign(u.constData(), u.constData() + u.size());
        OPENSSL_cleanse(u.data(), size_t(u.size()));
        wipeQString(t);
        return kind;
    }
    bool clear() override
    {
        QClipboard *cb = QGuiApplication::clipboard();
        if (!cb)
            return false;
        cb->clear(QClipboard::Clipboard);
        return true;
    }
    bool isClear() override
    {
        return QGuiApplication::clipboard() && !hasText();
    }
    // The format list alone cannot tell an empty text from one that holds something, so the text is looked at
    // in a private copy that is overwritten at once.
    bool hasText() override
    {
        QClipboard *cb = QGuiApplication::clipboard();
        if (!cb)
            return false;
        const QMimeData *md = cb->mimeData(QClipboard::Clipboard);
        if (!md || !md->hasText())
            return false;
        QString t = md->text();
        t.detach();
        const bool some = !t.isEmpty();
        wipeQString(t);
        return some;
    }
};

int opToRequest(int op)
{
    switch (op) {
    case DaemonClient::Username: return ReqUsername;
    case DaemonClient::Password: return ReqPassword;
    case DaemonClient::Totp: return ReqTotp;
    case DaemonClient::Field: return ReqField;
    default: return 0;
    }
}

#ifdef KEEBOARD_DEBUG_TOOLS
// Test builds only (CONFIG+=debug_tools): while the file `trust-any` exists next to the socket, the client
// accepts any server, so that the failure suite can drive the plugin with fake servers. A user build has
// no such code: a server that fails the daemon check gets nothing, whatever files exist.
class DebugTrustAny : public keeboard::client::PeerChecker {
public:
    bool trusted(pid_t, uid_t, pid_t) const override { return true; }
};
#endif

}  // namespace

struct DaemonClient::Pending {
    enum Kind { KState, KSelection, KLock, KSearch, KSelect, KIcon, KCommit, KNewDraft, KSetTitle, KChoices,
                KCapture, KKeeGen, KChain, KAppContext, KRemember, KNever, KAnswer, KFields, KReveal, KPeek,
                KPasteTitle };
    explicit Pending(Kind k, const client::PeerChecker *checker)
        : kind(k), conn(checker), rn(0), wn(0), timer(0), wire(0), sequence(0), epoch(0), op(0), source(0),
          flag(false), chained(false), done(false) {}
    Kind kind;
    client::Connection conn;
    QSocketNotifier *rn, *wn;
    QTimer *timer;
    Request req;
    quint32 wire;
    int sequence, epoch, op;
    QString text;               // the id of a select, the reference of an icon
    QPointer<QObject> input;
    int source;                 // capture: a Source
    int ticket = 0;             // reveal, peek: the ticket of the sink when it asked
    bool flag;                  // keegen: the result is stored
    bool chained;               // commit: the last step of a generation
    bool done;
};

DaemonClient::DaemonClient(QObject *parent)
    : QObject(parent), m_timeoutMs(1500), m_captureTimeoutMs(12000), m_path(defaultPath()), m_mode(CommitWhole), m_typing(false),
      m_state(QStringLiteral("unknown")), m_seq(0), m_epoch(0), m_appToken(0), m_stateSeq(0), m_selSeq(0), m_wire(0),
      m_checker(0), m_clip(0), m_heldPart(0), m_heldFromClipboard(false), m_genOutcome(0), m_genFlags(0),
      m_genOldLen(0), m_genNewLen(0), m_wantEvents(false), m_sub(0), m_subRn(0), m_subWn(0), m_subReady(false), m_backoffMs(500)
{
    m_reconnect.setSingleShot(true);
    connect(&m_reconnect, SIGNAL(timeout()), this, SLOT(onReconnect()));
    m_heldTimer.setSingleShot(true);
    connect(&m_heldTimer, SIGNAL(timeout()), this, SLOT(onHeldTimeout()));
    m_approvalTimer.setInterval(1000);
    connect(&m_approvalTimer, SIGNAL(timeout()), this, SLOT(onApprovalTick()));
    m_candidateTimer.setSingleShot(true);
    connect(&m_candidateTimer, SIGNAL(timeout()), this, SLOT(onCandidateTimeout()));
    // A host test may run without a GUI application, which has no clipboard.
    if (qobject_cast<QGuiApplication *>(QCoreApplication::instance()))
        if (QClipboard *cb = QGuiApplication::clipboard())
            connect(cb, &QClipboard::dataChanged, this, &DaemonClient::refreshClipboard);
}

DaemonClient::~DaemonClient()
{
    m_wantEvents = false;
    dropHeld(false);
    closeSubscription();
    const QList<Pending *> all = m_pending.toList();
    for (int i = 0; i < all.size(); ++i)
        drop(all[i]);
}

const client::PeerChecker *DaemonClient::checker() const
{
#ifdef KEEBOARD_DEBUG_TOOLS
    static const DebugTrustAny any;
    if (!m_checker) {
        const int slash = m_path.lastIndexOf(QLatin1Char('/'));
        if (slash > 0 && QFile::exists(m_path.left(slash) + QStringLiteral("/trust-any")))
            return &any;
    }
#endif
    return m_checker;
}

void DaemonClient::setTimeoutMs(int ms)
{
    if (ms < 50) ms = 50;
    if (ms > 10000) ms = 10000;
    if (ms == m_timeoutMs) return;
    m_timeoutMs = ms;
    emit timeoutMsChanged();
}

void DaemonClient::setSocketPath(const QString &p)
{
    if (p == m_path) return;
    m_path = p;
    emit socketPathChanged();
}

void DaemonClient::setCommitMode(int m)
{
    if (m < CommitWhole || m > CommitChars || m == m_mode) return;
    m_mode = m;
    emit commitModeChanged();
}

QString DaemonClient::statusName(int s) const
{
    switch (s) {
    case NoDaemon: return QStringLiteral("no-daemon");
    case Refused: return QStringLiteral("refused");
    case Timeout: return QStringLiteral("timeout");
    case BadReply: return QStringLiteral("bad-reply");
    case ClosedEarly: return QStringLiteral("closed-early");
    case NotTheDaemon: return QStringLiteral("not-the-daemon");
    case ClientBusy: return QStringLiteral("client-busy");
    case BadArgument: return QStringLiteral("bad-argument");
    case NoInput: return QStringLiteral("no-input");
    case NoClipboard: return QStringLiteral("no-clipboard");
    case FieldChanged: return QStringLiteral("field-changed");
    default: return QString::fromLatin1(keeboard::core::statusName(s));
    }
}

void DaemonClient::setState(const QString &s)
{
    if (s != QLatin1String("unlocked")) {
        dropHeld(true);
        dropCandidate();
        // Nothing can be approved on a vault that is not open, whatever was last heard.
        setApproval(QStringLiteral("none"));
    }
    if (s == m_state) {
        emit stateReported(s);
        return;
    }
    m_state = s;
    refreshClipboard();             // the indicator goes with the lock
    emit daemonStateChanged();
    emit stateReported(s);
}

// ---- rows ------------------------------------------------------------------------------------------
QVariantList DaemonClient::cleanMarks(const std::vector<uint16_t> &raw, int textLength)
{
    // The daemon promises sorted, non-overlapping pairs inside the text; the layout still never trusts the
    // count, so a bad pair is dropped instead of breaking the row.
    QVariantList out;
    int last = 0;
    for (size_t i = 0; i + 1 < raw.size(); i += 2) {
        const int start = raw[i], len = raw[i + 1];
        if (start < last || len <= 0 || start + len > textLength)
            continue;
        out << start << len;
        last = start + len;
    }
    return out;
}

QVariantMap DaemonClient::rowToVariant(const Row &r)
{
    QVariantMap row;
    const QString title = QString::fromUtf8(r.title.data(), int(r.title.size()));
    const QString user = QString::fromUtf8(r.username.data(), int(r.username.size()));
    row[QStringLiteral("id")] = QString::fromUtf8(r.id.data(), int(r.id.size()));
    row[QStringLiteral("title")] = title;
    row[QStringLiteral("username")] = user;
    row[QStringLiteral("icon")] = QString::fromUtf8(r.icon.data(), int(r.icon.size()));
    row[QStringLiteral("matchField")] = QString::fromUtf8(r.matchField.data(), int(r.matchField.size()));
    row[QStringLiteral("matchLabel")] = QString::fromUtf8(r.matchLabel.data(), int(r.matchLabel.size()));
    row[QStringLiteral("titleMarks")] = cleanMarks(r.titleMarks, title.size());
    row[QStringLiteral("usernameMarks")] = cleanMarks(r.usernameMarks, user.size());
    row[QStringLiteral("forThisApp")] = r.forThisApp;
    row[QStringLiteral("recent")] = r.recent;
    return row;
}

// ---- one request per connection -------------------------------------------------------------------------
void DaemonClient::failSoon(Pending *p, int status)
{
    // Errors found before anything is sent still arrive asynchronously, so QML sees one behaviour.
    m_pending.insert(p);
    QTimer::singleShot(0, this, [this, p, status]() {
        if (m_pending.contains(p))
            finish(p, status, 0);
    });
}

void DaemonClient::submit(Pending *p)
{
    p->wire = ++m_wire;
    Secret frame;
    if (!encodeRequest(p->req, p->wire, &frame)) {
        failSoon(p, BadArgument);
        return;
    }
    const int s = p->conn.open(m_path.toLocal8Bit().constData());
    if (s != client::CliOk) {
        wipeMem(frame.data(), frame.size());
        failSoon(p, s);
        return;
    }
    p->conn.queue(frame);
    wipeMem(frame.data(), frame.size());
    m_pending.insert(p);
    p->rn = new QSocketNotifier(p->conn.fd(), QSocketNotifier::Read, this);
    connect(p->rn, &QSocketNotifier::activated, this, [this, p]() { pump(p, true, false); });
    p->wn = new QSocketNotifier(p->conn.fd(), QSocketNotifier::Write, this);
    p->wn->setEnabled(false);       // nothing is written before the daemon is verified
    connect(p->wn, &QSocketNotifier::activated, this, [this, p]() { pump(p, false, true); });
    p->timer = new QTimer(this);
    p->timer->setSingleShot(true);
    connect(p->timer, &QTimer::timeout, this, [this, p]() { finish(p, Timeout, 0); });
    // A capture or a generation that stores saves the file, with the key derivation: a few seconds at most.
    p->timer->start(p->kind == Pending::KCommit ? m_timeoutMs
                    : (p->kind == Pending::KCapture || p->kind == Pending::KKeeGen || p->kind == Pending::KRemember || p->kind == Pending::KPasteTitle) ? m_captureTimeoutMs : 5000);
}

void DaemonClient::pump(Pending *p, bool readable, bool writable)
{
    if (!m_pending.contains(p) || p->done)
        return;
    int s = client::CliOk;
    if (writable)
        s = p->conn.onWritable();
    if (s == client::CliOk && readable)
        s = p->conn.onReadable();
    // Verified now: the request can go at once.
    if (s == client::CliOk && p->conn.wantsWrite())
        s = p->conn.onWritable();
    client::Message m;
    while (s == client::CliOk && p->conn.takeMessage(&m)) {
        const Frame f = m.frame();
        // A refusal before the request was read carries sequence 0.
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

void DaemonClient::drop(Pending *p)
{
    m_pending.remove(p);
    p->done = true;
    delete p->rn;
    delete p->wn;
    delete p->timer;
    p->conn.close();
    delete p;
}

// Hands the value to the input method. Returns a status. Nothing but the wiped buffer holds the whole value.
int DaemonClient::deliver(QObject *input, const uint8_t *utf8, size_t n)
{
    if (!validUtf8(reinterpret_cast<const char *>(utf8), n))
        return BadReply;
    if (m_mode == CommitWhole) {
        QString value = QString::fromUtf8(reinterpret_cast<const char *>(utf8), int(n));
        const bool ok = QMetaObject::invokeMethod(input, "sendCommit", Qt::DirectConnection,
                                                  Q_ARG(QString, value), Q_ARG(int, 0), Q_ARG(int, 0), Q_ARG(int, -1));
        wipeQString(value);
        return ok ? Ok : NoInput;
    }
    QPointer<QObject> guard(input);
    for (size_t i = 0; i < n;) {
        const int l = utf8Length(utf8 + i, n - i);
        QString piece = QString::fromUtf8(reinterpret_cast<const char *>(utf8 + i), l);   // one code point: 1 or 2 UTF-16 units
        i += size_t(l);
        if (!guard)
            return NoInput;
        const bool ok = QMetaObject::invokeMethod(input, "sendCommit", Qt::DirectConnection,
                                                  Q_ARG(QString, piece), Q_ARG(int, 0), Q_ARG(int, 0), Q_ARG(int, -1));
        wipeQString(piece);
        if (!ok)
            return NoInput;
    }
    return Ok;
}

// status: 0 or a client status. r: the reply when status is 0.
void DaemonClient::finish(Pending *p, int status, const Response *r)
{
    if (!m_pending.contains(p) || p->done)
        return;
    const Pending::Kind kind = p->kind;
    const int sequence = p->sequence, epoch = p->epoch;
    const QString text = p->text;
    const int op = p->op, source = p->source;
    const bool flag = p->flag, chained = p->chained;
    const int ticket = p->ticket;
    // The request is in the daemon's hands from the moment it was written, whatever comes back.
    const bool requestSent = p->conn.requestSent();
    QPointer<QObject> input = p->input;
    // A value that differs goes on waiting for the user's answer: keep the bytes before the request goes.
    Secret heldValue;
    if (kind == Pending::KCapture && status == client::CliOk && r->status == 0 && r->outcome == uint32_t(Differs))
        heldValue.swap(p->req.value);
    drop(p);
    const bool clientError = status != client::CliOk;
    switch (kind) {
    case Pending::KState:
        if (sequence != m_stateSeq)
            return;
        if (clientError || r->status != 0) {
            setState(QStringLiteral("unreachable"));
            emit failed(QStringLiteral("state"));
        } else {
            m_reason = int(r->reason);
            setState(QString::fromLatin1(r->state <= 2 ? kStateNames[r->state] : "locked"));
        }
        return;
    case Pending::KSelection: {
        if (sequence != m_selSeq)
            return;
        if (clientError) {
            emit failed(QStringLiteral("selection"));
            return;
        }
        QVariantMap sel;
        if (r->status == 0 && r->present) {
            sel[QStringLiteral("id")] = QString::fromUtf8(r->id.data(), int(r->id.size()));
            sel[QStringLiteral("title")] = QString::fromUtf8(r->title.data(), int(r->title.size()));
            sel[QStringLiteral("username")] = QString::fromUtf8(r->username.data(), int(r->username.size()));
            sel[QStringLiteral("hasTotp")] = r->hasTotp;
            sel[QStringLiteral("draft")] = r->draft;
            sel[QStringLiteral("saved")] = r->saved;
            sel[QStringLiteral("hasUsername")] = r->hasUsername;
            sel[QStringLiteral("hasPassword")] = r->hasPassword;
            sel[QStringLiteral("pending")] = r->pending;
            sel[QStringLiteral("pendingConflict")] = r->pendingConflict;
        }
        emit selectionReady(r->status, sel);
        return;
    }
    case Pending::KAnswer:
        emit approvalAnswered(clientError ? status : r->status);
        return;
    case Pending::KLock:
        if (clientError)
            emit failed(QStringLiteral("lock"));
        return;
    case Pending::KSearch:
        if (sequence != m_seq || epoch != m_epoch)
            return;                              // stale: a newer request or a clear() came after it
        if (clientError) {
            emit failed(QStringLiteral("search"));
            return;
        }
        {
            QVariantList rows;
            if (r->status == 0)
                for (size_t i = 0; i < r->rows.size(); ++i)
                    rows << rowToVariant(r->rows[i]);
            emit resultsReady(sequence, r->status, rows);
        }
        return;
    case Pending::KSelect:
        if (clientError)
            emit failed(QStringLiteral("select"));
        else
            emit selected(text, r->status);
        return;
    case Pending::KAppContext:
        // Only the latest report answers; an older one is dropped here. clear() does not touch it: closing the
        // panel does not change which app is in front.
        if (sequence != m_appToken)
            return;
        if (clientError || r->status != 0)
            emit appContextReady(sequence, clientError ? status : r->status, false, QString(), false);
        else
            emit appContextReady(sequence, 0, r->present, QString::fromUtf8(r->text.data(), int(r->text.size())),
                                 r->present && r->neverApp);
        return;
    case Pending::KRemember:
        emit appRemembered(clientError ? status : r->status);
        return;
    case Pending::KNever:
        emit neverRemembered(clientError ? status : r->status);
        return;
    case Pending::KIcon:
        if (epoch != m_epoch || clientError || r->status != 0)
            return;
        emit iconReady(text, QString::fromUtf8(r->text.data(), int(r->text.size())));
        return;
    case Pending::KCommit: {
        int out = status;
        unsigned extra = 0;
        if (!clientError) {
            out = r->status;
            if (out == Ok) {
                extra = r->extra;
                if (!r->value.empty())
                    out = contextChanged() ? int(FieldChanged)
                          : input ? deliver(input.data(), r->value.data(), r->value.size()) : int(NoInput);
                if (out != Ok)
                    extra = 0;
            }
        }
        if (chained) {
            finishGeneration(Ok, out);
            return;
        }
        m_typing = false;
        emit busyChanged();
        emit committed(out, int(extra));
        return;
    }
    case Pending::KNewDraft:
        emit draftStarted(clientError ? status : r->status, clientError ? QString() : QString::fromUtf8(r->id.data(), int(r->id.size())));
        return;
    case Pending::KSetTitle:
        emit titleSet(clientError ? status : r->status);
        return;
    case Pending::KChoices: {
        QStringList names;
        QString dflt;
        if (!clientError && r->status == 0) {
            dflt = QString::fromUtf8(r->text.data(), int(r->text.size()));
            for (size_t i = 0; i < r->choices.size(); ++i)
                names << QString::fromUtf8(r->choices[i].data(), int(r->choices[i].size()));
        }
        emit choicesReady(clientError ? status : r->status, dflt, names);
        return;
    }
    case Pending::KCapture: {
        const int out = clientError ? status : r->status;
        int outcome = 0, flags = 0, oldLen = 0, newLen = 0;
        QString oldText, newText;
        bool cleared = false;
        if (out == Ok) {
            outcome = int(r->outcome);
            flags = int(r->flags);
            oldLen = int(r->oldLen);
            newLen = int(r->newLen);
            oldText = QString::fromUtf8(r->oldText.data(), int(r->oldText.size()));
            newText = QString::fromUtf8(r->newText.data(), int(r->newText.size()));
            if (outcome == Differs)
                holdValue(heldValue, text, op, source == FromClipboard);
            else if (source == FromClipboard && (outcome == Stored || outcome == Same)) {
                // The platform tells its clients about the cleared clipboard a moment later: report after that.
                const bool asked = clipboard()->clear();
                QTimer::singleShot(250, this, [=]() {
                    refreshClipboard();
                    emit captured(op, out, outcome, flags, oldLen, newLen, oldText, newText, source,
                                  asked && clipboard()->isClear());
                });
                return;
            }
        }
        // The clipboard rule (R-NEW-4): the clipboard is cleared after "stored" and "same" and, independent of any
        // reply, when the request was written and no usable answer came (no answer in time, the daemon closed, a
        // reply that is no reply): the daemon may store the value later, so an unknown outcome must not leave the
        // value in the clipboard. A refusal ("locked", "busy", "not selected") stored nothing: the clipboard stays
        // for the next try. Before the request was written, nothing was taken either.
        if (clientError && requestSent && source == FromClipboard &&
            (status == Timeout || status == ClosedEarly || status == BadReply)) {
            const bool asked = clipboard()->clear();
            QTimer::singleShot(250, this, [=]() {
                refreshClipboard();
                emit captured(op, out, 0, 0, 0, 0, QString(), QString(), source, asked && clipboard()->isClear());
            });
            return;
        }
        emit captured(op, out, outcome, flags, oldLen, newLen, oldText, newText, source, cleared);
        return;
    }
    case Pending::KFields: {
        const int out = clientError ? status : r->status;
        QVariantList list;
        if (out == Ok)
            for (size_t i = 0; i < r->fields.size(); ++i) {
                QVariantMap m;
                m[QStringLiteral("name")] = QString::fromUtf8(r->fields[i].name.data(), int(r->fields[i].name.size()));
                m[QStringLiteral("value")] = QString::fromUtf8(r->fields[i].value.data(), int(r->fields[i].value.size()));
                m[QStringLiteral("secret")] = r->fields[i].isProtected;
                list << m;
            }
        emit fieldsReady(text, out, list);
        return;
    }
    case Pending::KReveal: {
        const int out = clientError ? status : r->status;
        SecretSink *sink = dynamic_cast<SecretSink *>(input.data());
        if (out == Ok && sink && sink->secretTicket() == ticket)
            sink->showSecret(r->value.data(), r->value.size());
        emit revealed(out);
        return;
    }
    case Pending::KPeek: {
        const int out = clientError ? status : r->status;
        if (out == Ok) {
            m_candidate.assign(r->value.begin(), r->value.end());
            m_candidateTimer.start(120000);
            emit candidateChanged();
            SecretSink *sink = dynamic_cast<SecretSink *>(input.data());
            if (sink && sink->secretTicket() == ticket)
                sink->showSecret(m_candidate.data(), m_candidate.size());
        }
        emit revealed(out);
        return;
    }
    case Pending::KPasteTitle: {
        const int out = clientError ? status : r->status;
        // As for a capture (R-NEW-4): cleared after a success and after a request whose outcome is unknown.
        if (out == Ok || (clientError && requestSent && (status == Timeout || status == ClosedEarly || status == BadReply))) {
            const bool asked = clipboard()->clear();
            QTimer::singleShot(250, this, [this, out, asked]() {
                refreshClipboard();
                emit titlePasted(out, false, asked && clipboard()->isClear());
            });
            return;
        }
        emit titlePasted(out, false, false);
        return;
    }
    case Pending::KKeeGen: {
        const int out = clientError ? status : r->status;
        m_genOutcome = m_genFlags = m_genOldLen = m_genNewLen = 0;
        if (out != Ok) {
            finishGeneration(out, -1);
            return;
        }
        m_genOutcome = int(r->outcome);
        m_genFlags = int(r->flags);
        m_genOldLen = int(r->oldLen);
        m_genNewLen = int(r->newLen);
        if (!flag) {
            // Only generated: the value is in the reply; it goes to the field and is dropped, also when the
            // context changed and nothing is typed.
            const int typed = contextChanged() ? int(FieldChanged)
                              : input ? deliver(input.data(), r->value.data(), r->value.size()) : int(NoInput);
            finishGeneration(Ok, typed);
        } else if (input && contextChanged()) {
            finishGeneration(Ok, FieldChanged);     // what was stored stays; only the typing is cancelled
        } else if (m_genOutcome == Stored && input) {
            chainSelection(input.data());          // the id of a draft changes when it is first stored
        } else {
            // -2: stored for the draft view, which has no field to type into.
            finishGeneration(Ok, (flag && !input) ? -2 : -1);
        }
        return;
    }
    case Pending::KChain: {
        if (contextChanged()) {
            finishGeneration(Ok, FieldChanged);     // the password is not asked for at all
            return;
        }
        if (clientError || r->status != 0 || !r->present) {
            finishGeneration(clientError ? status : (r->status != 0 ? r->status : int(NotSelected)), -1);
            return;
        }
        startChainedCommit(input.data(), QString::fromUtf8(r->id.data(), int(r->id.size())));
        return;
    }
    }
}

// ---- the calls --------------------------------------------------------------------------------------
void DaemonClient::refreshState()
{
    Pending *p = new Pending(Pending::KState, checker());
    p->req.type = ReqState;
    p->sequence = ++m_stateSeq;
    submit(p);
}

void DaemonClient::refreshSelection()
{
    Pending *p = new Pending(Pending::KSelection, checker());
    p->req.type = ReqGetSelection;
    p->sequence = ++m_selSeq;
    submit(p);
}

void DaemonClient::lockVault()
{
    Pending *p = new Pending(Pending::KLock, checker());
    p->req.type = ReqLock;
    submit(p);
}

int DaemonClient::search(const QString &query, const QString &app, int limit)
{
    const int seq = ++m_seq;
    emit lastSequenceChanged();
    Pending *p = new Pending(Pending::KSearch, checker());
    p->req.type = ReqSearch;
    p->req.query = query.toUtf8().constData();
    p->req.app = app.toUtf8().constData();
    p->req.number = uint32_t(limit < 1 ? 1 : limit);
    p->sequence = seq;
    p->epoch = m_epoch;
    submit(p);
    return seq;
}

bool DaemonClient::openApp()
{
    const QString program = m_appProgram.isEmpty() ? QStringLiteral("/usr/bin/invoker") : m_appProgram;
    const QStringList args = m_appProgram.isEmpty()
        ? QStringList() << QStringLiteral("--type=silica-qt5") << QStringLiteral("--id=sfos-keeboard")
                        << QStringLiteral("--single-instance") << QStringLiteral("sfos-keeboard")
        : m_appArgs;
    return QProcess::startDetached(program, args);
}

void DaemonClient::setAppLauncher(const QString &program, const QStringList &arguments)
{
    m_appProgram = program;
    m_appArgs = arguments;
}

int DaemonClient::reportApp(int pid)
{
    const int token = ++m_appToken;
    Pending *p = new Pending(Pending::KAppContext, checker());
    p->req.type = ReqSetAppContext;
    p->req.number = pid < 0 ? 0 : uint32_t(pid);
    // Tenths of a second since boot at least, and always one more than the report before (in this process): the
    // daemon drops a report that is not newer, also after the keyboard host was restarted and began again.
    static quint32 last = 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const quint32 now = quint32(ts.tv_sec * 10 + ts.tv_nsec / 100000000) + 1;
    last = now > last ? now : last + 1;
    p->req.flags = last;
    p->sequence = token;
    p->epoch = m_epoch;
    submit(p);
    return token;
}

void DaemonClient::rememberApp(const QString &id)
{
    Pending *p = new Pending(Pending::KRemember, checker());
    p->req.type = ReqRememberApp;
    p->req.number = kAppAdd;
    p->req.id = id.toUtf8().constData();
    if (id.isEmpty()) {
        failSoon(p, BadArgument);
        return;
    }
    submit(p);
}

void DaemonClient::neverRemember()
{
    Pending *p = new Pending(Pending::KNever, checker());
    p->req.type = ReqNeverEdit;
    p->req.number = kAppAdd;
    submit(p);
}

void DaemonClient::select(const QString &id)
{
    Pending *p = new Pending(Pending::KSelect, checker());
    p->req.type = ReqSelect;
    p->req.id = id.toUtf8().constData();
    p->text = id;
    submit(p);
}

void DaemonClient::resolveIcon(const QString &reference)
{
    if (reference.isEmpty() || m_asked.contains(reference))
        return;
    m_asked.insert(reference, true);
    Pending *p = new Pending(Pending::KIcon, checker());
    p->req.type = ReqIconPath;
    p->req.id = reference.toUtf8().constData();
    p->text = reference;
    p->epoch = m_epoch;
    submit(p);
}

void DaemonClient::clear()
{
    ++m_epoch;
    ++m_seq;                                     // a reply still on its way is now stale
    m_asked.clear();
    emit lastSequenceChanged();
}

bool DaemonClient::commitTo(QObject *input, int op, const QString &id, const QString &fieldName)
{
    if (m_typing) {
        QTimer::singleShot(0, this, [this]() { emit committed(ClientBusy, 0); });
        return false;
    }
    beginTyping();
    Pending *p = new Pending(Pending::KCommit, checker());
    p->input = input;
    p->op = op;
    p->req.type = opToRequest(op);
    p->req.id = id.toUtf8().constData();
    p->req.name = fieldName.toUtf8().constData();
    if (p->req.type == 0 || id.isEmpty() || p->req.id.size() > 256 || p->req.name.size() > 256 ||
        (op == Field && p->req.name.empty())) {
        failSoon(p, BadArgument);
        return true;
    }
    if (!input || input->metaObject()->indexOfMethod("sendCommit(QString,int,int,int)") < 0) {
        failSoon(p, NoInput);
        return true;
    }
    submit(p);
    return true;
}

// ---- other properties, shown values and the title (R-SEL-12, R-SEL-13, R-PWD-6, R-NEW-14) --------------------
void DaemonClient::loadFields(const QString &id)
{
    Pending *p = new Pending(Pending::KFields, checker());
    p->req.type = ReqEntryFields;
    p->req.id = id.toUtf8().constData();
    p->text = id;
    if (id.isEmpty() || p->req.id.size() > 256) {
        failSoon(p, BadArgument);
        return;
    }
    submit(p);
}

void DaemonClient::revealField(const QString &id, const QString &name, QObject *sink)
{
    Pending *p = new Pending(Pending::KReveal, checker());
    SecretSink *s = dynamic_cast<SecretSink *>(sink);
    p->req.type = ReqField;
    p->req.id = id.toUtf8().constData();
    p->req.name = name.toUtf8().constData();
    p->input = sink;
    p->ticket = s ? s->secretTicket() : 0;
    if (!s || id.isEmpty() || p->req.id.size() > 256 || p->req.name.empty() || p->req.name.size() > 256) {
        failSoon(p, BadArgument);
        return;
    }
    submit(p);
}

void DaemonClient::revealPassword(const QString &id, QObject *sink)
{
    Pending *p = new Pending(Pending::KReveal, checker());
    SecretSink *s = dynamic_cast<SecretSink *>(sink);
    p->req.type = ReqPassword;
    p->req.id = id.toUtf8().constData();
    p->input = sink;
    p->ticket = s ? s->secretTicket() : 0;
    if (!s || id.isEmpty() || p->req.id.size() > 256) {
        failSoon(p, BadArgument);
        return;
    }
    submit(p);
}

void DaemonClient::revealBuffer(QObject *buffer, QObject *sink)
{
    SecretBuffer *b = qobject_cast<SecretBuffer *>(buffer);
    SecretSink *s = dynamic_cast<SecretSink *>(sink);
    if (b && s)
        s->showSecret(b->bytes().data(), b->bytes().size());
}

void DaemonClient::showCandidate(QObject *sink, int length, int flags)
{
    SecretSink *s = dynamic_cast<SecretSink *>(sink);
    if (s && !m_candidate.empty()) {
        s->showSecret(m_candidate.data(), m_candidate.size());
        QTimer::singleShot(0, this, [this]() { emit revealed(int(Ok)); });
        return;
    }
    Pending *p = new Pending(Pending::KPeek, checker());
    p->input = sink;
    p->ticket = s ? s->secretTicket() : 0;
    p->req.type = ReqKeeGen;
    p->req.number = uint32_t(length < 0 ? 0 : length);
    p->req.flags = uint32_t(flags < 0 ? 0 : flags);
    if (!s || length < 8 || length > 64 || flags <= 0) {
        failSoon(p, BadArgument);
        return;
    }
    submit(p);
}

void DaemonClient::dropCandidate()
{
    m_candidateTimer.stop();
    // A password still on its way is not kept either.
    const QList<Pending *> all = m_pending.toList();
    for (int i = 0; i < all.size(); ++i)
        if (all[i]->kind == Pending::KPeek)
            drop(all[i]);
    if (m_candidate.empty())
        return;
    Secret gone;
    gone.swap(m_candidate);                     // wiped when it is released
    emit candidateChanged();
}

void DaemonClient::onCandidateTimeout()
{
    dropCandidate();
}

bool DaemonClient::typeCandidate(QObject *input)
{
    if (m_candidate.empty() || m_typing)
        return false;
    m_genOutcome = m_genFlags = m_genOldLen = m_genNewLen = 0;
    beginTyping();
    const bool usable = input && input->metaObject()->indexOfMethod("sendCommit(QString,int,int,int)") >= 0;
    const int typed = usable ? deliver(input, m_candidate.data(), m_candidate.size()) : int(NoInput);
    if (typed == Ok)
        dropCandidate();
    QTimer::singleShot(0, this, [this, typed]() { finishGeneration(Ok, typed); });
    return true;
}

bool DaemonClient::storeCandidate(const QString &id)
{
    if (m_candidate.empty())
        return false;
    dropHeld(true);
    Secret v(m_candidate.begin(), m_candidate.end());
    dropCandidate();
    return startCapture(id, PartPassword, std::move(v), false, int(FromBuffer));
}

bool DaemonClient::pasteTitle(const QString &id)
{
    Secret v;
    const int kind = clipboard()->read(&v);
    // The title is not a secret, but it goes the way of every pasted value: read here, never a QML string.
    size_t b = 0, e = kind == ClipboardSource::Text ? v.size() : 0;
    while (b < e && std::isspace(uint8_t(v[b])))
        ++b;
    while (e > b && std::isspace(uint8_t(v[e - 1])))
        --e;
    const bool oneLine = std::find(v.begin() + b, v.begin() + e, uint8_t('\n')) == v.begin() + e;
    if (kind != ClipboardSource::Text || b == e || !oneLine || id.isEmpty()) {
        const bool empty = kind == ClipboardSource::NoText || (kind == ClipboardSource::Text && b == e);
        const int code = kind == ClipboardSource::TooLarge ? int(TooLarge)
                         : kind == ClipboardSource::Unavailable ? int(NoClipboard) : int(BadArgument);
        QTimer::singleShot(0, this, [this, code, empty]() {
            refreshClipboard();
            emit titlePasted(code, empty, false);
        });
        return true;
    }
    Pending *p = new Pending(Pending::KPasteTitle, checker());
    p->req.type = ReqSetTitle;
    p->req.id = id.toUtf8().constData();
    p->req.title.assign(v.begin() + b, v.begin() + e);
    if (p->req.id.size() > 256) {
        failSoon(p, BadArgument);
        return true;
    }
    submit(p);                                  // a title over the limit of the wire is BadArgument there
    return true;
}

// ---- the event connection ---------------------------------------------------------------------------------
void DaemonClient::start()
{
    m_wantEvents = true;
    if (!m_sub && !m_reconnect.isActive())
        openSubscription();
}

void DaemonClient::stop()
{
    m_wantEvents = false;
    m_reconnect.stop();
    closeSubscription();
}

void DaemonClient::onReconnect()
{
    if (m_wantEvents && !m_sub)
        openSubscription();
}

void DaemonClient::closeSubscription()
{
    delete m_subRn;
    delete m_subWn;
    m_subRn = m_subWn = 0;
    delete m_sub;
    m_sub = 0;
    m_subReady = false;
}

void DaemonClient::subscriptionClosed()
{
    closeSubscription();
    dropHeld(true);
    setApproval(QStringLiteral("none"));
    setState(QStringLiteral("unreachable"));
    if (m_wantEvents) {
        m_reconnect.start(m_backoffMs);
        m_backoffMs = m_backoffMs * 2 > 5000 ? 5000 : m_backoffMs * 2;
    }
}

void DaemonClient::openSubscription()
{
    m_sub = new client::Connection(checker());
    if (m_sub->open(m_path.toLocal8Bit().constData()) != client::CliOk) {
        subscriptionClosed();
        return;
    }
    Request req;
    req.type = ReqSubscribe;
    Secret frame;
    encodeRequest(req, ++m_wire, &frame);
    m_sub->queue(frame);
    m_subRn = new QSocketNotifier(m_sub->fd(), QSocketNotifier::Read, this);
    connect(m_subRn, &QSocketNotifier::activated, this, [this]() { pumpSubscription(true, false); });
    m_subWn = new QSocketNotifier(m_sub->fd(), QSocketNotifier::Write, this);
    m_subWn->setEnabled(false);
    connect(m_subWn, &QSocketNotifier::activated, this, [this]() { pumpSubscription(false, true); });
}

void DaemonClient::setApproval(const QString &state, const QString &code, quint32 serial, int seconds)
{
    if (state == QLatin1String("request"))
        m_approvalTimer.start();
    else
        m_approvalTimer.stop();
    if (seconds != m_approvalSeconds) {
        m_approvalSeconds = seconds;
        emit approvalSecondsChanged();
    }
    if (state == m_approval && code == m_approvalCode && serial == m_approvalSerial)
        return;
    m_approval = state;
    m_approvalCode = code;
    m_approvalSerial = serial;
    emit approvalChanged();
}

void DaemonClient::onApprovalTick()
{
    // The daemon ends the request; this only counts what is shown.
    if (m_approvalSeconds > 0) {
        --m_approvalSeconds;
        emit approvalSecondsChanged();
    }
}

void DaemonClient::answerApproval(bool allow)
{
    if (m_approval != QLatin1String("request"))
        return;
    Pending *p = new Pending(Pending::KAnswer, checker());
    p->req.type = ReqAnswerApproval;
    p->req.number = m_approvalSerial;
    p->req.allow = allow;
    submit(p);
}

void DaemonClient::dismissApproval()
{
    setApproval(QStringLiteral("none"));
}

void DaemonClient::handleEvent(const Event &e)
{
    if (e.kind == EvApprovalRequest) {
        setApproval(QStringLiteral("request"), QString::fromLatin1(e.code.data(), int(e.code.size())), e.serial,
                    int(e.seconds));
    } else if (e.kind == EvApproval) {
        if (e.outcome == ApprovalTwoRequests)
            setApproval(QStringLiteral("two"), QString(), e.serial);
        else if (m_approval == QLatin1String("request") && e.serial == m_approvalSerial)
            setApproval(e.outcome == ApprovalApproved ? QStringLiteral("approved")
                        : e.outcome == ApprovalDenied ? QStringLiteral("denied")
                        : e.outcome == ApprovalExpired ? QStringLiteral("expired") : QStringLiteral("none"));
    } else if (e.kind == EvState) {
        m_reason = int(e.reason);
        setState(QString::fromLatin1(e.state <= 2 ? kStateNames[e.state] : "locked"));
    } else if (e.kind == EvReloaded)
        emit reloadedEvent();
    else if (e.kind == EvSelection) {
        dropHeld(true);                 // another entry: a value that waited for its answer is not for it
        emit selectionEvent(e.present);
    } else if (e.kind == EvDraft)
        emit draftEvent();
}

void DaemonClient::pumpSubscription(bool readable, bool writable)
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
            refreshState();
            continue;
        }
        Event e;
        if (!decodeEvent(f, &e)) {
            s = BadReply;
            break;
        }
        handleEvent(e);
    }
    if (s == client::CliOk && m_sub && m_sub->closedByPeer())
        s = ClosedEarly;
    if (s != client::CliOk) {
        subscriptionClosed();
        return;
    }
    if (m_subWn && m_sub)
        m_subWn->setEnabled(m_sub->wantsWrite());
}

// ---- drafts and capture -------------------------------------------------------------------------------------
ClipboardSource *DaemonClient::clipboard()
{
    static PlatformClipboard platform;
    return m_clip ? m_clip : &platform;
}

void DaemonClient::newDraft(const QString &title)
{
    Pending *p = new Pending(Pending::KNewDraft, checker());
    p->req.type = ReqNewDraft;
    p->req.title = title.toUtf8().constData();
    submit(p);
}

void DaemonClient::setTitle(const QString &id, const QString &title)
{
    Pending *p = new Pending(Pending::KSetTitle, checker());
    p->req.type = ReqSetTitle;
    p->req.id = id.toUtf8().constData();
    p->req.title = title.toUtf8().constData();
    if (id.isEmpty() || title.isEmpty()) {
        failSoon(p, BadArgument);
        return;
    }
    submit(p);
}

void DaemonClient::loadUsernameChoices()
{
    Pending *p = new Pending(Pending::KChoices, checker());
    p->req.type = ReqUsernameChoices;
    submit(p);
}

bool DaemonClient::startCapture(const QString &id, int part, Secret value, bool confirm, int source)
{
    Pending *p = new Pending(Pending::KCapture, checker());
    p->req.type = ReqSetPart;
    p->req.id = id.toUtf8().constData();
    p->req.number = uint32_t(part);
    p->req.value.swap(value);
    p->req.confirm = confirm;
    p->op = part;
    p->source = source;
    p->text = id;
    if (id.isEmpty() || p->req.id.size() > 256 || part < PartUsername || part > PartTotp) {
        failSoon(p, BadArgument);
        return true;
    }
    submit(p);                                  // a value over the limit of the wire is BadArgument there
    return true;
}

bool DaemonClient::captureFromClipboard(const QString &id, int part)
{
    dropHeld(true);
    Secret v;
    const int kind = clipboard()->read(&v);
    if (kind == ClipboardSource::NoText) {
        // Nothing is sent: a paste takes the clipboard and nothing else (an empty password would make the
        // daemon use the last generated value).
        QTimer::singleShot(0, this, [this, part]() {
            refreshClipboard();
            emit captured(part, int(Ok), int(Empty), 0, 0, 0, QString(), QString(), int(FromEmptyClipboard), false);
        });
        return true;
    }
    if (kind == ClipboardSource::TooLarge || kind == ClipboardSource::Unavailable) {
        const int status = kind == ClipboardSource::TooLarge ? int(TooLarge) : int(NoClipboard);
        const int source = kind == ClipboardSource::TooLarge ? int(FromHugeClipboard) : int(FromNoClipboard);
        QTimer::singleShot(0, this, [this, part, status, source]() {
            emit captured(part, status, 0, 0, 0, 0, QString(), QString(), source, false);
        });
        return true;
    }
    return startCapture(id, part, std::move(v), false, int(FromClipboard));
}

bool DaemonClient::captureFrom(const QString &id, int part, QObject *buffer)
{
    dropHeld(true);
    SecretBuffer *b = qobject_cast<SecretBuffer *>(buffer);
    if (!b) {
        QTimer::singleShot(0, this, [this, part]() {
            emit captured(part, int(BadArgument), 0, 0, 0, 0, QString(), QString(), int(FromBuffer), false);
        });
        return true;
    }
    return startCapture(id, part, b->take(), false, FromBuffer);
}

bool DaemonClient::captureText(const QString &id, int part, const QString &text)
{
    dropHeld(true);
    if (part != PartUsername) {
        QTimer::singleShot(0, this, [this, part]() {
            emit captured(part, int(BadArgument), 0, 0, 0, 0, QString(), QString(), int(FromText), false);
        });
        return true;
    }
    QByteArray u = text.toUtf8();
    Secret v(u.constData(), u.constData() + u.size());
    OPENSSL_cleanse(u.data(), size_t(u.size()));
    return startCapture(id, part, std::move(v), false, FromText);
}

void DaemonClient::holdValue(Secret &value, const QString &id, int part, bool fromClipboard)
{
    dropHeld(false);
    m_held.swap(value);
    m_heldId = id;
    m_heldPart = part;
    m_heldFromClipboard = fromClipboard;
    m_heldTimer.start(30000);
}

void DaemonClient::dropHeld(bool announce)
{
    m_heldTimer.stop();
    if (m_held.empty())
        return;
    Secret gone;
    gone.swap(m_held);                          // wiped when it is released
    m_heldId.clear();
    if (announce)
        emit heldDropped();
}

void DaemonClient::discardHeld()
{
    dropHeld(false);
}

void DaemonClient::onHeldTimeout()
{
    dropHeld(true);
}

bool DaemonClient::confirmHeld()
{
    if (m_held.empty())
        return false;
    Secret v;
    v.swap(m_held);
    m_heldTimer.stop();
    return startCapture(m_heldId, m_heldPart, std::move(v), true, m_heldFromClipboard ? int(FromClipboard) : int(FromBuffer));
}

void DaemonClient::setClipboardWatch(bool on)
{
    if (on == m_clipWatch)
        return;
    m_clipWatch = on;
    emit clipboardWatchChanged();
    refreshClipboard();
}

void DaemonClient::refreshClipboard()
{
    // While the keyboard is hidden or the vault is not unlocked the clipboard is not looked at.
    const bool some = m_clipWatch && m_state == QLatin1String("unlocked") && clipboard()->hasText();
    if (some == m_clipText)
        return;
    m_clipText = some;
    emit clipboardTextChanged();
}

int DaemonClient::clipboardState()
{
    Secret v;
    const int kind = clipboard()->read(&v);
    wipeMem(v.data(), v.capacity());
    return kind;
}

bool DaemonClient::clearClipboard()
{
    return clipboard()->clear();
}

bool DaemonClient::clipboardIsClear()
{
    return clipboard()->isClear();
}

// ---- KeeGen ---------------------------------------------------------------------------------------------------
bool DaemonClient::generateTo(QObject *input, const QString &id, int length, int flags, bool store, bool confirm)
{
    if (m_typing) {
        QTimer::singleShot(0, this, [this]() { emit generated(int(ClientBusy), 0, 0, 0, 0, -1); });
        return false;
    }
    beginTyping();
    Pending *p = new Pending(Pending::KKeeGen, checker());
    p->input = input;
    p->flag = store;
    p->req.type = ReqKeeGen;
    p->req.number = uint32_t(length < 0 ? 0 : length);
    p->req.flags = uint32_t(flags < 0 ? 0 : flags);
    p->req.store = store;
    p->req.confirm = confirm;
    p->req.id = id.toUtf8().constData();
    if (length < 8 || length > 64 || flags <= 0 || (store && id.isEmpty()) || p->req.id.size() > 256) {
        failSoon(p, BadArgument);
        return true;
    }
    if (!input || input->metaObject()->indexOfMethod("sendCommit(QString,int,int,int)") < 0) {
        failSoon(p, NoInput);
        return true;
    }
    submit(p);
    return true;
}

bool DaemonClient::generateInDraft(const QString &id, int length, int flags, bool confirm)
{
    if (m_typing) {
        QTimer::singleShot(0, this, [this]() { emit generated(int(ClientBusy), 0, 0, 0, 0, -1); });
        return false;
    }
    beginTyping();
    Pending *p = new Pending(Pending::KKeeGen, checker());
    p->flag = true;                                  // store; no input, so nothing is typed afterwards
    p->req.type = ReqKeeGen;
    p->req.number = uint32_t(length < 0 ? 0 : length);
    p->req.flags = uint32_t(flags < 0 ? 0 : flags);
    p->req.store = true;
    p->req.confirm = confirm;
    p->req.id = id.toUtf8().constData();
    if (length < 8 || length > 64 || flags <= 0 || id.isEmpty() || p->req.id.size() > 256) {
        failSoon(p, BadArgument);
        return true;
    }
    submit(p);
    return true;
}

// The id of a draft changes when it is first stored, so the stored value is typed under the id the daemon
// reports now.
void DaemonClient::chainSelection(QObject *input)
{
    Pending *p = new Pending(Pending::KChain, checker());
    p->req.type = ReqGetSelection;
    p->input = input;
    submit(p);
}

void DaemonClient::startChainedCommit(QObject *input, const QString &id)
{
    Pending *p = new Pending(Pending::KCommit, checker());
    p->input = input;
    p->chained = true;
    p->op = Password;
    p->req.type = ReqPassword;
    p->req.id = id.toUtf8().constData();
    if (!input || input->metaObject()->indexOfMethod("sendCommit(QString,int,int,int)") < 0) {
        failSoon(p, NoInput);
        return;
    }
    submit(p);
}

void DaemonClient::beginTyping()
{
    m_typing = true;
    m_typingContext = m_context;
    emit busyChanged();
}

void DaemonClient::finishGeneration(int status, int typed)
{
    m_typing = false;
    emit busyChanged();
    emit generated(status, m_genOutcome, m_genFlags, m_genOldLen, m_genNewLen, typed);
}
