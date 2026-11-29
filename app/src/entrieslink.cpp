// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "entrieslink.h"

#include "secretinput.h"
#include "vaultlink.h"

#include <QByteArray>
#include <QClipboard>
#include <QGuiApplication>
#include <QMimeData>
#include <QPointer>
#include <QTimer>

using namespace keeboard;
using namespace keeboard::core;

namespace {

// The marker of the app's own copy, and the hint that clipboard managers read to keep a secret out of their history.
const char kOwnMime[] = "application/x-sfos-keeboard-copy";
const char kHintMime[] = "x-kde-passwordManagerHint";

QString qs(const std::string &s)
{
    return QString::fromUtf8(s.data(), int(s.size()));
}

// The status of a secret request in the numbers of the other codes, so that the pages have one list to read.
int fromSecret(int status)
{
    switch (status) {
    case SecOk: return 0;
    case SecLocked: return int(VaultLink::Locked);
    case SecNotSelected: return int(VaultLink::NotFound);
    case SecNoValue: return int(VaultLink::NoValue);
    case SecNotAuthorized: case SecNotAllowed: return int(VaultLink::NotAllowed);
    case SecNotTrusted: return int(VaultLink::NotTrusted);
    case SecBadRequest: return int(VaultLink::BadArgument);
    case SecBusy: return int(VaultLink::DaemonBusy);
    case SecTooLarge: return int(VaultLink::TooLarge);
    default: return int(VaultLink::FileUnreadable);       // SecInternal: the vault failed and is locked now
    }
}

// What a request of a secret kind answers, in the common numbers: a client code stays as it is.
int secretCode(int clientStatus, const Response *r)
{
    if (clientStatus != client::CliOk)
        return clientStatus;
    return r ? fromSecret(r->status) : int(VaultLink::BadReply);
}

}  // namespace

// ---- the list model ---------------------------------------------------------------------------------------

int EntryListModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_rows.size();
}

QHash<int, QByteArray> EntryListModel::roleNames() const
{
    QHash<int, QByteArray> r;
    r[IdRole] = "entryId";
    r[TitleRole] = "title";
    r[UsernameRole] = "username";
    r[GroupRole] = "group";
    r[IconRole] = "icon";
    r[IconPathRole] = "iconPath";
    r[FlagsRole] = "flags";
    return r;
}

QVariant EntryListModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= m_rows.size())
        return QVariant();
    const Row &r = m_rows[index.row()];
    switch (role) {
    case IdRole: return r.id;
    case TitleRole: return r.title;
    case UsernameRole: return r.username;
    case GroupRole: return r.group;
    case IconRole: return r.icon;
    case IconPathRole: return iconPathOf ? iconPathOf(r.icon) : QString();
    case FlagsRole: return r.flags;
    default: return QVariant();
    }
}

void EntryListModel::reset(const QVector<Row> &rows, int total)
{
    beginResetModel();
    m_rows = rows;
    m_total = total;
    endResetModel();
}

void EntryListModel::append(const QVector<Row> &rows, int total)
{
    m_total = total;
    if (rows.isEmpty())
        return;
    beginInsertRows(QModelIndex(), m_rows.size(), m_rows.size() + rows.size() - 1);
    m_rows += rows;
    endInsertRows();
}

void EntryListModel::clear()
{
    if (m_rows.isEmpty() && m_total == 0)
        return;
    beginResetModel();
    // Titles and user names are not secrets, but they do not outlive the open vault.
    for (int i = 0; i < m_rows.size(); ++i) {
        m_rows[i].title.fill(QLatin1Char('\0'));
        m_rows[i].username.fill(QLatin1Char('\0'));
        m_rows[i].group.fill(QLatin1Char('\0'));
    }
    m_rows.clear();
    m_total = 0;
    endResetModel();
}

void EntryListModel::iconPathChanged(const QString &reference)
{
    for (int i = 0; i < m_rows.size(); ++i)
        if (m_rows[i].icon == reference) {
            const QModelIndex ix = index(i);
            emit dataChanged(ix, ix, QVector<int>() << IconPathRole);
        }
}

// ---- the clipboard of the platform ---------------------------------------------------------------------------

class QtClipboardPort : public ClipboardPort
{
public:
    void put(const Secret &value) override
    {
        QClipboard *cb = QGuiApplication::clipboard();
        if (!cb)
            return;
        QMimeData *md = new QMimeData;
        // The platform keeps its own copy of what is set; ours are wiped as soon as it is handed over.
        QByteArray b(reinterpret_cast<const char *>(value.data()), int(value.size()));
        md->setData(QStringLiteral("text/plain"), b);
        md->setData(QString::fromLatin1(kOwnMime), QByteArray("1"));
        md->setData(QString::fromLatin1(kHintMime), QByteArray("secret"));
        cb->setMimeData(md);
        b.fill('\0');
    }
    bool holdsOurs(const Secret &hash) override
    {
        QClipboard *cb = QGuiApplication::clipboard();
        const QMimeData *md = cb ? cb->mimeData() : 0;
        if (!md || !md->hasFormat(QString::fromLatin1(kOwnMime)))
            return false;
        const QByteArray t = md->data(QStringLiteral("text/plain"));
        Secret copy(t.constData(), t.constData() + t.size());
        const bool same = clipHash(copy.data(), copy.size()) == hash;
        wipeMem(copy.data(), copy.size());
        return same;
    }
    void clear() override
    {
        if (QClipboard *cb = QGuiApplication::clipboard())
            cb->clear();
    }
};

// ---- the link -----------------------------------------------------------------------------------------------

EntriesLink::EntriesLink(VaultLink *link, QObject *parent)
    : QObject(parent), m_link(link), m_state(QStringLiteral("none")), m_startRead(true), m_token(0), m_loadingMore(false),
      m_inFlight(false), m_port(new QtClipboardPort), m_guard(new ClipGuard(m_systemClock, m_port.get()))
{
    auto resolver = [this](const QString &ref) { return iconPath(ref); };
    m_model.iconPathOf = resolver;
    m_bin.iconPathOf = resolver;
    m_timer.setInterval(1000);
    connect(&m_timer, SIGNAL(timeout()), this, SLOT(onGuardTimer()));
    connect(m_link, SIGNAL(stateChanged()), this, SLOT(onLinkState()));
    connect(m_link, SIGNAL(selectionEvent()), this, SLOT(followSelection()));
    connect(m_link, SIGNAL(reloaded()), this, SIGNAL(entriesReloaded()));
}

EntriesLink::~EntriesLink()
{
    m_guard->onExit();
}

void EntriesLink::setClipboardPort(ClipboardPort *port, const Clock *clock)
{
    m_guard.reset(new ClipGuard(clock ? *clock : static_cast<const Clock &>(m_systemClock), port));
}

void EntriesLink::submitQ(int type, const Request &req, int timeoutMs, Done done)
{
    Queued q;
    q.type = type;
    q.req = req;
    q.timeoutMs = timeoutMs;
    q.done = done;
    m_queue.enqueue(q);
    pumpQ();
}

void EntriesLink::pumpQ()
{
    if (m_inFlight || m_queue.isEmpty())
        return;
    Queued q = m_queue.dequeue();
    m_inFlight = true;
    Done done = q.done;
    m_link->submit(q.type, q.req, q.timeoutMs, [this, done](int s, const Response *r) {
        m_inFlight = false;
        if (done)
            done(s, r);
        pumpQ();
    });
    q.req = Request();       // the copy that waited holds a value in a wiping buffer: gone now
}

void EntriesLink::setState(const QString &s)
{
    if (s == m_state)
        return;
    m_state = s;
    emit listStateChanged();
}

void EntriesLink::clearAll()
{
    ++m_token;
    m_queue.clear();                // what waited for the vault is not sent to a locked one
    m_model.clear();
    m_bin.clear();
    m_groups.clear();
    m_entry.clear();
    m_icons.clear();
    m_iconAsked.clear();
    m_query.clear();
    m_loadingMore = false;
    setState(QStringLiteral("none"));
    emit groupsChanged();
    emit entryChanged();
}

// A lock: the models, the open entry and the clipboard go; the pages go back.
void EntriesLink::onLinkState()
{
    if (m_link->state() == QLatin1String("unlocked")) {
        // The first time this run: the app was started by the keyboard's "Edit in app" (or by the user, with an
        // entry selected there); it opens on the current entry. Later unlocks do not jump anywhere.
        if (m_startRead) {
            m_startRead = false;
            followSelection();
        }
        return;
    }
    m_guard->onLock();
    emit clipboardChanged();
    m_timer.stop();
    const bool had = m_state != QLatin1String("none") || !m_entry.isEmpty();
    clearAll();
    if (had)
        emit vaultLocked();
}

void EntriesLink::armTimer()
{
    if (m_guard->armed() && !m_timer.isActive())
        m_timer.start();
}

void EntriesLink::onGuardTimer()
{
    if (m_guard->tick() || !m_guard->armed()) {
        m_timer.stop();
        emit clipboardChanged();
    }
}

void EntriesLink::appActive(bool active)
{
    if (active) {
        // A single-instance start of a running app only brings it to the front: read what the keyboard has now.
        // A copy that outlived its 20 s while the app was suspended goes now.
        onGuardTimer();
        // What was selected while the app was in the background was not opened: ask again, as at a start.
        m_open.clear();
        followSelection();
        return;
    }
    // Leaving the foreground does not touch the clipboard: the copy is made to be pasted in another app, so only the
    // 20 s, the lock and the exit clear it. A revealed secret is the page's to wipe on the same signal.
}

void EntriesLink::aboutToQuit()
{
    m_guard->onExit();
}

QString EntriesLink::iconPath(const QString &reference)
{
    const QHash<QString, QString>::const_iterator it = m_icons.constFind(reference);
    if (it != m_icons.constEnd())
        return it.value();
    if (reference.isEmpty() || m_iconAsked.contains(reference))
        return QString();
    m_iconAsked.insert(reference, true);
    Request req;
    req.id = reference.toUtf8().toStdString();
    const int token = m_token;
    submitQ(ReqIconPath, req, m_link->m_requestMs, [this, reference, token](int s, const Response *r) {
        if (token != m_token || s != client::CliOk || !r || r->status != 0)
            return;
        m_icons.insert(reference, qs(r->text));
        m_model.iconPathChanged(reference);
        m_bin.iconPathChanged(reference);
        emit iconPathReady(reference);
    });
    return QString();
}

// ---- lists -------------------------------------------------------------------------------------------------

void EntriesLink::fill(const Response &r, bool append)
{
    QVector<EntryListModel::Row> rows;
    for (size_t i = 0; i < r.appRows.size(); ++i) {
        EntryListModel::Row x;
        x.id = qs(r.appRows[i].id);
        x.title = qs(r.appRows[i].title);
        x.username = qs(r.appRows[i].username);
        x.group = qs(r.appRows[i].group);
        x.icon = qs(r.appRows[i].icon);
        x.flags = r.appRows[i].flags;
        rows.push_back(x);
    }
    if (append)
        m_model.append(rows, int(r.number));
    else
        m_model.reset(rows, int(r.number));
}

void EntriesLink::search(const QString &query)
{
    if (m_link->state() != QLatin1String("unlocked")) {
        clearAll();
        return;
    }
    const int token = ++m_token;
    m_query = query;
    m_loadingMore = false;
    setState(QStringLiteral("loading"));
    Request req;
    req.flags = kListEntries;
    req.query = query.toUtf8().toStdString();
    req.offset = 0;
    req.number = kPage;
    submitQ(ReqAppList, req, m_link->m_requestMs, [this, token](int s, const Response *r) {
        if (token != m_token)
            return;
        if (s != client::CliOk || !r || r->status != 0) {
            setState(QStringLiteral("error"));
            return;
        }
        fill(*r, false);
        setState(QStringLiteral("ready"));
    });
}

void EntriesLink::loadMore()
{
    if (m_state != QLatin1String("ready") || m_loadingMore || m_model.rowCount() >= m_model.total())
        return;
    m_loadingMore = true;
    const int token = m_token;
    Request req;
    req.flags = kListEntries;
    req.query = m_query.toUtf8().toStdString();
    req.offset = quint32(m_model.rowCount());
    req.number = kPage;
    submitQ(ReqAppList, req, m_link->m_requestMs, [this, token](int s, const Response *r) {
        if (token != m_token)
            return;
        m_loadingMore = false;
        if (s != client::CliOk || !r || r->status != 0)
            return;
        fill(*r, true);
        emit listStateChanged();
    });
}

void EntriesLink::loadBin()
{
    if (m_link->state() != QLatin1String("unlocked")) {
        emit binLoaded(int(VaultLink::Locked), 0);
        return;
    }
    const int token = m_token;
    Request req;
    req.flags = kListBin;
    req.offset = 0;
    req.number = quint32(kMaxRows);
    submitQ(ReqAppList, req, m_link->m_requestMs, [this, token](int s, const Response *r) {
        if (token != m_token)
            return;
        const int code = s != client::CliOk ? s : (r ? r->status : int(VaultLink::BadReply));
        if (code != 0) {
            m_bin.clear();
            emit binLoaded(code, 0);
            return;
        }
        QVector<EntryListModel::Row> rows;
        for (size_t i = 0; i < r->appRows.size(); ++i) {
            EntryListModel::Row x;
            x.id = qs(r->appRows[i].id);
            x.title = qs(r->appRows[i].title);
            x.username = qs(r->appRows[i].username);
            x.group = qs(r->appRows[i].group);
            x.icon = qs(r->appRows[i].icon);
            x.flags = r->appRows[i].flags;
            rows.push_back(x);
        }
        m_bin.reset(rows, int(r->number));
        emit binLoaded(0, int(r->number));
    });
}

void EntriesLink::loadGroups()
{
    const int token = m_token;
    Request req;
    submitQ(ReqAppGroups, req, m_link->m_requestMs, [this, token](int s, const Response *r) {
        if (token != m_token || s != client::CliOk || !r || r->status != 0)
            return;
        QVariantList g;
        for (size_t i = 0; i < r->groupRows.size(); ++i) {
            QVariantMap m;
            m[QStringLiteral("path")] = qs(r->groupRows[i].path);
            m[QStringLiteral("icon")] = qs(r->groupRows[i].icon);
            m[QStringLiteral("isBin")] = r->groupRows[i].isBin;
            g << m;
        }
        m_groups = g;
        emit groupsChanged();
    });
}

// ---- one entry ---------------------------------------------------------------------------------------------

void EntriesLink::loadEntry(const QString &id)
{
    const int token = m_token;
    Request req;
    req.id = id.toUtf8().toStdString();
    submitQ(ReqAppGet, req, m_link->m_requestMs, [this, id, token](int s, const Response *r) {
        if (token != m_token)
            return;
        const int code = s != client::CliOk ? s : (r ? r->status : int(VaultLink::BadReply));
        if (code != 0) {
            m_entry.clear();
            emit entryChanged();
            emit entryLoaded(id, code);
            return;
        }
        const AppDetail &d = r->detail;
        QVariantMap m;
        m[QStringLiteral("id")] = id;
        m[QStringLiteral("title")] = qs(d.title);
        m[QStringLiteral("username")] = qs(d.username);
        m[QStringLiteral("url")] = qs(d.url);
        m[QStringLiteral("notes")] = qs(d.notes);
        m[QStringLiteral("group")] = qs(d.group);
        m[QStringLiteral("icon")] = qs(d.icon);
        m[QStringLiteral("flags")] = d.flags;
        m[QStringLiteral("hasTotp")] = bool(d.flags & HasTotp);
        m[QStringLiteral("hasPassword")] = bool(d.flags & HasPassword);
        m[QStringLiteral("inBin")] = bool(d.flags & InBin);
        m[QStringLiteral("notesCut")] = bool(d.flags & NotesCut);
        m[QStringLiteral("pending")] = bool(d.flags & Pending);
        m[QStringLiteral("pendingConflict")] = bool(d.flags & PendingConflict);
        m[QStringLiteral("pendingPart")] = d.pendingPart;
        m[QStringLiteral("canMove")] = bool(d.flags & CanMove);
        m[QStringLiteral("canIcon")] = bool(d.flags & CanIcon);
        m[QStringLiteral("canBin")] = bool(d.flags & CanBin);
        m[QStringLiteral("canApps")] = bool(d.flags & CanApps);
        m[QStringLiteral("hasHistory")] = bool(d.flags & History);
        m[QStringLiteral("draft")] = bool(d.flags & Draft);
        m[QStringLiteral("historyCount")] = d.historyCount;
        m[QStringLiteral("modified")] = qint64((quint64(d.modifiedHigh) << 32) | d.modifiedLow);
        QStringList tags, apps, att;
        for (size_t i = 0; i < d.tags.size(); ++i) tags << qs(d.tags[i]);
        for (size_t i = 0; i < d.apps.size(); ++i) apps << qs(d.apps[i]);
        for (size_t i = 0; i < d.attachments.size(); ++i) att << qs(d.attachments[i]);
        m[QStringLiteral("tags")] = tags;
        m[QStringLiteral("apps")] = apps;
        m[QStringLiteral("attachments")] = att;
        QVariantList fields;
        for (size_t i = 0; i < d.fields.size(); ++i) {
            QVariantMap f;
            f[QStringLiteral("name")] = qs(d.fields[i].name);
            f[QStringLiteral("value")] = qs(d.fields[i].value);
            f[QStringLiteral("isProtected")] = d.fields[i].isProtected;
            fields << f;
        }
        m[QStringLiteral("fields")] = fields;
        m_entry = m;
        emit entryChanged();
        emit entryLoaded(id, 0);
    });
}

namespace {
// A save may need the key derivation twice: the longest wait of any request but the unlock.
const int kSaveMs = 40000;
}

void EntriesLink::setText(const QString &id, int part, const QString &value)
{
    Request req;
    req.id = id.toUtf8().toStdString();
    req.number = quint32(part);
    const QByteArray u = value.toUtf8();
    req.value.assign(u.constData(), u.constData() + u.size());
    const int token = m_token;
    submitQ(ReqAppSet, req, kSaveMs, [this, id, part, token](int s, const Response *r) {
        if (token != m_token)
            return;
        const int code = secretCode(s, r);
        emit changeDone(id, part, code, code == 0 && r ? int(r->outcome) : 0, r ? qs(r->oldText) : QString(),
                        r ? qs(r->newText) : QString(), r ? int(r->oldLen) : 0, r ? int(r->newLen) : 0);
    });
}

void EntriesLink::setSecret(const QString &id, int part, QObject *input)
{
    SecretInput *in = qobject_cast<SecretInput *>(input);
    if (!in || in->length() == 0) {
        QTimer::singleShot(0, this, [this, id, part]() {
            emit changeDone(id, part, int(VaultLink::NoPassword), 0, QString(), QString(), 0, 0);
        });
        return;
    }
    Request req;
    req.id = id.toUtf8().toStdString();
    req.number = quint32(part);
    req.value = in->take();
    const int token = m_token;
    submitQ(ReqAppSet, req, kSaveMs, [this, id, part, token](int s, const Response *r) {
        if (token != m_token)
            return;
        const int code = secretCode(s, r);
        emit changeDone(id, part, code, code == 0 && r ? int(r->outcome) : 0, QString(), QString(),
                        r ? int(r->oldLen) : 0, r ? int(r->newLen) : 0);
    });
    wipeMem(req.value.data(), req.value.size());
}

void EntriesLink::act(int op, const QString &id, const QString &name, int part)
{
    Request req;
    req.flags = quint32(op);
    req.id = id.toUtf8().toStdString();
    req.name = name.toUtf8().toStdString();
    req.number = quint32(part);
    const int token = m_token;
    submitQ(ReqAppAct, req, kSaveMs, [this, op, id, token](int s, const Response *r) {
        if (token != m_token)
            return;
        const int code = s != client::CliOk ? s : (r ? r->status : int(VaultLink::BadReply));
        emit actDone(op, id, code, code == 0 && r ? int(r->outcome) : 0, r ? int(r->number) : 0,
                     r ? qs(r->oldText) : QString(), r ? qs(r->newText) : QString(), r ? int(r->oldLen) : 0,
                     r ? int(r->newLen) : 0);
    });
}

// ---- secrets -----------------------------------------------------------------------------------------------

void EntriesLink::reveal(QObject *target, const QString &id, int kind, const QString &field)
{
    QPointer<SecretInput> in = qobject_cast<SecretInput *>(target);
    if (!in) {
        QTimer::singleShot(0, this, [this]() { emit revealDone(int(VaultLink::BadArgument), 0, 0, false); });
        return;
    }
    Request req;
    req.id = id.toUtf8().toStdString();
    req.number = quint32(kind);
    req.name = field.toUtf8().toStdString();
    in->setReadOnly(true);
    in->setWipeAfterMs(kRevealMs);
    const int token = m_token;
    submitQ(ReqAppReveal, req, m_link->m_requestMs, [this, in, token](int s, const Response *r) {
        if (token != m_token)
            return;
        const int code = secretCode(s, r);
        if (code != 0 || !r) {
            emit revealDone(code, 0, 0, false);
            return;
        }
        Response copy;
        copy.kind = r->kind;
        copy.extra = r->extra;
        Secret value = r->value;
        const bool shown = in && in->load(std::move(value));
        wipeMem(value.data(), value.size());
        emit revealDone(0, int(copy.kind), int(copy.extra), shown);
    });
}

void EntriesLink::copySecret(const QString &id, int kind, const QString &field)
{
    Request req;
    req.id = id.toUtf8().toStdString();
    req.number = quint32(kind);
    req.name = field.toUtf8().toStdString();
    const int token = m_token;
    submitQ(ReqAppReveal, req, m_link->m_requestMs, [this, token](int s, const Response *r) {
        if (token != m_token)
            return;
        const int code = secretCode(s, r);
        if (code != 0 || !r) {
            emit copyDone(code);
            return;
        }
        m_guard->copy(r->value);
        armTimer();
        emit clipboardChanged();
        emit copyDone(0);
    });
}

void EntriesLink::generate(QObject *target, int length, int flags)
{
    QPointer<SecretInput> in = qobject_cast<SecretInput *>(target);
    if (!in) {
        QTimer::singleShot(0, this, [this]() { emit generated(int(VaultLink::BadArgument)); });
        return;
    }
    Request req;
    req.number = quint32(length);
    req.flags = quint32(flags);
    req.store = false;
    const int token = m_token;
    submitQ(ReqKeeGen, req, m_link->m_requestMs, [this, in, token](int s, const Response *r) {
        if (token != m_token)
            return;
        const int code = secretCode(s, r);
        if (code != 0 || !r || !in) {
            emit generated(code);
            return;
        }
        Secret value = r->value;
        const bool ok = in->load(std::move(value));
        wipeMem(value.data(), value.size());
        emit generated(ok ? 0 : int(VaultLink::BadArgument));
    });
}

// ---- Edit in app ---------------------------------------------------------------------------------------------

void EntriesLink::followSelection()
{
    if (m_link->state() != QLatin1String("unlocked"))
        return;
    const int token = m_token;
    Request req;
    submitQ(ReqGetSelection, req, m_link->m_requestMs, [this, token](int s, const Response *r) {
        if (token != m_token || s != client::CliOk || !r || r->status != 0 || !r->present)
            return;
        const QString id = qs(r->id);
        if (id == m_open)
            return;
        m_open = id;
        emit openRequestChanged();
    });
}

bool EntriesLink::copyInput(QObject *source)
{
    SecretInput *in = qobject_cast<SecretInput *>(source);
    if (!in || in->length() == 0)
        return false;
    m_guard->copy(in->bytes());
    armTimer();
    emit clipboardChanged();
    return true;
}

void EntriesLink::acknowledgeOpen()
{
    if (m_open.isEmpty())
        return;
    m_open.clear();
    emit openRequestChanged();
}
