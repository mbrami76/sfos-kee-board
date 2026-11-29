// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The app's entries (T11): the flat list with search, one entry, the recycle bin, the groups, edits, the
// answers to a conflict, the reveal of a secret into a wiping buffer, and the copy to the clipboard. A thin
// asynchronous layer over VaultLink and the daemon's app requests (docs/daemon-api.md, The app's entry
// requests). The app keeps no secret here: a revealed value goes into a SecretInput (C++ bytes) and an edited
// secret leaves from one; the clipboard has its own guard (core/clipguard.h).
#ifndef KEEBOARD_APP_ENTRIESLINK_H
#define KEEBOARD_APP_ENTRIESLINK_H

#include <QAbstractListModel>
#include <QHash>
#include <QObject>
#include <QQueue>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>
#include <QVector>

#include <functional>
#include <memory>

#include "clipguard.h"
#include "secret.h"
#include "secretproto.h"

class VaultLink;
class SecretInput;
class QClipboard;

// A page of rows: id, title, user name, group path, icon reference, flags. Entry titles are not secrets; they live
// in the model while the vault is unlocked and the model is emptied at lock.
class EntryListModel : public QAbstractListModel
{
    Q_OBJECT
public:
    enum Role { IdRole = Qt::UserRole + 1, TitleRole, UsernameRole, GroupRole, IconRole, IconPathRole, FlagsRole };
    explicit EntryListModel(QObject *parent = 0) : QAbstractListModel(parent), m_total(0) {}
    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;
    struct Row {
        QString id, title, username, group, icon;
        quint32 flags;
    };
    int total() const { return m_total; }
    void reset(const QVector<Row> &rows, int total);
    void append(const QVector<Row> &rows, int total);
    void clear();
    void iconPathChanged(const QString &reference);
    // Asked for the path of a reference the model has not seen; the answer is looked up in the cache of the link.
    std::function<QString(const QString &)> iconPathOf;

private:
    QVector<Row> m_rows;
    int m_total;
};

// The clipboard of the platform behind the guard: the content is marked as the app's own and as a secret.
class QtClipboardPort;

class EntriesLink : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QObject *model READ model CONSTANT)
    Q_PROPERTY(QObject *binModel READ binModel CONSTANT)
    // "none" (not asked, or locked), "loading", "ready", "error".
    Q_PROPERTY(QString listState READ listState NOTIFY listStateChanged)
    Q_PROPERTY(int total READ total NOTIFY listStateChanged)
    Q_PROPERTY(QString query READ query NOTIFY listStateChanged)
    Q_PROPERTY(QVariantList groups READ groups NOTIFY groupsChanged)
    // The non-secret fields of the entry that was asked for last; empty when there is none.
    Q_PROPERTY(QVariantMap entry READ entry NOTIFY entryChanged)
    // True while the clipboard holds a value this app put there and has not cleared yet.
    Q_PROPERTY(bool clipboardArmed READ clipboardArmed NOTIFY clipboardChanged)
    // The entry the keyboard asked the app to open (Edit in app), empty when none.
    Q_PROPERTY(QString openRequest READ openRequest NOTIFY openRequestChanged)
    // The entry the pages show now (set by the entry page); the app does not jump to the entry it shows already.
    // How long a revealed secret stays on the screen, in milliseconds.
    Q_PROPERTY(int revealMs READ revealMs CONSTANT)
    Q_PROPERTY(QString shownId READ shownId WRITE setShownId NOTIFY shownIdChanged)

public:
    // The parts, operations and kinds of the wire, for QML.
    enum Part { PartTitle = 1, PartUsername = 2, PartPassword = 3, PartTotp = 4, PartUrl = 5, PartNotes = 6 };
    Q_ENUM(Part)
    enum Op {
        OpMove = 1, OpIcon = 2, OpAddApp = 3, OpRemoveApp = 4, OpDelete = 5, OpRestore = 6, OpPurge = 7,
        OpEmptyBin = 8, OpKeepMine = 9, OpKeepTheirs = 10
    };
    Q_ENUM(Op)
    enum Kind { RevealPassword = 1, RevealTotp = 2, RevealField = 3 };
    Q_ENUM(Kind)
    // The outcome of a change (docs/daemon-api.md).
    enum Outcome {
        Stored = 0, Same = 1, Differs = 2, Empty = 3, OneTimeCode = 4, BadTotp = 5, BadValue = 6, Conflict = 7,
        SaveFailed = 8, Unsupported = 9, Gone = 10, Moved = 11
    };
    Q_ENUM(Outcome)
    // Flags of an entry (the same bits as the wire).
    enum Flag {
        HasTotp = 1, HasPassword = 2, InBin = 4, NotesCut = 8, Pending = 16, PendingConflict = 32, CanMove = 64,
        CanIcon = 128, CanBin = 256, CanApps = 512, History = 1024, Draft = 2048
    };
    Q_ENUM(Flag)

    explicit EntriesLink(VaultLink *link, QObject *parent = 0);
    ~EntriesLink();

    QObject *model() { return &m_model; }
    // The same, typed (for C++ users and the tests).
    EntryListModel *rows() { return &m_model; }
    EntryListModel *binRows() { return &m_bin; }
    QObject *binModel() { return &m_bin; }
    QString listState() const { return m_state; }
    int total() const { return m_model.total(); }
    QString query() const { return m_query; }
    QVariantList groups() const { return m_groups; }
    QVariantMap entry() const { return m_entry; }
    bool clipboardArmed() const { return m_guard->armed(); }
    QString openRequest() const { return m_open; }
    int revealMs() const { return kRevealMs; }
    QString shownId() const { return m_shown; }
    void setShownId(const QString &id) { if (id != m_shown) { m_shown = id; emit shownIdChanged(); } }
    // Rows asked per page.
    static const int kPage = 50;
    // How long a revealed secret stays on the screen.
    static const int kRevealMs = 10000;

    // For tests: the clipboard behind the guard and the clock.
    void setClipboardPort(keeboard::core::ClipboardPort *port, const keeboard::core::Clock *clock);

    Q_INVOKABLE void search(const QString &query);
    Q_INVOKABLE void loadMore();
    Q_INVOKABLE void loadBin();
    Q_INVOKABLE void loadGroups();
    Q_INVOKABLE void loadEntry(const QString &id);
    // A text part (title, user name, URL, notes). The answer: changeDone.
    Q_INVOKABLE void setText(const QString &id, int part, const QString &value);
    // A secret part (password, TOTP): the bytes leave the input, which is empty afterwards.
    Q_INVOKABLE void setSecret(const QString &id, int part, QObject *input);
    // Anything else (see Op); `name` is a group path, an icon reference or a command name; `part` for the
    // answers to a conflict. The answer: actDone.
    Q_INVOKABLE void act(int op, const QString &id, const QString &name = QString(), int part = 0);
    // Puts a secret into the input (read-only, wiped after kRevealMs and at lock, background and page change).
    // The answer: revealDone(code, kind, secondsLeft, shown).
    Q_INVOKABLE void reveal(QObject *target, const QString &id, int kind, const QString &field = QString());
    // Copies a secret to the clipboard through the guard (cleared after about 20 s). The answer: copyDone(code).
    Q_INVOKABLE void copySecret(const QString &id, int kind, const QString &field = QString());
    // A new password from KeeGen into the input (not stored; the user saves it with the edit).
    Q_INVOKABLE void generate(QObject *target, int length, int flags);
    // The keyboard asked to edit the current entry: reads the selection and sets openRequest (Edit in app).
    Q_INVOKABLE void followSelection();
    Q_INVOKABLE void acknowledgeOpen();
    // Copies what a masked input holds (a KeeGen result) through the same guard; the input keeps its content.
    Q_INVOKABLE bool copyInput(QObject *source);
    // The app went to the background or came back; the guard clears the clipboard when it left.
    Q_INVOKABLE void appActive(bool active);
    Q_INVOKABLE void aboutToQuit();
    // The path of an icon file for a reference ("" until the daemon answered).
    Q_INVOKABLE QString iconPath(const QString &reference);

signals:
    void listStateChanged();
    void groupsChanged();
    void entryChanged();
    void clipboardChanged();
    void openRequestChanged();
    void shownIdChanged();
    // The file of an icon reference arrived (asked for by iconPath).
    void iconPathReady(const QString &reference);
    // code: the daemon's or the client's; entryCode of loadEntry: 0 or NotFound, Locked, and so on.
    void entryLoaded(const QString &id, int code);
    void binLoaded(int code, int total);
    // A text or secret change ended. `outcome` is an Outcome when code is 0. oldText/newText for a text conflict,
    // oldLen/newLen for a secret one.
    void changeDone(const QString &id, int part, int code, int outcome, const QString &oldText, const QString &newText,
                    int oldLen, int newLen);
    void actDone(int op, const QString &id, int code, int outcome, int number, const QString &oldText,
                 const QString &newText, int oldLen, int newLen);
    void revealDone(int code, int kind, int secondsLeft, bool shown);
    void copyDone(int code);
    void generated(int code);
    // The vault locked: every page that shows entries goes back.
    void vaultLocked();
    // The file changed on disk and the daemon reads it again: the pages that show entries ask again.
    void entriesReloaded();

private slots:
    void onLinkState();
    void onGuardTimer();

private:
    typedef std::function<void(int, const keeboard::core::Response *)> Done;
    // One request of this class at a time: the daemon serves four connections of one program at once, and the
    // subscription and the link's own requests use some of them. Icons alone would be dozens.
    struct Queued {
        int type;
        keeboard::core::Request req;
        int timeoutMs;
        Done done;
    };
    void submitQ(int type, const keeboard::core::Request &req, int timeoutMs, Done done);
    void pumpQ();
    void fill(const keeboard::core::Response &r, bool append);
    void clearAll();
    void setState(const QString &s);
    void armTimer();
    static QString text(const std::string &s) { return QString::fromUtf8(s.data(), int(s.size())); }

    VaultLink *m_link;
    EntryListModel m_model, m_bin;
    QString m_state, m_query, m_open, m_shown;
    bool m_startRead;
    QVariantList m_groups;
    QVariantMap m_entry;
    int m_token;
    bool m_loadingMore;
    QQueue<Queued> m_queue;
    bool m_inFlight;
    QHash<QString, QString> m_icons;
    QHash<QString, bool> m_iconAsked;
    std::unique_ptr<QtClipboardPort> m_port;
    keeboard::core::SystemClock m_systemClock;
    std::unique_ptr<keeboard::core::ClipGuard> m_guard;
    QTimer m_timer;
};

#endif
