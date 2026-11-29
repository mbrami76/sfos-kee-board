// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The app's client of the vault daemon: a thin asynchronous wrapper around the shared client library
// (client/kbclient.h, docs/daemon-api.md). It never blocks, verifies the daemon before it sends anything
// (the library does), follows the lock state with the daemon's events (no polling) and reports a missing,
// refusing or restarting daemon as a state of its own, with a retry. It carries the master password only
// as the bytes of one `unlock` or `prove` request, taken out of a SecretInput.
//
// Trust (R-SEC-11, R-SEC-12): what returns or changes a value is served by the daemon only on a connection the
// user has allowed. The link keeps one session connection for those requests, for the unlock, the password
// proof and the request for approval on the keyboard; the trust is that connection's and ends with it. The
// property `trusted` mirrors what the daemon granted; the daemon decides.
//
// States (property `state`): "unknown" until the first answer, "unreachable" (see errorCode), "locked",
// "unlocking", "unlocked".
#ifndef KEEBOARD_APP_VAULTLINK_H
#define KEEBOARD_APP_VAULTLINK_H

#include <QObject>
#include <QQueue>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVariantList>

#include <functional>

#include "kbclient.h"

class QSocketNotifier;
class SecretInput;
class EntriesLink;

class VaultLink : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString state READ state NOTIFY stateChanged)
    Q_PROPERTY(int lockReason READ lockReason NOTIFY stateChanged)
    // 0, or the client code (100 to 105) that made the state "unreachable".
    Q_PROPERTY(int errorCode READ errorCode NOTIFY stateChanged)
    Q_PROPERTY(QString databasePath READ databasePath NOTIFY infoChanged)
    Q_PROPERTY(QString fileName READ fileName NOTIFY infoChanged)
    Q_PROPERTY(int entryCount READ entryCount NOTIFY infoChanged)
    // The format of the open database ("KDBX 3.1"), its AES-KDF rounds as digits (empty for another key
    // derivation) and whether it is of the older generation; empty and false unless unlocked.
    Q_PROPERTY(QString databaseFormat READ databaseFormat NOTIFY infoChanged)
    Q_PROPERTY(QString kdfRounds READ kdfRounds NOTIFY infoChanged)
    Q_PROPERTY(bool olderFormat READ olderFormat NOTIFY infoChanged)
    Q_PROPERTY(int timeoutSeconds READ timeoutSeconds NOTIFY infoChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(QString socketPath READ socketPath WRITE setSocketPath NOTIFY socketPathChanged)
    // The apps lists of the settings page (R-SEL-10, R-SEL-9). They hold command names, entry titles and app
    // display names only, and only while the vault is unlocked: a lock empties them.
    // appListsState: "none" (not asked or locked), "loading", "ready", "error".
    Q_PROPERTY(QString appListsState READ appListsState NOTIFY appListsChanged)
    Q_PROPERTY(QStringList neverNames READ neverNames NOTIFY appListsChanged)
    // Maps: id, title, command, display.
    Q_PROPERTY(QVariantList appLinks READ appLinks NOTIFY appListsChanged)
    Q_PROPERTY(int appLinksTotal READ appLinksTotal NOTIFY appListsChanged)
    // The daemon serves values to this app's session connection.
    Q_PROPERTY(bool trusted READ trusted NOTIFY trustedChanged)
    // The request for approval on the keyboard: "none", "waiting", "approved", "denied", "expired",
    // "two" (two requests arrived at once, none was approved), "paused" (asked too soon after that) or
    // "failed" (approvalError says why).
    Q_PROPERTY(QString approvalState READ approvalState NOTIFY approvalChanged)
    // Six digits while waiting, else empty.
    Q_PROPERTY(QString approvalCode READ approvalCode NOTIFY approvalChanged)
    Q_PROPERTY(int approvalSeconds READ approvalSeconds NOTIFY approvalSecondsChanged)
    // Whether a keyboard was connected to the daemon when the request was made.
    Q_PROPERTY(bool keyboardPresent READ keyboardPresent NOTIFY approvalChanged)
    Q_PROPERTY(int approvalError READ approvalError NOTIFY approvalChanged)
    Q_PROPERTY(bool proving READ proving NOTIFY busyChanged)

public:
    // The daemon's result codes keep their numbers; the client's own start at 100.
    enum Code {
        Ok = 0, WrongPassword = 1, FileMissing = 2, FileUnreadable = 3, Unsupported = 4, ChangedOnDisk = 5,
        DaemonBusy = 6, BadArgument = 7, Locked = 8, NotFound = 9, NotAllowed = 10, SaveFailed = 12,
        NoDaemon = 100, Refused = 101, Timeout = 102, BadReply = 103, ClosedEarly = 104, NotTheDaemon = 105,
        ClientBusy = 106, NoPassword = 107,
        // The statuses of the secret requests, as the app reports them (EntriesLink): no value, too large.
        NoValue = 108, TooLarge = 109,
        NotTrusted = 13,
        KeePass1File = 14, UnsupportedVersion = 15, TooManyRounds = 16
    };
    Q_ENUM(Code)

    explicit VaultLink(QObject *parent = 0);
    ~VaultLink();

    QString state() const { return m_state; }
    int lockReason() const { return m_reason; }
    int errorCode() const { return m_error; }
    QString databasePath() const { return m_path; }
    QString fileName() const;
    int entryCount() const { return m_count; }
    int timeoutSeconds() const { return m_timeout; }
    QString databaseFormat() const { return m_format; }
    QString kdfRounds() const { return m_rounds; }
    bool olderFormat() const { return m_older; }
    bool busy() const { return m_unlocking || m_proving || !m_pending.isEmpty() || m_current || !m_queue.isEmpty(); }
    bool trusted() const { return m_trusted; }
    QString approvalState() const { return m_approval; }
    QString approvalCode() const { return m_code; }
    int approvalSeconds() const { return m_seconds; }
    bool keyboardPresent() const { return m_keyboard; }
    int approvalError() const { return m_approvalError; }
    bool proving() const { return m_proving; }
    QString socketPath() const { return m_socket; }
    QString appListsState() const { return m_listsState; }
    QStringList neverNames() const { return m_never; }
    QVariantList appLinks() const { return m_links; }
    int appLinksTotal() const { return m_linksTotal; }
    void setSocketPath(const QString &p);
    // For tests: how long an answer may take (ms) and the checker of the daemon. Null checker: the system one.
    void setRequestTimeoutMs(int ms) { m_requestMs = ms; }
    void setUnlockTimeoutMs(int ms) { m_unlockMs = ms; }
    void setPeerChecker(const keeboard::client::PeerChecker *c) { m_checker = c; }

    // Opens the event connection (kept open, with back-off) and reads what the daemon knows.
    Q_INVOKABLE void start();
    Q_INVOKABLE void stop();
    // The user pressed Retry: forget the back-off and try at once.
    Q_INVOKABLE void retry();
    Q_INVOKABLE void refresh();
    Q_INVOKABLE void lockVault();
    // Takes the typed password out of `input` and sends it. False (and unlockFinished(ClientBusy) later) when
    // an unlock is already running; the input is emptied in every case where bytes were taken.
    Q_INVOKABLE bool unlockWith(QObject *input);
    // The password proof on an open vault: takes the typed password out of `input`. The answer:
    // proofFinished(code), with code 0 when this app is trusted now. False when nothing was sent.
    Q_INVOKABLE bool proveWith(QObject *input);
    // Asks for the approval on the keyboard; the course of it is in the approval properties. Returns the number
    // of the request, for cancelApproval.
    Q_INVOKABLE int askApproval();
    // The user left the screen: a pending request ends (its connection closes). With a number, only if that is
    // still the latest request: a page that goes away late must not end a newer one.
    Q_INVOKABLE void cancelApproval(int request = -1);
    // Reads the never list and the remembered apps again; the result is in the properties above.
    Q_INVOKABLE void loadAppLists();
    // Takes an app off the never list (the prompt returns the next time) or forgets one app of one entry.
    // The answer: appActionDone(code); the lists are read again after a success.
    Q_INVOKABLE void removeNever(const QString &name);
    Q_INVOKABLE void forgetApp(const QString &entryId, const QString &command);
    // Sets the database file (the daemon locks the vault if it was unlocked). Result: pathSet(code).
    Q_INVOKABLE void setDatabasePath(const QString &path);

signals:
    // The keyboard's current entry changed or was selected (an event of the daemon): the app reads it again.
    void selectionEvent();
    // The daemon read the database file again after a change on disk: lists and open entries are stale.
    void reloaded();
    void stateChanged();
    void infoChanged();
    void busyChanged();
    void socketPathChanged();
    // code: a Code. The password is gone from the app when this arrives.
    void unlockFinished(int code);
    void pathSet(int code);
    void appListsChanged();
    void trustedChanged();
    void approvalChanged();
    void approvalSecondsChanged();
    void proofFinished(int code);
    // A request was refused because this app is not trusted: the proof page is due.
    void proofNeeded();
    // code: the daemon's result or a client code.
    void appActionDone(int code);

private slots:
    void onReconnect();
    void onSessionTimeout();
    void onCountdown();

private:
    friend class EntriesLink;
    struct Pending;
    typedef std::function<void(int, const keeboard::core::Response *)> Done;
    void submit(int type, const keeboard::core::Request &req, int timeoutMs, Done done);
    void pump(Pending *p, bool readable, bool writable);
    void finish(Pending *p, int status, const keeboard::core::Response *r);
    void openSubscription();
    void pumpSubscription(bool readable, bool writable);
    void closeSubscription();
    void subscriptionClosed(int code);
    void setState(const QString &s, int reason, int error);
    void setInfo(const QString &path, int timeout, int count, const QString &format = QString(),
                 const QString &rounds = QString(), bool older = false);
    void readInfo();
    const keeboard::client::PeerChecker *checker() const { return m_checker; }
    void markUnreachable(int code);

    void clearAppLists();
    // The session connection: one request in flight, the others wait.
    struct Item;
    static bool needsSession(int type);
    void submitSession(Item *item);
    void nextOnSession();
    void openSession();
    void pumpSession(bool readable, bool writable);
    void closeSession(int code);
    void sessionEvent(const keeboard::core::Event &e);
    void setTrusted(bool trusted);
    void setApproval(const QString &state, const QString &code = QString(), int seconds = 0, int error = 0);
    keeboard::client::Connection *m_ses;
    QSocketNotifier *m_sesRn, *m_sesWn;
    bool m_sesReady;
    quint32 m_sesWire;                  // of the `session` request itself
    int m_sesGeneration;
    QQueue<Item *> m_queue;
    Item *m_current;
    QTimer m_sesTimer, m_countdown;
    bool m_trusted, m_proving, m_keyboard;
    QString m_approval, m_code;
    int m_seconds, m_approvalError;
    quint32 m_serial;                   // of the pending approval request
    int m_round;                        // the number of the latest request made here
    QString m_socket, m_state, m_path;
    QString m_listsState;
    QStringList m_never;
    QVariantList m_links;
    int m_linksTotal;
    int m_listsToken;
    int m_reason, m_error, m_count, m_timeout;
    QString m_format, m_rounds;
    bool m_older;
    bool m_unlocking, m_wantEvents;
    int m_requestMs, m_unlockMs;
    quint32 m_wire;
    const keeboard::client::PeerChecker *m_checker;
    QSet<Pending *> m_pending;
    keeboard::client::Connection *m_sub;
    QSocketNotifier *m_subRn, *m_subWn;
    bool m_subReady;
    QTimer m_reconnect;
    int m_backoffMs;
};

#endif
