// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// QML type DaemonClient (module it.michelebrami.keeboard): the layout's only client of the daemon
// (docs/daemon-api.md). It runs inside the keyboard process, so it stays small, never blocks (non-blocking
// sockets, QSocketNotifier in the UI thread, a timeout per request) and fails with a status, never with a
// crash. Every request has its own connection and its own sequence number; a reply that is not the latest
// of its kind is dropped here, so QML never sees a stale answer. One more connection stays open and
// carries the daemon's events (lock state, selection changed); it reconnects with back-off while the
// daemon is not there. The daemon is verified before anything is sent (client/kbclient.h).
//
// The value of a secret goes from a wiped receive buffer to the input method object; QML only sees a
// status (R-TYP-4). Rows carry titles and user names, never a secret.
#ifndef KEEBOARD_DAEMONCLIENT_H
#define KEEBOARD_DAEMONCLIENT_H

#include <QHash>
#include <QObject>
#include <QPointer>
#include <QSet>
#include <QString>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>

#include "kbclient.h"

class QSocketNotifier;
class SecretBuffer;

// Where the text of a capture comes from and where it is cleared (R-NEW-1, R-NEW-4). The default is the
// platform clipboard; the host tests inject a fake. The text only ever passes through wiped buffers.
class ClipboardSource
{
public:
    enum Kind {
        Text = 0,           // the text was copied into *out
        NoText = 1,         // empty, or another kind of data (an image, a file)
        TooLarge = 2,       // more than a captured value can be; nothing was copied
        Unavailable = 3     // no clipboard object, or the platform gave none to this process
    };
    virtual ~ClipboardSource() {}
    virtual int read(keeboard::core::Secret *out) = 0;
    // Asks for the clearing; false when it could not be asked. The platform tells its clients a moment later,
    // so the result is checked with isClear() after a short wait.
    virtual bool clear() = 0;
    // True when no text is left in it.
    virtual bool isClear() = 0;
    // True only when it is known to hold text that is not empty. No clipboard, or one that tells nothing, is false.
    virtual bool hasText() = 0;
};

// Where a secret that is shown on request goes: an item that draws it from a wiped buffer (SecretLabel). The
// ticket changes whenever the item drops what it shows, so an answer that comes late is not shown.
class SecretSink
{
public:
    virtual ~SecretSink() {}
    virtual int secretTicket() const = 0;
    virtual void showSecret(const uint8_t *utf8, size_t n) = 0;
};

class DaemonClient : public QObject
{
    Q_OBJECT
    Q_PROPERTY(int timeoutMs READ timeoutMs WRITE setTimeoutMs NOTIFY timeoutMsChanged)
    Q_PROPERTY(QString socketPath READ socketPath WRITE setSocketPath NOTIFY socketPathChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(int commitMode READ commitMode WRITE setCommitMode NOTIFY commitModeChanged)
    // "unknown" until the first answer, "unreachable", or "locked", "unlocking", "unlocked".
    Q_PROPERTY(QString daemonState READ daemonState NOTIFY daemonStateChanged)
    Q_PROPERTY(int lockReason READ lockReason NOTIFY daemonStateChanged)
    Q_PROPERTY(int lastSequence READ lastSequence NOTIFY lastSequenceChanged)
    // A request of the app for access (R-SEC-12): "none", "request" (show the code, ask), "two" (two requests
    // arrived at once, none was approved), "approved", "denied" or "expired".
    Q_PROPERTY(QString approvalState READ approvalState NOTIFY approvalChanged)
    // Six digits while the state is "request", else empty.
    Q_PROPERTY(QString approvalCode READ approvalCode NOTIFY approvalChanged)
    Q_PROPERTY(int approvalSerial READ approvalSerial NOTIFY approvalChanged)
    Q_PROPERTY(int approvalSeconds READ approvalSeconds NOTIFY approvalSecondsChanged)
    // The clipboard indicator and the paste keys (R-LAY-16). `clipboardWatch` is set while the keyboard is shown.
    // `clipboardText` is true only while it is watched, the vault is unlocked and the clipboard is known to hold
    // text: nothing else about the text ever leaves this class.
    Q_PROPERTY(bool clipboardWatch READ clipboardWatch WRITE setClipboardWatch NOTIFY clipboardWatchChanged)
    Q_PROPERTY(bool clipboardText READ clipboardText NOTIFY clipboardTextChanged)
    // A generated password that was shown on request and waits to be typed or stored (R-PWD-6).
    Q_PROPERTY(bool hasCandidate READ hasCandidate NOTIFY candidateChanged)

public:
    // Daemon statuses keep their numbers (docs/daemon-api.md); client errors start at 100.
    enum Status {
        Ok = 0, Locked = 1, NotSelected = 2, NoValue = 3, NotAuthorized = 4, BadRequest = 5, Busy = 6,
        NotAllowed = 7, TooLarge = 8, Internal = 9, NotTrusted = 10,
        NoDaemon = 100,       // no socket file
        Refused = 101,        // a socket file nobody serves
        Timeout = 102,
        BadReply = 103,       // not a reply, announces more than the cap, or the value is not UTF-8
        ClosedEarly = 104,    // the daemon closed before a whole reply
        NotTheDaemon = 105,   // the other end is not the daemon; nothing was sent
        ClientBusy = 106,     // a typing request is already running
        BadArgument = 107,    // checked before anything is sent
        NoInput = 108,        // commit target missing, or it lacks the method the mode needs
        NoClipboard = 109,    // the platform gave this process no clipboard
        FieldChanged = 110    // the context of a typing request changed before delivery; nothing was typed
    };
    Q_ENUM(Status)
    enum Op { Username = 1, Password = 2, Totp = 3, Field = 4 };
    Q_ENUM(Op)
    // How the value reaches the input method.
    enum CommitMode {
        CommitWhole = 0,      // one sendCommit with the whole value
        CommitChars = 1       // one sendCommit per code point: the whole value is never one string here
    };
    Q_ENUM(CommitMode)

    explicit DaemonClient(QObject *parent = 0);
    ~DaemonClient();

    int timeoutMs() const { return m_timeoutMs; }
    void setTimeoutMs(int ms);
    // How long a capture or a generation waits for its answer: it saves the file, with the key derivation
    // (about a second, a few on a slow device). The default is 12 s; tests and the failure suite shorten it.
    Q_INVOKABLE void setCaptureTimeoutMs(int ms) { m_captureTimeoutMs = ms < 100 ? 100 : ms; }
    int captureTimeoutMs() const { return m_captureTimeoutMs; }
    QString socketPath() const { return m_path; }
    void setSocketPath(const QString &p);
    bool busy() const { return m_typing; }
    int commitMode() const { return m_mode; }
    void setCommitMode(int m);
    QString daemonState() const { return m_state; }
    // Why the vault was locked last: 0 timeout, 1 screen, 2 user, 3 restart, 4 error, 5 key-changed.
    int lockReason() const { return m_reason; }
    int lastSequence() const { return m_seq; }
    QString approvalState() const { return m_approval; }
    QString approvalCode() const { return m_approvalCode; }
    int approvalSerial() const { return int(m_approvalSerial); }
    int approvalSeconds() const { return m_approvalSeconds; }
    // The answer to the request that is shown; the result comes as approvalAnswered(code), the end of the
    // request as a change of approvalState. Nothing is sent when no request is shown.
    Q_INVOKABLE void answerApproval(bool allow);
    // Closes the view of a request that ended (the warning of two requests, or an answer that failed).
    Q_INVOKABLE void dismissApproval();

    // The checker for tests; null (the default) is the system one. Not owned.
    void setPeerChecker(const keeboard::client::PeerChecker *c) { m_checker = c; }

    // Opens the connection that carries the events, and keeps it open, with back-off, until stop().
    Q_INVOKABLE void start();
    Q_INVOKABLE void stop();

    Q_INVOKABLE void refreshState();
    Q_INVOKABLE void refreshSelection();
    Q_INVOKABLE void lockVault();
    // Asks for ranked rows without waiting; returns the sequence number of the request.
    Q_INVOKABLE int search(const QString &query, const QString &app, int limit);
    // Makes the entry the selection (no secret is involved). The result arrives through selected().
    Q_INVOKABLE void select(const QString &id);
    // Resolves the file of an icon reference; asks the daemon once per reference until clear().
    Q_INVOKABLE void resolveIcon(const QString &reference);
    // Forgets pending answers, icon paths and the sequence: called at lock and when the panel closes.
    Q_INVOKABLE void clear();

    // Fetches the value of `op` for the entry `id` (a named field for Field) and commits it to `input`,
    // the MInputMethodQuick object of the layout. Returns false when a typing request is already
    // running; the result comes in every case through committed(). QML never holds the value.
    Q_INVOKABLE bool commitTo(QObject *input, int op, const QString &id, const QString &fieldName = QString());
    Q_INVOKABLE QString statusName(int status) const;
    // The focus target, the active state or the hidden-text flag changed (R-TYP-5): a value that was asked for
    // before is not typed. The input method object is the same for every field, so a late value would go to
    // whatever has focus then. A store that belongs to the request still completes.
    Q_INVOKABLE void cancelTyping() { ++m_context; }

    // ---- drafts and capture (R-NEW-1 to R-NEW-13, R-PWD-1) ------------------------------------------------------
    // The parts of an entry a capture sets, and the character classes of KeeGen (the numbers of the socket).
    enum Part { PartUsername = 1, PartPassword = 2, PartTotp = 3 };
    Q_ENUM(Part)
    enum GenFlag { GenLower = 1, GenUpper = 2, GenDigits = 4, GenSymbols = 8, GenNoLookAlike = 16 };
    Q_ENUM(GenFlag)
    // The daemon's capture outcomes (docs/daemon-api.md).
    enum Outcome {
        Stored = 0, Same = 1, Differs = 2, Empty = 3, OneTimeCode = 4, BadTotp = 5, BadValue = 6, Conflict = 7,
        SaveFailed = 8, Unsupported = 9
    };
    Q_ENUM(Outcome)
    // What the clipboard held when a capture read it (the `source` of captured()).
    enum Source { FromClipboard = 0, FromEmptyClipboard = 1, FromHugeClipboard = 2, FromNoClipboard = 3, FromBuffer = 4, FromText = 5 };
    Q_ENUM(Source)

    // The clipboard source for tests; null (the default) is the platform clipboard. Not owned.
    void setClipboardSource(ClipboardSource *c) { m_clip = c; }
    bool clipboardWatch() const { return m_clipWatch; }
    void setClipboardWatch(bool on);
    bool clipboardText() const { return m_clipText; }
    // Looks again whether there is text. Called when the platform says the clipboard changed.
    Q_INVOKABLE void refreshClipboard();

    // Starts a draft as the current entry (an empty title becomes today's date) and sets its title.
    // The answers come as draftStarted(code, id) and titleSet(code); the details with refreshSelection().
    Q_INVOKABLE void newDraft(const QString &title);
    Q_INVOKABLE void setTitle(const QString &id, const QString &title);
    // The default user name and the most frequent ones in the vault (names, tier 1 data): choicesReady().
    Q_INVOKABLE void loadUsernameChoices();

    // A paste key: reads the clipboard here, in C++ (never as a JavaScript string), and sends it as `part` of
    // the entry `id` (R-NEW-1). After stored or same the clipboard is cleared (R-NEW-4). With no text in it
    // nothing is sent and the answer says empty. The answer: captured(). A value
    // that differs from the one in the entry is held here (a wiped buffer) until confirmHeld(),
    // discardHeld(), lock, the end of the event connection or 30 s; nothing is stored before the answer.
    Q_INVOKABLE bool captureFromClipboard(const QString &id, int part);
    // The same for a hand-typed secret in a SecretBuffer: the bytes are taken out of the buffer, which is
    // empty afterwards, and the value never goes through QML.
    Q_INVOKABLE bool captureFrom(const QString &id, int part, QObject *buffer);
    // A text that is not a secret (a user name from a chip or from the user name field). Only for the user name.
    Q_INVOKABLE bool captureText(const QString &id, int part, const QString &text);
    // Sends the held value again with the confirmation, or drops it.
    Q_INVOKABLE bool confirmHeld();
    Q_INVOKABLE void discardHeld();
    bool hasHeld() const { return !m_held.empty(); }
    // 0 the clipboard holds text, 1 none, 2 too large, 3 unavailable. The text itself is read and dropped.
    Q_INVOKABLE int clipboardState();
    // Asks for the clearing of the clipboard (true when it could be asked) and tells whether no text is left.
    Q_INVOKABLE bool clearClipboard();
    Q_INVOKABLE bool clipboardIsClear();

    // Generates a password with the daemon's generator (length 8 to 64, `flags` the classes) and types it
    // into `input`. With `store` it is stored in the entry `id` first (an unsaved draft becomes an entry)
    // and the stored value is typed, so the value never exists here as more than a wiped buffer; the value
    // is never shown. With `confirm` it replaces a different password. The answer: generated().
    Q_INVOKABLE bool generateTo(QObject *input, const QString &id, int length, int flags, bool store, bool confirm);
    // Generates and stores in the entry (the draft of the draft view) without typing anything: the draft view has no
    // focused field to type into. `generated` reports typed -2.
    Q_INVOKABLE bool generateInDraft(const QString &id, int length, int flags, bool confirm);

    // ---- the focused app (R-SEL-7 to R-SEL-10, T12) ----------------------------------------------------------
    // Reports the pid of the topmost window (0: no app). The sequence number is made here and grows with every
    // report, also across restarts of the keyboard host (it starts at the monotonic clock, in tenths of a second). The daemon looks the
    // process up itself; the answer, appContextReady(), says whether it recognised a native app, the name the user
    // knows it by and whether it is on the never list. Returns the token of the report; only the latest answers.
    Q_INVOKABLE int reportApp(int pid);
    // Remembers the recognised app for the entry (the answer: appRemembered) or puts it on the never list
    // (neverRemembered). Neither names the app: the daemon uses the one it recognised.
    Q_INVOKABLE void rememberApp(const QString &id);
    Q_INVOKABLE void neverRemember();

    // ---- Edit in app (R-NEW-12, R-SEL-6, T11) ----
    // Starts the app through the launcher, as the launcher does: `invoker --type=silica-qt5 --id=sfos-keeboard
    // --single-instance sfos-keeboard` (research/t10/launcher-start.log). A second start brings the running app
    // to the front; the app reads the current entry from the daemon by itself (start, and an event of the
    // daemon), so nothing is passed here: no entry id, no title. Returns whether the process was started.
    Q_INVOKABLE bool openApp();
    // For tests: the program and its arguments.
    void setAppLauncher(const QString &program, const QStringList &arguments);

    // ---- the other properties of the selected entry (R-SEL-12) ----
    // Names, plain values and which fields are protected: fieldsReady().
    Q_INVOKABLE void loadFields(const QString &id);
    // Fetches the value of a field and gives it to `sink`, a SecretLabel; QML never holds it (R-SEL-13).
    Q_INVOKABLE void revealField(const QString &id, const QString &name, QObject *sink);

    // The stored password of the selected entry, and what was typed into a SecretBuffer, to `sink` (R-SEL-13).
    Q_INVOKABLE void revealPassword(const QString &id, QObject *sink);
    Q_INVOKABLE void revealBuffer(QObject *buffer, QObject *sink);

    // ---- a password that is looked at before it is used (R-PWD-6) ----
    // Shows the held password in `sink`; without one, asks the generator for one first. Nothing is stored.
    Q_INVOKABLE void showCandidate(QObject *sink, int length, int flags);
    Q_INVOKABLE void dropCandidate();
    bool hasCandidate() const { return !m_candidate.empty(); }
    // Types the held password into `input` and drops it. The answer: generated().
    Q_INVOKABLE bool typeCandidate(QObject *input);
    // Stores the held password in the entry, with the rules of a capture. The answer: captured().
    Q_INVOKABLE bool storeCandidate(const QString &id);

    // The paste key of the title (R-NEW-14): the clipboard becomes the title of the draft, read here, and is
    // cleared after a success. The answer: titlePasted().
    Q_INVOKABLE bool pasteTitle(const QString &id);

    // The marks of a row: pairs of UTF-16 start and length, sanitised against the text length.
    static QVariantList cleanMarks(const std::vector<uint16_t> &raw, int textLength);
    static QVariantMap rowToVariant(const keeboard::core::Row &r);

signals:
    // The daemon's own state after an answer or an event; the property daemonState holds it too.
    void stateReported(const QString &newState);
    // The event: an entry was selected or the selection was cleared (never which). Ask refreshSelection().
    void selectionEvent(bool present);
    // code: the daemon's result; selection: empty, or id, title, username, hasTotp, and the booleans of a
    // draft: draft, saved, hasUsername, hasPassword, pending (never a value or a length).
    void selectionReady(int code, const QVariantMap &selection);
    // The current entry or its flags changed (a draft started, got a value, was completed or discarded).
    void draftEvent();
    // The daemon read the database file again after a change on disk: the entry list is stale.
    void reloadedEvent();
    void draftStarted(int code, const QString &id);
    void titleSet(int code);
    // code: the daemon's result or a client code. empty: the clipboard held no text, nothing was sent.
    void titlePasted(int code, bool empty, bool cleared);
    // status: a secret status or client code. fields: maps with name, value, secret.
    void fieldsReady(const QString &id, int status, const QVariantList &fields);
    // The answer to revealField() and showCandidate(); the value itself went to the sink.
    void revealed(int status);
    void candidateChanged();
    void choicesReady(int code, const QString &defaultName, const QStringList &names);
    // part: a Part. status: a secret status (0 to 9) or a client code (100 and up); outcome and the rest are
    // meaningful when it is 0. oldText and newText are the two user names for a user name that differs;
    // they are empty for a secret, whose lengths are oldLen and newLen (bytes for a TOTP). source: a
    // Source. cleared: the clipboard was cleared after a successful capture from it, checked 250 ms after
    // the request (the signal comes after that wait).
    void captured(int part, int status, int outcome, int flags, int oldLen, int newLen, const QString &oldText,
                  const QString &newText, int source, bool cleared);
    // status: the secret status or client code of the generation; outcome, flags and lengths as for
    // captured(); typed: the status of the commit to the field, or -1 when nothing was typed.
    void generated(int status, int outcome, int flags, int oldLen, int newLen, int typed);
    // The value held for a differing capture was dropped without an answer (a timeout, lock, a new capture).
    void heldDropped();
    // code: the daemon's result code; rows: maps with id, title, username, icon, matchField, matchLabel,
    // titleMarks, usernameMarks, forThisApp, recent.
    void resultsReady(int sequence, int code, const QVariantList &rows);
    void selected(const QString &id, int code);
    // token: of reportApp. code: the daemon's result or a client code; the rest only when it is 0.
    void appContextReady(int token, int code, bool recognised, const QString &display, bool never);
    void appRemembered(int code);
    void neverRemembered(int code);
    void iconReady(const QString &reference, const QString &path);
    // The daemon cannot be reached, or the reply was not understood. what: "state", "selection", "lock",
    // "search" or "select".
    void failed(const QString &what);
    // status: a daemon status (0 to 9) or a client code (100 and up). extra: for Totp with status Ok the
    // seconds left in the period, else 0.
    void committed(int status, int extra);
    void timeoutMsChanged();
    void socketPathChanged();
    void busyChanged();
    void commitModeChanged();
    void daemonStateChanged();
    void lastSequenceChanged();
    void approvalChanged();
    void approvalSecondsChanged();
    void clipboardWatchChanged();
    void clipboardTextChanged();
    // code: the daemon's result or a client code.
    void approvalAnswered(int code);

private slots:
    void onReconnect();
    void onHeldTimeout();
    void onApprovalTick();
    void onCandidateTimeout();

private:
    struct Pending;
    void submit(Pending *p);
    void pump(Pending *p, bool readable, bool writable);
    void finish(Pending *p, int status, const keeboard::core::Response *r);
    void drop(Pending *p);
    void failSoon(Pending *p, int status);
    int deliver(QObject *input, const uint8_t *utf8, size_t n);
    const keeboard::client::PeerChecker *checker() const;
    void setState(const QString &s);
    void openSubscription();
    void subscriptionClosed();
    void pumpSubscription(bool readable, bool writable);
    void closeSubscription();
    void handleEvent(const keeboard::core::Event &e);
    ClipboardSource *clipboard();
    bool startCapture(const QString &id, int part, keeboard::core::Secret value, bool confirm, int source);
    void holdValue(keeboard::core::Secret &value, const QString &id, int part, bool fromClipboard);
    void dropHeld(bool announce);
    void startChainedCommit(QObject *input, const QString &id);
    void chainSelection(QObject *input);
    void finishGeneration(int status, int typed);
    void beginTyping();
    bool contextChanged() const { return m_context != m_typingContext; }

    int m_timeoutMs;
    int m_captureTimeoutMs;
    QString m_path;
    int m_mode;
    bool m_typing;
    // One typing request runs at a time, so one pair is enough: the changes of the context so far, and their
    // number when the running request was made.
    quint32 m_context = 0, m_typingContext = 0;
    QString m_state;
    int m_reason = 0;
    int m_seq, m_epoch;
    int m_appToken;
    QString m_appProgram;
    QStringList m_appArgs;
    int m_stateSeq, m_selSeq;
    quint32 m_wire;                     // sequence numbers on the wire
    QHash<QString, bool> m_asked;       // icon references already asked for
    QSet<Pending *> m_pending;
    const keeboard::client::PeerChecker *m_checker;
    ClipboardSource *m_clip;
    bool m_clipWatch = false;
    bool m_clipText = false;

    // A value that differs from the one in the entry waits here for the user's answer (a wiped buffer).
    keeboard::core::Secret m_held;
    QString m_heldId;
    int m_heldPart;
    bool m_heldFromClipboard;
    QTimer m_heldTimer;
    // The generation that is running (one at a time, guarded by m_typing).
    int m_genOutcome, m_genFlags, m_genOldLen, m_genNewLen;

    void setApproval(const QString &state, const QString &code = QString(), quint32 serial = 0, int seconds = 0);
    QString m_approval = QStringLiteral("none"), m_approvalCode;
    quint32 m_approvalSerial = 0;
    int m_approvalSeconds = 0;
    QTimer m_approvalTimer;

    // The password that was shown and waits to be used (a wiped buffer), for a limited time.
    keeboard::core::Secret m_candidate;
    QTimer m_candidateTimer;

    // The event connection.
    bool m_wantEvents;
    keeboard::client::Connection *m_sub;
    QSocketNotifier *m_subRn, *m_subWn;
    bool m_subReady;                    // the subscribe request was answered
    int m_backoffMs;
    QTimer m_reconnect;
};

#endif
