// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The vault service: owns the open vault and the lock state. No transport here (see socketserver.h), so
// it is tested directly. Everything runs on the main thread except the open of the file and the save of
// a change, which take about a second of key derivation each and run on a worker thread.
#ifndef KEEBOARD_VAULTSERVICE_H
#define KEEBOARD_VAULTSERVICE_H

#include "appident.h"
#include "argcheck.h"
#include "backend.h"
#include "capture.h"
#include "debuglog.h"
#include "icons.h"
#include "lockstate.h"
#include "neverlist.h"
#include "recentlist.h"
#include "searchindex.h"
#include "secret.h"
#include "secretproto.h"
#include "servicepaths.h"
#include "settings.h"

#include <QObject>
#include <QList>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QVariantMap>

#include <memory>
#include <set>
#include <string>
#include <vector>

namespace keeboard {

class VaultService : public QObject {
    Q_OBJECT
public:
    VaultService(const core::Clock &clock, SettingsStore *settings, core::DebugLog *debugLog,
                 const ServicePaths &paths = ServicePaths::system(), QObject *parent = 0);
    ~VaultService();

    QString version() const;
    QString stateString() const { return QString::fromLatin1(core::stateName(machine_.state())); }
    QString reasonString() const { return QString::fromLatin1(core::reasonName(machine_.reason())); }
    core::LockState state() const { return machine_.state(); }
    int timeoutSeconds() const { return machine_.timeoutSeconds(); }
    QString databasePath() const { return path_; }
    QString backendId() const;
    // The format of the open vault; empty while it is not unlocked.
    core::FormatInfo formatInfo() const;
    const core::LockMachine &machine() const { return machine_; }
    // Registers what is forgotten on lock, next to the built-in hooks (selection, drafts).
    core::LockMachine &machine() { return machine_; }

    // Starts an unlock. ResultOk with *ticket != 0: pending, unlockFinished(ticket, code) follows.
    // ResultOk with *ticket == 0: nothing to do (already unlocked). Anything else: refused now.
    int startUnlock(core::Secret &password, quint64 *ticket);
    void lock();
    // R-SEC-11: ResultOk when the password is the one of the open vault; ResultWrongPassword (counted by the
    // back-off), ResultBusy (back-off, or a save is running) or ResultLocked. The password is wiped.
    int provePassword(core::Secret &password);
    // A line of the debug log from the socket server: event names and codes only.
    void logEvent(const char *event, const QString &detail) { log(event, detail); }
    // The idle timer starts again: the user did something that is not a request about the vault.
    void noteActivity();
    const core::Clock &clock() const { return clock_; }
    int setTimeoutSeconds(int seconds);
    int setDatabasePath(const QString &path);
    int entryCount(int *count);

    // Ranked rows for a query (R-SRC-1 to R-SRC-6); an empty query lists everything in the order of
    // R-SRC-5. `app` is the command name of the focused app or empty. Rows are maps, see
    // docs/daemon-api.md. ResultBadArgument, ResultLocked or ResultOk.
    int search(const QString &query, const QString &app, int limit, QList<QVariantMap> *rows);
    // The recently used entries as rows, most recent first.
    int recent(int limit, QList<QVariantMap> *rows);
    // Forgets the recent list and deletes its file.
    void clearRecent();

    // The selection (R-SEL-2, R-SEL-3, R-SEL-5): never the password or the TOTP secret.
    // ResultNotFound for an id that names no entry outside the recycle bin; the selection stays.
    int select(const QString &id);
    void clearSelection();
    // Empty while nothing is selected; else id, title, username, hasTotp and, as booleans only, draft,
    // saved, hasUsername, hasPassword, pending, pendingConflict (the pending value is held because the same part
    // changed on disk; false when a write failed). The current entry is the selected one or the draft: one slot.
    QVariantMap selection() const;

    // ---- the focused app and remembered apps (R-SEL-7 to R-SEL-10, T12) ----
    // The keyboard host reports the pid of the topmost window with a sequence number that grows with every
    // report. The daemon looks the process up itself (core/appident.h); nothing else of the report is believed.
    // A report that is not newer than the last one is dropped (ResultOk, nothing changes). ResultLocked while
    // the vault is locked (the context is not kept). *recognised, *display and *never describe the context after
    // the report. A pid of 0 means "no app".
    int setAppContext(long pid, uint32_t seq, bool *recognised, QString *display, bool *never);
    // True while an app is recognised; the command name is never logged or sent.
    bool hasApp() const { return focus_.has(); }
    QString appCommand() const { return QString::fromUtf8(focus_.info().command.c_str()); }
    QString appDisplay() const { return QString::fromUtf8(focus_.info().display.c_str()); }
    // The never list: works while locked. neverAdd adds the recognised app (ResultNotFound when there is none).
    int neverList(QStringList *names);
    int neverAdd();
    int neverRemove(const QString &name);
    // Remembering the recognised app for an entry (op kAppAdd; `name` is empty) or forgetting one app of an
    // entry (kAppRemove). Gates: unlocked, the entry is the selected one for an add; the change is saved by the worker with the conflict rules of the other saves, and
    // answered by saveFinished (a result code). ResultOk with *ticket == 0: nothing to write.
    int startRememberApp(uint32_t op, const QString &id, const QString &name, quint64 *ticket);
    // The pairs of entry and app, for the settings page: at most `limit`; *total is the number of pairs.
    int rememberedApps(int limit, std::vector<core::AppLink> *links, int *total);

    // ---- drafts and capture (R-NEW-6 to R-NEW-13, R-PWD-1 to R-PWD-5) ----
    // The id a draft has until its first value is stored (then it has the id of its entry).
    static const char *draftId() { return "draft:new"; }
    // Starts a draft in memory and makes it the current entry. An empty title becomes today's date.
    // `app` is accepted and ignored for now. ResultOk, ResultLocked or ResultBadArgument; *id is the draft's id.
    int newDraft(const QString &title, const QString &app, QString *id);
    // The three requests that can write the file (set-title, set-part, keegen with store) are started here and
    // finish on a ticket, like an unlock: the key derivation of a save takes about a second and runs on a worker
    // thread, so the main thread keeps answering. A request that is decided without a save (a refusal, "same",
    // "differs", a title of a draft that is not in the file yet) is answered at once with *ticket == 0. Otherwise
    // the return value says only that it was accepted (ResultOk, SecOk) and saveFinished(ticket, status, reply)
    // follows with the real answer. One save is in flight at a time: while it runs, every request that needs the
    // vault (another capture or title change, secret values, select, new draft, user name choices, entry count,
    // rebuild index, unlock) is answered busy (ResultBusy, SecBusy) and changes nothing; search, recent, get-selection
    // and state are served as always. A lock during a save is applied at once (state, gates, selection, index,
    // pending value); the save runs to its end, never half way, and then the vault is wiped and the answer
    // is `locked`.
    //
    // Changes the title of the current entry, a draft or not, named by `id`. ResultOk, ResultLocked, ResultBusy,
    // ResultNotFound (not the current entry), ResultBadArgument (a bad title), ResultChangedOnDisk (the file holds a conflicting change: nothing
    // was saved), ResultSaveFailed.
    int startSetTitle(const QString &id, const QString &title, quint64 *ticket);
    // Stores a captured value (set-part). Gates as for every secret request. Returns a SecretStatus; on
    // SecOk the outcome is in *out (core/capture.h) unless *ticket != 0.
    int startCapture(const core::Request &req, core::Response *out, quint64 *ticket);
    // Makes a password (keegen). Without `store` it only generates (no vault needed, never a ticket); with it
    // the result goes to the current entry by the capture rules. On SecOk *out holds the outcome and, when the
    // value is to be typed, the value (when *ticket != 0: in the reply of saveFinished).
    int startKeegen(const core::Request &req, core::Response *out, quint64 *ticket);
    // True while a save runs.
    // A reload (below) counts as a save: the worker has the vault to itself, so the requests that need it are
    // answered busy and a lock waits for the worker.
    bool saving() const { return bool(save_) || reloading_; }

    // ---- reload when the database file changed (R-VLT-5 to R-VLT-8) ----
    // The file lives in a synced folder and may change while the vault is unlocked. Before a request reads
    // vault content the socket server asks startReloadIfChanged: it compares the file stamp (one stat) and, when
    // it differs, reads the file again on a worker with the key the vault holds, then reloadFinished(ticket)
    // follows and the request goes on with the fresh copy. Returns true when a reload is running for the ticket
    // (started now or already in flight); false when nothing is to be done (also while a save runs: the save path
    // merges a changed file itself, and after an unreadable file until kReloadRetryMs has passed).
    bool startReloadIfChanged(quint64 *ticket);
    bool reloading() const { return reloading_; }
    // True after a reload failed to read the file twice: the old copy is served until the file can be read.
    bool fileUnreadable() const { return unreadable_; }
    // The wait between the two tries to read a file that cannot be parsed (a sync tool replaces it in steps).
    static void setReloadRetryMs(int ms);
    static const int kReloadRetryMs = 300;
    // After an unreadable file the next try waits this long, so a broken file is not read on every request.
    static const int kReloadBackoffMs = 2000;
    // The default user name and the most frequent ones (R-NEW-10). ResultOk or ResultLocked.
    int usernameChoices(QString *defaultUser, QStringList *frequent);
    // True while a KeeGen result is held; it is wiped after kKeeGenHoldMs and at lock (R-PWD-5).
    bool keegenHeld() { return keegen_.held(); }
    static const int kKeeGenHoldMs = 120000;

    // The value to type for the selected entry (R-SEC-6, R-TYP). The socket server calls it.
    // Gates, in this order: unlocked, the request names the selected entry. Who may ask at all is the socket
    // server's decision (caller table, trust of an app connection). Returns a core::SecretStatus; on SecOk
    // fills value, kind and extra (for a TOTP code the seconds left in the period). No value or id ever
    // reaches the log.
    int secretValue(const core::Request &req, core::Secret *value, int *kind, unsigned *extra);
    // The URL, the notes and the named fields of the selected entry (R-SEL-12), with the gates of the secret
    // requests. A protected field is named without its value.
    int entryFields(const core::Request &req, std::vector<core::DetailField> *out);
    // The back-off of unlock failures; the socket server shares it (R-SEC-8).
    core::Backoff &backoff() { return backoff_; }

    // File path for the Image source of a row's icon reference (R-ICN-1, R-ICN-3); empty for none.
    QString iconPath(const QString &reference);

    // Rebuilds the search index after the vault changed (the editing tasks call it). ResultLocked
    // when locked.
    int rebuildIndex();
    int indexSize() const { return index_ ? int(index_->size()) : 0; }

    // A change to the file in one step: what to create and set, and what each part was before. The save worker
    // applies it; it holds no state of the service.
    struct PartChange {
        core::Part part;
        core::Secret value, base;
    };
    struct Plan {
        core::EntryId id;                    // empty: a new entry is created first
        std::vector<PartChange> parts;
        bool addDraftTag, removeDraftTag;
        uint32_t appOp;                      // 0, or core::kAppAdd / kAppRemove of the name below
        std::string appName;
        // The app's structural changes (T11): 0, or a core::AppOp (move, icon, delete, restore, purge, empty the
        // bin) with its argument (a group path, an icon reference). `baseGroup` is the group the entry was in
        // when the change was made, to notice a move in the file. `detailed`: a conflict says gone or moved.
        uint32_t structOp;
        std::string structArg, baseGroup;
        bool detailed;
        Plan() : addDraftTag(false), removeDraftTag(false), appOp(0), structOp(0), detailed(false) {}
        ~Plan() { core::wipeString(appName); core::wipeString(structArg); core::wipeString(baseGroup); }
        Plan(const Plan &) = default;
        Plan &operator=(const Plan &) = default;
    };
    struct SaveResult;                       // what the worker hands back (vaultservice.cpp)
    struct ReloadResult;                     // what the reload worker hands back
    // Applies the plan to a vault (a new entry first when plan.id is empty).
    static void applyPlan(core::Vault &v, const Plan &plan, core::EntryId *id, size_t *emptied = 0);
    // The same entry was changed in the file in a way that conflicts with the plan.
    static bool conflicts(const core::Vault &fresh, const Plan &plan);
    // 0 for none, else the core::CaptureOutcome that says why: OutcomeConflict, or for a plan of the app
    // OutcomeGone (the entry is gone or in the recycle bin in the file) or OutcomeMoved.
    static int conflictKind(const core::Vault &fresh, const Plan &plan);

    // ---- the app's entries (T11): every entry is addressed by id, no selection is involved ----
    // Gates: unlocked, no save running (busy). The trust of the app's connection is checked before a request
    // arrives here (socket server).
    // The rows of the entries (mode kListEntries: a ranked search, empty query lists A to Z; mode kListBin: the
    // recycle bin by title), `limit` of them from `offset`; *total is the number of matches. Bounded rows.
    int appList(uint32_t mode, const QString &query, uint32_t offset, uint32_t limit, std::vector<core::AppRow> *rows,
                uint32_t *total);
    // The non-secret fields of one entry, read-only ones included, and what the daemon holds for it.
    int appGet(const std::string &id, core::AppDetail *out);
    int appGroups(std::vector<core::GroupRow> *rows);
    // Changes one part of an entry (core::AppPart). Returns a SecretStatus; on SecOk *out holds the outcome unless
    // *ticket != 0 (the save follows with saveFinished). Titles, user names, URLs and notes are trimmed and
    // checked as in a capture; a password too; a TOTP is a Base32 secret or an otpauth link.
    int startAppSet(const core::Request &req, core::Response *out, quint64 *ticket);
    // Any other change: move, icon, remembered apps, delete to the bin, restore, delete for good, empty the bin,
    // and the answer to a conflict. Returns a Result; *out holds the outcome unless *ticket != 0.
    int startAppAct(const core::Request &req, core::Response *out, quint64 *ticket);
    // A secret of one entry on request (password, TOTP code with the seconds left, a protected field).
    int appReveal(const core::Request &req, core::Secret *value, int *kind, unsigned *extra);

public slots:
    void onDisplayStatus(const QString &status);
    void onTklockMode(const QString &mode);
    // Locks when the idle time is over. The idle timer calls it; tests call it with a fake clock.
    void checkIdle();
    // Wipes the held KeeGen result when its time is over. The timer calls it; tests call it with a fake clock.
    void checkKeegenExpiry();

signals:
    void stateChanged(const QString &state, const QString &reason);
    void unlockFinished(quint64 ticket, int result);
    void propertiesChanged(const QStringList &names);
    // The new selection id, empty when cleared. Carries no secret; the title and username are read
    // with a get-selection request.
    void selectionChanged(const QString &id);
    // The current entry changed in a way get-selection shows, with the same id (a title, a flag, a save).
    void currentChanged();
    // A save started by startSetTitle, startCapture or startKeegen ended. `status` is a result code for a title
    // and a secret status for the other two; the reply is the one of the request (outcome, value).
    void saveFinished(quint64 ticket, int status, const core::Response &reply);
    // A reload started by startReloadIfChanged ended, whatever the outcome (the vault may be locked now).
    void reloadFinished(quint64 ticket);
    // The vault was replaced by a fresh read of the file: lists and the entry panel are stale. Carries nothing.
    void reloaded();
    // The vault is locking: whatever was allowed because it was open ends now, before the state is announced.
    void trustRevoked();

protected:
    void customEvent(QEvent *event);

private slots:
    void onSettingChanged(const QString &key);

private:
    void applyTimeout(int seconds, bool store);
    void applyPath(const QString &path, bool store);
    void onMachineChanged(core::LockState s, core::LockReason r);
    void rearmTimer();
    void releaseVault();
    QVariantMap rowToMap(const core::SearchHit &h, bool withMatch) const;
    struct SaveCtx;
    void dropSelection();
    void log(const char *event, const QString &detail = QString());

    int captureInto(const std::string &id, int part, core::Secret value, bool confirm, bool fromKeegen, int reqType,
                    core::Response *out, quint64 *ticket);
    bool beginSave(std::unique_ptr<SaveCtx> ctx);
    void finishSave(SaveResult &r);
    void finishReload(ReloadResult &r);
    void applyReload(ReloadResult &r);
    int finishCapture(SaveCtx &c, SaveResult &r, core::Response *out);
    int finishTitle(SaveCtx &c, SaveResult &r);
    int finishRemember(SaveCtx &c, SaveResult &r);
    int finishAppSet(SaveCtx &c, SaveResult &r, core::Response *out);
    int finishAppAct(SaveCtx &c, SaveResult &r, core::Response *out);
    int readValue(int type, const std::string &id, const std::string &name, core::Secret *value, int *kind, unsigned *extra);
    // 0: no such entry, 1: an entry outside the recycle bin, 2: an entry in it.
    int entryState(const std::string &id);
    uint32_t capabilityFlags() const;
    bool isDraftEntry(const core::EntryInfo &e) const;
    void readCurrentFlags(const core::EntryId &id);
    void rememberPending(const std::string &id, int part, const core::Secret &value, bool conflict);
    void forgetPending();

    SettingsStore *settings_;
    core::DebugLog *log_;
    const core::Clock &clock_;
    core::LockMachine machine_;
    core::Backoff backoff_;
    core::Registry registry_;
    std::unique_ptr<core::Vault> vault_;
    std::unique_ptr<core::SearchIndex> index_;
    ServicePaths paths_;
    core::RecentList recent_;
    core::ThumbCache thumbs_;
    core::AppFocus focus_;
    core::AppSources appSources_;
    core::NeverList never_;
    QString selId_, selTitle_, selUsername_;
    bool selHasTotp_, selHasUser_, selHasPass_, selDraft_, selUnsaved_;
    std::set<std::string> localDrafts_;      // draft ids in a vault that has no tags (feature table)
    core::HeldSecret keegen_;
    QTimer keegenTimer_;
    // A value that could not be saved (conflict on disk, write failure), kept until lock.
    std::string pendingId_;
    int pendingPart_;
    bool pendingConflict_;       // the pending value was refused because the same part changed on disk
    core::Secret pendingValue_;
    // The save in flight (see startSetTitle): its context stays on the main thread; the worker has the vault.
    struct SaveCtx {
        quint64 ticket;
        int kind;                       // 1 capture or keegen with store, 2 title, 3 remember an app, 4 app-set, 5 app-act
        int reqType;                    // for the log
        std::string entryId;            // the id the request named
        QString selIdAtStart;
        int part;
        bool fromKeegen, consumedKeegen, wasUnsaved;
        Plan plan;
        core::Secret value;             // what is stored; held as the pending value if the save fails
        std::string title;              // kind 2
        SaveCtx() : ticket(0), kind(0), reqType(0), part(0), fromKeegen(false), consumedKeegen(false), wasUnsaved(false) {}
    };
    std::unique_ptr<SaveCtx> save_;
    bool reloading_, unreadable_;
    quint64 reloadTicket_;
    qint64 reloadFailedMs_;
    QString path_;
    quint64 generation_, pendingTicket_;
    qint64 unlockStartMs_;
    QTimer idle_;
};

}  // namespace keeboard

#endif
