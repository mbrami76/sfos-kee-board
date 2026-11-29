// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "vaultservice.h"
#include "thumbnailer.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEvent>
#include <QFileInfo>
#include <QRunnable>
#include <QThread>
#include <QThreadPool>

#include <errno.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>
#include <time.h>

#include <openssl/crypto.h>

#include "keegen.h"
#include "totp.h"

#include <QDate>

#include <algorithm>
#include <map>

namespace keeboard {

using namespace core;

// What the save worker hands back to the main thread: the outcome, the id of the entry and, when the file had
// to be read again, the fresh handle and its index. The result owns them until the service takes them, so a
// result that is discarded still wipes the vault.
struct VaultService::SaveResult {
    int outcome;                 // core::CaptureOutcome
    core::EntryId finalId;
    size_t emptied;              // the entries an empty-bin removed
    bool fatal;                  // no clean copy to go on with: the vault is locked (R-VLT-7)
    std::unique_ptr<Vault> fresh;
    std::unique_ptr<SearchIndex> index;
    SaveResult() : outcome(OutcomeSaveFailed), emptied(0), fatal(false) {}
    ~SaveResult()
    {
        if (fresh)
            fresh->lock();
    }
};

// What the reload worker hands back: the fresh copy and its index (code ReloadOk) or why there is none.
struct VaultService::ReloadResult {
    enum { ReloadOk, ReloadUnreadable, ReloadKeyChanged, ReloadFailed };
    int code;
    std::unique_ptr<Vault> fresh;
    std::unique_ptr<SearchIndex> index;
    ReloadResult() : code(ReloadFailed) {}
    ~ReloadResult()
    {
        if (fresh)
            fresh->lock();
    }
};

namespace {

int g_reloadRetryMs = VaultService::kReloadRetryMs;

QEvent::Type reloadDoneType()
{
    static const int t = QEvent::registerEventType();
    return QEvent::Type(t);
}

class ReloadDone : public QEvent {
public:
    ReloadDone(quint64 t, std::unique_ptr<VaultService::ReloadResult> r) : QEvent(reloadDoneType()), ticket(t), result(std::move(r)) {}
    quint64 ticket;
    std::unique_ptr<VaultService::ReloadResult> result;
};

QEvent::Type saveDoneType()
{
    static const int t = QEvent::registerEventType();
    return QEvent::Type(t);
}

class SaveDone : public QEvent {
public:
    SaveDone(quint64 t, std::unique_ptr<VaultService::SaveResult> r) : QEvent(saveDoneType()), ticket(t), result(std::move(r)) {}
    quint64 ticket;
    std::unique_ptr<VaultService::SaveResult> result;
};

QEvent::Type openDoneType()
{
    static const int t = QEvent::registerEventType();
    return QEvent::Type(t);
}

// Result of the open on the worker thread, handed to the main thread. The event owns the vault
// until the service takes it, so a discarded event still wipes it.
class OpenDone : public QEvent {
public:
    OpenDone(quint64 t, int c, std::unique_ptr<Vault> v, std::unique_ptr<SearchIndex> i)
        : QEvent(openDoneType()), ticket(t), code(c), vault(std::move(v)), index(std::move(i)) {}
    ~OpenDone()
    {
        if (vault)
            vault->lock();
    }
    quint64 ticket;
    int code;
    std::unique_ptr<Vault> vault;
    std::unique_ptr<SearchIndex> index;
};

int mapError(const Error &e, const std::string &path)
{
    switch (e.code) {
    case ErrWrongKey: return ResultWrongPassword;
    case ErrChanged: return ResultChangedOnDisk;
    case ErrUsage: return ResultBadArgument;
    case ErrKeePass1: return ResultKeePass1;
    case ErrVersion: return ResultUnsupportedVersion;
    case ErrKdfRounds: return ResultTooManyRounds;
    case ErrIo: {
        struct stat st;
        return stat(path.c_str(), &st) != 0 && (errno == ENOENT || errno == ENOTDIR) ? ResultFileMissing
                                                                                       : ResultFileUnreadable;
    }
    default: return ResultUnsupported;    // ErrUnsupported, ErrFormat and the rest
    }
}

class OpenJob : public QRunnable {
public:
    OpenJob(QObject *target, const Registry *registry, const std::string &path, Secret &password, quint64 ticket)
        : target_(target), registry_(registry), path_(path), ticket_(ticket)
    {
        Credentials::Part p;
        p.type = "password";
        p.data.swap(password);
        credentials_.parts.push_back(std::move(p));
    }
    void run()
    {
        std::unique_ptr<Vault> vault;
        std::unique_ptr<SearchIndex> index;
        int code = ResultOk;
        try {
            vault = registry_->open(path_, credentials_);
            // The index is built here, next to the key derivation, so that the main thread never
            // waits for it.
            index.reset(new SearchIndex);
            index->build(*vault);
        } catch (const Error &e) {
            code = mapError(e, path_);
        } catch (...) {
            code = ResultUnsupported;
        }
        credentials_.parts.clear();     // wipes the password copy
        if (code != ResultOk) {
            if (vault)
                vault->lock();
            vault.reset();
            index.reset();
        }
        QCoreApplication::postEvent(target_, new OpenDone(ticket_, code, std::move(vault), std::move(index)));
    }

private:
    QObject *target_;
    const Registry *registry_;
    std::string path_;
    Credentials credentials_;
    quint64 ticket_;
};

// Reads the file again with the key the vault holds. A file that cannot be parsed is tried once more after a
// short wait: sync tools replace files in steps. A file that opens but whose key no longer works is final.
class ReloadJob : public QRunnable {
public:
    ReloadJob(QObject *target, const Vault *vault, quint64 ticket) : target_(target), vault_(vault), ticket_(ticket) {}
    void run()
    {
        std::unique_ptr<VaultService::ReloadResult> res(new VaultService::ReloadResult);
        for (int attempt = 0; attempt < 2; ++attempt) {
            std::unique_ptr<Vault> fresh;
            try {
                fresh = vault_->reopen();
                std::unique_ptr<SearchIndex> ix(new SearchIndex);
                ix->build(*fresh);
                res->fresh = std::move(fresh);
                res->index = std::move(ix);
                res->code = VaultService::ReloadResult::ReloadOk;
                break;
            } catch (const Error &e) {
                if (fresh)
                    fresh->lock();
                if (e.code == ErrWrongKey) {
                    res->code = VaultService::ReloadResult::ReloadKeyChanged;
                    break;
                }
                if (e.code != ErrIo && e.code != ErrFormat && e.code != ErrChanged) {
                    res->code = VaultService::ReloadResult::ReloadFailed;
                    break;
                }
                res->code = VaultService::ReloadResult::ReloadUnreadable;
                if (attempt == 0 && g_reloadRetryMs > 0)
                    QThread::msleep(unsigned(g_reloadRetryMs));
            } catch (...) {
                if (fresh)
                    fresh->lock();
                res->code = VaultService::ReloadResult::ReloadFailed;
                break;
            }
        }
        QCoreApplication::postEvent(target_, new ReloadDone(ticket_, std::move(res)));
    }

private:
    QObject *target_;
    const Vault *vault_;
    quint64 ticket_;
};

// The whole change to the file, on a worker thread that has the vault to itself until the result is posted:
// the plan is applied and saved (this is where the key derivation of about a second is), and when the file
// changed on disk it is read again with the key the vault holds (another derivation), a conflicting change
// is refused and any other is merged by applying the plan again to the fresh copy. The main thread does not
// touch the vault while this runs (VaultService answers busy).
class SaveJob : public QRunnable {
public:
    SaveJob(QObject *target, Vault *vault, quint64 ticket, const VaultService::Plan &plan)
        : target_(target), vault_(vault), ticket_(ticket), plan_(plan) {}
    void run()
    {
        std::unique_ptr<VaultService::SaveResult> res(new VaultService::SaveResult);
        try {
            commit(res.get());
        } catch (...) {
            res->outcome = OutcomeSaveFailed;
            res->fatal = true;
        }
        plan_ = VaultService::Plan();     // the values it held wipe here, on the thread that used them
        QCoreApplication::postEvent(target_, new SaveDone(ticket_, std::move(res)));
    }

private:
    void commit(VaultService::SaveResult *res)
    {
        // What each part is now, before it is changed: the base the file's copy is compared with.
        for (size_t i = 0; i < plan_.parts.size(); ++i)
            plan_.parts[i].base = plan_.id.empty() ? Secret() : partFingerprint(*vault_, plan_.id, plan_.parts[i].part);
        if (plan_.structOp == AppOpMove && !plan_.id.empty()) {
            try {
                plan_.baseGroup = vault_->info(plan_.id).group;
            } catch (const Error &) {
            }
        }
        Vault *cur = vault_;
        for (int attempt = 0; attempt < 3; ++attempt) {
            int failure = OutcomeSaveFailed;
            bool stale = false;
            try {
                // The cheap test first: a save that is going to be refused would derive the key for nothing.
                if (cur->changedOnDisk())
                    throw Error(ErrChanged, "changed");
                VaultService::applyPlan(*cur, plan_, &res->finalId, &res->emptied);
                cur->save();
                res->outcome = OutcomeStored;
                return;
            } catch (const Error &e) {
                stale = e.code == ErrChanged;
                if (e.code == ErrUnsupported)
                    failure = OutcomeUnsupported;
                else if (e.code == ErrUsage)
                    failure = OutcomeBadValue;
            }
            // Back to what the file holds: this handle may have half applied the plan.
            std::unique_ptr<Vault> fresh;
            std::unique_ptr<SearchIndex> ix(new SearchIndex);
            try {
                fresh = cur->reopen();
                ix->build(*fresh);
            } catch (const Error &) {
                if (fresh)
                    fresh->lock();
                res->outcome = OutcomeSaveFailed;
                res->fatal = true;     // no clean copy to go on with (R-VLT-7)
                return;
            }
            const int clash = stale ? VaultService::conflictKind(*fresh, plan_) : 0;
            if (res->fresh)
                res->fresh->lock();
            res->fresh = std::move(fresh);
            res->index = std::move(ix);
            cur = res->fresh.get();
            if (clash) {
                res->outcome = clash;
                return;
            }
            if (!stale) {
                res->outcome = failure;
                return;
            }
        }
        res->outcome = OutcomeSaveFailed;     // the file kept changing
    }

    QObject *target_;
    Vault *vault_;
    quint64 ticket_;
    VaultService::Plan plan_;
};

void wipe(void *p, size_t n)
{
    if (n)
        OPENSSL_cleanse(p, n);
}

void wipeQString(QString &s)
{
    if (!s.isEmpty())
        wipe(const_cast<QChar *>(s.constData()), size_t(s.size()) * sizeof(QChar));
    s.clear();
}

}  // namespace

VaultService::VaultService(const Clock &clock, SettingsStore *settings, DebugLog *debugLog, const ServicePaths &paths,
                           QObject *parent)
    : QObject(parent), settings_(settings), log_(debugLog), clock_(clock), machine_(clock), backoff_(clock),
      paths_(paths), thumbs_(paths.cacheDir.toStdString()), never_(paths.neverListFile.toStdString(), getuid()),
      selHasTotp_(false), selHasUser_(false),
      selHasPass_(false), selDraft_(false), selUnsaved_(false), keegen_(clock, kKeeGenHoldMs), pendingPart_(0), pendingConflict_(false),
      reloading_(false), unreadable_(false), reloadTicket_(0), reloadFailedMs_(0),
      generation_(0), pendingTicket_(0), unlockStartMs_(0)
{
    registerBuiltinBackends(registry_);

    appSources_ = systemAppSources();
    if (!paths.procRoot.isEmpty())
        appSources_.procRoot = paths.procRoot.toStdString();
    if (!paths.desktopDirs.isEmpty()) {
        appSources_.desktopDirs.clear();
        for (int i = 0; i < paths.desktopDirs.size(); ++i)
            appSources_.desktopDirs.push_back(paths.desktopDirs[i].toStdString());
    }
    if (!paths.locale.isEmpty())
        appSources_.locales = localesOf(paths.locale.toStdString());

    // What is forgotten on lock, in this order. The selection and the drafts register their own
    // hooks through machine().addLockHook() when they exist.
    machine_.addLockHook("pending-unlock", [this] {
        // A lock while an unlock runs cancels it: the caller is answered now and the result of
        // the worker is discarded when it arrives.
        if (pendingTicket_) {
            quint64 t = pendingTicket_;
            pendingTicket_ = 0;
            emit unlockFinished(t, ResultLocked);
        }
    });
    machine_.addLockHook("vault", [this] { releaseVault(); });
    machine_.addLockHook("selection", [this] { dropSelection(); });
    // A draft that was never saved goes with the selection above. What is kept for a later retry or for
    // typing goes too: the last KeeGen result, a value that could not be saved, the local list of drafts.
    machine_.addLockHook("keegen-result", [this] {
        keegen_.clear();
        keegenTimer_.stop();
    });
    machine_.addLockHook("pending-capture", [this] { forgetPending(); });
    machine_.addLockHook("draft-list", [this] { localDrafts_.clear(); });
    machine_.addLockHook("search-index", [this] { index_.reset(); });
    machine_.addLockHook("recent-list", [this] { recent_.clear(); });
    machine_.addLockHook("icon-cache", [this] { thumbs_.clear(); });
    machine_.addLockHook("reload-state", [this] { unreadable_ = false; });
    // The trust of the app's connections ends with every lock, whatever its reason (R-SEC-11).
    machine_.addLockHook("app-trust", [this] { emit trustRevoked(); });
    // The focused app is forgotten with the lock (R-SEL-7); the order of the reports is kept.
    machine_.addLockHook("app-context", [this] { focus_.clear(); });
    machine_.setListener([this](LockState s, LockReason r) { onMachineChanged(s, r); });

    idle_.setSingleShot(true);
    connect(&idle_, SIGNAL(timeout()), this, SLOT(checkIdle()));
    keegenTimer_.setSingleShot(true);
    connect(&keegenTimer_, SIGNAL(timeout()), this, SLOT(checkKeegenExpiry()));

    // Thumbnails of an earlier run must not outlive it (R-ICN-3).
    if (!thumbs_.prepare())
        log("icon-cache", QStringLiteral("unavailable"));

    int timeout = settings_->value(SettingKey::timeoutSeconds, 60).toInt();
    if (checkTimeout(timeout) != ResultOk)
        timeout = 60;
    machine_.setTimeoutSeconds(timeout);
    path_ = settings_->value(SettingKey::databasePath, QString()).toString();
    log_->setEnabled(settings_->value(SettingKey::debugLog, false).toBool());
    connect(settings_, SIGNAL(changed(QString)), this, SLOT(onSettingChanged(QString)));
    log("start", QStringLiteral("timeout=%1 path_set=%2").arg(timeout).arg(path_.isEmpty() ? 0 : 1));
}

VaultService::~VaultService()
{
    QThreadPool::globalInstance()->waitForDone();
    save_.reset();      // the worker is done; its result is dropped with the object and wipes what it holds
    machine_.lock(ReasonUser);
    releaseVault();
}

QString VaultService::version() const
{
    return QString::fromLatin1(core::version());
}

QString VaultService::backendId() const
{
    return vault_ ? QString::fromStdString(vault_->backendId()) : QString();
}

FormatInfo VaultService::formatInfo() const
{
    // A vault that is locked while its save still runs is not asked.
    return machine_.state() == StateUnlocked && vault_ ? vault_->formatInfo() : FormatInfo();
}

void VaultService::log(const char *event, const QString &detail)
{
    log_->log(event, detail.toStdString());
}

int VaultService::startUnlock(Secret &password, quint64 *ticket)
{
    *ticket = 0;
    if (machine_.state() == StateUnlocked) {
        machine_.touch();
        rearmTimer();
        return ResultOk;
    }
    // The vault of a locked session is wiped when its save ends: no new open until then.
    if (machine_.state() == StateUnlocking || backoff_.blocked() || saving()) {
        log("unlock", QStringLiteral("code=%1 wait_ms=%2").arg(ResultBusy).arg(qint64(backoff_.waitMs())));
        return ResultBusy;
    }
    Result pre = path_.isEmpty() ? ResultFileMissing : checkDatabasePath(path_.toStdString());
    machine_.beginUnlock();
    if (pre != ResultOk) {
        // Any error with the file ends in "locked, reason error" (R-VLT-7), like a failed open.
        machine_.unlockFailed();
        log("unlock", QStringLiteral("code=%1").arg(int(pre)));
        return pre;
    }
    pendingTicket_ = ++generation_;
    unlockStartMs_ = clock_.nowMs();
    *ticket = pendingTicket_;
    QThreadPool::globalInstance()->start(new OpenJob(this, &registry_, path_.toStdString(), password, pendingTicket_));
    return ResultOk;
}

void VaultService::setReloadRetryMs(int ms)
{
    g_reloadRetryMs = ms;
}

bool VaultService::startReloadIfChanged(quint64 *ticket)
{
    *ticket = 0;
    if (reloading_) {
        *ticket = reloadTicket_;
        return true;
    }
    if (machine_.state() != StateUnlocked || !vault_ || save_)
        return false;
    if (!vault_->changedOnDisk()) {
        unreadable_ = false;
        return false;
    }
    if (unreadable_ && clock_.nowMs() - reloadFailedMs_ < kReloadBackoffMs)
        return false;
    reloading_ = true;
    reloadTicket_ = ++generation_;
    *ticket = reloadTicket_;
    QThreadPool::globalInstance()->start(new ReloadJob(this, vault_.get(), reloadTicket_));
    return true;
}

void VaultService::finishReload(ReloadResult &r)
{
    reloading_ = false;
    const quint64 t = reloadTicket_;
    if (machine_.state() != StateUnlocked || !vault_) {
        // Locked while the worker ran: the lock is in force already, the vault is wiped now that the worker is done.
        if (r.fresh)
            r.fresh->lock();
        r.fresh.reset();
        r.index.reset();
        releaseVault();
        emit reloadFinished(t);
        return;
    }
    switch (r.code) {
    case ReloadResult::ReloadOk:
        applyReload(r);
        break;
    case ReloadResult::ReloadUnreadable:
        // Keep serving the old copy; the next request tries again after the back-off.
        unreadable_ = true;
        reloadFailedMs_ = clock_.nowMs();
        log("reload", QStringLiteral("unreadable"));
        break;
    case ReloadResult::ReloadKeyChanged:
        log("reload", QStringLiteral("key-changed"));
        machine_.lock(ReasonKeyChanged);
        break;
    default:
        log("reload", QStringLiteral("error"));
        machine_.lock(ReasonError);
        break;
    }
    emit reloadFinished(t);
}

// What survives the replacement of the vault object: the state and the idle timer (the machine is not touched),
// the selection if its entry is still there (else it is cleared, and the next request for it gets the existing
// not-selected answer), a draft that is not in the file, a held pending value and a KeeGen result (members of
// the service). The trust of the app's connections is not about an entry and stays.
void VaultService::applyReload(ReloadResult &r)
{
    vault_->lock();
    vault_ = std::move(r.fresh);
    index_ = std::move(r.index);
    unreadable_ = false;
    for (std::set<std::string>::iterator it = localDrafts_.begin(); it != localDrafts_.end();) {
        bool there = false;
        try {
            there = !vault_->info(*it).inTrash;
        } catch (const Error &) {
        }
        if (there)
            ++it;
        else
            localDrafts_.erase(it++);
    }
    if (!selId_.isEmpty() && !selUnsaved_) {
        const std::string key = selId_.toUtf8().toStdString();
        bool alive = false;
        try {
            alive = !vault_->info(key).inTrash && index_->contains(key);
        } catch (const Error &) {
        }
        if (!alive) {
            dropSelection();
        } else {
            const QString t = selTitle_, u = selUsername_;
            const bool hu = selHasUser_, hp = selHasPass_, ht = selHasTotp_, hd = selDraft_;
            try {
                readCurrentFlags(key);
            } catch (const Error &) {
                machine_.lock(ReasonError);
                log("reload", QStringLiteral("error"));
                return;
            }
            if (t != selTitle_ || u != selUsername_ || hu != selHasUser_ || hp != selHasPass_ || ht != selHasTotp_ || hd != selDraft_)
                emit currentChanged();
        }
    }
    log("reload", QStringLiteral("ok"));
    emit reloaded();
}

void VaultService::customEvent(QEvent *event)
{
    if (event->type() == reloadDoneType()) {
        ReloadDone *d = static_cast<ReloadDone *>(event);
        if (reloading_ && d->ticket == reloadTicket_)
            finishReload(*d->result);
        return;
    }
    if (event->type() == saveDoneType()) {
        SaveDone *d = static_cast<SaveDone *>(event);
        if (save_ && save_->ticket == d->ticket)
            finishSave(*d->result);
        return;
    }
    if (event->type() != openDoneType())
        return;
    OpenDone *d = static_cast<OpenDone *>(event);
    // Stale: the vault was locked (or the path changed) while the worker was running.
    if (d->ticket != pendingTicket_)
        return;
    pendingTicket_ = 0;
    const qint64 took = clock_.nowMs() - unlockStartMs_;
    if (d->code == ResultOk) {
        vault_ = std::move(d->vault);
        index_ = std::move(d->index);
        // The recent list is read only while unlocked, and ids that no longer exist are dropped.
        if (!recent_.load(paths_.recentFile.toStdString(), index_->ids()))
            log("recent", QStringLiteral("unreadable"));
        if (!thumbs_.prepare())
            log("icon-cache", QStringLiteral("unavailable"));
        backoff_.success();
        machine_.unlockSucceeded();
        rearmTimer();
    } else {
        if (d->code == ResultWrongPassword)
            backoff_.failure();
        machine_.unlockFailed();
    }
    log("unlock", QStringLiteral("code=%1 took_ms=%2 mlock_ok=%3 mlock_failed=%4")
                      .arg(d->code).arg(took).arg(quint64(lockStats().locked.load())).arg(quint64(lockStats().failed.load())));
    emit unlockFinished(d->ticket, d->code);
}

// R-SEC-11: the proof of an app connection on an open vault. The file is not read: the password is turned into
// the composite key and compared with the one the vault holds. It shares the back-off of the unlock.
int VaultService::provePassword(Secret &password)
{
    int code = ResultOk;
    if (machine_.state() != StateUnlocked || !vault_) {
        code = ResultLocked;
    } else if (saving() || backoff_.blocked()) {
        code = ResultBusy;
    } else {
        try {
            code = vault_->matchesPassword(password) ? ResultOk : ResultWrongPassword;
        } catch (const Error &) {
            code = ResultLocked;
        }
        // The hash has been on the stack.
        scrubStack();
        if (code == ResultOk) {
            backoff_.success();
            noteActivity();
        } else if (code == ResultWrongPassword) {
            backoff_.failure();
        }
    }
    if (!password.empty())
        wipeMem(password.data(), password.size());
    password.clear();
    log("prove", QStringLiteral("code=%1 wait_ms=%2").arg(code).arg(qint64(backoff_.waitMs())));
    return code;
}

void VaultService::noteActivity()
{
    machine_.touch();
    rearmTimer();
}

void VaultService::lock()
{
    machine_.lock(ReasonUser);
}

void VaultService::releaseVault()
{
    // A save owns the vault until it ends; the lock is already in force (state, gates, selection, index), and
    // finishSave wipes the vault, with the fresh copy the worker may hold, as soon as the worker is done.
    if (saving())
        return;
    if (vault_) {
        vault_->lock();
        vault_.reset();
    }
}

void VaultService::onMachineChanged(LockState s, LockReason r)
{
    if (s == StateLocked)
        backoff_.onLocked(r);
    rearmTimer();
    log("state", QStringLiteral("%1 reason=%2").arg(stateString(), reasonString()));
    emit stateChanged(stateString(), reasonString());
    emit propertiesChanged(QStringList() << QStringLiteral("State") << QStringLiteral("LockedReason")
                                         << QStringLiteral("BackendId"));
}

void VaultService::rearmTimer()
{
    qint64 ms = machine_.msToTimeout();
    if (ms < 0) {
        idle_.stop();
        return;
    }
    idle_.start(int(ms > INT_MAX ? INT_MAX : ms));
}

void VaultService::checkIdle()
{
    if (!machine_.poll())
        rearmTimer();
}

void VaultService::checkKeegenExpiry()
{
    if (!keegen_.expireIfDue() && keegen_.held())
        keegenTimer_.start(int(keegen_.msLeft() + 1));
}

void VaultService::onDisplayStatus(const QString &status)
{
    log("mce-display", status == QLatin1String("off") || status == QLatin1String("on") || status == QLatin1String("dimmed")
                           ? status : QStringLiteral("other"));
    if (status == QLatin1String("off"))
        machine_.lock(ReasonScreen);
}

void VaultService::onTklockMode(const QString &mode)
{
    log("mce-tklock", mode == QLatin1String("locked") || mode == QLatin1String("unlocked") ? mode : QStringLiteral("other"));
    if (mode == QLatin1String("locked"))
        machine_.lock(ReasonScreen);
}

int VaultService::setTimeoutSeconds(int seconds)
{
    if (checkTimeout(seconds) != ResultOk)
        return ResultBadArgument;
    applyTimeout(seconds, true);
    return ResultOk;
}

void VaultService::applyTimeout(int seconds, bool store)
{
    const bool changed = seconds != machine_.timeoutSeconds();
    machine_.setTimeoutSeconds(seconds);
    rearmTimer();
    if (changed) {
        log("timeout", QStringLiteral("seconds=%1").arg(seconds));
        emit propertiesChanged(QStringList() << QStringLiteral("TimeoutSeconds"));
    }
    if (store)
        settings_->setValue(SettingKey::timeoutSeconds, seconds);
}

int VaultService::setDatabasePath(const QString &path)
{
    Result r = checkDatabasePath(path.toStdString());
    if (r == ResultBadArgument)
        return r;
    applyPath(path, true);
    return r;     // a path that does not exist yet is stored, and reported
}

void VaultService::applyPath(const QString &path, bool store)
{
    if (path != path_) {
        path_ = path;
        // Another file: nothing of the old one may stay open.
        machine_.lock(ReasonUser);
        clearRecent();
        log("path", QStringLiteral("changed"));
        emit propertiesChanged(QStringList() << QStringLiteral("DatabasePath"));
    }
    if (store)
        settings_->setValue(SettingKey::databasePath, path);
}

int VaultService::entryCount(int *count)
{
    *count = -1;
    if (machine_.state() != StateUnlocked || !vault_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    machine_.touch();
    rearmTimer();
    try {
        if (vault_->changedOnDisk()) {
            log("entry-count", QStringLiteral("code=%1").arg(ResultChangedOnDisk));
            return ResultChangedOnDisk;
        }
        int n = 0;
        std::vector<EntryId> ids = vault_->list();
        for (size_t i = 0; i < ids.size(); ++i)
            if (!vault_->info(ids[i]).inTrash)
                ++n;
        *count = n;
        return ResultOk;
    } catch (const Error &e) {
        // Any error with the file locks the vault (R-VLT-7).
        const int code = mapError(e, path_.toStdString());
        machine_.lock(ReasonError);
        log("entry-count", QStringLiteral("code=%1").arg(code));
        return code;
    }
}

namespace {

QVariantList toList(const std::vector<int> &v)
{
    QVariantList l;
    for (size_t i = 0; i < v.size(); ++i)
        l << v[i];
    return l;
}

}  // namespace

QVariantMap VaultService::rowToMap(const SearchHit &h, bool withMatch) const
{
    QVariantMap m;
    m.insert(QStringLiteral("id"), QString::fromStdString(h.id));
    m.insert(QStringLiteral("title"), QString::fromUtf8(h.title.c_str()));
    m.insert(QStringLiteral("username"), QString::fromUtf8(h.username.c_str()));
    m.insert(QStringLiteral("icon"), QString::fromStdString(h.icon));
    // Only the name of the field, never a piece of its text (R-SRC-6).
    m.insert(QStringLiteral("matchField"), withMatch ? QString::fromLatin1(matchFieldName(h.field)) : QString());
    m.insert(QStringLiteral("matchLabel"), withMatch ? QString::fromUtf8(h.label.c_str()) : QString());
    m.insert(QStringLiteral("titleMarks"), toList(h.titleMarks));
    m.insert(QStringLiteral("usernameMarks"), toList(h.usernameMarks));
    m.insert(QStringLiteral("forThisApp"), h.forThisApp);
    m.insert(QStringLiteral("recent"), h.recent);
    return m;
}

int VaultService::search(const QString &query, const QString &app, int limit, QList<QVariantMap> *rows)
{
    rows->clear();
    const QByteArray q = query.toUtf8(), a = app.toUtf8();
    if (checkSearchArgs(q.toStdString(), a.toStdString(), limit) != ResultOk)
        return ResultBadArgument;
    if (machine_.state() != StateUnlocked || !index_)
        return ResultLocked;
    machine_.touch();
    rearmTimer();
    QElapsedTimer timer;
    timer.start();
    SearchContext ctx;
    ctx.app = a.toStdString();
    ctx.recent = recent_.ids();
    const bool empty = q.trimmed().isEmpty();
    const std::vector<SearchHit> hits = index_->rank(q.toStdString(), ctx, size_t(limit));
    for (size_t i = 0; i < hits.size(); ++i)
        rows->append(rowToMap(hits[i], !empty));
    // Counts and time only: what was typed never reaches the log.
    log("search", QStringLiteral("rows=%1 terms=%2 took_us=%3")
                      .arg(rows->size()).arg(empty ? 0 : QString::fromUtf8(q).split(QLatin1Char(' '), QString::SkipEmptyParts).size())
                      .arg(timer.nsecsElapsed() / 1000));
    return ResultOk;
}

int VaultService::recent(int limit, QList<QVariantMap> *rows)
{
    rows->clear();
    if (limit < 1 || limit > kMaxSearchLimit)
        return ResultBadArgument;
    if (machine_.state() != StateUnlocked || !index_)
        return ResultLocked;
    machine_.touch();
    rearmTimer();
    SearchContext ctx;
    ctx.recent = recent_.ids();
    const std::vector<SearchHit> hits = index_->rows(ctx.recent, ctx, size_t(limit));
    for (size_t i = 0; i < hits.size(); ++i)
        rows->append(rowToMap(hits[i], false));
    return ResultOk;
}

void VaultService::clearRecent()
{
    recent_.clear();
    RecentList::remove(paths_.recentFile.toStdString());
    log("recent", QStringLiteral("cleared"));
}

int VaultService::select(const QString &id)
{
    const std::string key = id.toUtf8().toStdString();
    if (checkEntryId(key) != ResultOk)
        return ResultBadArgument;
    if (machine_.state() != StateUnlocked || !vault_ || !index_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    machine_.touch();
    rearmTimer();
    // The index lists only entries outside the recycle bin.
    if (!index_->contains(key))
        return ResultNotFound;
    try {
        const EntryInfo e = vault_->info(key);
        if (e.inTrash)
            return ResultNotFound;
        const bool changed = id != selId_;
        // Another entry replaces a draft that was never saved; what it could not save goes with it.
        if (selUnsaved_ && changed && pendingId_ == draftId())
            forgetPending();
        selId_ = id;
        selTitle_ = QString::fromUtf8(e.title.c_str());
        selUsername_ = QString::fromUtf8(e.username.c_str());
        selHasTotp_ = e.hasTotp;
        selUnsaved_ = false;
        readCurrentFlags(key);
        recent_.touch(key, int64_t(time(0)));
        if (!recent_.save(paths_.recentFile.toStdString()))
            log("recent", QStringLiteral("not-saved"));
        log("select", QStringLiteral("changed=%1").arg(changed ? 1 : 0));
        if (changed) {
            emit selectionChanged(selId_);
        }
        return ResultOk;
    } catch (const Error &e) {
        if (e.code == ErrNotFound)
            return ResultNotFound;
        const int code = mapError(e, path_.toStdString());
        machine_.lock(ReasonError);
        log("select", QStringLiteral("code=%1").arg(code));
        return code;
    }
}

void VaultService::dropSelection()
{
    if (selId_.isEmpty())
        return;
    // The characters are overwritten before the strings are emptied; title and user name are not
    // secrets but must not outlive the selection.
    if (selUnsaved_ && pendingId_ == draftId())
        forgetPending();
    wipeQString(selId_);
    wipeQString(selTitle_);
    wipeQString(selUsername_);
    selHasTotp_ = selHasUser_ = selHasPass_ = selDraft_ = selUnsaved_ = false;
    emit selectionChanged(QString());
}

void VaultService::clearSelection()
{
    dropSelection();
}

QVariantMap VaultService::selection() const
{
    QVariantMap m;
    if (selId_.isEmpty())
        return m;
    m.insert(QStringLiteral("id"), selId_);
    m.insert(QStringLiteral("title"), selTitle_);
    m.insert(QStringLiteral("username"), selUsername_);
    m.insert(QStringLiteral("hasTotp"), selHasTotp_);
    m.insert(QStringLiteral("draft"), selDraft_);
    m.insert(QStringLiteral("saved"), !selUnsaved_);
    m.insert(QStringLiteral("hasUsername"), selHasUser_);
    m.insert(QStringLiteral("hasPassword"), selHasPass_);
    const bool pending = !pendingId_.empty() && pendingId_ == selId_.toUtf8().toStdString();
    m.insert(QStringLiteral("pending"), pending);
    m.insert(QStringLiteral("pendingConflict"), pending && pendingConflict_);
    return m;
}

int VaultService::secretValue(const Request &req, Secret *value, int *kind, unsigned *extra)
{
    value->clear();
    *kind = KindNone;
    *extra = 0;
    int status = SecOk;
    do {
        if (machine_.state() != StateUnlocked || !vault_) {
            status = SecLocked;
            break;
        }
        if (saving()) {
            status = SecBusy;
            break;
        }
        // Only the selected entry (R-SEL-2); the text of the id is compared, not looked up.
        if (selId_.isEmpty() || selId_.toUtf8().toStdString() != req.id) {
            status = SecNotSelected;
            break;
        }
        // A draft that is not in the database yet has no value to hand out.
        if (selUnsaved_) {
            status = SecNoValue;
            break;
        }
        machine_.touch();
        rearmTimer();
        status = readValue(req.type, req.id, req.name, value, kind, extra);
    } while (false);
    if (status != SecOk) {
        value->clear();
        *kind = KindNone;
        *extra = 0;
    }
    // Event, operation and status only: no id, no name, no value.
    log("secret", QStringLiteral("op=%1 status=%2").arg(int(req.type)).arg(status));
    return status;
}

int VaultService::entryFields(const Request &req, std::vector<DetailField> *out)
{
    out->clear();
    if (machine_.state() != StateUnlocked || !vault_)
        return SecLocked;
    if (saving())
        return SecBusy;
    if (selId_.isEmpty() || selId_.toUtf8().toStdString() != req.id)
        return SecNotSelected;
    if (selUnsaved_)
        return SecOk;                       // a draft that is not in the database yet has none
    machine_.touch();
    rearmTimer();
    int status = SecOk;
    try {
        const EntryInfo e = vault_->info(req.id);
        const struct { const char *name; const std::string *value; } known[] = {{"URL", &e.url}, {"Notes", &e.notes}};
        for (size_t i = 0; i < 2; ++i) {
            if (known[i].value->empty())
                continue;
            DetailField f;
            f.name = known[i].name;
            f.value = *known[i].value;
            out->push_back(f);
        }
        for (size_t i = 0; i < e.fields.size() && out->size() < kMaxEntryFields; ++i) {
            if (e.fields[i].name == kRememberedAppsField)
                continue;                   // the program's own field
            DetailField f;
            f.name = e.fields[i].name;
            f.value = e.fields[i].value;    // empty for a protected field
            f.isProtected = e.fields[i].isProtected;
            out->push_back(f);
        }
    } catch (const Error &e) {
        status = SecBadRequest;
        if (e.code != ErrUsage && e.code != ErrNotFound) {
            status = SecInternal;
            machine_.lock(ReasonError);
        }
        out->clear();
    }
    log("secret", QStringLiteral("op=%1 status=%2").arg(int(ReqEntryFields)).arg(status));
    return status;
}

// One value of an entry, after the caller has made the gates (unlocked, authorized). Nothing is logged.
int VaultService::readValue(int type, const std::string &id, const std::string &name, Secret *value, int *kind,
                            unsigned *extra)
{
    int status = SecOk;
    try {
        switch (type) {
        case ReqUsername: {
            std::string u = vault_->info(id).username;
            value->assign(u.begin(), u.end());
            wipeString(u);
            *kind = KindText;
            break;
        }
        case ReqPassword:
            *value = vault_->password(id);
            *kind = KindText;
            break;
        case ReqTotp: {
            TotpParams params;
            if (!vault_->totp(id, params) || params.period <= 0) {
                status = SecNoValue;
                break;
            }
            // Made now, never cached.
            const int64_t now = int64_t(time(0));
            const std::string code = totpCode(params, now);
            value->assign(code.begin(), code.end());
            wipe(const_cast<char *>(code.data()), code.size());
            *kind = KindTotp;
            *extra = unsigned(params.period - int(now % params.period));
            break;
        }
        case ReqField:
            // URL and notes are parts of the model, not named fields.
            if (name == "URL" || name == "Notes") {
                EntryInfo e = vault_->info(id);
                const std::string &s = name == "URL" ? e.url : e.notes;
                value->assign(s.begin(), s.end());
            } else
                *value = vault_->fieldValue(id, name);
            *kind = KindText;
            break;
        }
        if (status == SecOk && value->empty())
            status = SecNoValue;
    } catch (const Error &e) {
        status = SecBadRequest;
        if (e.code != ErrUsage && e.code != ErrNotFound) {
            status = SecInternal;
            machine_.lock(ReasonError);    // any error with the file locks (R-VLT-7)
        }
    }
    return status;
}

// ---- drafts and capture ---------------------------------------------------------------------------------

namespace {

std::string trimmedTitle(const QString &title)
{
    std::string t = title.toUtf8().toStdString();
    size_t b = 0, e = t.size();
    while (b < e && (t[b] == ' ' || t[b] == '\t'))
        ++b;
    while (e > b && (t[e - 1] == ' ' || t[e - 1] == '\t'))
        --e;
    return t.substr(b, e - b);
}

}  // namespace

bool VaultService::isDraftEntry(const EntryInfo &e) const
{
    if (!vault_->capabilities().tags)
        return localDrafts_.count(e.id) > 0;
    for (size_t i = 0; i < e.tags.size(); ++i)
        if (e.tags[i] == kDraftTag)
            return true;
    return false;
}

void VaultService::readCurrentFlags(const EntryId &id)
{
    const EntryInfo e = vault_->info(id);
    const Secret pw = vault_->password(id);
    selHasUser_ = !e.username.empty();
    selHasPass_ = !pw.empty();
    selHasTotp_ = e.hasTotp;
    selDraft_ = isDraftEntry(e);
    wipeQString(selTitle_);
    wipeQString(selUsername_);
    selTitle_ = QString::fromUtf8(e.title.c_str());
    selUsername_ = QString::fromUtf8(e.username.c_str());
}

void VaultService::rememberPending(const std::string &id, int part, const Secret &value, bool conflict)
{
    pendingId_ = id;
    pendingConflict_ = conflict;
    pendingPart_ = part;
    pendingValue_ = value;
}

void VaultService::forgetPending()
{
    pendingId_.clear();
    pendingPart_ = 0;
    pendingConflict_ = false;
    Secret().swap(pendingValue_);
}

int VaultService::newDraft(const QString &title, const QString &app, QString *id)
{
    id->clear();
    if (machine_.state() != StateUnlocked || !vault_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    std::string t = trimmedTitle(title);
    const std::string a = app.toUtf8().toStdString();
    // The argument is checked and then ignored: the default title comes from the app that the daemon recognised
    // itself (R-NEW-6), never from what a caller says.
    if (checkTitle(t, true) != ResultOk || checkTitle(a, true) != ResultOk || a.size() > kMaxAppBytes)
        return ResultBadArgument;
    machine_.touch();
    rearmTimer();
    if (t.empty() && focus_.has() && checkTitle(focus_.info().display, false) == ResultOk)
        t = focus_.info().display;
    if (t.empty())
        t = QDate::currentDate().toString(Qt::ISODate).toUtf8().toStdString();
    // The draft replaces the selection and whatever draft there was; it is not "used", so the recent list
    // does not change.
    const bool idChanged = selId_ != QLatin1String(draftId());
    if (selUnsaved_ && pendingId_ == draftId())
        forgetPending();
    wipeQString(selId_);
    wipeQString(selTitle_);
    wipeQString(selUsername_);
    selId_ = QString::fromLatin1(draftId());
    selTitle_ = QString::fromUtf8(t.c_str());
    selHasTotp_ = selHasUser_ = selHasPass_ = false;
    selDraft_ = selUnsaved_ = true;
    wipeString(t);
    *id = selId_;
    log("new-draft", QString());
    if (idChanged)
        emit selectionChanged(selId_);
    emit currentChanged();
    return ResultOk;
}

void VaultService::applyPlan(Vault &v, const Plan &plan, EntryId *id, size_t *emptied)
{
    if (plan.structOp == AppOpEmptyBin) {
        id->clear();
        const size_t n = v.emptyBin();
        if (emptied)
            *emptied = n;
        return;
    }
    *id = plan.id.empty() ? v.createEntry(std::string()) : plan.id;
    for (size_t i = 0; i < plan.parts.size(); ++i)
        v.setPart(*id, plan.parts[i].part, plan.parts[i].value);
    if (plan.appOp == kAppAdd)
        v.addRememberedApp(*id, plan.appName);
    else if (plan.appOp == kAppRemove)
        v.removeRememberedApp(*id, plan.appName);
    switch (plan.structOp) {
    case AppOpMove: v.moveEntry(*id, plan.structArg); break;
    case AppOpIcon: v.setIcon(*id, plan.structArg); break;
    case AppOpDelete: v.deleteToBin(*id); break;
    case AppOpRestore: v.restoreEntry(*id); break;
    case AppOpPurge: v.deletePermanently(*id); break;
    default: break;
    }
    if (v.capabilities().tags) {
        if (plan.addDraftTag)
            v.addTag(*id, kDraftTag);
        if (plan.removeDraftTag)
            v.removeTag(*id, kDraftTag);
    }
}

// The same entry was changed in the file in a way that conflicts: it is gone or in the recycle bin, or a
// part this change sets is not what it was when this change was made. Other parts changed elsewhere do not
// conflict: the change is applied to the file's version of the entry.
bool VaultService::conflicts(const Vault &fresh, const Plan &plan)
{
    return conflictKind(fresh, plan) != 0;
}

int VaultService::conflictKind(const Vault &fresh, const Plan &plan)
{
    if (plan.id.empty())
        return 0;
    const int gone = plan.detailed ? int(OutcomeGone) : int(OutcomeConflict);
    // Restoring or deleting for good starts from the bin: an entry that is not there any more was restored (or
    // gone) elsewhere.
    const bool fromBin = plan.structOp == AppOpRestore || plan.structOp == AppOpPurge;
    try {
        const EntryInfo e = fresh.info(plan.id);
        if (fromBin ? !e.inTrash : e.inTrash)
            return gone;
        for (size_t i = 0; i < plan.parts.size(); ++i)
            if (partFingerprint(fresh, plan.id, plan.parts[i].part) != plan.parts[i].base)
                return OutcomeConflict;
        if (plan.structOp == AppOpMove && e.group != plan.baseGroup)
            return plan.detailed ? int(OutcomeMoved) : int(OutcomeConflict);
    } catch (const Error &e) {
        return e.code == ErrNotFound ? gone : int(OutcomeConflict);
    }
    return 0;
}

// Hands the vault to a worker for the change in `ctx` (see startSetTitle). The caller has checked that no save is
// in flight.
bool VaultService::beginSave(std::unique_ptr<SaveCtx> ctx)
{
    ctx->ticket = ++generation_;
    save_ = std::move(ctx);
    QThreadPool::globalInstance()->start(new SaveJob(this, vault_.get(), save_->ticket, save_->plan));
    return true;
}

// The worker is done: take over what it hands back and finish the request that started the save.
void VaultService::finishSave(SaveResult &r)
{
    std::unique_ptr<SaveCtx> ctx = std::move(save_);     // the vault is ours again
    const bool lockedMeanwhile = machine_.state() != StateUnlocked;
    if (lockedMeanwhile || r.fatal) {
        // Everything the job touched wipes now: the fresh copy and its index, the vault and the rest.
        if (r.fresh)
            r.fresh->lock();
        r.fresh.reset();
        r.index.reset();
        if (!lockedMeanwhile)
            machine_.lock(ReasonError);      // the hooks release the vault
        releaseVault();
        forgetPending();
        Response none;
        if (ctx->kind == 1 || ctx->kind == 4) {
            log("secret", QStringLiteral("op=%1 status=%2").arg(ctx->reqType).arg(lockedMeanwhile ? int(SecLocked) : int(SecInternal)));
            emit saveFinished(ctx->ticket, lockedMeanwhile ? int(SecLocked) : int(SecInternal), none);
        } else {
            log(ctx->kind == 3 ? "remember-app" : ctx->kind == 5 ? "app-act" : "set-title", QStringLiteral("outcome=%1").arg(int(r.outcome)));
            emit saveFinished(ctx->ticket, lockedMeanwhile ? int(ResultLocked) : int(ResultSaveFailed), none);
        }
        return;
    }
    if (r.fresh) {
        // The file was read again: this copy replaces the open one.
        vault_->lock();
        vault_ = std::move(r.fresh);
        index_ = std::move(r.index);
    }
    Response out;
    int status;
    if (ctx->kind == 1) {
        status = finishCapture(*ctx, r, &out);
        log("secret", QStringLiteral("op=%1 status=%2").arg(ctx->reqType).arg(status));
        if (status != SecOk)
            out = Response();
    } else if (ctx->kind == 4) {
        status = finishAppSet(*ctx, r, &out);
        log("secret", QStringLiteral("op=%1 status=%2").arg(ctx->reqType).arg(status));
        if (status != SecOk)
            out = Response();
    } else if (ctx->kind == 5) {
        status = finishAppAct(*ctx, r, &out);
        log("app-act", QStringLiteral("op=%1 outcome=%2").arg(ctx->reqType).arg(int(r.outcome)));
    } else if (ctx->kind == 3) {
        status = finishRemember(*ctx, r);
        log("remember-app", QStringLiteral("outcome=%1").arg(int(r.outcome)));
    } else {
        status = finishTitle(*ctx, r);
        log("set-title", QStringLiteral("outcome=%1").arg(int(r.outcome)));
    }
    emit saveFinished(ctx->ticket, status, out);
}

int VaultService::finishCapture(SaveCtx &c, SaveResult &r, Response *out)
{
    int status = SecOk;
    out->outcome = uint32_t(r.outcome);
    out->flags = vault_->capabilities().history ? 0 : 1;
    try {
        if (r.outcome != OutcomeStored) {
            if (r.outcome == OutcomeConflict || r.outcome == OutcomeSaveFailed)
                rememberPending(c.entryId, c.part, c.value, r.outcome == OutcomeConflict);
        } else {
            if (pendingId_ == c.entryId && pendingPart_ == c.part)
                forgetPending();
            if (c.consumedKeegen || c.fromKeegen)
                keegen_.clear();
            if (!vault_->capabilities().tags) {
                if (c.plan.addDraftTag)
                    localDrafts_.insert(r.finalId);
                if (c.plan.removeDraftTag)
                    localDrafts_.erase(r.finalId);
            }
            index_->upsert(*vault_, r.finalId);
            // Only while the selection is still the one the capture was for (it can only have been cleared).
            if (selId_ == c.selIdAtStart && !selId_.isEmpty()) {
                if (c.wasUnsaved) {
                    wipeQString(selId_);
                    selId_ = QString::fromStdString(r.finalId);
                    selUnsaved_ = false;
                }
                readCurrentFlags(r.finalId);
                if (c.wasUnsaved)
                    emit selectionChanged(selId_);
                emit currentChanged();
            }
            if (c.fromKeegen)
                out->value = c.value;
        }
        log("capture", QStringLiteral("part=%1 outcome=%2").arg(c.part).arg(int(out->outcome)));
    } catch (const Error &e) {
        status = SecBadRequest;
        if (e.code != ErrUsage && e.code != ErrNotFound) {
            status = SecInternal;
            machine_.lock(ReasonError);
        }
    }
    return status;
}

int VaultService::finishTitle(SaveCtx &c, SaveResult &r)
{
    if (r.outcome != OutcomeStored)
        return r.outcome == OutcomeConflict ? int(ResultChangedOnDisk) : int(ResultSaveFailed);
    try {
        index_->upsert(*vault_, r.finalId);
        if (selId_ == c.selIdAtStart && !selId_.isEmpty())
            readCurrentFlags(r.finalId);
    } catch (const Error &) {
        machine_.lock(ReasonError);
        return ResultFileUnreadable;
    }
    emit currentChanged();
    return ResultOk;
}

int VaultService::finishRemember(SaveCtx &c, SaveResult &r)
{
    (void)c;
    switch (r.outcome) {
    case OutcomeStored:
        break;
    case OutcomeConflict: return int(ResultChangedOnDisk);
    case OutcomeUnsupported: return int(ResultUnsupported);
    case OutcomeBadValue: return int(ResultBadArgument);
    default: return int(ResultSaveFailed);
    }
    try {
        // The row of the entry gets the new app; the order of the list follows at the next search. Nothing is
        // announced: no event carries an app, an entry or a ranking.
        index_->upsert(*vault_, r.finalId);
    } catch (const Error &) {
        machine_.lock(ReasonError);
        return ResultFileUnreadable;
    }
    return ResultOk;
}

int VaultService::captureInto(const std::string &id, int part, Secret value, bool confirm, bool fromKeegen, int reqType,
                              Response *out, quint64 *ticket)
{
    int status = SecOk;
    try {
        bool consumedKeegen = false;
        if (part == CapPassword) {
            // An empty clipboard: the last KeeGen result, while it is held (R-NEW-1, R-PWD-5).
            Secret probe = value;
            if (prepareValue(CapPassword, &probe) == PrepEmpty) {
                Secret held;
                if (keegen_.get(&held)) {
                    value = held;
                    consumedKeegen = true;
                }
            }
        }
        const EntryId existing = selUnsaved_ ? EntryId() : id;
        CaptureEval ev = evaluateCapture(*vault_, existing, part, value, confirm);
        out->outcome = uint32_t(ev.outcome);
        out->oldLen = ev.oldLen;
        out->newLen = ev.newLen;
        out->oldText = ev.oldText;
        out->newText = ev.newText;
        // Without history an overwrite has no way back, and the interface says so (feature table).
        out->flags = vault_->capabilities().history ? 0 : 1;
        if (ev.outcome == OutcomeStored) {
            std::unique_ptr<SaveCtx> ctx(new SaveCtx);
            Plan &plan = ctx->plan;
            plan.id = existing;
            const Part p = part == CapUsername ? PartUsername : part == CapPassword ? PartPassword : PartTotp;
            if (selUnsaved_) {
                PartChange t;
                t.part = PartTitle;
                const std::string title = selTitle_.toUtf8().toStdString();
                t.value.assign(title.begin(), title.end());
                plan.parts.push_back(t);
            }
            PartChange c;
            c.part = p;
            c.value = ev.value;
            plan.parts.push_back(c);
            // The draft tag goes as soon as there are a title, a user name and a password (R-NEW-9); a new
            // entry carries it from the start.
            const bool complete = !selTitle_.isEmpty() && (selHasUser_ || part == CapUsername) &&
                                  (selHasPass_ || part == CapPassword);
            plan.addDraftTag = selUnsaved_ && !complete;
            plan.removeDraftTag = !selUnsaved_ && selDraft_ && complete;
            ctx->kind = 1;
            ctx->reqType = reqType;
            ctx->entryId = id;
            ctx->selIdAtStart = selId_;
            ctx->part = part;
            ctx->fromKeegen = fromKeegen;
            ctx->consumedKeegen = consumedKeegen;
            ctx->wasUnsaved = selUnsaved_;
            ctx->value = ev.value;
            beginSave(std::move(ctx));
            *ticket = save_->ticket;
            return SecOk;     // the answer follows with saveFinished
        }
        log("capture", QStringLiteral("part=%1 outcome=%2").arg(part).arg(int(out->outcome)));
    } catch (const Error &e) {
        status = SecBadRequest;
        if (e.code != ErrUsage && e.code != ErrNotFound) {
            status = SecInternal;
            machine_.lock(ReasonError);
        }
    }
    return status;
}

int VaultService::startCapture(const Request &req, Response *out, quint64 *ticket)
{
    *out = Response();
    *ticket = 0;
    int status = SecOk;
    do {
        if (machine_.state() != StateUnlocked || !vault_) {
            status = SecLocked;
            break;
        }
        if (saving()) {
            status = SecBusy;     // one save at a time; the caller asks again
            break;
        }
        if (selId_.isEmpty() || selId_.toUtf8().toStdString() != req.id) {
            status = SecNotSelected;
            break;
        }
        if (captureLimit(int(req.number)) == 0) {
            status = SecBadRequest;     // not a part that can be captured
            break;
        }
        if (req.value.size() > captureLimit(int(req.number))) {
            status = SecTooLarge;
            break;
        }
        machine_.touch();
        rearmTimer();
        status = captureInto(req.id, int(req.number), req.value, req.confirm, false, int(req.type), out, ticket);
    } while (false);
    if (status != SecOk)
        *out = Response();
    if (status != SecOk || !*ticket)
        log("secret", QStringLiteral("op=%1 status=%2").arg(int(req.type)).arg(status));
    return status;
}

int VaultService::startKeegen(const Request &req, Response *out, quint64 *ticket)
{
    *out = Response();
    *ticket = 0;
    int status = SecOk;
    do {
        if (machine_.state() != StateUnlocked || !vault_) {
            status = SecLocked;
            break;
        }
        KeeGenOptions o;
        if (!keeGenOptionsFromWire(req.number, req.flags, &o)) {
            status = SecBadRequest;
            break;
        }
        if (req.store) {
            if (saving()) {
                status = SecBusy;
                break;
            }
            if (selId_.isEmpty() || selId_.toUtf8().toStdString() != req.id) {
                status = SecNotSelected;
                break;
            }
        }
        machine_.touch();
        rearmTimer();
        Secret pw;
        try {
            pw = generatePassword(o);
        } catch (const Error &) {
            status = SecInternal;     // no random source: nothing is made, nothing is stored
            break;
        }
        keegen_.set(pw);
        keegenTimer_.start(kKeeGenHoldMs + 1);
        if (!req.store) {
            out->value = pw;
            break;
        }
        status = captureInto(req.id, CapPassword, pw, req.confirm, true, int(req.type), out, ticket);
    } while (false);
    if (status != SecOk)
        *out = Response();
    if (status != SecOk || !*ticket)
        log("secret", QStringLiteral("op=%1 status=%2").arg(int(req.type)).arg(status));
    return status;
}

int VaultService::startSetTitle(const QString &id, const QString &title, quint64 *ticket)
{
    *ticket = 0;
    if (machine_.state() != StateUnlocked || !vault_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    const std::string key = id.toUtf8().toStdString();
    if (selId_.isEmpty() || id != selId_)
        return ResultNotFound;
    const std::string t = trimmedTitle(title);
    if (checkTitle(t, false) != ResultOk)
        return ResultBadArgument;
    machine_.touch();
    rearmTimer();
    if (selTitle_ == QString::fromUtf8(t.c_str()))
        return ResultOk;
    if (selUnsaved_) {
        wipeQString(selTitle_);
        selTitle_ = QString::fromUtf8(t.c_str());
        emit currentChanged();
        return ResultOk;
    }
    std::unique_ptr<SaveCtx> ctx(new SaveCtx);
    ctx->kind = 2;
    ctx->entryId = key;
    ctx->selIdAtStart = selId_;
    ctx->plan.id = key;
    PartChange c;
    c.part = PartTitle;
    c.value.assign(t.begin(), t.end());
    ctx->plan.parts.push_back(c);
    beginSave(std::move(ctx));
    *ticket = save_->ticket;
    return ResultOk;
}

// ---- the app's entries (T11) ----------------------------------------------------------------------------

namespace {

bool hasBadControl(const Secret &v, bool allowLineBreaks)
{
    for (size_t i = 0; i < v.size(); ++i) {
        const uint8_t c = v[i];
        if (c == 0x7f || (c < 0x20 && !(allowLineBreaks && (c == '\n' || c == '\r' || c == '\t'))))
            return true;
    }
    return false;
}

void trimEnds(Secret *v)
{
    size_t b = 0, e = v->size();
    while (b < e && ((*v)[b] == ' ' || (*v)[b] == '\t' || (*v)[b] == '\r' || (*v)[b] == '\n'))
        ++b;
    while (e > b && ((*v)[e - 1] == ' ' || (*v)[e - 1] == '\t' || (*v)[e - 1] == '\r' || (*v)[e - 1] == '\n'))
        --e;
    v->erase(v->begin() + e, v->end());
    v->erase(v->begin(), v->begin() + b);
}

bool iconRefOk(const std::string &r)
{
    if (r.empty())
        return true;
    if (checkIconRef(r) != ResultOk)
        return false;
    IconRef p;
    return parseIconRef(r, p) && !p.fromGroup && p.kind != IconDefault;
}

// An app edit's value, trimmed and judged by the rules of the part (R-NEW-3, R-NEW-4): a title, a user name, a
// password, a URL, notes (line breaks allowed inside), a TOTP as a link. `*empty` is set for a value that is
// empty after trimming. Returns an OutcomeX: OutcomeStored means usable.
int prepareAppValue(int part, Secret *v, bool *empty)
{
    *empty = false;
    if (v->size() > kMaxAppValueBytes)
        return OutcomeBadValue;
    switch (part) {
    case AppUsername: case AppPassword: case AppTotp: {
        const int cap = part == AppUsername ? int(CapUsername) : part == AppPassword ? int(CapPassword) : int(CapTotp);
        switch (prepareValue(cap, v)) {
        case PrepOk: return OutcomeStored;
        case PrepEmpty: *empty = true; return part == AppUsername ? int(OutcomeStored) : int(OutcomeEmpty);   // a password or TOTP is never cleared from here
        case PrepOneTimeCode: return OutcomeOneTimeCode;
        case PrepBadTotp: return OutcomeBadTotp;
        default: return OutcomeBadValue;
        }
    }
    default: break;
    }
    trimEnds(v);
    *empty = v->empty();
    if (v->empty())
        return OutcomeStored;
    if (!validUtf8(reinterpret_cast<const char *>(v->data()), v->size()) || hasBadControl(*v, part == AppNotes))
        return OutcomeBadValue;
    if (part == AppTitle && v->size() > kMaxTitleBytes)
        return OutcomeBadValue;
    return OutcomeStored;
}

Part vaultPart(int appPart)
{
    switch (appPart) {
    case AppTitle: return PartTitle;
    case AppUsername: return PartUsername;
    case AppPassword: return PartPassword;
    case AppTotp: return PartTotp;
    case AppUrl: return PartUrl;
    default: return PartNotes;
    }
}

// A pending value of the app is kept in the slot of the capture with its part number moved out of the range of
// the capture parts, so that neither takes the other's value.
const int kAppPendingBase = 100;

uint32_t codePointCount(const Secret &s)
{
    uint32_t n = 0;
    for (size_t i = 0; i < s.size(); ++i)
        n += (s[i] & 0xC0) != 0x80 ? 1 : 0;
    return n;
}

}  // namespace

uint32_t VaultService::capabilityFlags() const
{
    const Capabilities c = vault_->capabilities();
    uint32_t f = 0;
    f |= c.group ? FlagCanMove : 0;
    f |= c.icon ? FlagCanIcon : 0;
    f |= c.recycleBin ? FlagCanBin : 0;
    f |= c.namedFields ? FlagCanApps : 0;
    f |= c.history ? FlagHistory : 0;
    return f;
}

int VaultService::entryState(const std::string &id)
{
    if (checkEntryId(id) != ResultOk)
        return 0;
    try {
        return vault_->info(id).inTrash ? 2 : 1;
    } catch (const Error &e) {
        if (e.code != ErrNotFound) {
            machine_.lock(ReasonError);
        }
        return 0;
    }
}

int VaultService::appList(uint32_t mode, const QString &query, uint32_t offset, uint32_t limit,
                          std::vector<AppRow> *rows, uint32_t *total)
{
    rows->clear();
    *total = 0;
    const std::string q = query.toUtf8().toStdString();
    if (mode > kListBin || limit < 1 || limit > kMaxRows || checkSearchArgs(q, std::string(), int(limit)) != ResultOk)
        return ResultBadArgument;
    if (machine_.state() != StateUnlocked || !vault_ || !index_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    machine_.touch();
    rearmTimer();
    QElapsedTimer timer;
    timer.start();
    try {
        const Capabilities caps = vault_->capabilities();
        std::vector<EntryId> ids;
        if (mode == kListBin) {
            // The bin is small and is not in the index: read it from the vault, by title.
            std::vector<std::pair<std::string, EntryId> > keyed;
            const std::vector<EntryId> all = vault_->list();
            for (size_t i = 0; i < all.size(); ++i) {
                const EntryInfo e = vault_->info(all[i]);
                if (e.inTrash)
                    keyed.push_back(std::make_pair(foldText(e.title), all[i]));
            }
            std::sort(keyed.begin(), keyed.end());
            for (size_t i = 0; i < keyed.size(); ++i)
                ids.push_back(keyed[i].second);
        } else {
            SearchContext ctx;
            const std::vector<SearchHit> hits = index_->rank(q, ctx, index_->size());
            for (size_t i = 0; i < hits.size(); ++i)
                ids.push_back(hits[i].id);
        }
        *total = uint32_t(ids.size());
        for (size_t i = offset; i < ids.size() && rows->size() < limit; ++i) {
            const EntryInfo e = vault_->info(ids[i]);
            AppRow r;
            r.id = e.id;
            r.title = e.title;
            r.username = e.username;
            r.group = e.group;
            r.icon = iconReference(e.icon, e.groupIcon, caps.icon);
            r.flags = (e.hasTotp ? FlagHasTotp : 0) | (e.inTrash ? FlagInBin : 0) | (isDraftEntry(e) ? FlagDraft : 0);
            rows->push_back(r);
        }
    } catch (const Error &) {
        rows->clear();
        *total = 0;
        machine_.lock(ReasonError);
        return ResultFileUnreadable;
    }
    log("app-list", QStringLiteral("mode=%1 rows=%2 terms=%3 took_us=%4")
                        .arg(mode).arg(rows->size()).arg(q.empty() ? 0 : 1).arg(timer.nsecsElapsed() / 1000));
    return ResultOk;
}

int VaultService::appGet(const std::string &id, AppDetail *out)
{
    *out = AppDetail();
    if (checkEntryId(id) != ResultOk)
        return ResultBadArgument;
    if (machine_.state() != StateUnlocked || !vault_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    machine_.touch();
    rearmTimer();
    try {
        const EntryInfo e = vault_->info(id);
        const Secret pw = vault_->password(id);
        AppDetail d;
        d.title = e.title;
        d.username = e.username;
        d.url = e.url;
        d.notes = e.notes;
        d.group = e.group;
        d.icon = iconReference(e.icon, e.groupIcon, vault_->capabilities().icon);
        d.historyCount = uint32_t(e.historyCount);
        d.modifiedHigh = uint32_t(uint64_t(e.modified) >> 32);
        d.modifiedLow = uint32_t(uint64_t(e.modified) & 0xffffffffu);
        d.tags = e.tags;
        d.attachments = e.attachments;
        d.flags = capabilityFlags() | (e.hasTotp ? FlagHasTotp : 0) | (pw.empty() ? 0 : FlagHasPassword) |
                  (e.inTrash ? FlagInBin : 0) | (isDraftEntry(e) ? FlagDraft : 0);
        if (d.notes.size() > kMaxDetailNotes) {
            d.notes.resize(kMaxDetailNotes);
            d.flags |= FlagNotesCut;
        }
        for (size_t i = 0; i < e.fields.size(); ++i) {
            if (e.fields[i].name == kRememberedAppsField && !e.fields[i].isProtected) {
                d.apps = vault_->rememberedApps(id);
                continue;
            }
            DetailField f;
            f.name = e.fields[i].name;
            f.value = e.fields[i].value;
            f.isProtected = e.fields[i].isProtected;
            d.fields.push_back(f);
        }
        if (!pendingId_.empty() && pendingId_ == id && pendingPart_ > kAppPendingBase) {
            d.pendingPart = uint32_t(pendingPart_ - kAppPendingBase);
            d.flags |= FlagPending | (pendingConflict_ ? FlagPendingConflict : 0);
        }
        *out = d;
        return ResultOk;
    } catch (const Error &e) {
        if (e.code == ErrNotFound)
            return ResultNotFound;
        machine_.lock(ReasonError);
        return ResultFileUnreadable;
    }
}

int VaultService::appGroups(std::vector<GroupRow> *rows)
{
    rows->clear();
    if (machine_.state() != StateUnlocked || !vault_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    machine_.touch();
    rearmTimer();
    try {
        const std::vector<GroupInfo> g = vault_->groups();
        for (size_t i = 0; i < g.size() && rows->size() < kMaxGroupRows; ++i) {
            GroupRow r;
            r.path = g[i].path;
            r.icon = g[i].icon;
            r.isBin = g[i].isBin;
            rows->push_back(r);
        }
        return ResultOk;
    } catch (const Error &) {
        machine_.lock(ReasonError);
        return ResultFileUnreadable;
    }
}

int VaultService::appReveal(const Request &req, Secret *value, int *kind, unsigned *extra)
{
    value->clear();
    *kind = KindNone;
    *extra = 0;
    int status = SecOk;
    do {
        if (machine_.state() != StateUnlocked || !vault_) {
            status = SecLocked;
            break;
        }
        if (saving()) {
            status = SecBusy;
            break;
        }
        if (entryState(req.id) == 0) {
            status = machine_.state() != StateUnlocked ? int(SecLocked) : int(SecNotSelected);
            break;
        }
        machine_.touch();
        rearmTimer();
        const int type = req.number == RevealPassword ? int(ReqPassword) : req.number == RevealTotp ? int(ReqTotp) : int(ReqField);
        status = readValue(type, req.id, req.name, value, kind, extra);
    } while (false);
    if (status != SecOk) {
        value->clear();
        *kind = KindNone;
        *extra = 0;
    }
    log("secret", QStringLiteral("op=%1 status=%2").arg(int(req.type)).arg(status));
    return status;
}

int VaultService::startAppSet(const Request &req, Response *out, quint64 *ticket)
{
    *out = Response();
    *ticket = 0;
    int status = SecOk;
    do {
        if (machine_.state() != StateUnlocked || !vault_ || !index_) {
            status = SecLocked;
            break;
        }
        if (saving()) {
            status = SecBusy;
            break;
        }
        if (req.number < AppTitle || req.number > AppNotes || req.value.size() > kMaxAppValueBytes) {
            status = req.value.size() > kMaxAppValueBytes ? int(SecTooLarge) : int(SecBadRequest);
            break;
        }
        if (entryState(req.id) != 1) {
            status = SecNotSelected;       // no such entry, or one in the bin (restore it first)
            break;
        }
        const int part = int(req.number);
        const Part vp = vaultPart(part);
        const Capabilities caps = vault_->capabilities();
        out->flags = caps.history ? 0 : 1;
        if ((part == AppTotp && !caps.totp) || (part == AppUrl && !caps.url) || (part == AppNotes && !caps.notes)) {
            out->outcome = OutcomeUnsupported;
            break;
        }
        Secret value = req.value;
        bool empty = false;
        const int prep = prepareAppValue(part, &value, &empty);
        if (prep != OutcomeStored) {
            out->outcome = uint32_t(prep);
            break;
        }
        machine_.touch();
        rearmTimer();
        try {
            // The same value changes nothing (and keeps no history).
            const Secret now = partFingerprint(*vault_, req.id, vp);
            if (part != AppTotp ? now == value : false) {
                out->outcome = OutcomeSame;
                break;
            }
            if (part == AppTotp) {
                TotpParams stored, incoming;
                if (vault_->totp(req.id, stored) && totpParams(value, &incoming) && sameParams(stored, incoming)) {
                    out->outcome = OutcomeSame;
                    break;
                }
            }
        } catch (const Error &) {
            machine_.lock(ReasonError);
            status = SecInternal;
            break;
        }
        std::unique_ptr<SaveCtx> ctx(new SaveCtx);
        ctx->kind = 4;
        ctx->reqType = int(req.type);
        ctx->entryId = req.id;
        ctx->selIdAtStart = selId_;
        ctx->part = part;
        ctx->plan.id = req.id;
        ctx->plan.detailed = true;
        PartChange c;
        c.part = vp;
        c.value = value;
        ctx->plan.parts.push_back(c);
        ctx->value = value;
        // A draft that now has a title, a user name and a password loses its tag (R-NEW-9).
        beginSave(std::move(ctx));
        *ticket = save_->ticket;
        return SecOk;
    } while (false);
    if (status != SecOk)
        *out = Response();
    log("secret", QStringLiteral("op=%1 status=%2").arg(int(req.type)).arg(status));
    return status;
}

int VaultService::finishAppSet(SaveCtx &c, SaveResult &r, Response *out)
{
    out->outcome = uint32_t(r.outcome);
    out->flags = vault_->capabilities().history ? 0 : 1;
    const Part vp = vaultPart(c.part);
    try {
        if (r.outcome == OutcomeStored) {
            if (pendingId_ == c.entryId && pendingPart_ == kAppPendingBase + c.part)
                forgetPending();
            index_->upsert(*vault_, r.finalId);
            if (selId_.toUtf8().toStdString() == c.entryId) {
                readCurrentFlags(r.finalId);
                emit currentChanged();
            }
        } else if (r.outcome == OutcomeConflict || r.outcome == OutcomeSaveFailed) {
            // The value waits in the daemon until the app answers or the vault locks. For a conflict the file's
            // value is in the fresh copy now: shown for a text part, lengths only for a secret one.
            rememberPending(c.entryId, kAppPendingBase + c.part, c.value, r.outcome == OutcomeConflict);
            if (r.outcome == OutcomeConflict) {
                if (c.part == AppPassword || c.part == AppTotp) {
                    out->oldLen = c.part == AppPassword ? codePointCount(vault_->password(c.entryId)) : 0;
                    out->newLen = c.part == AppPassword ? codePointCount(c.value) : 0;
                    if (c.part == AppTotp) {
                        TotpParams a, b;
                        out->oldLen = vault_->totp(c.entryId, a) ? uint32_t(a.secret.size()) : 0;
                        out->newLen = totpParams(c.value, &b) ? uint32_t(b.secret.size()) : 0;
                    }
                } else {
                    const Secret theirs = partFingerprint(*vault_, c.entryId, vp);
                    out->oldText.assign(theirs.begin(), theirs.end());
                    out->newText.assign(c.value.begin(), c.value.end());
                    if (out->oldText.size() > kMaxRowText)
                        out->oldText.resize(kMaxRowText);
                    if (out->newText.size() > kMaxRowText)
                        out->newText.resize(kMaxRowText);
                    while (!out->oldText.empty() && (uint8_t(out->oldText.back()) & 0xC0) == 0x80)
                        out->oldText.erase(out->oldText.size() - 1);
                    while (!out->newText.empty() && (uint8_t(out->newText.back()) & 0xC0) == 0x80)
                        out->newText.erase(out->newText.size() - 1);
                }
            }
        } else if (r.outcome == OutcomeGone) {
            if (pendingId_ == c.entryId)
                forgetPending();
            if (selId_.toUtf8().toStdString() == c.entryId)
                dropSelection();
            try {
                index_->upsert(*vault_, c.entryId);      // gone from the index too
            } catch (const Error &) {
            }
        }
        log("app-set", QStringLiteral("part=%1 outcome=%2").arg(c.part).arg(int(out->outcome)));
    } catch (const Error &) {
        machine_.lock(ReasonError);
        return SecInternal;
    }
    return SecOk;
}

int VaultService::startAppAct(const Request &req, Response *out, quint64 *ticket)
{
    *out = Response();
    *ticket = 0;
    const uint32_t op = req.flags;
    if (machine_.state() != StateUnlocked || !vault_ || !index_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    const Capabilities caps = vault_->capabilities();
    out->flags = caps.history ? 0 : 1;
    std::unique_ptr<SaveCtx> ctx(new SaveCtx);
    Plan &plan = ctx->plan;
    plan.id = req.id;
    plan.detailed = true;

    // A conflict answered "keep theirs" drops what the daemon holds; nothing is written.
    if (op == AppOpKeepTheirs) {
        if (pendingId_ != req.id || pendingPart_ != kAppPendingBase + int(req.number))
            return ResultNotFound;
        forgetPending();
        out->outcome = OutcomeStored;
        return ResultOk;
    }
    const int state = op == AppOpEmptyBin ? 1 : entryState(req.id);
    if (machine_.state() != StateUnlocked)
        return ResultLocked;
    if (state == 0)
        return ResultNotFound;
    switch (op) {
    case AppOpKeepMine:
        if (pendingId_ != req.id || pendingPart_ != kAppPendingBase + int(req.number) || state != 1)
            return ResultNotFound;
        break;
    case AppOpMove: {
        if (!caps.group)
            return ResultUnsupported;
        if (state != 1)
            return ResultBadArgument;
        bool found = false, bin = false;
        const std::vector<GroupInfo> g = vault_->groups();
        for (size_t i = 0; i < g.size(); ++i)
            if (g[i].path == req.name) {
                found = true;
                bin = g[i].isBin;
            }
        if (!found)
            return ResultNotFound;
        if (bin)
            return ResultBadArgument;
        if (vault_->info(req.id).group == req.name) {
            out->outcome = OutcomeSame;
            return ResultOk;
        }
        break;
    }
    case AppOpIcon:
        if (!caps.icon)
            return ResultUnsupported;
        if (state != 1 || !iconRefOk(req.name))
            return ResultBadArgument;
        break;
    case AppOpAddApp: case AppOpRemoveApp:
        if (!caps.namedFields)
            return ResultUnsupported;
        if (state != 1)
            return ResultBadArgument;
        try {
            const std::vector<std::string> have = vault_->rememberedApps(req.id);
            const bool there = std::find(have.begin(), have.end(), req.name) != have.end();
            if (there == (op == AppOpAddApp)) {
                out->outcome = OutcomeSame;
                return ResultOk;
            }
        } catch (const Error &e) {
            return e.code == ErrUsage ? int(ResultBadArgument) : int(ResultUnsupported);
        }
        break;
    case AppOpDelete:
        if (!caps.recycleBin)
            return ResultUnsupported;
        if (state != 1)
            return ResultBadArgument;
        break;
    case AppOpRestore: case AppOpPurge:
        if (!caps.recycleBin)
            return ResultUnsupported;
        if (state != 2)
            return ResultBadArgument;
        break;
    case AppOpEmptyBin:
        if (!caps.recycleBin)
            return ResultUnsupported;
        break;
    default:
        return ResultBadArgument;
    }
    machine_.touch();
    rearmTimer();

    ctx->kind = 5;
    ctx->reqType = int(op);
    ctx->entryId = req.id;
    ctx->selIdAtStart = selId_;
    switch (op) {
    case AppOpKeepMine: {
        ctx->part = int(req.number) ;
        PartChange c;
        c.part = vaultPart(int(req.number));
        c.value = pendingValue_;
        plan.parts.push_back(c);
        ctx->value = pendingValue_;
        break;
    }
    case AppOpMove: case AppOpIcon: case AppOpDelete: case AppOpRestore: case AppOpPurge: case AppOpEmptyBin:
        plan.structOp = op;
        plan.structArg = req.name;
        break;
    case AppOpAddApp: case AppOpRemoveApp:
        plan.appOp = op == AppOpAddApp ? kAppAdd : kAppRemove;
        plan.appName = req.name;
        break;
    }
    if (op == AppOpEmptyBin)
        plan.id.clear();
    beginSave(std::move(ctx));
    *ticket = save_->ticket;
    return ResultOk;
}

int VaultService::finishAppAct(SaveCtx &c, SaveResult &r, Response *out)
{
    out->outcome = uint32_t(r.outcome);
    out->flags = vault_->capabilities().history ? 0 : 1;
    const uint32_t op = uint32_t(c.reqType);
    try {
        switch (r.outcome) {
        case OutcomeStored:
            if (op == AppOpKeepMine && pendingId_ == c.entryId)
                forgetPending();
            out->number = uint32_t(r.emptied);
            if (op == AppOpEmptyBin)
                break;
            // An entry deleted for good was in the bin: the index never had it, and the vault has no row to read.
            if (op != AppOpPurge)
                index_->upsert(*vault_, c.entryId);
            if (op == AppOpDelete && selId_.toUtf8().toStdString() == c.entryId)
                dropSelection();
            else if (selId_.toUtf8().toStdString() == c.entryId && op == AppOpKeepMine) {
                readCurrentFlags(c.entryId);
                emit currentChanged();
            }
            return ResultOk;
        case OutcomeConflict: case OutcomeMoved:
            // The theirs side of a conflict on a part is shown the same way as for app-set.
            if (op == AppOpKeepMine && r.outcome == OutcomeConflict) {
                const Part vp = vaultPart(c.part);
                if (c.part == AppPassword || c.part == AppTotp) {
                    out->oldLen = c.part == AppPassword ? codePointCount(vault_->password(c.entryId)) : 0;
                    out->newLen = c.part == AppPassword ? codePointCount(c.value) : 0;
                } else {
                    const Secret theirs = partFingerprint(*vault_, c.entryId, vp);
                    out->oldText.assign(theirs.begin(), theirs.end());
                    out->newText.assign(c.value.begin(), c.value.end());
                    if (out->oldText.size() > kMaxRowText)
                        out->oldText.resize(kMaxRowText);
                    if (out->newText.size() > kMaxRowText)
                        out->newText.resize(kMaxRowText);
                }
            }
            return r.outcome == OutcomeConflict ? int(ResultChangedOnDisk) : int(ResultOk);
        case OutcomeGone:
            if (pendingId_ == c.entryId)
                forgetPending();
            if (selId_.toUtf8().toStdString() == c.entryId)
                dropSelection();
            try {
                index_->upsert(*vault_, c.entryId);
            } catch (const Error &) {
            }
            return ResultOk;
        case OutcomeUnsupported: return ResultUnsupported;
        case OutcomeBadValue: return ResultBadArgument;
        default: return ResultSaveFailed;
        }
    } catch (const Error &) {
        machine_.lock(ReasonError);
        return ResultFileUnreadable;
    }
    return ResultOk;
}

// ---- the focused app and remembered apps ----
int VaultService::setAppContext(long pid, uint32_t seq, bool *recognised, QString *display, bool *never)
{
    *recognised = false;
    display->clear();
    *never = false;
    if (machine_.state() != StateUnlocked)
        return ResultLocked;
    // The reply tells the keyboard what the daemon recognised and nothing more; the check of the process is the
    // daemon's own. The pid of 0 is the report "no app".
    AppInfo info;
    if (pid > 0)
        info = identifyApp(pid, appSources_);
    // Newer reports only. A report that was overtaken answers with what is current.
    focus_.report(seq, info);
    if (focus_.has()) {
        *recognised = true;
        *display = QString::fromUtf8(focus_.info().display.c_str());
        *never = never_.contains(focus_.info().command);
    }
    log("app-context", QStringLiteral("recognised=%1").arg(*recognised ? 1 : 0));
    wipeString(info.command);
    wipeString(info.display);
    return ResultOk;
}

static int mapNever(NeverResult r)
{
    switch (r) {
    case NeverOk: case NeverUnchanged: return int(ResultOk);
    case NeverBadName: return int(ResultBadArgument);
    case NeverFull: return int(ResultSaveFailed);
    case NeverRefused: return int(ResultNotAllowed);
    default: return int(ResultSaveFailed);
    }
}

int VaultService::neverList(QStringList *names)
{
    names->clear();
    if (paths_.neverListFile.isEmpty())
        return ResultUnsupported;
    bool refused = false;
    const std::vector<std::string> v = never_.names(&refused);
    for (size_t i = 0; i < v.size(); ++i)
        names->append(QString::fromUtf8(v[i].c_str()));
    return refused ? int(ResultNotAllowed) : int(ResultOk);
}

int VaultService::neverAdd()
{
    if (paths_.neverListFile.isEmpty())
        return ResultUnsupported;
    if (!focus_.has())
        return ResultNotFound;
    const int code = mapNever(never_.add(focus_.info().command));
    log("never-add", QStringLiteral("code=%1").arg(code));
    return code;
}

int VaultService::neverRemove(const QString &name)
{
    const std::string n = name.toUtf8().toStdString();
    if (paths_.neverListFile.isEmpty())
        return ResultUnsupported;
    if (!validCommandName(n))
        return ResultBadArgument;
    const int code = mapNever(never_.remove(n));
    log("never-remove", QStringLiteral("code=%1").arg(code));
    return code;
}

int VaultService::startRememberApp(uint32_t op, const QString &id, const QString &name, quint64 *ticket)
{
    *ticket = 0;
    if (op != kAppAdd && op != kAppRemove)
        return ResultBadArgument;
    const std::string key = id.toUtf8().toStdString();
    std::string app = name.toUtf8().toStdString();
    if (checkEntryId(key) != ResultOk || (op == kAppAdd ? !app.empty() : !validCommandName(app)))
        return ResultBadArgument;
    if (machine_.state() != StateUnlocked || !vault_ || !index_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    if (!vault_->capabilities().namedFields)
        return ResultUnsupported;        // the feature is off visibly for a backend without custom fields (R-FMT-11)
    if (op == kAppAdd) {
        // The entry the user chose, and the app the daemon recognised: neither is taken from the request.
        if (id != selId_ || selUnsaved_ || selId_.isEmpty() || !focus_.has())
            return ResultNotFound;
        app = focus_.info().command;
    } else if (!index_->contains(key)) {
        return ResultNotFound;
    }
    machine_.touch();
    rearmTimer();
    try {
        const std::vector<std::string> have = vault_->rememberedApps(key);
        const bool there = std::find(have.begin(), have.end(), app) != have.end();
        if (there == (op == kAppAdd)) {
            wipeString(app);
            return ResultOk;             // nothing to write
        }
    } catch (const Error &e) {
        wipeString(app);
        if (e.code == ErrNotFound)
            return ResultNotFound;
        return e.code == ErrUsage ? int(ResultBadArgument) : int(ResultUnsupported);
    }
    std::unique_ptr<SaveCtx> ctx(new SaveCtx);
    ctx->kind = 3;
    ctx->entryId = key;
    ctx->selIdAtStart = selId_;
    ctx->plan.id = key;
    ctx->plan.appOp = op;
    ctx->plan.appName = app;
    wipeString(app);
    beginSave(std::move(ctx));
    *ticket = save_->ticket;
    return ResultOk;
}

int VaultService::rememberedApps(int limit, std::vector<AppLink> *links, int *total)
{
    links->clear();
    *total = 0;
    if (machine_.state() != StateUnlocked || !index_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    machine_.touch();
    rearmTimer();
    const std::vector<SearchIndex::AppEntry> entries = index_->appEntries();
    std::map<std::string, std::string> names;       // display names looked up once per command in this call
    for (size_t i = 0; i < entries.size(); ++i)
        for (size_t k = 0; k < entries[i].apps.size(); ++k) {
            ++*total;
            if (int(links->size()) >= limit)
                continue;
            const std::string &cmd = entries[i].apps[k];
            std::map<std::string, std::string>::iterator it = names.find(cmd);
            if (it == names.end()) {
                std::string d = validCommandName(cmd) ? desktopDisplayName(cmd, appSources_) : std::string();
                if (d.empty()) {
                    const size_t colon = cmd.find(':');
                    const std::string tail = colon == std::string::npos ? cmd : cmd.substr(colon + 1);
                    const size_t slash = tail.rfind('/');
                    d = slash == std::string::npos ? tail : tail.substr(slash + 1);
                }
                it = names.insert(std::make_pair(cmd, d)).first;
            }
            AppLink l;
            l.id = entries[i].id;
            l.title = entries[i].title;
            l.command = cmd;
            l.display = it->second;
            links->push_back(l);
        }
    for (std::map<std::string, std::string>::iterator it = names.begin(); it != names.end(); ++it)
        wipeString(it->second);
    return ResultOk;
}

int VaultService::usernameChoices(QString *defaultUser, QStringList *frequent)
{
    defaultUser->clear();
    frequent->clear();
    if (machine_.state() != StateUnlocked || !vault_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    machine_.touch();
    rearmTimer();
    const std::string d = settings_->value(SettingKey::defaultUsername, QString()).toString().toUtf8().toStdString();
    if (checkTitle(d, true) == ResultOk)
        *defaultUser = QString::fromUtf8(d.c_str());
    try {
        const std::vector<std::string> top = topUsernames(*vault_, kMaxChoices);
        for (size_t i = 0; i < top.size(); ++i)
            frequent->append(QString::fromUtf8(top[i].c_str()));
    } catch (const Error &e) {
        const int code = mapError(e, path_.toStdString());
        machine_.lock(ReasonError);
        return code;
    }
    return ResultOk;
}

QString VaultService::iconPath(const QString &reference)
{
    const std::string ref = reference.toUtf8().toStdString();
    if (checkIconRef(ref) != ResultOk)
        return QString();
    const QString fallback = QFileInfo(paths_.defaultIcon).isFile() ? paths_.defaultIcon : QString();
    IconRef r;
    if (!parseIconRef(ref, r) || r.kind == IconDefault)
        return fallback;
    if (r.kind == IconBuiltin) {
        const QString file = paths_.builtinIconDir + QStringLiteral("/%1.png").arg(r.index);
        return QFileInfo(file).isFile() ? file : fallback;
    }
    // A custom icon: decoded once per unlock into the thumbnail cache, never while locked.
    if (machine_.state() != StateUnlocked || !vault_ || !thumbs_.enabled() || saving())
        return fallback;
    machine_.touch();
    rearmTimer();
    const std::string key = "custom:" + r.id;
    if (thumbs_.has(key))
        return QString::fromStdString(thumbs_.pathFor(key));
    try {
        const Bytes png = makeThumbnail(vault_->customIcon(r.id));
        if (png.empty() || !thumbs_.store(key, png)) {
            log("icon", QStringLiteral("unusable"));
            return fallback;
        }
        return QString::fromStdString(thumbs_.pathFor(key));
    } catch (const Error &) {
        return fallback;
    }
}

int VaultService::rebuildIndex()
{
    if (machine_.state() != StateUnlocked || !vault_)
        return ResultLocked;
    if (saving())
        return ResultBusy;
    try {
        std::unique_ptr<SearchIndex> ix(new SearchIndex);
        ix->build(*vault_);
        index_ = std::move(ix);
        return ResultOk;
    } catch (const Error &e) {
        const int code = mapError(e, path_.toStdString());
        machine_.lock(ReasonError);
        return code;
    }
}

void VaultService::onSettingChanged(const QString &key)
{
    if (key == QLatin1String(SettingKey::timeoutSeconds)) {
        int t = settings_->value(SettingKey::timeoutSeconds, 60).toInt();
        if (checkTimeout(t) == ResultOk)
            applyTimeout(t, false);
    } else if (key == QLatin1String(SettingKey::databasePath)) {
        applyPath(settings_->value(SettingKey::databasePath, QString()).toString(), false);
    } else if (key == QLatin1String(SettingKey::debugLog)) {
        log_->setEnabled(settings_->value(SettingKey::debugLog, false).toBool());
        log("debug-log", QStringLiteral("on"));
    }
}

}  // namespace keeboard
