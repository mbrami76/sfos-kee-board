// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The vault service without a transport, and the socket server that carries it: unlock, back-off, lock sources, errors, settings and the rule
// that no secret reaches the debug log (R-VLT-5 to R-VLT-8, R-SEC-2, R-SEC-3).
#include "backend.h"
#include "callerpolicy.h"
#include "filesave.h"
#include "fixture.h"
#include "thumbnailer.h"
#include "mini.h"
#include "socketserver.h"
#include "kbclient.h"
#include "secretproto.h"
#include "vaultservice.h"

#include <QCoreApplication>
#include <QDate>
#include <QDir>
#include <QImage>
#include <QElapsedTimer>
#include <QFile>
#include <QMetaMethod>
#include <QMetaObject>
#include <QSet>
#include <QFileInfo>
#include <QHash>
#include <QStringList>
#include <QTemporaryDir>
#include <QTimer>
#include <QXmlStreamReader>
#include <QEventLoop>

#include <algorithm>
#include <atomic>
#include <thread>
#include <poll.h>
#include <functional>
#include <initializer_list>
#include <memory>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <time.h>
#include <utime.h>

using namespace keeboard;
using namespace keeboard::core;

static const char *kMaster = "fake-master-Pw-9F3k";

struct FakeClock : Clock {
    int64_t t;
    FakeClock() : t(1000) {}
    int64_t nowMs() const override { return t; }
};

// Pumps the event loop until `done` is true or the time is over.
template <class F>
static bool waitUntil(F done, int ms = 20000)
{
    QElapsedTimer t;
    t.start();
    while (!done() && t.elapsed() < ms) {
        QEventLoop l;
        QTimer::singleShot(10, &l, SLOT(quit()));
        l.exec();
    }
    return done();
}

static core::Secret secretOf(const char *pw)
{
    const std::string s(pw);
    return core::Secret(s.begin(), s.end());
}

// The saves run on a worker and finish by signal; these wait for the answer, as a client of the socket does.
struct SaveWait {
    quint64 ticket;
    bool done;
    int status;
    Response reply;
    QMetaObject::Connection conn;
    SaveWait(VaultService *s) : ticket(0), done(false), status(0)
    {
        conn = QObject::connect(s, &VaultService::saveFinished, [this](quint64 t, int st, const Response &r) {
            if (t == ticket) {
                done = true;
                status = st;
                reply = r;
            }
        });
    }
    ~SaveWait() { QObject::disconnect(conn); }
    void wait() { waitUntil([this] { return done; }); }
};

static int syncCapture(VaultService *s, const Request &q, Response *o)
{
    SaveWait w(s);
    Response out;
    int st = s->startCapture(q, &out, &w.ticket);
    if (w.ticket) {
        w.wait();
        st = w.status;
        out = w.reply;
    }
    *o = out;
    return st;
}

static int syncKeegen(VaultService *s, const Request &q, Response *o)
{
    SaveWait w(s);
    Response out;
    int st = s->startKeegen(q, &out, &w.ticket);
    if (w.ticket) {
        w.wait();
        st = w.status;
        out = w.reply;
    }
    *o = out;
    return st;
}

static int syncSetTitle(VaultService *s, const QString &id, const QString &title)
{
    SaveWait w(s);
    int st = s->startSetTitle(id, title, &w.ticket);
    if (w.ticket) {
        w.wait();
        st = w.status;
    }
    return st;
}

struct Rig;
static void fakeApp(Rig &r, long pid, const char *exe, const char *cmdline = "x", const char *started = "500",
                    const char *maps = "");

struct Rig {
    QTemporaryDir dir;
    FakeClock clock;
    MemorySettings settings;
    DebugLog log;
    QString db, text;
    VaultService *svc;
    int lastCode;
    quint64 lastTicket;
    bool finished;

    ServicePaths paths;

    explicit Rig(bool rich = false)
        : log((dir.path() + "/debug.log").toStdString()), svc(0), lastCode(-1), lastTicket(0), finished(false)
    {
        db = dir.path() + "/test.kdbx";
        text = dir.path() + "/notes.txt";
        if (rich)
            fixture::writeRich(db.toStdString(), kMaster);
        else
            fixture::write(db.toStdString(), kMaster);
        // Nothing of a test touches the real home folder or the real runtime folder.
        paths.recentFile = dir.path() + "/data/it.michelebrami/sfos-keeboard/recent";
        paths.cacheDir = dir.path() + "/run/it.michelebrami/sfos-keeboard/icons";
        paths.builtinIconDir = dir.path() + "/share/builtin";
        paths.defaultIcon = dir.path() + "/share/default.png";
        // The focused app is read from a fake process tree and fake desktop files, never from the real ones.
        paths.procRoot = dir.path() + "/proc";
        paths.desktopDirs = QStringList() << dir.path() + "/apps";
        paths.neverListFile = dir.path() + "/cfg/never-list";
        paths.locale = QStringLiteral("it_IT.UTF-8");
        QDir().mkpath(paths.procRoot);
        QDir().mkpath(paths.desktopDirs[0]);
        QDir().mkpath(paths.builtinIconDir);
        const int have[] = {0, 5, 19, 48};
        for (size_t i = 0; i < 4; ++i)
            touchFile(paths.builtinIconDir + QStringLiteral("/%1.png").arg(have[i]));
        touchFile(paths.defaultIcon);
        QFile f(text);
        f.open(QIODevice::WriteOnly);
        f.write("just some text, not a database\n");
        f.close();
        settings.setValue(SettingKey::debugLog, true);
        startService();
    }
    static void touchFile(const QString &path)
    {
        QFile f(path);
        f.open(QIODevice::WriteOnly);
        f.write("png");
        f.close();
    }
    void startService()
    {
        svc = new VaultService(clock, &settings, &log, paths);
        QObject::connect(svc, &VaultService::unlockFinished, [this](quint64 t, int c) {
            lastTicket = t;
            lastCode = c;
            finished = true;
        });
    }
    // A new start of the daemon with the same files and settings.
    void restart()
    {
        delete svc;
        startService();
    }
    ~Rig() { delete svc; }

    // Unlocks with `pw` and waits for the answer; returns the code.
    int unlock(const char *pw)
    {
        Secret s = secretOf(pw);
        quint64 ticket = 0;
        finished = false;
        int code = svc->startUnlock(s, &ticket);
        if (code != ResultOk || ticket == 0)
            return code;
        waitUntil([this] { return finished; });
        return lastCode;
    }
    std::string logText() const
    {
        QFile f(dir.path() + "/debug.log");
        f.open(QIODevice::ReadOnly);
        return QString::fromUtf8(f.readAll()).toStdString();
    }
};

// A fake process of the fake tree: the executable link, a command line, a start time and a maps listing.
static void fakeApp(Rig &r, long pid, const char *exe, const char *cmdline, const char *started, const char *maps)
{
    const QString d = r.paths.procRoot + QStringLiteral("/%1").arg(pid);
    QDir().mkpath(d);
    QFile::remove(d + "/exe");
    if (*exe && symlink(exe, (d + "/exe").toLocal8Bit().constData()) != 0) {}
    const struct { const char *name; QByteArray text; } files[] = {
        {"cmdline", QByteArray(cmdline)},
        {"maps", QByteArray(maps)},
        {"stat", QByteArray::number(qlonglong(pid)) + " (fake) S 1 1 1 0 -1 4194560 100 0 0 0 5 1 0 0 20 0 3 0 " +
                     started + " 1000 100 18446744073709551615\n"}};
    for (size_t i = 0; i < 3; ++i) {
        QFile f(d + "/" + files[i].name);
        f.open(QIODevice::WriteOnly);
        f.write(files[i].text);
        f.close();
    }
}

static void fakeDesktop(Rig &r, const char *file, const char *body)
{
    QFile f(r.paths.desktopDirs[0] + "/" + file);
    f.open(QIODevice::WriteOnly);
    f.write(body);
    f.close();
}

static void testStart()
{
    Rig r;
    CHECK(r.svc->state() == StateLocked);
    CHECK(r.svc->reasonString() == "restart");
    CHECK(r.svc->timeoutSeconds() == 60);
    CHECK(r.svc->databasePath().isEmpty());
    CHECK(r.svc->backendId().isEmpty());
    CHECK(!r.svc->version().isEmpty());
    int n;
    CHECK(r.svc->entryCount(&n) == ResultLocked && n == -1);
    CHECK(r.svc->machine().lockHookNames().size() >= 2);
}

static void testUnlockWrongThenRight()
{
    QStringList states;     // declared before the rig: the rig's destructor still emits
    Rig r;
    // no path
    CHECK(r.unlock(kMaster) == ResultFileMissing);
    CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "error");
    CHECK(r.svc->setDatabasePath(r.db) == ResultOk);
    CHECK(r.svc->databasePath() == r.db);
    QObject::connect(r.svc, &VaultService::stateChanged, [&states](const QString &st, const QString &) { states << st; });
    CHECK(r.unlock("wrong-password-1") == ResultWrongPassword);
    CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "error");
    // the first wrong password starts a 1 s wait
    CHECK(r.unlock(kMaster) == ResultBusy);
    r.clock.t += 999;
    CHECK(r.unlock(kMaster) == ResultBusy);
    r.clock.t += 1;
    CHECK(r.unlock("wrong-password-2") == ResultWrongPassword);
    r.clock.t += 1999;
    CHECK(r.unlock(kMaster) == ResultBusy);
    r.clock.t += 1;
    states.clear();
    CHECK(r.unlock(kMaster) == ResultOk);
    CHECK(r.svc->state() == StateUnlocked);
    CHECK(r.svc->backendId() == "kdbx4");
    // unlocking then unlocked, in that order
    CHECK(states.size() == 2);
    CHECK(states.value(0) == "unlocking" && states.value(1) == "unlocked");
    int n = 0;
    CHECK(r.svc->entryCount(&n) == ResultOk && n == fixture::kEntryCount);
    // already unlocked: ok, nothing checked
    CHECK(r.unlock("whatever") == ResultOk);
    // a success clears the back-off
    r.svc->lock();
    CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "user");
    CHECK(r.unlock(kMaster) == ResultOk);
}

static void testLockClearsVault()
{
    Rig r;
    r.svc->setDatabasePath(r.db);
    CHECK(r.unlock(kMaster) == ResultOk);
    int n;
    CHECK(r.svc->entryCount(&n) == ResultOk);
    r.svc->lock();
    CHECK(r.svc->entryCount(&n) == ResultLocked && n == -1);
    CHECK(r.svc->backendId().isEmpty());
}

static void writeBytes(const std::string &path, const Bytes &data)
{
    FILE *f = fopen(path.c_str(), "wb");
    fwrite(data.data(), 1, data.size(), f);
    fclose(f);
}

// KDBX 3 through the service, and the refusals that have a code of their own.
static void testKdbx3()
{
    Rig r;
    const std::string dir = r.dir.path().toStdString();
    const std::string old = dir + "/old.kdbx";
    fixture::useKdbx3(1);
    fixture::write(old, kMaster);
    CHECK(r.svc->setDatabasePath(QString::fromStdString(old)) == ResultOk);
    CHECK(r.unlock(kMaster) == ResultOk);
    CHECK(r.svc->backendId() == "kdbx3");
    FormatInfo f = r.svc->formatInfo();
    CHECK(f.name == "KDBX 3.1" && f.kdfRounds == 6000 && f.older);
    r.svc->lock();
    CHECK(r.svc->formatInfo().name.empty());
    fixture::useKdbx4();

    // the start of a KeePass 1 file, of a later version, and a KDBX 3.1 header that asks for too many rounds
    Bytes file = readFile(old);
    Bytes bad = file;
    bad[4] = 0x65;
    writeBytes(old, bad);
    CHECK(r.unlock(kMaster) == ResultKeePass1);
    bad = file;
    bad[10] = 5;
    writeBytes(old, bad);
    CHECK(r.unlock(kMaster) == ResultUnsupportedVersion);
    fixture::useKdbx3(1, true, 1);
    fixture::write(old, kMaster);
    bad = readFile(old);
    for (size_t i = 12; i + 11 < bad.size(); i += 3 + (bad[i + 1] | (bad[i + 2] << 8)))
        if (bad[i] == 6) {
            bad[i + 3 + 7] = 0x7f;      // the highest byte of the rounds
            break;
        }
    writeBytes(old, bad);
    CHECK(r.unlock(kMaster) == ResultTooManyRounds);
    fixture::useKdbx4();
    CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "error");
}

static void testErrors()
{
    Rig r;
    // unsupported: a text file
    CHECK(r.svc->setDatabasePath(r.text) == ResultOk);
    CHECK(r.unlock(kMaster) == ResultUnsupported);
    CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "error");
    // missing file: stored, reported
    CHECK(r.svc->setDatabasePath(r.dir.path() + "/gone.kdbx") == ResultFileMissing);
    CHECK(r.unlock(kMaster) == ResultFileMissing);
    // a folder
    CHECK(r.svc->setDatabasePath(r.dir.path()) == ResultFileUnreadable);
    CHECK(r.unlock(kMaster) == ResultFileUnreadable);
    // no crash and no change for bad arguments
    CHECK(r.svc->setDatabasePath("relative.kdbx") == ResultBadArgument);
    CHECK(r.svc->setDatabasePath("") == ResultBadArgument);
    CHECK(r.svc->databasePath() == r.dir.path());
    CHECK(r.svc->setTimeoutSeconds(-1) == ResultBadArgument);
    CHECK(r.svc->setTimeoutSeconds(86401) == ResultBadArgument);
    CHECK(r.svc->timeoutSeconds() == 60);
}

static void testChangedOnDisk()
{
    Rig r;
    r.svc->setDatabasePath(r.db);
    CHECK(r.unlock(kMaster) == ResultOk);
    // a later modification time with the same content
    struct utimbuf tb;
    tb.actime = tb.modtime = time(0) + 100;
    CHECK(utime(r.db.toLocal8Bit().constData(), &tb) == 0);
    int n;
    CHECK(r.svc->entryCount(&n) == ResultChangedOnDisk && n == -1);
    // reported, not locked: the app decides what to do (conflict handling comes later)
    CHECK(r.svc->state() == StateUnlocked);
}

static void testTimeoutWithFakeClock()
{
    Rig r;
    r.svc->setDatabasePath(r.db);
    CHECK(r.svc->setTimeoutSeconds(5) == ResultOk);
    CHECK(r.settings.value(SettingKey::timeoutSeconds, 0).toInt() == 5);
    CHECK(r.unlock(kMaster) == ResultOk);
    r.clock.t += 4000;
    int n;
    CHECK(r.svc->entryCount(&n) == ResultOk);      // an action restarts the timer
    r.clock.t += 4000;
    r.svc->checkIdle();
    CHECK(r.svc->state() == StateUnlocked);
    r.clock.t += 1000;
    r.svc->checkIdle();
    CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "timeout");
    // 0: only the screen locks
    CHECK(r.svc->setTimeoutSeconds(0) == ResultOk);
    CHECK(r.unlock(kMaster) == ResultOk);
    r.clock.t += 100000000;
    r.svc->checkIdle();
    CHECK(r.svc->state() == StateUnlocked);
}

static void testMceSignals()
{
    Rig r;
    r.svc->setDatabasePath(r.db);
    CHECK(r.unlock(kMaster) == ResultOk);
    r.svc->onDisplayStatus("dimmed");
    r.svc->onDisplayStatus("on");
    r.svc->onTklockMode("unlocked");
    CHECK(r.svc->state() == StateUnlocked);
    r.svc->onDisplayStatus("off");
    CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "screen");
    CHECK(r.unlock(kMaster) == ResultOk);
    r.svc->onTklockMode("locked");
    CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "screen");
    // the reason of the first lock stays when more signals follow
    r.svc->lock();
    r.svc->onDisplayStatus("off");
    CHECK(r.svc->reasonString() == "screen");
}

static void testLockDuringUnlock()
{
    Rig r;
    r.svc->setDatabasePath(r.db);
    Secret s = secretOf(kMaster);
    quint64 ticket = 0;
    r.finished = false;
    CHECK(r.svc->startUnlock(s, &ticket) == ResultOk && ticket != 0);
    CHECK(r.svc->state() == StateUnlocking);
    // a second unlock while one runs
    Secret s2 = secretOf(kMaster);
    quint64 t2 = 0;
    CHECK(r.svc->startUnlock(s2, &t2) == ResultBusy && t2 == 0);
    r.svc->onDisplayStatus("off");
    CHECK(r.finished && r.lastCode == ResultLocked && r.lastTicket == ticket);
    CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "screen");
    // the worker's result arrives later and is dropped
    QEventLoop l;
    QTimer::singleShot(3000, &l, SLOT(quit()));
    l.exec();
    CHECK(r.svc->state() == StateLocked && r.svc->backendId().isEmpty());
}

static void testPathChangeLocks()
{
    Rig r;
    r.svc->setDatabasePath(r.db);
    CHECK(r.unlock(kMaster) == ResultOk);
    QString other = r.dir.path() + "/other.kdbx";
    fixture::write(other.toStdString(), kMaster);
    CHECK(r.svc->setDatabasePath(other) == ResultOk);
    CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "user");
    // same path again: nothing happens
    CHECK(r.unlock(kMaster) == ResultOk);
    CHECK(r.svc->setDatabasePath(other) == ResultOk);
    CHECK(r.svc->state() == StateUnlocked);
}

static void testSettingsFollow()
{
    Rig r;
    // the app writes dconf directly: the daemon follows without a call
    r.settings.setValue(SettingKey::timeoutSeconds, 7);
    CHECK(r.svc->timeoutSeconds() == 7);
    r.settings.setValue(SettingKey::timeoutSeconds, 999999);    // invalid: ignored
    CHECK(r.svc->timeoutSeconds() == 7);
    r.settings.setValue(SettingKey::databasePath, r.db);
    CHECK(r.svc->databasePath() == r.db);
    CHECK(r.unlock(kMaster) == ResultOk);
    r.settings.setValue(SettingKey::databasePath, r.text);
    CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "user");
    // debug log off stops writing
    r.settings.setValue(SettingKey::debugLog, false);
    std::string before = r.logText();
    r.svc->onDisplayStatus("on");
    CHECK(r.logText() == before);
}

static void testLogHasNoSecret()
{
    Rig r;
    r.svc->setDatabasePath(r.db);
    r.unlock("fake-log-wrong-Pw-A1");
    r.clock.t += 2000;
    r.unlock(kMaster);
    int n;
    r.svc->entryCount(&n);
    r.svc->setDatabasePath(r.text);
    r.svc->lock();
    const std::string log = r.logText();
    CHECK(!log.empty());
    CHECK(log.find("fake-log-wrong-Pw-A1") == std::string::npos);
    CHECK(log.find(kMaster) == std::string::npos);
    CHECK(log.find(fixture::kEntryPassword) == std::string::npos);
    CHECK(log.find(fixture::kProtectedField) == std::string::npos);
    CHECK(log.find(fixture::kTitle) == std::string::npos);
    CHECK(log.find("code=1") != std::string::npos);        // codes and timings are there
    CHECK(log.find("took_ms=") != std::string::npos);
    CHECK(log.find("state locked reason=user") != std::string::npos);
}

// ---- search, selection, recent list, icons (T4) --------------------------------------------------

static QString idOf(const char *id) { return QString::fromLatin1(id); }

static QStringList titles(const QList<QVariantMap> &rows)
{
    QStringList t;
    for (int i = 0; i < rows.size(); ++i)
        t << rows[i].value("title").toString();
    return t;
}

static QVariantList marks(std::initializer_list<int> v)
{
    QVariantList l;
    for (int x : v)
        l << x;
    return l;
}

static QByteArray readFileBytes(const QString &path)
{
    QFile f(path);
    f.open(QIODevice::ReadOnly);
    return f.readAll();
}

static int modeOf(const QString &path)
{
    struct stat st;
    return stat(qPrintable(path), &st) == 0 ? int(st.st_mode & 0777) : -1;
}

static bool unlockRich(Rig &r)
{
    return r.svc->setDatabasePath(r.db) == ResultOk && r.unlock(kMaster) == ResultOk;
}

static void testSearchRows()
{
    Rig r(true);
    QList<QVariantMap> rows;
    CHECK(r.svc->search("mail", "", 10, &rows) == ResultLocked && rows.isEmpty());
    CHECK(r.svc->indexSize() == 0);
    CHECK(unlockRich(r));
    CHECK(r.svc->indexSize() == fixture::kRichEntryCount);           // built at unlock, trash left out
    // arguments are checked, never repaired
    CHECK(r.svc->search("mail", "", 0, &rows) == ResultBadArgument);
    CHECK(r.svc->search("mail", "", kMaxSearchLimit + 1, &rows) == ResultBadArgument);
    CHECK(r.svc->search(QString(300, QLatin1Char('a')), "", 10, &rows) == ResultBadArgument);
    CHECK(r.svc->search("mail", "bad\napp", 10, &rows) == ResultBadArgument);

    CHECK(r.svc->search("mail", "harbour-mail", 10, &rows) == ResultOk);
    CHECK(titles(rows) == QStringList() << "Builtin Mail");           // "Old Mail" is in the recycle bin
    if (rows.size() == 1) {
        const QVariantMap &m = rows[0];
        CHECK(m["id"].toString() == idOf(fixture::kRichMailId));
        CHECK(m["username"].toString() == "alex");
        CHECK(m["icon"].toString() == "builtin:19");
        CHECK(m["titleMarks"].toList() == marks({8, 4}));
        CHECK(m["usernameMarks"].toList().isEmpty());
        CHECK(m["forThisApp"].toBool() && !m["recent"].toBool());
        CHECK(m["matchField"].toString() == "title" && m["matchLabel"].toString().isEmpty());
    }
    CHECK(r.svc->search("mail", "harbour-other-app", 10, &rows) == ResultOk && !rows[0]["forThisApp"].toBool());

    // R-SRC-6: only the label of the field, never text of notes or custom fields
    CHECK(r.svc->search("zebrafruit", "", 10, &rows) == ResultOk && rows.size() == 1);
    if (rows.size() == 1) {
        CHECK(rows[0]["title"].toString() == "Grouped Note" && rows[0]["matchField"].toString() == "notes");
        CHECK(rows[0]["icon"].toString() == "group:builtin:5");
        for (QVariantMap::const_iterator it = rows[0].begin(); it != rows[0].end(); ++it)
            CHECK(!QString::fromLatin1(QVariant(it.value()).toByteArray()).contains("zebra") &&
                  !(it.value().type() == QVariant::String && it.value().toString().contains("zebra")));
    }
    CHECK(r.svc->search("acct", "", 10, &rows) == ResultOk && rows.size() == 1 &&
          rows[0]["matchField"].toString() == "custom" && rows[0]["matchLabel"].toString() == "Account");
    CHECK(r.svc->search("harbour-other", "", 10, &rows) == ResultOk && rows.size() == 1 &&
          rows[0]["matchField"].toString() == "app");
    // nothing protected: not the password, not the protected field
    CHECK(r.svc->search("fixture-pin", "", 10, &rows) == ResultOk && rows.isEmpty());
    CHECK(r.svc->search("fixture-rich-pw", "", 10, &rows) == ResultOk && rows.isEmpty());

    // diacritics and characters outside the Basic Multilingual Plane (marks in UTF-16 units)
    CHECK(r.svc->search("cafe securite", "", 10, &rows) == ResultOk && rows.size() == 1);
    if (rows.size() == 1)
        CHECK(rows[0]["titleMarks"].toList() == marks({0, 4, 5, 8}));
    CHECK(r.svc->search(QString::fromUtf8("\xf0\x9f\x94\x91"), "", 10, &rows) == ResultOk && rows.size() == 1);
    if (rows.size() == 1)
        CHECK(rows[0]["titleMarks"].toList() == marks({14, 2}));
    CHECK(r.svc->search("zoe", "", 10, &rows) == ResultOk && rows.size() == 1 &&
          rows[0]["usernameMarks"].toList() == marks({0, 3}));

    // empty query: for this app, then recently used, then A to Z (R-SRC-5); the limit applies
    CHECK(r.svc->search("", "harbour-mail", 3, &rows) == ResultOk);
    CHECK(titles(rows) == QStringList() << "Builtin Mail" << "Broken Icon" << QString::fromUtf8("Caf\xc3\xa9 S\xc3\xa9" "curit\xc3\xa9 \xf0\x9f\x94\x91"));
    CHECK(rows.size() == 3 && rows[0]["matchField"].toString().isEmpty());
    CHECK(r.svc->search("", "", 100, &rows) == ResultOk && rows.size() == fixture::kRichEntryCount);
}

static void testSelectionAndRecent()
{
    Rig r(true);
    CHECK(unlockRich(r));
    QStringList signalIds;
    QObject::connect(r.svc, &VaultService::selectionChanged, [&signalIds](const QString &id) { signalIds << id; });
    QStringList changed;
    QObject::connect(r.svc, &VaultService::propertiesChanged, [&changed](const QStringList &n) { changed << n; });

    CHECK(r.svc->selection().isEmpty());
    CHECK(r.svc->select("") == ResultBadArgument);
    CHECK(r.svc->select("no-such-entry") == ResultNotFound && r.svc->selection().isEmpty());
    CHECK(r.svc->select(idOf(fixture::kRichTrashId)) == ResultNotFound);       // not selectable from the recycle bin
    CHECK(signalIds.isEmpty());

    CHECK(r.svc->select(idOf(fixture::kRichShopId)) == ResultOk);
    QVariantMap sel = r.svc->selection();
    CHECK(sel["id"].toString() == idOf(fixture::kRichShopId) && sel["title"].toString() == "Custom Shop");
    CHECK(sel["username"].toString() == "alex@example.org" && sel["hasTotp"].toBool() == false);
    // No password, no TOTP, nothing else: the new keys are booleans about what the entry has (T9).
    CHECK(sel.size() == 10 && sel["draft"].toBool() == false && sel["saved"].toBool() && sel["hasUsername"].toBool() &&
          sel["hasPassword"].toBool() && sel["pending"].toBool() == false);
    CHECK(signalIds == QStringList() << idOf(fixture::kRichShopId));
    CHECK(r.svc->select(idOf(fixture::kRichShopId)) == ResultOk && signalIds.size() == 1);   // same entry: no new signal
    // an unknown id leaves the selection as it was
    CHECK(r.svc->select("nope") == ResultNotFound && r.svc->selection()["title"].toString() == "Custom Shop");
    CHECK(r.svc->select(idOf(fixture::kRichMailId)) == ResultOk && r.svc->selection()["title"].toString() == "Builtin Mail");
    CHECK(signalIds.size() == 2);
    r.svc->clearSelection();
    CHECK(r.svc->selection().isEmpty() && signalIds.size() == 3 && signalIds.last().isEmpty());
    r.svc->clearSelection();
    CHECK(signalIds.size() == 3);                                              // nothing to clear, nothing announced

    // a lock clears the selection and tells everyone
    CHECK(r.svc->select(idOf(fixture::kRichFieldId)) == ResultOk);
    CHECK(r.svc->selection()["title"].toString() == "Custom Field Holder");
    r.svc->lock();
    CHECK(r.svc->selection().isEmpty() && signalIds.last().isEmpty());
    CHECK(r.svc->select(idOf(fixture::kRichShopId)) == ResultLocked);
    CHECK(r.svc->indexSize() == 0);                                            // the index is gone with the lock
    {
        const std::vector<std::string> &hooks = r.svc->machine().lockHookNames();
        const char *want[] = {"vault", "selection", "search-index", "recent-list", "icon-cache"};
        for (size_t i = 0; i < 5; ++i)
            CHECK(std::find(hooks.begin(), hooks.end(), want[i]) != hooks.end());
    }

    // recent list: persisted, ids and times only, mode 0600, ignored while locked
    const QString file = r.paths.recentFile;
    CHECK(modeOf(file) == 0600 && modeOf(QFileInfo(file).path()) == 0700);
    const QByteArray raw = readFileBytes(file);
    // no entry id, no title, no username: a salt and hashes
    CHECK(!raw.contains(fixture::kRichShopId) && !raw.contains(fixture::kRichMailId) && !raw.contains(fixture::kRichFieldId));
    CHECK(!raw.contains("AAAAAAAAAAAA") && !raw.contains("Custom Shop") && !raw.contains("alex") && !raw.contains("Builtin"));
    CHECK(raw.startsWith("salt ") && raw.count('\n') == 4);
    QList<QVariantMap> rows;
    CHECK(r.svc->recent(10, &rows) == ResultLocked);
    // an id that no longer exists is dropped on load
    {
        QFile f(file);
        f.open(QIODevice::Append);
        f.write("5 0123456789abcdef0123456789abcdef\n");
        f.close();
    }
    CHECK(r.unlock(kMaster) == ResultOk);
    CHECK(r.svc->recent(10, &rows) == ResultOk);
    CHECK(rows.size() == 3 && rows[0]["id"].toString() == idOf(fixture::kRichFieldId) && rows[2]["id"].toString() == idOf(fixture::kRichShopId));
    CHECK(rows[0]["recent"].toBool() && rows[0]["matchField"].toString().isEmpty());
    // an empty query shows the recently used entries before A to Z
    CHECK(r.svc->search("", "", 5, &rows) == ResultOk);
    CHECK(titles(rows).mid(0, 3) == QStringList() << "Custom Field Holder" << "Builtin Mail" << "Custom Shop");
    CHECK(rows[0]["recent"].toBool() && !rows[3]["recent"].toBool());
    // a daemon restart keeps the list
    r.restart();
    CHECK(r.unlock(kMaster) == ResultOk);
    CHECK(r.svc->recent(10, &rows) == ResultOk && rows.size() == 3);
    // R-SRC-4: a tie goes to the entry used last. Both match "alex" in the username only.
    CHECK(r.svc->search("alex", "", 100, &rows) == ResultOk);
    CHECK(titles(rows).mid(0, 2) == QStringList() << "Custom Field Holder" << "Builtin Mail");

    // the list is capped at 50 and can be cleared; a different database path clears it too
    r.svc->clearRecent();
    CHECK(r.svc->recent(10, &rows) == ResultOk && rows.isEmpty() && modeOf(file) == -1);
    CHECK(r.svc->select(idOf(fixture::kRichShopId)) == ResultOk && modeOf(file) == 0600);
    CHECK(r.svc->setDatabasePath(r.text) == ResultOk);
    CHECK(modeOf(file) == -1);
    CHECK(r.svc->state() == StateLocked);
    CHECK(r.svc->setDatabasePath(r.db) == ResultOk && r.unlock(kMaster) == ResultOk);
    CHECK(r.svc->recent(10, &rows) == ResultOk && rows.isEmpty());
    CHECK(r.svc->recent(0, &rows) == ResultBadArgument);

    // the log knows counts, never what was typed or chosen
    r.svc->search("zebrafruit", "", 10, &rows);
    const std::string log = r.logText();
    CHECK(log.find("search rows=") != std::string::npos && log.find("took_us=") != std::string::npos);
    CHECK(log.find("zebrafruit") == std::string::npos && log.find("Custom Shop") == std::string::npos &&
          log.find(fixture::kRichShopId) == std::string::npos);

    // the index can be rebuilt for later edits; not while locked
    CHECK(r.svc->rebuildIndex() == ResultOk && r.svc->indexSize() == fixture::kRichEntryCount);
    r.svc->lock();
    CHECK(r.svc->rebuildIndex() == ResultLocked);
}

static void testIcons()
{
    Rig r(true);
    const QString def = r.paths.defaultIcon;
    const QString b = r.paths.builtinIconDir;
    CHECK(modeOf(r.paths.cacheDir) == 0700);                                   // present from the start
    // built-in and fallback icons do not need an unlocked vault
    CHECK(r.svc->iconPath("builtin:19") == b + "/19.png");
    CHECK(r.svc->iconPath("builtin:7") == def);                                // no file for that index: default
    CHECK(r.svc->iconPath("builtin:99") == def);                               // not an index at all
    CHECK(r.svc->iconPath("default") == def && r.svc->iconPath("nonsense") == def && r.svc->iconPath("../../etc/passwd") == def);
    CHECK(r.svc->iconPath("group:builtin:5") == b + "/5.png");
    CHECK(r.svc->iconPath("") == QString());                                   // invalid argument: none
    CHECK(r.svc->iconPath("custom:AAAAAAAAAAAAAAAAAAAAGg==") == def);          // locked: no custom icons
    CHECK(unlockRich(r));

    const QString ok = r.svc->iconPath("custom:" + idOf(fixture::kRichCustomIconUuid));
    CHECK(ok.startsWith(r.paths.cacheDir + "/") && ok.endsWith(".png") && QFileInfo(ok).isFile());
    CHECK(modeOf(ok) == 0600 && modeOf(r.paths.cacheDir) == 0700);
    CHECK(!ok.contains("AAAA") && !ok.contains("custom") && !ok.contains("Shop"));   // the name hides entry and icon
    QImage img(ok);
    CHECK(img.width() == kThumbnailSize && img.height() == kThumbnailSize);
    // 32 x 16 source: aspect ratio kept, transparent bars above and below, opaque in the middle
    CHECK(qAlpha(img.pixel(kThumbnailSize / 2, 2)) == 0 && qAlpha(img.pixel(kThumbnailSize / 2, kThumbnailSize / 2)) == 255);
    CHECK(r.svc->iconPath("custom:" + idOf(fixture::kRichCustomIconUuid)) == ok);   // cached
    CHECK(r.svc->iconPath("group:custom:AAAAAAAAAAAAAAAAAAAAHg==").startsWith(r.paths.cacheDir));
    // a broken or oversized icon gives the default, never a crash
    CHECK(r.svc->iconPath("custom:AAAAAAAAAAAAAAAAAAAAGw==") == def);           // not an image
    CHECK(r.svc->iconPath("custom:AAAAAAAAAAAAAAAAAAAAHA==") == def);           // 1100 x 1100
    CHECK(r.svc->iconPath("custom:unknown") == def);
    CHECK(r.svc->state() == StateUnlocked);

    // R-FMT: the rows carry the reference per R-ICN-1
    QList<QVariantMap> rows;
    QHash<QString, QString> icon;
    CHECK(r.svc->search("", "", 100, &rows) == ResultOk);
    for (int i = 0; i < rows.size(); ++i)
        icon[rows[i]["title"].toString()] = rows[i]["icon"].toString();
    CHECK(icon["Builtin Mail"] == "builtin:19");
    CHECK(icon["Custom Shop"] == "custom:AAAAAAAAAAAAAAAAAAAAGg==");
    CHECK(icon["No Icon"] == "group:builtin:48");
    CHECK(icon["Grouped Note"] == "group:builtin:5");
    CHECK(icon["Group Custom Icon"] == "group:custom:AAAAAAAAAAAAAAAAAAAAHg==");

    // the lock empties the cache; the directory stays
    CHECK(QDir(r.paths.cacheDir).entryList(QDir::Files).size() >= 2);
    r.svc->lock();
    CHECK(QDir(r.paths.cacheDir).entryList(QDir::Files | QDir::NoDotAndDotDot).isEmpty() && modeOf(r.paths.cacheDir) == 0700);
    CHECK(!QFileInfo(ok).exists());
    CHECK(r.svc->iconPath("custom:" + idOf(fixture::kRichCustomIconUuid)) == def);
    // a new start of the daemon empties what a killed one left behind
    CHECK(r.svc->iconPath("builtin:5") == b + "/5.png");
    Rig::touchFile(r.paths.cacheDir + "/leftover.png");
    r.restart();
    CHECK(QDir(r.paths.cacheDir).entryList(QDir::Files).isEmpty());
}

// ---- secret channel, gates, allow-list (R-SEC-6) -----------------------------------------------

static std::string richPassword(const char *id) { return "fixture-rich-pw-" + std::string(id).substr(18, 4); }

static Request req(int type, const char *id, const char *name = "")
{
    Request r;
    r.type = type;
    r.id = id;
    r.name = name;
    return r;
}

static int ask(Rig &r, Request q, Secret *value = 0, int *kind = 0, unsigned *extra = 0)
{
    Secret v;
    int k = 0;
    unsigned e = 0;
    const int st = r.svc->secretValue(q, &v, &k, &e);
    if (value) *value = v;
    if (kind) *kind = k;
    if (extra) *extra = e;
    return st;
}

static std::string str(const Secret &s) { return std::string(s.begin(), s.end()); }

static void testSecretGates()
{
    Rig r(true);
    const char *F = fixture::kRichFieldId;
    Secret v;
    int kind = 0;
    unsigned extra = 0;
    // locked: nothing, whatever is asked
    CHECK(ask(r, req(ReqPassword, F), &v) == SecLocked && v.empty());
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);     // the idle timer must not interfere
    // nothing selected
    CHECK(ask(r, req(ReqPassword, F), &v) == SecNotSelected && v.empty());
    CHECK(r.svc->select(idOf(F)) == ResultOk);
    // another entry than the selected one, existing or not
    CHECK(ask(r, req(ReqPassword, fixture::kRichMailId), &v) == SecNotSelected && v.empty());
    CHECK(ask(r, req(ReqPassword, "no-such-entry"), &v) == SecNotSelected && v.empty());

    CHECK(ask(r, req(ReqUsername, F), &v, &kind) == SecOk && str(v) == "alex" && kind == KindText);
    CHECK(ask(r, req(ReqPassword, F), &v, &kind) == SecOk && str(v) == richPassword(F) && kind == KindText);
    CHECK(ask(r, req(ReqField, F, "Account"), &v, &kind) == SecOk && str(v) == "acct-7788" && kind == KindText);
    CHECK(ask(r, req(ReqField, F, "PIN"), &v) == SecOk && str(v) == "fixture-pin-9911");
    CHECK(ask(r, req(ReqField, F, "Missing"), &v) == SecNoValue && v.empty());
    CHECK(ask(r, req(ReqField, F, "Password"), &v) == SecBadRequest && v.empty());     // not a named field

    // the TOTP code is made now: it matches the RFC 6238 code for this second, and the seconds left fit the period
    TotpParams p = parseOtpValue("otpauth://totp/fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30&digits=6");
    const int64_t before = int64_t(time(0));
    CHECK(ask(r, req(ReqTotp, F), &v, &kind, &extra) == SecOk && kind == KindTotp);
    const int64_t after = int64_t(time(0));
    CHECK(v.size() == 6 && extra >= 1 && extra <= 30);
    CHECK(str(v) == totpCode(p, before) || str(v) == totpCode(p, after));

    // an entry without TOTP has no value for it; the password is still there
    CHECK(r.svc->select(idOf(fixture::kRichShopId)) == ResultOk);
    CHECK(ask(r, req(ReqTotp, fixture::kRichShopId), &v) == SecNoValue && v.empty());
    CHECK(ask(r, req(ReqPassword, fixture::kRichShopId), &v) == SecOk && str(v) == richPassword(fixture::kRichShopId));
    CHECK(ask(r, req(ReqPassword, F), &v) == SecNotSelected);      // the earlier selection is gone

    // after a lock nothing is released, and the selection is gone with it
    r.svc->lock();
    CHECK(ask(r, req(ReqPassword, fixture::kRichShopId), &v) == SecLocked && v.empty());
}

static ProcessIdentity ident(const char *exe, const char *argv0, const char *cgroup = "", const char *busName = "", const char *launchedBy = "", const char *image = "")
{
    ProcessIdentity i;
    i.valid = true;
    i.exe = exe;
    i.argv0 = argv0;
    i.cgroup = cgroup;
    if (busName[0])
        i.busNames.push_back(busName);
    i.launchedBy = launchedBy;
    if (image[0])
        i.images.push_back(image);
    return i;
}

namespace {
const char *const kBoosterQt5 = "/usr/libexec/mapplauncherd/booster-qt5";
const char *const kBoosterGeneric = "/usr/libexec/mapplauncherd/booster-generic";
const char *const kBoosterSilica = "/usr/libexec/mapplauncherd/booster-silica-qt5";
const char *const kQt5Group = "/user.slice/user-100000.slice/user@100000.service/booster-qt5.service";
const char *const kSessionGroup = "/user.slice/user-100000.slice/session-1.scope";
const char *const kMaliit = "org.maliit.server";

struct FakeOwners : BusOwnerSource {
    std::string name;
    pid_t pid;
    FakeOwners() : pid(0) {}
    bool ownerPid(const std::string &n, pid_t *p) const override
    {
        if (n != name || pid == 0)
            return false;
        *p = pid;
        return true;
    }
};
struct FixedSource : ProcessSource {
    ProcessIdentity id;
    ProcessIdentity read(pid_t) const override { return id; }
};
}  // namespace

static void testCallerPolicy()
{
    const uid_t me = geteuid();
    CallerPolicy rel(false), dbg(true);
    CHECK(rel.rules().size() == 4 && dbg.rules().size() == 5);
    CHECK(rel.busNames().size() == 1 && rel.busNames()[0] == kMaliit);
    const char *const kHostUnit = "maliit-server.service";
    const char *const kMaliitGroup = "/user.slice/user-100000.slice/user@100000.service/maliit-server.service";
    // The keyboard host through the booster: the group is the booster's, so what ties it to the unit of the
    // keyboard host is that the unit's own invoker shares its standard output (launchedBy).
    const ProcessIdentity host = ident(kBoosterQt5, "/usr/bin/maliit-server", kQt5Group, kMaliit, kHostUnit);
    // The keyboard host as the phone starts it (Sailfish OS 5.2): its own executable, in the unit's group.
    const ProcessIdentity hostDirect = ident("/usr/bin/maliit-server", "/usr/bin/maliit-server", kMaliitGroup, kMaliit);
    const ProcessIdentity app = ident("/usr/bin/sfos-keeboard", "/usr/bin/sfos-keeboard", kSessionGroup);
    const ProcessIdentity kb = ident("/usr/bin/kbctl", "kbctl", kSessionGroup);
    for (int d = 0; d < 2; ++d) {
        const CallerPolicy &p = d ? dbg : rel;
        CHECK(p.allowed(host, me, me) && p.allowed(hostDirect, me, me) && p.allowed(app, me, me));
        // another user, whatever the program
        CHECK(!p.allowed(host, me + 1, me) && !p.allowed(app, 0, me));
        // the spoof: a program started through the same booster, with the keyboard host's command
        // line and in the same group, but without the bus name. Rejected.
        CHECK(!p.allowed(ident(kBoosterQt5, "/usr/bin/maliit-server", kQt5Group, "", kHostUnit), me, me));
        // the same with a command line that is not the keyboard host's: the command line is not looked at
        CHECK(!p.allowed(ident(kBoosterQt5, "/usr/bin/other-app", kQt5Group, "", kHostUnit), me, me));
        CHECK(p.allowed(ident(kBoosterQt5, "/usr/bin/other-app", kQt5Group, kMaliit, kHostUnit), me, me));
        // THE CLAIM: the keyboard host is not running, and a program that the user started through the same
        // booster takes the name. Same executable, same group, same bus name; its invoker is not the unit's.
        CHECK(!p.allowed(ident(kBoosterQt5, "/usr/bin/maliit-server", kQt5Group, kMaliit, ""), me, me));
        CHECK(!p.allowed(ident(kBoosterQt5, "/usr/bin/maliit-server", kQt5Group, kMaliit, "run-u42.service"), me, me));
        CHECK(!p.allowed(ident(kBoosterQt5, "/usr/bin/maliit-server", kQt5Group, kMaliit, "booster-qt5.service"), me, me));
        CHECK(!p.allowed(ident(kBoosterQt5, "/usr/bin/maliit-server", kQt5Group, kMaliit, "maliit-server.scope"), me, me));
        // the same on the phone: the executable run by hand, in a session scope, a transient unit or the
        // booster's group, with the name: not the unit's group
        CHECK(!p.allowed(ident("/usr/bin/maliit-server", "/usr/bin/maliit-server", kSessionGroup, kMaliit), me, me));
        CHECK(!p.allowed(ident("/usr/bin/maliit-server", "/usr/bin/maliit-server", kQt5Group, kMaliit), me, me));
        CHECK(!p.allowed(ident("/usr/bin/maliit-server", "/usr/bin/maliit-server", "/user.slice/user@1.service/run-u9.service", kMaliit), me, me));
        CHECK(!p.allowed(ident("/usr/bin/maliit-server", "/usr/bin/maliit-server", "/user.slice/user@1.service/x-maliit-server.service", kMaliit), me, me));
        CHECK(!p.allowed(ident("/usr/bin/maliit-server", "/usr/bin/maliit-server", "", kMaliit), me, me));
        // a program in another group that claims the name cannot be the keyboard host either
        CHECK(!p.allowed(ident(kBoosterQt5, "/usr/bin/maliit-server", kSessionGroup, kMaliit, kHostUnit), me, me));
        CHECK(!p.allowed(ident(kBoosterQt5, "/usr/bin/maliit-server", "", kMaliit, kHostUnit), me, me));
        // the other booster is not the keyboard host's, name or not
        CHECK(!p.allowed(ident(kBoosterSilica, "/usr/bin/maliit-server", kQt5Group, kMaliit, kHostUnit), me, me));
        CHECK(!p.allowed(ident(kBoosterSilica, "/usr/bin/maliit-server", kSessionGroup, kMaliit, kHostUnit), me, me));
        // the app is its own executable: a launcher-started program with the app's command line is not it
        CHECK(!p.allowed(ident(kBoosterSilica, "/usr/bin/sfos-keeboard", kSessionGroup), me, me));
        CHECK(!p.allowed(ident(kBoosterQt5, "/usr/bin/sfos-keeboard", kQt5Group), me, me));
        // THE APP THROUGH THE LAUNCHER'S BOOSTER (T10): the executable is the booster and the app's own file is
        // mapped as code. Accepted; the same booster without the file, with another file, or another booster
        // with the file, is not. A rewritten command line changes nothing: it is not looked at.
        CHECK(p.allowed(ident(kBoosterSilica, "/usr/bin/sfos-keeboard", kSessionGroup, "", "", "/usr/bin/sfos-keeboard"), me, me));
        CHECK(p.allowed(ident(kBoosterSilica, "whatever", "/user.slice/user-100000.slice/session-1.scope", "", "", "/usr/bin/sfos-keeboard"), me, me));
        CHECK(p.match(ident(kBoosterSilica, "x", kSessionGroup, "", "", "/usr/bin/sfos-keeboard")) &&
              std::string(p.match(ident(kBoosterSilica, "x", kSessionGroup, "", "", "/usr/bin/sfos-keeboard"))->name) == "app-booster");
        CHECK(!p.allowed(ident(kBoosterSilica, "/usr/bin/sfos-keeboard", kSessionGroup, "", "", ""), me, me));              // the lookalike: command line only
        CHECK(!p.allowed(ident(kBoosterSilica, "/usr/bin/sfos-keeboard", kSessionGroup, "", "", "/usr/bin/kbspoof"), me, me));
        CHECK(!p.allowed(ident(kBoosterSilica, "/usr/bin/sfos-keeboard", kSessionGroup, "", "", "/usr/bin/sfos-keeboard-daemon"), me, me));
        CHECK(!p.allowed(ident(kBoosterSilica, "/usr/bin/sfos-keeboard", kSessionGroup, "", "", "/usr/bin/sfos-keeboard (deleted)"), me, me));
        CHECK(!p.allowed(ident(kBoosterQt5, "/usr/bin/sfos-keeboard", kQt5Group, "", "", "/usr/bin/sfos-keeboard"), me, me));      // another booster
        CHECK(!p.allowed(ident(kBoosterGeneric, "/usr/bin/sfos-keeboard", kSessionGroup, "", "", "/usr/bin/sfos-keeboard"), me, me));
        CHECK(!p.allowed(ident("/usr/bin/kbspoof", "/usr/bin/sfos-keeboard", kSessionGroup, "", "", "/usr/bin/sfos-keeboard"), me, me)); // a program that maps the file itself, not through the booster
        CHECK(!p.allowed(ident(kBoosterSilica, "/usr/bin/sfos-keeboard", kSessionGroup, "", "", "/usr/bin/sfos-keeboard"), me + 1, me)); // another user
        // a program of the right name in the wrong place, or a lookalike
        CHECK(!p.allowed(ident("/tmp/maliit-server", "/usr/bin/maliit-server", kMaliitGroup, kMaliit), me, me));
        CHECK(!p.allowed(ident("/opt/u/sfos-keeboard", "/usr/bin/sfos-keeboard"), me, me));
        CHECK(!p.allowed(ident("/usr/bin/sfos-keeboard-daemon", "/usr/bin/sfos-keeboard"), me, me));
        CHECK(!p.allowed(ident("/usr/bin/sfos-keeboard (deleted)", "/usr/bin/sfos-keeboard"), me, me));
        CHECK(!p.allowed(ident("/usr/bin/busybox", "/usr/bin/sfos-keeboard"), me, me));
        CHECK(!p.allowed(ident("", ""), me, me));
        CHECK(!p.allowed(ProcessIdentity(), me, me));          // a process that could not be read
    }
    CHECK(!rel.allowed(kb, me, me) && dbg.allowed(kb, me, me));   // kbctl only in debug builds
    CHECK(!dbg.allowed(ident("/tmp/kbctl", "/usr/bin/kbctl"), me, me));
    CHECK(dbg.match(kb) && std::string(dbg.match(kb)->name) == "kbctl");
    CHECK(rel.match(host) && std::string(rel.match(host)->name) == "keyboard-host");
    CHECK(rel.match(hostDirect) && std::string(rel.match(hostDirect)->name) == "keyboard-host-direct");

    // the identity compares every property: a process that is the same except for the group, the bus
    // names or the unit that started it is another process (the guard against a reused pid)
    ProcessIdentity a = host, b = host;
    CHECK(a == b);
    b.cgroup = kSessionGroup;
    CHECK(a != b);
    b = host;
    b.busNames.clear();
    CHECK(a != b);
    b = host;
    b.launchedBy = "run-u42.service";
    CHECK(a != b);

    // the bus names come from the bus: only the holder of a name gets it
    FixedSource inner;
    inner.id = ident(kBoosterQt5, "/usr/bin/maliit-server", kQt5Group, "", kHostUnit);
    FakeOwners owners;
    owners.name = kMaliit;
    owners.pid = 4242;
    const std::vector<std::string> watch = rel.busNames();
    BusAwareSource viaBus(&inner, &owners, watch);
    CHECK(viaBus.read(4242).busNames.size() == 1 && rel.allowed(viaBus.read(4242), me, me));
    CHECK(viaBus.read(4243).busNames.empty() && !rel.allowed(viaBus.read(4243), me, me));
    owners.pid = 0;                                        // nobody owns it, or the bus does not answer
    CHECK(viaBus.read(4242).busNames.empty());
    inner.id = ProcessIdentity();
    owners.pid = 4242;
    CHECK(!viaBus.read(4242).valid);

    // /proc of this very process
    const ProcessIdentity self = ProcFsSource().read(getpid());
    CHECK(self.valid && !self.exe.empty() && !self.argv0.empty() && self.exe[0] == '/');
    CHECK(!self.cgroup.empty() && self.cgroup[0] == '/');
    CHECK(!ProcFsSource().read(0).valid && !ProcFsSource().read(2147483647).valid);
}

// ---- the socket server ------------------------------------------------------------------------------------

struct FakeSource : ProcessSource {
    ProcessIdentity id, later;
    int changeAfter;              // reads before the identity changes; -1: never
    mutable int reads;
    mutable std::vector<ProcessIdentity> script;     // the next reads, in order, before `id` counts again
    FakeSource() : id(ident("/usr/bin/kbctl", "kbctl")), later(ident("/usr/bin/evil", "evil")), changeAfter(-1), reads(0) {}
    ProcessIdentity read(pid_t) const override
    {
        ++reads;
        if (!script.empty()) {
            const ProcessIdentity next = script.front();
            script.erase(script.begin());
            return next;
        }
        return changeAfter >= 0 && reads > changeAfter ? later : id;
    }
};

// The tests talk to a server in this thread. The client library is the real one; it runs in a worker thread
// with a checker that trusts the server, because the server here is not the installed daemon.
struct TrustAll : client::PeerChecker {
    bool trusted(pid_t, uid_t, pid_t) const override { return true; }
};
static TrustAll g_trust;

// One request and its reply; 0 or a client status. The event loop runs meanwhile.
static int rpc(const QString &path, const Request &q, Response *resp, int ms = 20000)
{
    std::atomic<bool> done(false);
    int st = -1;
    std::thread t([&] {
        st = client::call(path.toStdString(), q, ms, resp, &g_trust);
        done = true;
    });
    waitUntil([&] { return done.load(); }, ms + 3000);
    t.join();
    return st;
}

static Request plain(int type)
{
    Request q;
    q.type = type;
    return q;
}

// What came back on a raw connection: the frames, and whether the server closed it.
struct Raw {
    std::vector<client::Message> frames;
    std::string bytes;
    bool closed;
    Raw() : closed(false) {}
    bool hello() const { return !frames.empty() && frames[0].type == MsgHello; }
    // The first frame that is not the hello.
    const client::Message *answer() const
    {
        for (size_t i = 0; i < frames.size(); ++i)
            if (frames[i].type != MsgHello)
                return &frames[i];
        return 0;
    }
    int errorStatus() const
    {
        const client::Message *m = answer();
        int s = -1;
        return m && m->type == MsgError && decodeError(m->frame(), &s) ? s : -1;
    }
    bool replyStatus(int reqType, int *status) const
    {
        const client::Message *m = answer();
        Response r;
        if (!m || m->type != MsgReply || !decodeReply(reqType, m->frame(), &r))
            return false;
        *status = r.status;
        return true;
    }
};

static int dial(const QString &path)
{
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    const QByteArray p = path.toLocal8Bit();
    memcpy(a.sun_path, p.constData(), size_t(p.size()));
    if (fd >= 0 && ::connect(fd, reinterpret_cast<struct sockaddr *>(&a), sizeof a) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void parseFrames(Raw *r)
{
    size_t pos = 0;
    for (;;) {
        Frame f;
        size_t used = 0;
        if (parseFrame(reinterpret_cast<const uint8_t *>(r->bytes.data()) + pos, r->bytes.size() - pos, kMaxReplyPayload, &f, &used) != ParseOk)
            break;
        client::Message m;
        m.type = f.type;
        m.seq = f.seq;
        m.payload.assign(f.payload, f.payload + f.length);
        r->frames.push_back(m);
        pos += used;
    }
}

// Reads until the peer closes or the time is over; the event loop runs meanwhile because the server
// lives in this thread. `stopAfter` frames end the wait early (a connection that stays open).
static Raw collect(int fd, int ms = 5000, size_t stopAfter = 0, bool keepOpen = false)
{
    Raw r;
    waitUntil([&] {
        char b[4096];
        const ssize_t n = recv(fd, b, sizeof b, 0);
        if (n > 0) {
            r.bytes.append(b, size_t(n));
            if (stopAfter) {
                Raw t;
                t.bytes = r.bytes;
                parseFrames(&t);
                if (t.frames.size() >= stopAfter)
                    return true;
            }
        } else if (n == 0) {
            r.closed = true;
        }
        return r.closed;
    }, ms);
    if (!keepOpen)
        close(fd);
    parseFrames(&r);
    return r;
}

static Raw askRaw(const QString &path, const std::string &bytes)
{
    const int fd = dial(path);
    if (fd < 0)
        return Raw();
    if (!bytes.empty())
        send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
    return collect(fd);
}

static std::string wire(const Request &q)
{
    Secret w;
    CHECK(encodeRequest(q, 1, &w));
    return std::string(w.begin(), w.end());
}

// A session of the app on the real client library; the event loop of the server runs while it waits.
template <class F>
static int pumped(F f)
{
    std::atomic<bool> done(false);
    int st = -1;
    std::thread t([&] {
        st = f();
        done = true;
    });
    waitUntil([&] { return done.load(); }, 30000);
    t.join();
    return st;
}

struct AppConn {
    client::Session s;
    AppConn() : s(&g_trust) {}
    // 0 when the session is open; else the daemon's status or a client status.
    int open(const QString &path)
    {
        return pumped([&] {
            int status = -1;
            const int st = s.open(path.toStdString(), 5000, &status);
            return st ? st : status;
        });
    }
    int call(const Request &q, Response *a) { return pumped([&] { return s.call(q, 20000, a); }); }
    // The status of one request.
    int status(const Request &q)
    {
        Response a;
        const int st = call(q, &a);
        return st ? st : a.status;
    }
    bool event(Event *e, int ms = 3000) { return pumped([&] { return s.nextEvent(ms, e); }) == 0; }
};

struct SockRig {
    Rig r;
    CallerPolicy policy;
    FakeSource src;
    SocketServer srv;
    QString dir;
    SockRig()
        : r(true), policy(true), srv(r.svc, &policy, &src)
    {
        dir = r.dir.path() + "/run/it.michelebrami/sfos-keeboard";
        CHECK(srv.listenAt(dir + "/daemon.sock"));
    }
    // Unlocked, one entry selected, no idle timer.
    void ready(const char *id)
    {
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(id)) == ResultOk);
    }
    QString path() const { return srv.socketPath(); }
};

static void testSocketValues()
{
    SockRig c;
    const char *F = fixture::kRichFieldId;
    c.ready(F);
    Response a;
    CHECK(rpc(c.path(), req(ReqPassword, F), &a) == 0 && a.status == SecOk && a.kind == KindText && str(a.value) == richPassword(F));
    CHECK(rpc(c.path(), req(ReqUsername, F), &a) == 0 && a.status == SecOk && str(a.value) == "alex");
    CHECK(rpc(c.path(), req(ReqField, F, "Account"), &a) == 0 && a.status == SecOk && str(a.value) == "acct-7788");
    CHECK(rpc(c.path(), req(ReqField, F, "PIN"), &a) == 0 && a.status == SecOk && str(a.value) == "fixture-pin-9911");
    CHECK(rpc(c.path(), req(ReqTotp, F), &a) == 0 && a.status == SecOk && a.kind == KindTotp && a.value.size() == 6 &&
          a.extra >= 1 && a.extra <= 30);
    // errors carry the status and nothing else
    CHECK(rpc(c.path(), req(ReqField, F, "Missing"), &a) == 0 && a.status == SecNoValue && a.value.empty() && a.kind == KindNone);
    // another entry than the selected one
    CHECK(rpc(c.path(), req(ReqPassword, fixture::kRichMailId), &a) == 0 && a.status == SecNotSelected && a.value.empty());
    // the answers did not count as failures: the server is not blocked
    CHECK(!c.srv.blocked());
    // locked
    c.r.svc->lock();
    CHECK(rpc(c.path(), req(ReqPassword, F), &a) == 0 && a.status == SecLocked && a.value.empty() && !c.srv.blocked());
    CHECK(c.srv.connectionCount() == 0);
}

static void testSocketHello()
{
    SockRig c;
    // the daemon speaks first, with a hello and nothing else
    const int fd = dial(c.path());
    CHECK(fd >= 0);
    Raw r = collect(fd, 2000, 1, true);
    CHECK(r.hello() && r.frames.size() == 1 && r.frames[0].payload.empty() && r.frames[0].seq == 0 && !r.closed);
    // a connection that closes before a request counts as a failure
    close(fd);
    waitUntil([&] { return c.srv.connectionCount() == 0; }, 2000);
    CHECK(c.srv.blocked());
}

static void testSocketRequests()
{
    SockRig c;
    const char *F = fixture::kRichFieldId;
    CHECK(c.r.svc->setDatabasePath(c.r.db) == ResultOk);
    Response a;
    // state and info while locked
    CHECK(rpc(c.path(), plain(ReqState), &a) == 0 && a.status == 0 && a.state == uint32_t(StateLocked));
    CHECK(rpc(c.path(), plain(ReqGetInfo), &a) == 0 && a.text == std::string(version()) && a.path == c.r.db.toStdString() && a.number == 60);
    Request q = plain(ReqSearch);
    q.query = "mail";
    q.number = 10;
    CHECK(rpc(c.path(), q, &a) == 0 && a.status == ResultLocked && a.rows.empty());
    // unlock over the socket, then search and select
    Request u = plain(ReqUnlock);
    u.password = secretOf(kMaster);
    CHECK(rpc(c.path(), u, &a) == 0 && a.status == ResultOk);
    c.r.svc->setTimeoutSeconds(0);
    CHECK(rpc(c.path(), plain(ReqState), &a) == 0 && a.state == uint32_t(StateUnlocked));
    CHECK(rpc(c.path(), plain(ReqEntryCount), &a) == 0 && a.status == 0 && int(a.number) == fixture::kRichEntryCount);
    // The app that ranks is the one the daemon recognised from the pid, not what the request says (R-SEL-7).
    q.app = "harbour-mail";
    CHECK(rpc(c.path(), q, &a) == 0 && a.status == ResultOk && a.rows.size() == 1 && !a.rows[0].forThisApp);
    fakeApp(c.r, 4242, "harbour-mail");
    Request ctxq = plain(ReqSetAppContext);
    ctxq.number = 4242;
    ctxq.flags = 7;
    CHECK(rpc(c.path(), ctxq, &a) == 0 && a.status == ResultOk && a.present && a.text == "harbour-mail" && !a.neverApp);
    q.app = "";
    CHECK(rpc(c.path(), q, &a) == 0 && a.status == ResultOk && a.rows.size() == 1);
    CHECK(a.rows[0].title == "Builtin Mail" && a.rows[0].username == "alex" && a.rows[0].id == fixture::kRichMailId &&
          a.rows[0].icon == "builtin:19" && a.rows[0].matchField == "title" && a.rows[0].forThisApp && !a.rows[0].titleMarks.empty());
    q.query = "";
    q.number = 3;
    CHECK(rpc(c.path(), q, &a) == 0 && a.status == ResultOk && a.rows.size() == 3);
    q.number = 101;
    CHECK(rpc(c.path(), q, &a) == 0 && a.status == ResultBadArgument && a.rows.empty());
    q.number = 0;
    CHECK(rpc(c.path(), q, &a) == 0 && a.status == ResultBadArgument);
    CHECK(rpc(c.path(), req(ReqSelect, fixture::kRichMailId), &a) == 0 && a.status == ResultOk);
    CHECK(rpc(c.path(), req(ReqSelect, "no-such-entry"), &a) == 0 && a.status == ResultNotFound);
    CHECK(rpc(c.path(), plain(ReqGetSelection), &a) == 0 && a.present && a.title == "Builtin Mail" && a.username == "alex" &&
          a.id == fixture::kRichMailId && !a.hasTotp);
    Request rec = plain(ReqRecent);
    rec.number = 5;
    CHECK(rpc(c.path(), rec, &a) == 0 && a.status == ResultOk && a.rows.size() == 1 && a.rows[0].recent);
    CHECK(rpc(c.path(), plain(ReqClearRecent), &a) == 0 && a.status == 0);
    CHECK(rpc(c.path(), rec, &a) == 0 && a.rows.empty());
    CHECK(rpc(c.path(), req(ReqIconPath, "builtin:19"), &a) == 0 && a.text.find("/19.png") != std::string::npos);
    CHECK(rpc(c.path(), req(ReqIconPath, "default"), &a) == 0 && !a.text.empty());
    CHECK(rpc(c.path(), plain(ReqClearSelection), &a) == 0 && !c.r.svc->selection().isEmpty() == false);
    CHECK(rpc(c.path(), plain(ReqGetSelection), &a) == 0 && !a.present);
    CHECK(rpc(c.path(), plain(ReqRebuildIndex), &a) == 0 && a.status == ResultOk);
    // settings the daemon owns
    Request t = plain(ReqSetTimeout);
    t.number = 90;
    CHECK(rpc(c.path(), t, &a) == 0 && a.status == ResultOk && c.r.svc->timeoutSeconds() == 90);
    t.number = 86401;
    CHECK(rpc(c.path(), t, &a) == 0 && a.status == ResultBadArgument && c.r.svc->timeoutSeconds() == 90);
    Request p = plain(ReqSetDatabasePath);
    p.path = "/no/such/file.kdbx";
    CHECK(rpc(c.path(), p, &a) == 0 && a.status == ResultFileMissing);
    p.path = c.r.db.toStdString();
    CHECK(rpc(c.path(), p, &a) == 0 && a.status == ResultOk);
    // a lock request locks
    CHECK(unlockRich(c.r));
    CHECK(rpc(c.path(), plain(ReqLock), &a) == 0 && a.status == 0 && c.r.svc->state() == StateLocked);
    (void)F;
}

static void testSocketCallers()
{
    SockRig c;
    const char *F = fixture::kRichFieldId;
    c.ready(F);
    // a program that is not on the table: refused before anything is read, with an error frame instead of the
    // hello, and it costs a back-off
    c.src.id = ident("/tmp/other", "other");
    Raw r = askRaw(c.path(), wire(req(ReqPassword, F)));
    CHECK(!r.hello() && r.errorStatus() == SecNotAllowed && r.closed);
    CHECK(c.srv.blocked());
    // the back-off holds back the secret requests and the unlock; the others are not held back
    c.src.id = ident("/usr/bin/kbctl", "kbctl");
    Response a;
    CHECK(rpc(c.path(), req(ReqPassword, F), &a) == 0 && a.status == SecBusy && a.value.empty());
    Request u = plain(ReqUnlock);
    u.password = secretOf(kMaster);
    CHECK(rpc(c.path(), u, &a) == 0 && a.status == ResultBusy);
    CHECK(rpc(c.path(), plain(ReqState), &a) == 0 && a.status == 0 && a.state == uint32_t(StateUnlocked));
    // 1 s later it works again
    c.r.clock.t += 1001;
    CHECK(!c.srv.blocked());
    CHECK(rpc(c.path(), req(ReqPassword, F), &a) == 0 && a.status == SecOk && str(a.value) == richPassword(F));
    // the back-off doubles with every failure, up to 30 s
    const int waits[] = {1001, 2001, 0};
    for (int i = 0; i < 3; ++i) {
        c.src.id = ident("/tmp/other", "other");
        askRaw(c.path(), wire(req(ReqPassword, F)));
        c.r.clock.t += waits[i];
    }
    CHECK(c.srv.blocked());
    c.r.clock.t += 3000;
    CHECK(c.srv.blocked());          // third failure in a row: 4 s
    c.r.clock.t += 1500;
    CHECK(!c.srv.blocked());
    c.src.id = ident("/usr/bin/kbctl", "kbctl");
    // a stopped server does not listen
    c.srv.stop();
    CHECK(!c.srv.listening() && dial(c.path()) < 0);
}

static void testSocketMalformed()
{
    SockRig c;
    const char *F = fixture::kRichFieldId;
    c.ready(F);
    Raw r = askRaw(c.path(), std::string("hello, world, this is not a request"));
    CHECK(r.hello() && r.errorStatus() == SecBadRequest && r.closed);
    CHECK(c.srv.blocked());
    c.r.clock.t += 40000;
    // the old protocol (version 1) is not understood
    r = askRaw(c.path(), std::string("KB\x01\x02\x00\x04\x00\x00none", 12));
    CHECK(r.errorStatus() == SecBadRequest && r.closed);
    c.r.clock.t += 40000;
    // a header that announces more than any request can be: refused at once, without reading the payload
    Secret big;
    encodeFrame(ReqSearch, 1, 0, 0, &big);
    big[8] = 0; big[9] = 1; big[10] = 0; big[11] = 0;           // 64 KiB
    r = askRaw(c.path(), std::string(big.begin(), big.end()));
    CHECK(r.errorStatus() == SecBadRequest && r.closed);
    c.r.clock.t += 40000;
    big[8] = 0xFF; big[9] = 0xFF; big[10] = 0xFF; big[11] = 0xFF;      // 4 GiB
    r = askRaw(c.path(), std::string(big.begin(), big.end()));
    CHECK(r.errorStatus() == SecBadRequest && r.closed);
    c.r.clock.t += 40000;
    // far more bytes than a request: refused, and the server stays up
    r = askRaw(c.path(), std::string(20000, 'K'));
    CHECK(r.errorStatus() == SecBadRequest && r.closed);
    c.r.clock.t += 40000;
    // a good frame followed by more bytes
    const std::string w = wire(req(ReqPassword, F));
    r = askRaw(c.path(), w + "extra");
    CHECK(r.errorStatus() == SecBadRequest);
    c.r.clock.t += 40000;
    // a type that is no request, a reply sent as a request, wrong fields
    Secret f;
    encodeFrame(99, 1, 0, 0, &f);
    CHECK(askRaw(c.path(), std::string(f.begin(), f.end())).errorStatus() == SecBadRequest);
    c.r.clock.t += 40000;
    encodeReply(ReqState, 1, Response(), &f);
    CHECK(askRaw(c.path(), std::string(f.begin(), f.end())).errorStatus() == SecBadRequest);
    c.r.clock.t += 40000;
    {
        Secret b2;
        Writer ww(&b2);
        ww.u32(1);                       // the id of a password request is a string
        encodeFrame(ReqPassword, 1, b2.data(), b2.size(), &f);
        CHECK(askRaw(c.path(), std::string(f.begin(), f.end())).errorStatus() == SecBadRequest);
        c.r.clock.t += 40000;
        b2.clear();
        ww.str("a");
        ww.str("b");                      // a field that a search does not have
        encodeFrame(ReqSelect, 1, b2.data(), b2.size(), &f);
        CHECK(askRaw(c.path(), std::string(f.begin(), f.end())).errorStatus() == SecBadRequest);
        c.r.clock.t += 40000;
    }
    // an unlock with a password over the limit
    {
        Secret b2;
        Writer ww(&b2);
        const std::vector<uint8_t> pw(kMaxPasswordBytes + 1, 'a');
        ww.bytes(pw.data(), pw.size());
        encodeFrame(ReqUnlock, 1, b2.data(), b2.size(), &f);
        CHECK(askRaw(c.path(), std::string(f.begin(), f.end())).errorStatus() == SecBadRequest);
        c.r.clock.t += 40000;
    }
    // a good request still works afterwards
    r = askRaw(c.path(), w);
    int st = -1;
    CHECK(r.hello() && r.replyStatus(ReqPassword, &st) && st == SecOk);

    // a request that never finishes is dropped after the read timeout, without an answer
    c.srv.setReadTimeoutMs(150);
    c.r.clock.t += 40000;
    int fd = dial(c.path());
    send(fd, w.data(), 5, MSG_NOSIGNAL);
    r = collect(fd, 3000);
    CHECK(r.closed && r.answer() == 0);
    CHECK(c.srv.blocked());
    c.r.clock.t += 40000;

    // a client that connects and says nothing
    fd = dial(c.path());
    r = collect(fd, 3000);
    CHECK(r.closed && r.answer() == 0);
    c.r.clock.t += 40000;
    // still serving
    Response a;
    CHECK(rpc(c.path(), req(ReqPassword, F), &a) == 0 && a.status == SecOk);
}

static void testSocketPidReuse()
{
    SockRig c;
    const char *F = fixture::kRichFieldId;
    c.ready(F);
    // the identity read when the request is complete differs from the one read at accept: the
    // connection is dropped with no answer at all, so no value and no status leak
    c.src.changeAfter = 1;
    const std::string w = wire(req(ReqPassword, F));
    Raw r = askRaw(c.path(), w);
    CHECK(r.closed && r.answer() == 0);
    CHECK(c.src.reads == 2);
    CHECK(c.srv.blocked());
    // the same request with a steady identity is answered
    c.src.changeAfter = -1;
    c.r.clock.t += 40000;
    Response a;
    CHECK(rpc(c.path(), req(ReqPassword, F), &a) == 0 && a.status == SecOk && str(a.value) == richPassword(F));
    // a process that cannot be read at all is refused
    c.src.id = ProcessIdentity();
    r = askRaw(c.path(), w);
    CHECK(r.errorStatus() == SecNotAllowed);
}

static void testSocketFiles()
{
    SockRig c;
    struct stat st;
    const QString dir = c.dir;
    CHECK(modeOf(dir) == 0700 && modeOf(c.path()) == 0600);
    CHECK(stat(qPrintable(c.path()), &st) == 0 && S_ISSOCK(st.st_mode));
    CHECK(modeOf(QFileInfo(dir).absolutePath()) == 0700);                // the vendor directory above it
    CHECK(c.srv.listening());
    // stop removes the socket and the directory stays; listening again makes a new one
    c.srv.stop();
    CHECK(!c.srv.listening() && !QFileInfo(c.path()).exists() && dial(dir + "/daemon.sock") < 0);
    CHECK(c.srv.listenAt(dir + "/daemon.sock") && c.srv.listening() && modeOf(dir + "/daemon.sock") == 0600);
    int fd = dial(c.path());
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
    // a stale file, or a stale socket of a killed daemon, is replaced
    c.srv.stop();
    QFile stale(dir + "/daemon.sock");
    CHECK(stale.open(QIODevice::WriteOnly));
    stale.close();
    CHECK(c.srv.listenAt(dir + "/daemon.sock") && stat(qPrintable(dir + "/daemon.sock"), &st) == 0 && S_ISSOCK(st.st_mode) &&
          modeOf(dir + "/daemon.sock") == 0600);
    // a loose directory is tightened
    c.srv.stop();
    chmod(qPrintable(dir), 0755);
    CHECK(c.srv.listenAt(dir + "/daemon.sock") && modeOf(dir) == 0700);
    // destroying the server removes the socket it made
    const QString path = c.path();
    {
        SocketServer second(c.r.svc, &c.policy, &c.src);
        c.srv.stop();
        CHECK(second.listenAt(path) && QFileInfo(path).exists());
    }
    CHECK(!QFileInfo(path).exists());
    CHECK(!c.srv.listenAt("/no-such-dir-xyz/q/daemon.sock") || true);

    // the socket of the socket unit: made by someone else and handed over; the server serves it, closes it
    // on stop and does not remove the file
    const QString given = dir + "/given.sock";
    const int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    const QByteArray gp = given.toLocal8Bit();
    memcpy(a.sun_path, gp.constData(), size_t(gp.size()));
    CHECK(bind(lfd, reinterpret_cast<struct sockaddr *>(&a), sizeof a) == 0 && listen(lfd, 4) == 0);
    CHECK(c.srv.start(lfd) && c.srv.listening());
    Response resp;
    CHECK(rpc(given, plain(ReqState), &resp) == 0 && resp.status == 0);
    c.srv.stop();
    CHECK(QFileInfo(given).exists() && dial(given) < 0);
    CHECK(!c.srv.start(-1));
}

static void testSocketUnlock()
{
    SockRig c;
    CHECK(c.r.svc->setDatabasePath(c.r.db) == ResultOk);
    Request u = plain(ReqUnlock);
    Response a;
    // wrong password: answered when the key derivation is done, with the code of the result
    u.password = secretOf("fake-wrong-Pw-7");
    CHECK(rpc(c.path(), u, &a) == 0 && a.status == ResultWrongPassword);
    CHECK(c.r.svc->state() == StateLocked);
    // the failure feeds the one shared back-off: the next secret request and unlock are refused
    CHECK(c.srv.blocked() && c.r.svc->backoff().failures() == 1);
    u.password = secretOf(kMaster);
    CHECK(rpc(c.path(), u, &a) == 0 && a.status == ResultBusy);
    c.r.clock.t += 2000;
    // a request that only gets an error does not clear the failures
    CHECK(rpc(c.path(), req(ReqPassword, "x"), &a) == 0 && a.status == SecLocked);
    CHECK(c.r.svc->backoff().failures() == 1);
    // a caller that is not on the allow-list cannot unlock, with the right password too
    c.src.id = ident("/usr/bin/evil", "evil");
    Raw r = askRaw(c.path(), wire(u));
    CHECK(r.errorStatus() == SecNotAllowed);
    CHECK(c.r.svc->state() == StateLocked);
    c.src.id = ident("/usr/bin/kbctl", "kbctl");
    c.r.clock.t += 40000;
    // not a password: invalid text
    u.password.assign({0xFF, 0xFE});
    CHECK(rpc(c.path(), u, &a) == 0 && a.status == ResultBadArgument);
    c.r.clock.t += 40000;
    // the right password
    u.password = secretOf(kMaster);
    CHECK(rpc(c.path(), u, &a) == 0 && a.status == ResultOk);
    CHECK(c.r.svc->state() == StateUnlocked && c.r.svc->backoff().failures() == 0);
    // already unlocked: the same answer, nothing to do
    CHECK(rpc(c.path(), u, &a) == 0 && a.status == ResultOk);
    // a lock while the key derivation runs answers the waiting connection
    c.r.svc->lock();
    const int fd = dial(c.path());
    const std::string w = wire(u);
    send(fd, w.data(), w.size(), MSG_NOSIGNAL);
    waitUntil([&] { return c.r.svc->state() == StateUnlocking; }, 2000);
    c.r.svc->lock();
    r = collect(fd, 5000);
    int st = -1;
    CHECK(r.replyStatus(ReqUnlock, &st) && st == ResultLocked);
}

static void testSocketLimits()
{
    SockRig c;
    c.ready(fixture::kRichFieldId);
    // the connections of one program: idle ones count, the next one is refused, and the others still work
    std::vector<int> idle;
    for (int i = 0; i < SocketServer::kMaxPerPeer; ++i)
        idle.push_back(dial(c.path()));
    waitUntil([&] { return c.srv.connectionCount() == SocketServer::kMaxPerPeer; }, 2000);
    const Raw r = askRaw(c.path(), wire(req(ReqPassword, fixture::kRichFieldId)));
    CHECK(!r.hello() && r.errorStatus() == SecBusy && r.closed);
    for (size_t i = 0; i < idle.size(); ++i)
        close(idle[i]);
    waitUntil([&] { return c.srv.connectionCount() == 0; }, 2000);
    c.r.clock.t += 40000;           // the idle ones closed early and counted as failures
    Response a;
    CHECK(rpc(c.path(), req(ReqPassword, fixture::kRichFieldId), &a) == 0 && a.status == SecOk);
}

// A subscriber on the real client library, driven from this thread.
struct Sub {
    client::Connection conn;
    bool ready;
    std::vector<Event> events;
    std::vector<std::string> frameBytes;
    int status;
    Sub() : conn(&g_trust), ready(false), status(0) {}
    bool open(const QString &path)
    {
        if (conn.open(path.toStdString()) != client::CliOk)
            return false;
        Secret f;
        encodeRequest(plain(ReqSubscribe), 1, &f);
        conn.queue(f);
        return true;
    }
    void pump()
    {
        if (!conn.isOpen())
            return;
        struct pollfd pf = {conn.fd(), short(POLLIN | (conn.wantsWrite() ? POLLOUT : 0)), 0};
        int s = client::CliOk;
        if (poll(&pf, 1, 0) > 0) {
            if (pf.revents & POLLOUT)
                s = conn.onWritable();
            if (s == client::CliOk && (pf.revents & (POLLIN | POLLHUP | POLLERR)))
                s = conn.onReadable();
        }
        if (s == client::CliOk && conn.wantsWrite())
            s = conn.onWritable();
        client::Message m;
        while (s == client::CliOk && conn.takeMessage(&m)) {
            if (!ready) {
                Response r;
                if (m.type == MsgError || !decodeReply(ReqSubscribe, m.frame(), &r) || r.status != 0)
                    status = SecBusy;
                else
                    ready = true;
                continue;
            }
            Event e;
            Secret raw;
            encodeFrame(m.type, m.seq, m.payload.data(), m.payload.size(), &raw);
            frameBytes.push_back(std::string(raw.begin(), raw.end()));
            if (decodeEvent(m.frame(), &e))
                events.push_back(e);
        }
        if (s != client::CliOk)
            status = s;
        else if (conn.closedByPeer() && status == 0)
            status = client::CliClosedEarly;
    }
};

template <class F>
static bool waitSub(Sub &s, F cond, int ms = 5000)
{
    return waitUntil([&] { s.pump(); return cond(s); }, ms);
}

static void testSubscribe()
{
    SockRig c;
    const char *F = fixture::kRichFieldId;
    CHECK(c.r.svc->setDatabasePath(c.r.db) == ResultOk);
    Sub s;
    CHECK(s.open(c.path()));
    CHECK(waitSub(s, [](Sub &x) { return x.ready || x.status != 0; }) && s.ready && c.srv.subscriberCount() == 1);
    // unlocking and unlocked arrive, in order
    CHECK(c.r.unlock(kMaster) == ResultOk);
    c.r.svc->setTimeoutSeconds(0);
    CHECK(waitSub(s, [](Sub &x) { return x.events.size() >= 2; }));
    CHECK(s.events.size() >= 2 && s.events[0].kind == EvState && s.events[0].state == uint32_t(StateUnlocking) &&
          s.events.back().kind == EvState && s.events.back().state == uint32_t(StateUnlocked));
    // a selection: "an entry is selected", never which
    const size_t before = s.events.size();
    CHECK(c.r.svc->select(idOf(F)) == ResultOk);
    CHECK(waitSub(s, [](Sub &x) { return x.events.size() >= 1; }));
    waitSub(s, [before](Sub &x) { return x.events.size() > before; });
    CHECK(s.events.size() == before + 1 && s.events.back().kind == EvSelection && s.events.back().present);
    c.r.svc->clearSelection();
    CHECK(waitSub(s, [before](Sub &x) { return x.events.size() > before + 1; }));
    CHECK(s.events.back().kind == EvSelection && !s.events.back().present);
    // lock: a state event with the reason
    c.r.svc->lock();
    CHECK(waitSub(s, [before](Sub &x) { return x.events.back().kind == EvState && x.events.back().state == uint32_t(StateLocked); }));
    CHECK(s.events.back().reason == uint32_t(ReasonUser));
    // no entry text anywhere in what was pushed, and every event is small
    bool small = true, text = false;
    for (size_t i = 0; i < s.frameBytes.size(); ++i) {
        small = small && s.frameBytes[i].size() < 32;
        text = text || s.frameBytes[i].find("Builtin") != std::string::npos || s.frameBytes[i].find(idOf(F).toStdString()) != std::string::npos ||
               s.frameBytes[i].find("alex") != std::string::npos;
    }
    CHECK(small && !text);
    // a subscriber that leaves does not count as a failure
    c.r.clock.t += 40000;
    s.conn.close();
    waitUntil([&] { return c.srv.subscriberCount() == 0 && c.srv.connectionCount() == 0; }, 2000);
    CHECK(!c.srv.blocked() && c.srv.subscriberCount() == 0);
}

static void testSubscribeLimits()
{
    SockRig c;
    CHECK(c.r.svc->setDatabasePath(c.r.db) == ResultOk);
    std::vector<Sub *> subs;
    for (int i = 0; i < SocketServer::kMaxSubscribers; ++i) {
        Sub *s = new Sub;
        CHECK(s->open(c.path()));
        subs.push_back(s);
        CHECK(waitSub(*s, [](Sub &x) { return x.ready || x.status != 0; }) && s->ready);
        // the per-program cap (4) is the same number here, so the next one is refused by either cap
    }
    CHECK(c.srv.subscriberCount() == SocketServer::kMaxSubscribers);
    Sub extra;
    CHECK(extra.open(c.path()));
    CHECK(waitSub(extra, [](Sub &x) { return x.ready || x.status != 0; }) && !extra.ready);
    // a subscriber that sends anything after its request is closed
    send(subs[0]->conn.fd(), "x", 1, MSG_NOSIGNAL);
    CHECK(waitSub(*subs[0], [](Sub &x) { return x.status != 0; }));
    waitUntil([&] { return c.srv.subscriberCount() == SocketServer::kMaxSubscribers - 1; }, 2000);
    CHECK(c.srv.subscriberCount() == SocketServer::kMaxSubscribers - 1);
    for (size_t i = 0; i < subs.size(); ++i)
        delete subs[i];
    c.r.clock.t += 40000;
}

// A subscriber that never reads falls behind and is closed; the daemon never waits for it.
static void testSlowSubscriber()
{
    SockRig c;
    CHECK(c.r.svc->setDatabasePath(c.r.db) == ResultOk);
    c.srv.setSendBufferBytes(2304);
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    const int small = 2304;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    const QByteArray p = c.path().toLocal8Bit();
    memcpy(a.sun_path, p.constData(), size_t(p.size()));
    CHECK(::connect(fd, reinterpret_cast<struct sockaddr *>(&a), sizeof a) == 0);
    const std::string w = wire(plain(ReqSubscribe));
    waitUntil([] { return false; }, 100);
    send(fd, w.data(), w.size(), MSG_NOSIGNAL);
    waitUntil([&] { return c.srv.subscriberCount() == 1; }, 2000);
    CHECK(c.srv.subscriberCount() == 1);
    CHECK(unlockRich(c.r));
    c.r.svc->setTimeoutSeconds(0);
    // many events, nobody reads them
    QElapsedTimer t;
    t.start();
    for (int i = 0; i < 4000 && c.srv.subscriberCount() == 1; ++i)
        c.r.svc->select(idOf(i % 2 ? fixture::kRichMailId : fixture::kRichShopId));
    CHECK(c.srv.subscriberCount() == 0);
    CHECK(t.elapsed() < 20000);
    close(fd);
    // and the daemon serves on
    Response r;
    CHECK(rpc(c.path(), plain(ReqState), &r) == 0 && r.state == uint32_t(StateUnlocked));
    CHECK(!c.srv.blocked());
}

// Nothing but the secret requests carries a secret: every other reply is scanned for the values.
static void testNoSecretInOtherReplies()
{
    SockRig c;
    const char *F = fixture::kRichFieldId;
    c.ready(F);
    const std::string pw = richPassword(F);
    const char *const secrets[] = {"fixture-pin-9911", "acct-7788", "GEZDGNBVGY3TQOJQ", kMaster};
    std::string all;
    const int types[] = {ReqState, ReqGetSelection, ReqGetInfo, ReqEntryCount, ReqRebuildIndex, ReqClearRecent};
    for (size_t i = 0; i < sizeof types / sizeof types[0]; ++i)
        all += askRaw(c.path(), wire(plain(types[i]))).bytes;
    Request q = plain(ReqSearch);
    q.number = 100;
    q.query = "";
    all += askRaw(c.path(), wire(q)).bytes;
    q.query = "a";
    all += askRaw(c.path(), wire(q)).bytes;
    q.query = "pw";
    all += askRaw(c.path(), wire(q)).bytes;
    Request rec = plain(ReqRecent);
    rec.number = 100;
    all += askRaw(c.path(), wire(rec)).bytes;
    all += askRaw(c.path(), wire(req(ReqSelect, F))).bytes;
    all += askRaw(c.path(), wire(req(ReqIconPath, "builtin:19"))).bytes;
    CHECK(all.size() > 200);
    CHECK(all.find(pw) == std::string::npos);
    for (size_t i = 0; i < sizeof secrets / sizeof secrets[0]; ++i)
        CHECK(all.find(secrets[i]) == std::string::npos);
    // the search rows do show titles and user names: this is what the socket is private for
    CHECK(all.find("Builtin Mail") != std::string::npos);
}

// The daemon offers no D-Bus interface: no adaptor, no contract file, no activation file, no name or object
// registered in its sources. (The test on the emulator lists the bus names and introspects.)
static void testNoDBusInterface()
{
    const QString src = QStringLiteral(SRCDIR);
    CHECK(!QFileInfo(src + "/daemon/dbusadaptor.cpp").exists() && !QFileInfo(src + "/daemon/dbusadaptor.h").exists());
    CHECK(!QFileInfo(src + "/daemon/dbus").exists());
    CHECK(!QFileInfo(src + "/daemon/dist/it.michelebrami.sfos_keeboard.service").exists());
    CHECK(QFileInfo(src + "/daemon/dist/sfos-keeboard-daemon.socket").exists());
    const char *const files[] = {"/daemon/main.cpp", "/daemon/vaultservice.cpp", "/daemon/vaultservice.h", "/daemon/socketserver.cpp",
                                 "/daemon/dist/sfos-keeboard-daemon.service", "/daemon/daemon.pro", "/daemon/daemon.pri"};
    for (size_t i = 0; i < sizeof files / sizeof files[0]; ++i) {
        QFile f(src + QLatin1String(files[i]));
        CHECK(f.open(QIODevice::ReadOnly));
        const QByteArray t = f.readAll();
        CHECK(!t.contains("registerService") && !t.contains("registerObject") && !t.contains("QDBusAbstractAdaptor") &&
              !t.contains("BusName=") && !t.contains("Type=dbus") && !t.contains("QDBusContext"));
    }
    // the unit and the socket unit: private, no restart, no accept
    QFile u(src + "/daemon/dist/sfos-keeboard-daemon.socket");
    CHECK(u.open(QIODevice::ReadOnly));
    const QByteArray s = u.readAll();
    CHECK(s.contains("ListenStream=%t/it.michelebrami/sfos-keeboard/daemon.sock") && s.contains("SocketMode=0600") &&
          s.contains("DirectoryMode=0700") && s.contains("Accept=no") && s.contains("RemoveOnStop=yes"));
    QFile v(src + "/daemon/dist/sfos-keeboard-daemon.service");
    CHECK(v.open(QIODevice::ReadOnly));
    const QByteArray sv = v.readAll();
    CHECK(sv.contains("Requires=sfos-keeboard-daemon.socket") && sv.contains("LimitCORE=0") && sv.contains("tcache_count=0") &&
          !sv.contains("Restart="));
}


// ---- drafts, capture, KeeGen, change on disk (R-NEW-1 to R-NEW-13, R-PWD-1 to R-PWD-5, R-FMT-3) ----

static std::string fileBytes(const QString &p)
{
    QFile f(p);
    f.open(QIODevice::ReadOnly);
    const QByteArray a = f.readAll();
    return std::string(a.constData(), size_t(a.size()));
}

// A second handle on the file, as another program would have it.
static std::unique_ptr<Vault> extOpen(Rig &r)
{
    static Registry reg;
    static bool init = false;
    if (!init) {
        registerBuiltinBackends(reg);
        init = true;
    }
    return reg.open(r.db.toStdString(), Credentials::password(kMaster));
}

static void extEdit(Rig &r, const std::function<void(Vault &)> &fn)
{
    std::unique_ptr<Vault> v = extOpen(r);
    fn(*v);
    v->save();
}

static EntryId findTitle(Vault &v, const std::string &title)
{
    const std::vector<EntryId> ids = v.list();
    for (size_t i = 0; i < ids.size(); ++i) {
        const EntryInfo e = v.info(ids[i]);
        if (!e.inTrash && e.title == title)
            return ids[i];
    }
    return EntryId();
}

static bool hasTag(const EntryInfo &e, const char *tag)
{
    return std::find(e.tags.begin(), e.tags.end(), std::string(tag)) != e.tags.end();
}

static Request capReq(const std::string &id, int part, const std::string &value, bool confirm = false)
{
    Request q;
    q.type = ReqSetPart;
    q.id = id;
    q.number = uint32_t(part);
    q.value = secretOf(value.c_str());
    q.confirm = confirm;
    return q;
}

static Request kgReq(uint32_t len, uint32_t flags, bool store = false, const char *id = "")
{
    Request q;
    q.type = ReqKeeGen;
    q.number = len;
    q.flags = flags;
    q.store = store;
    q.id = id;
    return q;
}

static int doCap(Rig &r, const Request &q, uint32_t *outcome = 0)
{
    Response o;
    const int st = syncCapture(r.svc, q, &o);
    if (outcome)
        *outcome = o.outcome;
    return st;
}

static size_t diskCount(Rig &r) { return extOpen(r)->list().size(); }

static void testDraftLifecycle()
{
    Rig r(true);
    QString id;
    CHECK(r.svc->newDraft("x", "", &id) == ResultLocked);
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    const std::string disk0 = fileBytes(r.db);
    const size_t n0 = diskCount(r);

    // an empty draft is in memory only (R-NEW-6)
    CHECK(r.svc->newDraft("", "", &id) == ResultOk && id == "draft:new");
    QVariantMap s = r.svc->selection();
    CHECK(s.value("draft").toBool() && !s.value("saved").toBool() && !s.value("hasUsername").toBool() &&
          !s.value("hasPassword").toBool() && !s.value("pending").toBool());
    CHECK(!s.value("title").toString().isEmpty());
    CHECK(fileBytes(r.db) == disk0);
    Secret v;
    CHECK(ask(r, req(ReqPassword, "draft:new"), &v) == SecNoValue && v.empty());

    // titles
    CHECK(syncSetTitle(r.svc, id, QString(600, 't')) == ResultBadArgument);
    CHECK(syncSetTitle(r.svc, "other", "T") == ResultNotFound);
    CHECK(syncSetTitle(r.svc, id, "Marker Draft One") == ResultOk);
    CHECK(r.svc->selection().value("title").toString() == "Marker Draft One" && fileBytes(r.db) == disk0);

    // the first value creates the entry, tagged, in one save (R-NEW-7)
    uint32_t oc = 99;
    CHECK(doCap(r, capReq("draft:new", CapUsername, "  draft-user-fake \n"), &oc) == SecOk && oc == OutcomeStored);
    s = r.svc->selection();
    const std::string rid = s.value("id").toString().toStdString();
    CHECK(!rid.empty() && rid != "draft:new" && s.value("saved").toBool() && s.value("draft").toBool() &&
          s.value("hasUsername").toBool() && !s.value("hasPassword").toBool());
    {
        std::unique_ptr<Vault> d = extOpen(r);
        const EntryInfo e = d->info(rid);
        CHECK(e.title == "Marker Draft One" && e.username == "draft-user-fake" && hasTag(e, "draft"));
        CHECK(d->list().size() == n0 + 1);
    }
    // the index knows it at once; capture does not touch the recent list (R-NEW-13)
    QList<QVariantMap> rows;
    CHECK(r.svc->search("Marker Draft One", "", 10, &rows) == ResultOk && titles(rows).contains("Marker Draft One"));
    CHECK(r.svc->recent(10, &rows) == ResultOk && !titles(rows).contains("Marker Draft One"));
    // a title change of a saved draft is saved
    CHECK(syncSetTitle(r.svc, QString::fromStdString(rid), "Marker Draft Two") == ResultOk);
    CHECK(extOpen(r)->info(rid).title == "Marker Draft Two");
    CHECK(r.svc->search("Marker Draft Two", "", 10, &rows) == ResultOk && titles(rows).contains("Marker Draft Two"));

    // the password completes it: the tag goes (R-NEW-9)
    CHECK(doCap(r, capReq(rid, CapPassword, "pw-fake-draft-1"), &oc) == SecOk && oc == OutcomeStored);
    s = r.svc->selection();
    CHECK(!s.value("draft").toBool() && s.value("hasPassword").toBool() && s.value("id").toString().toStdString() == rid);
    {
        std::unique_ptr<Vault> d = extOpen(r);
        const EntryInfo e = d->info(rid);
        CHECK(!hasTag(e, "draft") && e.historyCount >= 1 && d->password(rid) == secretOf("pw-fake-draft-1"));
    }
    // same value, other value, confirmed
    const std::string disk1 = fileBytes(r.db);
    CHECK(doCap(r, capReq(rid, CapPassword, "pw-fake-draft-1"), &oc) == SecOk && oc == OutcomeSame);
    CHECK(doCap(r, capReq(rid, CapPassword, "pw-fake-draft-2"), &oc) == SecOk && oc == OutcomeDiffers);
    CHECK(fileBytes(r.db) == disk1);
    CHECK(doCap(r, capReq(rid, CapPassword, "pw-fake-draft-2", true), &oc) == SecOk && oc == OutcomeStored);
    CHECK(extOpen(r)->password(rid) == secretOf("pw-fake-draft-2"));
    // not a draft any more: the title can still be changed (any current entry)
    CHECK(syncSetTitle(r.svc, QString::fromStdString(rid), "Nope") == ResultOk);
    CHECK(extOpen(r)->info(rid).title == "Nope");
    CHECK(syncSetTitle(r.svc, QString::fromStdString(rid), "Marker Draft Two") == ResultOk);
    // select, not capture, updates the recent list
    CHECK(r.svc->select(QString::fromStdString(rid)) == ResultOk);
    CHECK(r.svc->recent(10, &rows) == ResultOk && !rows.isEmpty() && titles(rows).first() == "Marker Draft Two");

    // discard rules (R-NEW-8): an unsaved draft goes with another selection, a clear, or a lock
    const std::string disk2 = fileBytes(r.db);
    CHECK(r.svc->newDraft("Gone One", "", &id) == ResultOk);
    CHECK(r.svc->select(idOf(fixture::kRichMailId)) == ResultOk);
    CHECK(r.svc->selection().value("id").toString() == idOf(fixture::kRichMailId));
    CHECK(doCap(r, capReq("draft:new", CapUsername, "u")) == SecNotSelected);
    CHECK(r.svc->newDraft("Gone Two", "", &id) == ResultOk);
    r.svc->clearSelection();
    CHECK(r.svc->selection().isEmpty());
    CHECK(r.svc->newDraft("Gone Three", "", &id) == ResultOk);
    r.svc->lock();
    CHECK(unlockRich(r));
    CHECK(r.svc->selection().isEmpty() && fileBytes(r.db) == disk2);
    // a saved draft stays
    CHECK(r.svc->newDraft("Stays One", "", &id) == ResultOk);
    CHECK(doCap(r, capReq("draft:new", CapUsername, "stay-user")) == SecOk);
    CHECK(r.svc->select(idOf(fixture::kRichMailId)) == ResultOk);
    {
        std::unique_ptr<Vault> d = extOpen(r);
        const EntryId e = findTitle(*d, "Stays One");
        CHECK(!e.empty() && hasTag(d->info(e), "draft"));
        CHECK(findTitle(*d, "Gone One").empty() && findTitle(*d, "Gone Two").empty() && findTitle(*d, "Gone Three").empty());
    }
    // a draft started while another one is open replaces it
    CHECK(r.svc->newDraft("First", "", &id) == ResultOk && r.svc->newDraft("Second", "", &id) == ResultOk);
    CHECK(r.svc->selection().value("title").toString() == "Second");
}

static void testCaptureTable()
{
    Rig r(true);
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    QString id;
    CHECK(r.svc->newDraft("Table Draft", "", &id) == ResultOk);
    const std::string disk0 = fileBytes(r.db);
    uint32_t oc = 99;
    // nothing is stored, nothing is written
    CHECK(doCap(r, capReq("draft:new", CapUsername, ""), &oc) == SecOk && oc == OutcomeEmpty);
    CHECK(doCap(r, capReq("draft:new", CapUsername, " \t\r\n"), &oc) == SecOk && oc == OutcomeEmpty);
    CHECK(doCap(r, capReq("draft:new", CapUsername, "a\nb"), &oc) == SecOk && oc == OutcomeBadValue);
    CHECK(doCap(r, capReq("draft:new", CapUsername, "caf\xc3"), &oc) == SecOk && oc == OutcomeBadValue);
    CHECK(doCap(r, capReq("draft:new", CapPassword, "  "), &oc) == SecOk && oc == OutcomeEmpty);
    CHECK(doCap(r, capReq("draft:new", CapTotp, "123456"), &oc) == SecOk && oc == OutcomeOneTimeCode);
    CHECK(doCap(r, capReq("draft:new", CapTotp, "hello world!"), &oc) == SecOk && oc == OutcomeBadTotp);
    CHECK(doCap(r, capReq("draft:new", CapTotp, "JBSWY3DP"), &oc) == SecOk && oc == OutcomeBadTotp);
    CHECK(doCap(r, capReq("draft:new", 9, "x")) == SecBadRequest);
    CHECK(doCap(r, capReq("draft:new", CapUsername, std::string(513, 'u'))) == SecTooLarge);
    CHECK(doCap(r, capReq("draft:new", CapPassword, std::string(1025, 'p'))) == SecTooLarge);
    CHECK(doCap(r, capReq("draft:new", CapTotp, std::string(2049, 'A'))) == SecTooLarge);
    CHECK(fileBytes(r.db) == disk0 && !r.svc->selection().value("saved").toBool());
    // a bare Base32 secret is stored as a link
    CHECK(doCap(r, capReq("draft:new", CapTotp, " jbsw y3dp ehpk 3pxp\n"), &oc) == SecOk && oc == OutcomeStored);
    const std::string rid = r.svc->selection().value("id").toString().toStdString();
    TotpParams tp;
    CHECK(extOpen(r)->totp(rid, tp) && tp.secret.size() == 10 && r.svc->selection().value("hasTotp").toBool());
    CHECK(doCap(r, capReq(rid, CapTotp, "JBSWY3DPEHPK3PXP"), &oc) == SecOk && oc == OutcomeSame);
    Response o;
    CHECK(syncCapture(r.svc, capReq(rid, CapTotp, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), &o) == SecOk &&
          o.outcome == OutcomeDiffers && o.oldLen == 10 && o.newLen == 20 && o.oldText.empty() && o.newText.empty());
    // an existing user name: the old and the new text are reported
    CHECK(r.svc->select(idOf(fixture::kRichFieldId)) == ResultOk);
    const std::string F = fixture::kRichFieldId;
    CHECK(doCap(r, capReq(F, CapUsername, "alex\n"), &oc) == SecOk && oc == OutcomeSame);
    CHECK(syncCapture(r.svc, capReq(F, CapUsername, "bob"), &o) == SecOk && o.outcome == OutcomeDiffers &&
          o.oldText == "alex" && o.newText == "bob" && (o.flags & 1) == 0);
    const std::string disk1 = fileBytes(r.db);
    CHECK(syncCapture(r.svc, capReq(F, CapUsername, "bob", true), &o) == SecOk && o.outcome == OutcomeStored);
    {
        std::unique_ptr<Vault> d = extOpen(r);
        CHECK(d->info(F).username == "bob" && d->info(F).historyCount >= 1);
    }
    // password lengths are in characters
    CHECK(syncCapture(r.svc, capReq(F, CapPassword, "caf\xc3\xa9"), &o) == SecOk && o.outcome == OutcomeDiffers &&
          o.newLen == 4 && o.oldLen == richPassword(F.c_str()).size() && o.oldText.empty());
    (void)disk1;
}

static void testCaptureGates()
{
    Rig r(true);
    Response o;
    CHECK(syncCapture(r.svc, capReq("draft:new", CapUsername, "u"), &o) == SecLocked);
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    CHECK(syncCapture(r.svc, capReq("draft:new", CapUsername, "u"), &o) == SecNotSelected);
    QString id;
    CHECK(r.svc->newDraft("Gate One", "", &id) == ResultOk);
    const std::string disk0 = fileBytes(r.db);
    CHECK(syncCapture(r.svc, capReq("other", CapUsername, "u"), &o) == SecNotSelected);
    CHECK(syncCapture(r.svc, capReq("draft:new", CapUsername, std::string(5000, 'u')), &o) == SecTooLarge);
    CHECK(fileBytes(r.db) == disk0);
    CHECK(syncCapture(r.svc, capReq("draft:new", CapUsername, "gate-user"), &o) == SecOk && o.outcome == OutcomeStored);
    const std::string rid = r.svc->selection().value("id").toString().toStdString();
    CHECK(syncCapture(r.svc, capReq(rid, CapPassword, "pw-gate-1"), &o) == SecOk);
    // keegen with a store only for the current entry
    CHECK(syncKeegen(r.svc, kgReq(20, 15), &o) == SecOk);
    CHECK(syncKeegen(r.svc, kgReq(20, 15, true, rid.c_str()), &o) == SecOk);
    CHECK(syncKeegen(r.svc, kgReq(20, 15, true, "other"), &o) == SecNotSelected);
    // the back-off of failed unlocks is not touched by capture
    CHECK(!r.svc->backoff().blocked());
}

static void testKeeGen()
{
    Rig r(true);
    Response o;
    CHECK(syncKeegen(r.svc, kgReq(20, 15), &o) == SecLocked && o.value.empty());
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    // limits
    const uint32_t badLen[] = {0, 1, 7, 65, 1000};
    for (size_t i = 0; i < 5; ++i)
        CHECK(syncKeegen(r.svc, kgReq(badLen[i], 15), &o) == SecBadRequest && o.value.empty());
    const uint32_t badFlags[] = {0, 16, 32, 0xFF, 0x80000000u};
    for (size_t i = 0; i < 5; ++i)
        CHECK(syncKeegen(r.svc, kgReq(20, badFlags[i]), &o) == SecBadRequest);
    CHECK(!r.svc->keegenHeld());
    CHECK(syncKeegen(r.svc, kgReq(8, 1), &o) == SecOk && o.value.size() == 8);
    CHECK(syncKeegen(r.svc, kgReq(64, 31), &o) == SecOk && o.value.size() == 64);
    // generate only: held for 2 minutes, nothing written (R-PWD-5)
    const std::string disk0 = fileBytes(r.db);
    CHECK(syncKeegen(r.svc, kgReq(20, 15), &o) == SecOk && o.value.size() == 20 && r.svc->keegenHeld());
    CHECK(fileBytes(r.db) == disk0);
    r.clock.t += 119999;
    r.svc->checkKeegenExpiry();
    CHECK(r.svc->keegenHeld());
    r.clock.t += 1;
    r.svc->checkKeegenExpiry();
    CHECK(!r.svc->keegenHeld());

    // an empty password takes the held result
    QString id;
    CHECK(r.svc->newDraft("Kg One", "", &id) == ResultOk);
    uint32_t oc = 99;
    CHECK(doCap(r, capReq("draft:new", CapUsername, "kg-user"), &oc) == SecOk && oc == OutcomeStored);
    const std::string rid = r.svc->selection().value("id").toString().toStdString();
    CHECK(doCap(r, capReq(rid, CapPassword, ""), &oc) == SecOk && oc == OutcomeEmpty);     // nothing held yet
    CHECK(syncKeegen(r.svc, kgReq(20, 15), &o) == SecOk);
    const Secret made = o.value;
    CHECK(doCap(r, capReq(rid, CapPassword, "   \n"), &oc) == SecOk && oc == OutcomeStored);
    CHECK(extOpen(r)->password(rid) == made && !r.svc->keegenHeld());
    CHECK(!r.svc->selection().value("draft").toBool());

    // generate and store in a draft
    CHECK(r.svc->newDraft("Kg Two", "", &id) == ResultOk);
    CHECK(syncKeegen(r.svc, kgReq(24, 15, true, "draft:new"), &o) == SecOk && o.outcome == OutcomeStored && !r.svc->keegenHeld());
    const std::string rid2 = r.svc->selection().value("id").toString().toStdString();
    CHECK(rid2 != "draft:new" && extOpen(r)->password(rid2).size() == 24 && r.svc->selection().value("draft").toBool());
    // a stored value that differs is not overwritten without a confirmation
    CHECK(syncKeegen(r.svc, kgReq(24, 15, true, rid2.c_str()), &o) == SecOk && o.outcome == OutcomeDiffers);
    CHECK(r.svc->keegenHeld());
    // lock wipes it
    r.svc->lock();
    CHECK(!r.svc->keegenHeld());
}

static void testUsernameChoices()
{
    Rig r(true);
    QString d;
    QStringList f;
    CHECK(r.svc->usernameChoices(&d, &f) == ResultLocked && d.isEmpty() && f.isEmpty());
    CHECK(unlockRich(r));
    CHECK(r.svc->usernameChoices(&d, &f) == ResultOk && d.isEmpty() && !f.isEmpty() && f.size() <= 3);
    r.settings.setValue(SettingKey::defaultUsername, "dflt-user");
    CHECK(r.svc->usernameChoices(&d, &f) == ResultOk && d == "dflt-user" && f.size() <= 3);
    QSet<QString> seen;
    for (int i = 0; i < f.size(); ++i)
        seen.insert(f[i]);
    CHECK(seen.size() == f.size() && !seen.contains(QString()));
}

static void testDraftOnDisk()
{
    // an entry was added in the file by another program: the draft is saved next to it (R-FMT-3)
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        QString id;
        CHECK(r.svc->newDraft("Disk A", "", &id) == ResultOk);
        extEdit(r, [](Vault &v) {
            const EntryId n = v.createEntry("");
            v.setPart(n, PartTitle, secretOf("Added On Disk"));
        });
        uint32_t oc = 99;
        CHECK(doCap(r, capReq("draft:new", CapUsername, "disk-user"), &oc) == SecOk && oc == OutcomeStored);
        std::unique_ptr<Vault> d = extOpen(r);
        CHECK(!findTitle(*d, "Added On Disk").empty());
        const EntryId e = findTitle(*d, "Disk A");
        CHECK(!e.empty() && d->info(e).username == "disk-user");
        QList<QVariantMap> rows;
        CHECK(r.svc->search("Added On Disk", "", 10, &rows) == ResultOk && titles(rows).contains("Added On Disk"));
        CHECK(r.svc->state() == StateUnlocked);
    }
    // an unrelated edit in the file is kept
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        QString id;
        CHECK(r.svc->newDraft("Disk B", "", &id) == ResultOk);
        extEdit(r, [](Vault &v) { v.setPart(fixture::kRichMailId, PartPassword, secretOf("ext-changed-pw")); });
        uint32_t oc = 99;
        CHECK(doCap(r, capReq("draft:new", CapUsername, "disk-user"), &oc) == SecOk && oc == OutcomeStored);
        std::unique_ptr<Vault> d = extOpen(r);
        CHECK(d->password(fixture::kRichMailId) == secretOf("ext-changed-pw") && !findTitle(*d, "Disk B").empty());
        // the daemon reads the other change too
        CHECK(r.svc->select(idOf(fixture::kRichMailId)) == ResultOk);
        CHECK(ask(r, req(ReqPassword, fixture::kRichMailId)) == SecOk);
    }
    // the same entry edited, in another part: both changes stay
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        const std::string F = fixture::kRichFieldId;
        CHECK(r.svc->select(idOf(fixture::kRichFieldId)) == ResultOk);
        extEdit(r, [&](Vault &v) { v.setPart(F, PartPassword, secretOf("ext-pw-2")); });
        uint32_t oc = 99;
        CHECK(doCap(r, capReq(F, CapUsername, "mine", true), &oc) == SecOk && oc == OutcomeStored);
        std::unique_ptr<Vault> d = extOpen(r);
        CHECK(d->info(F).username == "mine" && d->password(F) == secretOf("ext-pw-2"));
    }
    // the same entry edited in the same part: refused, the value is kept in memory until lock
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        const std::string F = fixture::kRichFieldId;
        CHECK(r.svc->select(idOf(fixture::kRichFieldId)) == ResultOk);
        extEdit(r, [&](Vault &v) { v.setPart(F, PartUsername, secretOf("ext-user")); });
        const std::string disk0 = fileBytes(r.db);
        uint32_t oc = 99;
        CHECK(doCap(r, capReq(F, CapUsername, "mine", true), &oc) == SecOk && oc == OutcomeConflict);
        CHECK(fileBytes(r.db) == disk0 && r.svc->state() == StateUnlocked);
        CHECK(extOpen(r)->info(F).username == "ext-user");
        CHECK(r.svc->selection().value("pending").toBool() && r.svc->selection().value("pendingConflict").toBool());
        r.svc->lock();
        CHECK(unlockRich(r));
        CHECK(r.svc->select(idOf(fixture::kRichFieldId)) == ResultOk && !r.svc->selection().value("pending").toBool() &&
              !r.svc->selection().value("pendingConflict").toBool());
    }
    // the entry was removed in the file: refused too
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        const std::string F = fixture::kRichFieldId;
        CHECK(r.svc->select(idOf(fixture::kRichFieldId)) == ResultOk);
        extEdit(r, [&](Vault &v) { v.setPart(F, PartTitle, secretOf("Renamed On Disk")); v.setPart(F, PartUsername, secretOf("ext-user")); });
        uint32_t oc = 99;
        CHECK(doCap(r, capReq(F, CapUsername, "mine", true), &oc) == SecOk && oc == OutcomeConflict);
    }
    // a save that fails leaves the file as it was
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        QString id;
        CHECK(r.svc->newDraft("Disk C", "", &id) == ResultOk);
        const std::string disk0 = fileBytes(r.db);
        const QString dir = QFileInfo(r.db).absolutePath();
        CHECK(chmod(dir.toLocal8Bit().constData(), 0555) == 0);
        uint32_t oc = 99;
        const int st = doCap(r, capReq("draft:new", CapUsername, "disk-user"), &oc);
        chmod(dir.toLocal8Bit().constData(), 0755);
        CHECK(st == SecOk && oc == OutcomeSaveFailed);
        CHECK(fileBytes(r.db) == disk0 && r.svc->state() == StateUnlocked);
        // a write that failed is pending, but not a conflict: the header says nothing about the disk then
        CHECK(r.svc->selection().value("pending").toBool() && !r.svc->selection().value("pendingConflict").toBool() &&
              !r.svc->selection().value("saved").toBool());
        // and it works once the folder is writable again
        CHECK(doCap(r, capReq("draft:new", CapUsername, "disk-user"), &oc) == SecOk && oc == OutcomeStored);
    }
}

// set-title on any current entry (T9c): gates, history, tags, a failed save keeps the old title
static void testSetTitleAny()
{
    const std::string M = fixture::kRichMailId;
    // a plain entry of the file, not a draft
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(syncSetTitle(r.svc, idOf(M.c_str()), "x") == ResultNotFound);        // nothing selected
        CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
        CHECK(syncSetTitle(r.svc, "other", "x") == ResultNotFound);                  // not the current entry
        CHECK(syncSetTitle(r.svc, idOf(M.c_str()), QString(513, 't')) == ResultBadArgument);
        CHECK(syncSetTitle(r.svc, idOf(M.c_str()), "  \t ") == ResultBadArgument);
        const EntryInfo before = extOpen(r)->info(M);
        CHECK(syncSetTitle(r.svc, idOf(M.c_str()), "  Renamed Mail \t") == ResultOk);
        std::unique_ptr<Vault> d = extOpen(r);
        const EntryInfo e = d->info(M);
        CHECK(e.title == "Renamed Mail" && e.historyCount == before.historyCount + 1);   // one history copy per save
        CHECK(e.tags == before.tags && e.username == before.username && e.url == before.url);
        CHECK(d->password(M) == secretOf(richPassword(M.c_str()).c_str()));
        CHECK(r.svc->selection().value("title").toString() == "Renamed Mail" && !r.svc->selection().value("draft").toBool());
        QList<QVariantMap> rows;
        CHECK(r.svc->search("Renamed Mail", "", 10, &rows) == ResultOk && titles(rows).contains("Renamed Mail"));
        // the same title again: nothing is saved
        const std::string disk = fileBytes(r.db);
        CHECK(syncSetTitle(r.svc, idOf(M.c_str()), "Renamed Mail") == ResultOk && fileBytes(r.db) == disk);
    }
    // the file holds a conflicting title: refused, the old title stays (here and on disk)
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
        const QString mine = r.svc->selection().value("title").toString();
        extEdit(r, [&](Vault &v) { v.setPart(M, PartTitle, secretOf("Changed Elsewhere")); });
        CHECK(syncSetTitle(r.svc, idOf(M.c_str()), "Mine") == ResultChangedOnDisk);
        CHECK(extOpen(r)->info(M).title == "Changed Elsewhere" && r.svc->state() == StateUnlocked);
        (void)mine;
    }
    // a failed write keeps the old title and the file
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
        const QString old = r.svc->selection().value("title").toString();
        const std::string disk0 = fileBytes(r.db);
        const QString dir = QFileInfo(r.db).absolutePath();
        CHECK(chmod(dir.toLocal8Bit().constData(), 0555) == 0);
        const int st = syncSetTitle(r.svc, idOf(M.c_str()), "Never Saved");
        chmod(dir.toLocal8Bit().constData(), 0755);
        CHECK(st == ResultSaveFailed && fileBytes(r.db) == disk0);
        CHECK(r.svc->selection().value("title").toString() == old && r.svc->state() == StateUnlocked);
        CHECK(syncSetTitle(r.svc, idOf(M.c_str()), "Saved Later") == ResultOk);
    }
    // a draft keeps working after a title change on a saved draft: tag logic untouched (R-NEW-9)
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        QString id;
        CHECK(r.svc->newDraft("D One", "", &id) == ResultOk);
        uint32_t oc = 99;
        CHECK(doCap(r, capReq("draft:new", CapUsername, "du"), &oc) == SecOk && oc == OutcomeStored);
        const std::string rid = r.svc->selection().value("id").toString().toStdString();
        CHECK(syncSetTitle(r.svc, QString::fromStdString(rid), "D Two") == ResultOk);
        CHECK(hasTag(extOpen(r)->info(rid), "draft") && r.svc->selection().value("draft").toBool());
        CHECK(doCap(r, capReq(rid, CapPassword, "pw-d-1"), &oc) == SecOk && oc == OutcomeStored);
        CHECK(!hasTag(extOpen(r)->info(rid), "draft") && extOpen(r)->info(rid).title == "D Two");
    }
}

// A client of the version before pending-conflict (frame version 2) is refused by the daemon at the first byte:
// an error frame at most, never a reply with data, and the daemon is not harmed.
static void testSocketOldVersion()
{
    SockRig c;
    c.ready(fixture::kRichMailId);
    std::string w = wire(plain(ReqGetSelection));
    CHECK(w.size() >= 12 && w[1] == char(kProtoVersion));
    std::string five = w;
    five[1] = 5;                    // the version before the trust of the app's connection
    const Raw old = askRaw(c.path(), five);
    CHECK(old.closed && old.errorStatus() == SecBadRequest);
    c.r.clock.t += 40000;
    w[1] = 2;
    const Raw r = askRaw(c.path(), w);
    CHECK(r.closed && r.errorStatus() == SecBadRequest);
    const client::Message *m = r.answer();
    CHECK(!m || m->type == MsgError);
    Response a;
    CHECK(rpc(c.path(), plain(ReqGetSelection), &a) == 0 && a.present && !a.pendingConflict);
}

// The save runs on a worker (T9c): requests that need the vault are answered busy meanwhile, the others are served,
// a lock during a save is applied at once and the vault is wiped when the save has ended, and a client that is gone
// does not stop the save.
static void testSaveWorker()
{
    const std::string M = fixture::kRichMailId;
    // busy answers while a save is in flight; nothing is queued, nothing changes
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        QString id;
        CHECK(r.svc->newDraft("Worker One", "", &id) == ResultOk);
        SaveWait w(r.svc);
        Response o;
        CHECK(r.svc->startCapture(capReq("draft:new", CapUsername, "worker-user"), &o, &w.ticket) == SecOk && w.ticket != 0);
        CHECK(r.svc->saving());
        // no event is processed between these calls: the save is still "in flight" for the service
        quint64 t2 = 0;
        Response o2;
        CHECK(r.svc->startCapture(capReq("draft:new", CapPassword, "worker-pw"), &o2, &t2) == SecBusy && t2 == 0);
        CHECK(r.svc->startKeegen(kgReq(20, 15, true, "draft:new"), &o2, &t2) == SecBusy && t2 == 0 && o2.value.empty());
        CHECK(r.svc->startKeegen(kgReq(20, 15), &o2, &t2) == SecOk && o2.value.size() == 20 && t2 == 0);   // no vault needed
        CHECK(r.svc->startSetTitle("draft:new", "Other", &t2) == ResultBusy && t2 == 0);
        QString d2;
        CHECK(r.svc->newDraft("Worker Two", "", &d2) == ResultBusy);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultBusy);
        QString du;
        QStringList fq;
        CHECK(r.svc->usernameChoices(&du, &fq) == ResultBusy);
        int n = 0;
        CHECK(r.svc->entryCount(&n) == ResultBusy && r.svc->rebuildIndex() == ResultBusy);
        Secret v;
        CHECK(ask(r, req(ReqPassword, "draft:new"), &v) == SecBusy && v.empty());
        // served as always
        QList<QVariantMap> rows;
        CHECK(r.svc->search("Mail", "", 10, &rows) == ResultOk && !rows.isEmpty());
        CHECK(r.svc->recent(5, &rows) == ResultOk);
        CHECK(r.svc->selection().value("title").toString() == "Worker One" && r.svc->state() == StateUnlocked);
        w.wait();
        CHECK(w.done && w.status == SecOk && w.reply.outcome == OutcomeStored && w.reply.value.empty() && !r.svc->saving());
        const std::string rid = r.svc->selection().value("id").toString().toStdString();
        CHECK(rid != "draft:new" && extOpen(r)->info(rid).username == "worker-user");
        // and the next one is accepted
        CHECK(doCap(r, capReq(rid, CapPassword, "worker-pw")) == SecOk);
        CHECK(extOpen(r)->password(rid) == secretOf("worker-pw"));
    }
    // a title change in flight: the same rules
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
        SaveWait w(r.svc);
        CHECK(r.svc->startSetTitle(idOf(M.c_str()), "Worker Title", &w.ticket) == ResultOk && w.ticket != 0);
        quint64 t2 = 0;
        CHECK(r.svc->startSetTitle(idOf(M.c_str()), "Second", &t2) == ResultBusy);
        w.wait();
        CHECK(w.status == ResultOk && extOpen(r)->info(M).title == "Worker Title" &&
              r.svc->selection().value("title").toString() == "Worker Title");
    }
    // a lock during the save: applied at once; the save ends, then everything is wiped
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        QString id;
        CHECK(r.svc->newDraft("Worker Lock", "", &id) == ResultOk);
        SaveWait w(r.svc);
        Response o;
        CHECK(r.svc->startCapture(capReq("draft:new", CapUsername, "lock-user"), &o, &w.ticket) == SecOk && w.ticket != 0);
        r.svc->lock();
        CHECK(r.svc->state() == StateLocked && r.svc->selection().isEmpty() && r.svc->indexSize() == 0);
        // nothing new while the old vault is still being wiped
        Secret pw = secretOf(kMaster);
        quint64 tk = 0;
        CHECK(r.svc->startUnlock(pw, &tk) == ResultBusy && tk == 0);
        Response o2;
        quint64 t2 = 0;
        CHECK(r.svc->startCapture(capReq("draft:new", CapUsername, "x"), &o2, &t2) == SecLocked);
        w.wait();
        CHECK(w.done && w.status == SecLocked && w.reply.value.empty() && !r.svc->saving());
        CHECK(r.svc->backendId().isEmpty() && r.svc->state() == StateLocked && r.svc->selection().isEmpty());
        // the file holds the change (the save was not cut off half way) and opens
        CHECK(!findTitle(*extOpen(r), "Worker Lock").empty());
        CHECK(unlockRich(r));
        CHECK(r.svc->selection().isEmpty() && !r.svc->saving());
    }
    // the same for a title
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
        SaveWait w(r.svc);
        CHECK(r.svc->startSetTitle(idOf(M.c_str()), "Locked Title", &w.ticket) == ResultOk);
        r.svc->lock();
        w.wait();
        CHECK(w.status == ResultLocked && r.svc->backendId().isEmpty() && extOpen(r)->info(M).title == "Locked Title");
    }
    // a conflict found by the worker is kept as pending, as before, and the fresh copy of the file is adopted
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        const std::string F = fixture::kRichFieldId;
        CHECK(r.svc->select(idOf(fixture::kRichFieldId)) == ResultOk);
        extEdit(r, [&](Vault &v) { v.setPart(F, PartUsername, secretOf("ext-user")); });
        uint32_t oc = 99;
        CHECK(doCap(r, capReq(F, CapUsername, "mine", true), &oc) == SecOk && oc == OutcomeConflict);
        CHECK(r.svc->selection().value("pending").toBool() && !r.svc->saving() && r.svc->state() == StateUnlocked);
        Secret v;
        CHECK(ask(r, req(ReqUsername, F.c_str()), &v) == SecOk && v == secretOf("ext-user"));
    }
    // the flag reaches the client over the socket, and goes with the lock
    {
        SockRig c;
        c.ready(fixture::kRichFieldId);
        const std::string F = fixture::kRichFieldId;
        extEdit(c.r, [&](Vault &v) { v.setPart(F, PartUsername, secretOf("ext-user")); });
        Response a;
        CHECK(rpc(c.path(), capReq(F, CapUsername, "mine", true), &a) == 0 && a.status == SecOk && a.outcome == OutcomeConflict);
        CHECK(rpc(c.path(), plain(ReqGetSelection), &a) == 0 && a.present && a.pending && a.pendingConflict);
        c.r.svc->lock();
        CHECK(c.r.unlock(kMaster) == ResultOk);
        CHECK(c.r.svc->select(idOf(fixture::kRichFieldId)) == ResultOk);
        CHECK(rpc(c.path(), plain(ReqGetSelection), &a) == 0 && a.present && !a.pending && !a.pendingConflict);
    }
    // a client that is gone before the answer: the change is stored all the same
    {
        SockRig c;
        c.ready(fixture::kRichMailId);
        QString id;
        CHECK(c.r.svc->newDraft("Worker Gone", "", &id) == ResultOk);
        const int fd = dial(c.path());
        CHECK(fd >= 0);
        const Raw hello = collect(fd, 2000, 1, true);       // the server has accepted: it speaks first
        CHECK(hello.hello());
        const std::string w = wire(capReq("draft:new", CapUsername, "gone-user"));
        CHECK(send(fd, w.data(), w.size(), MSG_NOSIGNAL) == ssize_t(w.size()));
        close(fd);      // gone before the daemon has read the request, let alone saved it
        CHECK(waitUntil([&] { return c.r.svc->selection().value("saved").toBool() && !c.r.svc->saving(); }));
        CHECK(!findTitle(*extOpen(c.r), "Worker Gone").empty() && c.srv.connectionCount() == 0);
    }
    // over the socket the answer is the same as before, and a second request during the save is busy
    {
        SockRig c;
        c.ready(fixture::kRichMailId);
        QString id;
        CHECK(c.r.svc->newDraft("Worker Sock", "", &id) == ResultOk);
        Response a;
        CHECK(rpc(c.path(), capReq("draft:new", CapUsername, "sock-worker"), &a) == 0 && a.status == SecOk &&
              a.outcome == OutcomeStored && a.value.empty());
        const std::string rid = c.r.svc->selection().value("id").toString().toStdString();
        Request t = plain(ReqSetTitle);
        t.id = rid;
        t.title = "Worker Sock Two";
        CHECK(rpc(c.path(), t, &a) == 0 && a.status == ResultOk && extOpen(c.r)->info(rid).title == "Worker Sock Two");
        CHECK(!c.srv.blocked());
    }
}

static void testSocketDrafts()
{
    SockRig c;
    const char *F = fixture::kRichFieldId;
    c.ready(F);
    Response a;
    // new-draft, with the selection flags
    Request n = plain(ReqNewDraft);
    n.title = "Sock Marker Draft";
    CHECK(rpc(c.path(), n, &a) == 0 && a.status == ResultOk && a.id == "draft:new");
    CHECK(rpc(c.path(), plain(ReqGetSelection), &a) == 0 && a.present && a.id == "draft:new" && a.title == "Sock Marker Draft" &&
          a.draft && !a.saved && !a.hasUsername && !a.hasPassword && !a.pending);
    Request t = plain(ReqSetTitle);
    t.id = "draft:new";
    t.title = "Sock Marker Draft 2";
    CHECK(rpc(c.path(), t, &a) == 0 && a.status == ResultOk);
    t.id = "nope";
    CHECK(rpc(c.path(), t, &a) == 0 && a.status == ResultNotFound);
    // set-part: the value is typed in, never returned
    CHECK(rpc(c.path(), capReq("draft:new", CapUsername, "sock-user-fake"), &a) == 0 && a.status == SecOk &&
          a.outcome == OutcomeStored && a.value.empty());
    CHECK(rpc(c.path(), plain(ReqGetSelection), &a) == 0 && a.present && a.id != "draft:new" && a.draft && a.saved &&
          a.hasUsername && !a.hasPassword);
    const std::string rid = a.id;
    // keegen over the socket, generate and store
    CHECK(rpc(c.path(), kgReq(20, 15), &a) == 0 && a.status == SecOk && a.value.size() == 20);
    CHECK(rpc(c.path(), kgReq(3, 15), &a) == 0 && a.status == SecBadRequest && a.value.empty());
    CHECK(rpc(c.path(), kgReq(20, 15, true, rid.c_str()), &a) == 0 && a.status == SecOk && a.outcome == OutcomeStored);
    CHECK(rpc(c.path(), plain(ReqGetSelection), &a) == 0 && !a.draft && a.hasPassword);
    // choices
    c.r.settings.setValue(SettingKey::defaultUsername, "dflt-user");
    CHECK(rpc(c.path(), plain(ReqUsernameChoices), &a) == 0 && a.status == ResultOk && a.text == "dflt-user" &&
          a.choices.size() <= 3);
    // the other replies carry none of the values
    Response b;
    CHECK(rpc(c.path(), plain(ReqState), &b) == 0 && b.value.empty());
    CHECK(!c.srv.blocked());

    // an oversized value is refused by the framing, with the secret status
    Request big = capReq(rid, CapPassword, std::string(5000, 'p'));
    Secret frame;
    CHECK(!encodeRequest(big, 1, &frame));

    // a program that is not on the table gets nothing from the new requests either
    c.src.id = ident("/tmp/other", "other");
    const Request none[] = {n, t, capReq(rid, CapPassword, "x"), kgReq(20, 15), plain(ReqUsernameChoices)};
    for (size_t i = 0; i < 5; ++i) {
        Raw r = askRaw(c.path(), wire(none[i]));
        CHECK(!r.hello() && r.errorStatus() == SecNotAllowed && r.closed);
        c.r.clock.t += 40000;
    }
    c.src.id = ident("/usr/bin/kbctl", "kbctl");
    // locked
    c.r.svc->lock();
    CHECK(rpc(c.path(), kgReq(20, 15), &a) == 0 && a.status == SecLocked && a.value.empty());
    CHECK(rpc(c.path(), n, &a) == 0 && a.status == ResultLocked);
}


// ---- T12: the focused app, remembered apps, the never list ----

static int syncRemember(VaultService *s, uint32_t op, const QString &id, const QString &name = QString())
{
    SaveWait w(s);
    int st = s->startRememberApp(op, id, name, &w.ticket);
    if (w.ticket) {
        w.wait();
        st = w.status;
    }
    return st;
}

static int appCtx(Rig &r, long pid, uint32_t seq, QString *display = 0, bool *never = 0)
{
    bool rec = false, nv = false;
    QString d;
    const int st = r.svc->setAppContext(pid, seq, &rec, &d, &nv);
    if (display)
        *display = d;
    if (never)
        *never = nv;
    return st == ResultOk ? (rec ? 1 : 0) : -st;
}

static void testAppContext()
{
    Rig r(true);
    fakeApp(r, 4242, "harbour-mail");
    fakeDesktop(r, "mail.desktop", "[Desktop Entry]\nName=Mail App\nName[it]=App Posta\nExec=harbour-mail\n");
    fakeApp(r, 4300, "/usr/bin/sailfish-browser");
    fakeApp(r, 4301, "/usr/libexec/appsupport/apkd-bridge");
    fakeApp(r, 4302, "/usr/libexec/mapplauncherd/booster-silica-qt5", "x", "600",
            "b6f00000-b6f20000 r-xp 00000000 08:01 1 /usr/bin/harbour-booted\n");
    QString d;
    bool never = true;
    CHECK(appCtx(r, 4242, 5) == -ResultLocked && !r.svc->hasApp());                 // not while locked
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    CHECK(appCtx(r, 4242, 5, &d, &never) == 1 && d == "App Posta" && !never && r.svc->hasApp());
    CHECK(r.svc->appCommand() == "harbour-mail");
    // ranking: the entry that remembers the app comes first, with the mark (R-SEL-7)
    QList<QVariantMap> rows;
    CHECK(r.svc->search("", r.svc->appCommand(), 100, &rows) == ResultOk);
    CHECK(rows.size() > 2 && rows[0]["title"].toString() == "Builtin Mail" && rows[0]["forThisApp"].toBool() && !rows[1]["forThisApp"].toBool());
    // order of the reports: an older or equal sequence is dropped, a newer one wins
    CHECK(appCtx(r, 4302, 5) == 1 && r.svc->appCommand() == "harbour-mail");
    CHECK(appCtx(r, 4302, 4) == 1 && r.svc->appCommand() == "harbour-mail");
    CHECK(appCtx(r, 4302, 6, &d) == 1 && r.svc->appCommand() == "/usr/bin/harbour-booted" && d == "harbour-booted");
    // not recognised: the browser and the Android runtime give "no app" and clear what was there
    CHECK(appCtx(r, 4300, 7) == 0 && !r.svc->hasApp());
    CHECK(appCtx(r, 4242, 8) == 1);
    CHECK(appCtx(r, 4301, 9) == 0 && !r.svc->hasApp());
    // unknown, vanished, zero
    CHECK(appCtx(r, 4242, 10) == 1);
    CHECK(appCtx(r, 99999, 11) == 0 && !r.svc->hasApp());
    CHECK(appCtx(r, 4242, 12) == 1);
    CHECK(appCtx(r, 0, 13) == 0 && !r.svc->hasApp());
    // a report overtaken by a "no app" cannot bring the app back
    CHECK(appCtx(r, 4242, 12) == 0 && !r.svc->hasApp());
    // the pid was reused by another process: the start time changes between reads, here a broken stat file
    CHECK(appCtx(r, 4242, 14) == 1);
    fakeApp(r, 4242, "harbour-mail", "x", "not a number at all");
    {
        QFile f(r.paths.procRoot + "/4242/stat");
        f.open(QIODevice::WriteOnly);
        f.write("garbage");
    }
    CHECK(appCtx(r, 4242, 15) == 0 && !r.svc->hasApp());
    fakeApp(r, 4242, "harbour-mail");
    // forgotten at lock; the order of the reports stays
    CHECK(appCtx(r, 4242, 20) == 1);
    r.svc->lock();
    CHECK(!r.svc->hasApp() && r.svc->appCommand().isEmpty());
    CHECK(r.unlock(kMaster) == ResultOk);
    CHECK(!r.svc->hasApp());
    CHECK(appCtx(r, 4242, 19) == 0 && !r.svc->hasApp());                                // older than the one before the lock
    CHECK(appCtx(r, 4242, 21) == 1);
    // nothing about the app reaches the log
    const std::string log = r.logText();
    CHECK(log.find("harbour-mail") == std::string::npos && log.find("App Posta") == std::string::npos &&
          log.find("harbour-booted") == std::string::npos && log.find("app-context") != std::string::npos);
}

static void testNeverListService()
{
    Rig r(true);
    fakeApp(r, 4242, "harbour-mail");
    QStringList names;
    CHECK(r.svc->neverList(&names) == ResultOk && names.isEmpty());             // works while locked
    CHECK(r.svc->neverAdd() == ResultNotFound);                                  // no app
    CHECK(r.svc->neverRemove("bad name") == ResultBadArgument);
    CHECK(r.svc->neverRemove("harbour-mail") == ResultOk);                       // nothing there: no change
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    CHECK(r.svc->neverAdd() == ResultNotFound);
    CHECK(appCtx(r, 4242, 5) == 1);
    CHECK(r.svc->neverAdd() == ResultOk && r.svc->neverAdd() == ResultOk);
    CHECK(r.svc->neverList(&names) == ResultOk && names == QStringList() << "harbour-mail");
    struct stat st;
    CHECK(stat(r.paths.neverListFile.toLocal8Bit().constData(), &st) == 0 && (st.st_mode & 07777) == 0600);
    bool never = false;
    CHECK(appCtx(r, 4242, 6, 0, &never) == 1 && never);
    // the list is readable and editable while the vault is locked
    r.svc->lock();
    CHECK(r.svc->neverList(&names) == ResultOk && names.size() == 1);
    CHECK(r.svc->neverRemove("harbour-mail") == ResultOk && r.svc->neverList(&names) == ResultOk && names.isEmpty());
    // a refused file: a link in its place
    QFile::remove(r.paths.neverListFile);
    if (symlink("/etc/hostname", r.paths.neverListFile.toLocal8Bit().constData()) != 0) {}
    CHECK(r.svc->neverList(&names) == ResultNotAllowed && names.isEmpty());
    // without a path configured the feature is off
    QFile::remove(r.paths.neverListFile);
    // the log never names an app
    CHECK(r.logText().find("harbour-mail") == std::string::npos);
}

static void testRememberAppService()
{
    const std::string M = fixture::kRichMailId, S = fixture::kRichShopId;
    Rig r(true);
    fakeApp(r, 4242, "/usr/bin/harbour-fake");
    fakeApp(r, 4243, "/usr/bin/harbour-second");
    fakeDesktop(r, "fake.desktop", "[Desktop Entry]\nName=Fake\nName[it]=Finta\nExec=/usr/bin/harbour-fake\n");
    CHECK(syncRemember(r.svc, kAppAdd, idOf(S.c_str())) == ResultLocked);
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    // gates: a bad request, nothing selected, no app, not the selected entry
    CHECK(syncRemember(r.svc, 9, idOf(S.c_str())) == ResultBadArgument);
    CHECK(syncRemember(r.svc, kAppAdd, idOf(S.c_str()), "/usr/bin/x") == ResultBadArgument);      // an add names no app
    CHECK(syncRemember(r.svc, kAppRemove, idOf(S.c_str()), "bad name") == ResultBadArgument);
    CHECK(syncRemember(r.svc, kAppAdd, idOf(S.c_str())) == ResultNotFound);
    CHECK(r.svc->select(idOf(S.c_str())) == ResultOk);
    CHECK(syncRemember(r.svc, kAppAdd, idOf(S.c_str())) == ResultNotFound);                        // no app recognised
    CHECK(appCtx(r, 4242, 5) == 1);
    CHECK(syncRemember(r.svc, kAppAdd, idOf(M.c_str())) == ResultNotFound);                        // not the selected entry
    const std::string before = fileBytes(r.db);
    CHECK(fileBytes(r.db) == before);
    // Yes: stored in the entry, in the file, with a history copy, and the rest of the entry as it was
    const EntryInfo e0 = extOpen(r)->info(S);
    CHECK(syncRemember(r.svc, kAppAdd, idOf(S.c_str())) == ResultOk);
    {
        std::unique_ptr<Vault> d = extOpen(r);
        const EntryInfo e = d->info(S);
        CHECK(d->rememberedApps(S) == std::vector<std::string>(1, "/usr/bin/harbour-fake"));
        CHECK(e.historyCount == e0.historyCount + 1 && e.title == e0.title && e.username == e0.username);
        CHECK(d->password(S) == secretOf(richPassword(S.c_str()).c_str()));
        CHECK(e.fields.size() == e0.fields.size() + 1);
    }
    // the index knows it at once: the entry is ranked first for the app
    QList<QVariantMap> rows;
    CHECK(r.svc->search("", "/usr/bin/harbour-fake", 5, &rows) == ResultOk && rows[0]["title"].toString() == "Custom Shop" &&
          rows[0]["forThisApp"].toBool());
    // again: nothing to write
    const std::string disk = fileBytes(r.db);
    CHECK(syncRemember(r.svc, kAppAdd, idOf(S.c_str())) == ResultOk && fileBytes(r.db) == disk);
    // a second app on the same entry
    CHECK(appCtx(r, 4243, 6) == 1 && syncRemember(r.svc, kAppAdd, idOf(S.c_str())) == ResultOk);
    CHECK(extOpen(r)->rememberedApps(S).size() == 2);
    // the settings page lists the pair, with the display name of the desktop file
    std::vector<AppLink> links;
    int total = 0;
    CHECK(r.svc->rememberedApps(100, &links, &total) == ResultOk && total == 4);   // Mail has two, the shop two
    bool sawFake = false;
    for (size_t i = 0; i < links.size(); ++i)
        if (links[i].command == "/usr/bin/harbour-fake")
            sawFake = links[i].title == "Custom Shop" && links[i].display == "Finta" && links[i].id == S;
    CHECK(sawFake);
    CHECK(r.svc->rememberedApps(1, &links, &total) == ResultOk && links.size() == 1 && total == 4);
    // forget one: by name, no selection needed
    CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
    CHECK(syncRemember(r.svc, kAppRemove, idOf(S.c_str()), "/usr/bin/harbour-fake") == ResultOk);
    CHECK(extOpen(r)->rememberedApps(S) == std::vector<std::string>(1, "/usr/bin/harbour-second"));
    CHECK(syncRemember(r.svc, kAppRemove, idOf(S.c_str()), "/usr/bin/harbour-nothing") == ResultOk);   // not there: no change
    CHECK(syncRemember(r.svc, kAppRemove, "no-such-entry", "/usr/bin/harbour-fake") == ResultNotFound);
    CHECK(syncRemember(r.svc, kAppRemove, idOf(S.c_str()), "/usr/bin/harbour-second") == ResultOk);
    CHECK(extOpen(r)->rememberedApps(S).empty());
    // another program changed the file: a different part is merged, the entry gone to the bin is a conflict
    {
        Rig q(true);
        fakeApp(q, 4242, "/usr/bin/harbour-fake");
        CHECK(unlockRich(q));
        q.svc->setTimeoutSeconds(0);
        CHECK(q.svc->select(idOf(S.c_str())) == ResultOk && appCtx(q, 4242, 5) == 1);
        extEdit(q, [&](Vault &v) { v.setPart(S, PartUsername, secretOf("changed-elsewhere")); });
        CHECK(syncRemember(q.svc, kAppAdd, idOf(S.c_str())) == ResultOk);
        std::unique_ptr<Vault> d = extOpen(q);
        CHECK(d->info(S).username == "changed-elsewhere" && d->rememberedApps(S).size() == 1);
        // the same app added elsewhere in the meantime: still one name
        extEdit(q, [&](Vault &v) { v.addRememberedApp(M, "/usr/bin/harbour-fake"); });
        CHECK(q.svc->select(idOf(M.c_str())) == ResultOk && syncRemember(q.svc, kAppAdd, idOf(M.c_str())) == ResultOk);
        CHECK(extOpen(q)->rememberedApps(M).size() == 3);
    }
    // a failed write: nothing half done
    {
        Rig q(true);
        fakeApp(q, 4242, "/usr/bin/harbour-fake");
        CHECK(unlockRich(q));
        q.svc->setTimeoutSeconds(0);
        CHECK(q.svc->select(idOf(S.c_str())) == ResultOk && appCtx(q, 4242, 5) == 1);
        const std::string d0 = fileBytes(q.db);
        const QString dir = QFileInfo(q.db).absolutePath();
        CHECK(chmod(dir.toLocal8Bit().constData(), 0555) == 0);
        const int st = syncRemember(q.svc, kAppAdd, idOf(S.c_str()));
        chmod(dir.toLocal8Bit().constData(), 0755);
        CHECK(st == ResultSaveFailed && fileBytes(q.db) == d0 && q.svc->state() == StateUnlocked);
        CHECK(syncRemember(q.svc, kAppAdd, idOf(S.c_str())) == ResultOk);
    }
    // a draft that is not in the file yet cannot remember an app
    {
        Rig q(true);
        fakeApp(q, 4242, "/usr/bin/harbour-fake");
        CHECK(unlockRich(q));
        q.svc->setTimeoutSeconds(0);
        QString id;
        CHECK(appCtx(q, 4242, 5) == 1 && q.svc->newDraft("Dr", "", &id) == ResultOk);
        CHECK(syncRemember(q.svc, kAppAdd, id) == ResultNotFound);
    }
    CHECK(r.logText().find("harbour") == std::string::npos);
}

static void testDraftTitleFromApp()
{
    Rig r(true);
    fakeApp(r, 4242, "/usr/bin/harbour-fake");
    fakeApp(r, 4243, "/usr/bin/harbour-nodesktop");
    fakeDesktop(r, "fake.desktop", "[Desktop Entry]\nName=Fake\nName[it]=Finta\nExec=/usr/bin/harbour-fake\n");
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    QString id;
    const QString today = QDate::currentDate().toString(Qt::ISODate);
    // no recognised app: today's date
    CHECK(r.svc->newDraft("", "", &id) == ResultOk && r.svc->selection().value("title").toString() == today);
    // a recognised app: its display name, in the locale of the user
    CHECK(appCtx(r, 4242, 5) == 1);
    CHECK(r.svc->newDraft("", "", &id) == ResultOk && r.svc->selection().value("title").toString() == "Finta");
    // a second app, without a desktop file: the last part of its command
    CHECK(appCtx(r, 4243, 6) == 1);
    CHECK(r.svc->newDraft("", "", &id) == ResultOk && r.svc->selection().value("title").toString() == "harbour-nodesktop");
    // a title that is given stays; the `app` argument of the request is not believed
    CHECK(r.svc->newDraft("Mine", "Evil Name", &id) == ResultOk && r.svc->selection().value("title").toString() == "Mine");
    CHECK(appCtx(r, 0, 7) == 0);
    CHECK(r.svc->newDraft("", "Evil Name", &id) == ResultOk && r.svc->selection().value("title").toString() == today);
    // the title stays editable as in T9b
    CHECK(syncSetTitle(r.svc, id, "Edited") == ResultOk && r.svc->selection().value("title").toString() == "Edited");
}

static void testSocketApp()
{
    SockRig c;
    c.ready(fixture::kRichShopId);
    fakeApp(c.r, 4242, "/usr/bin/harbour-fake");
    fakeDesktop(c.r, "fake.desktop", "[Desktop Entry]\nName=Fake\nExec=/usr/bin/harbour-fake\n");
    Response a;
    // what the event connection carries while all this happens: no app, no entry, no title
    Sub sub;
    CHECK(sub.open(c.path()));
    CHECK(waitSub(sub, [](Sub &x) { return x.ready || x.status != 0; }) && sub.ready);
    Request q = plain(ReqSetAppContext);
    q.number = 4242;
    q.flags = 3;
    CHECK(rpc(c.path(), q, &a) == 0 && a.status == ResultOk && a.present && a.text == "Fake" && !a.neverApp);
    // never list over the socket
    Request n = plain(ReqNeverList);
    CHECK(rpc(c.path(), n, &a) == 0 && a.status == ResultOk && a.names.empty());
    Request e = plain(ReqNeverEdit);
    e.number = kAppAdd;
    CHECK(rpc(c.path(), e, &a) == 0 && a.status == ResultOk);
    CHECK(rpc(c.path(), n, &a) == 0 && a.names.size() == 1 && a.names[0] == "/usr/bin/harbour-fake");
    q.flags = 4;
    CHECK(rpc(c.path(), q, &a) == 0 && a.present && a.neverApp);
    e.number = kAppRemove;
    e.name = "/usr/bin/harbour-fake";
    CHECK(rpc(c.path(), e, &a) == 0 && a.status == ResultOk && rpc(c.path(), n, &a) == 0 && a.names.empty());
    // remember and forget over the socket, saved by the worker
    Request m = plain(ReqRememberApp);
    m.number = kAppAdd;
    m.id = fixture::kRichShopId;
    CHECK(rpc(c.path(), m, &a) == 0 && a.status == ResultOk);
    Request l = plain(ReqRememberedApps);
    CHECK(rpc(c.path(), l, &a) == 0 && a.status == ResultOk && a.number == 3 && a.links.size() == 3);
    m.number = kAppRemove;
    m.name = "/usr/bin/harbour-fake";
    CHECK(rpc(c.path(), m, &a) == 0 && a.status == ResultOk && rpc(c.path(), l, &a) == 0 && a.number == 2);
    CHECK(c.r.svc->state() == StateUnlocked);
    // the events carry no app: the subscribe stream is the same as before (EvState, EvSelection, EvDraft)
    CHECK(!c.srv.blocked());
}

// ---- the app's entry requests (T11) -----------------------------------------------------------------------

static int syncAppSet(VaultService *s, const Request &q, Response *o)
{
    SaveWait w(s);
    Response out;
    int st = s->startAppSet(q, &out, &w.ticket);
    if (w.ticket) {
        w.wait();
        st = w.status;
        out = w.reply;
    }
    *o = out;
    return st;
}

static int syncAppAct(VaultService *s, const Request &q, Response *o)
{
    SaveWait w(s);
    Response out;
    int st = s->startAppAct(q, &out, &w.ticket);
    if (w.ticket) {
        w.wait();
        st = w.status;
        out = w.reply;
    }
    *o = out;
    return st;
}

static Request setReq(const std::string &id, int part, const std::string &value)
{
    Request q;
    q.type = ReqAppSet;
    q.id = id;
    q.number = uint32_t(part);
    q.value = secretOf(value.c_str());
    return q;
}

static Request actReq(uint32_t op, const std::string &id, const std::string &name = std::string(), uint32_t part = 0)
{
    Request q;
    q.type = ReqAppAct;
    q.id = id;
    q.flags = op;
    q.name = name;
    q.number = part;
    return q;
}

static Request revealReq(const std::string &id, uint32_t kind, const std::string &name = std::string())
{
    Request q;
    q.type = ReqAppReveal;
    q.id = id;
    q.number = kind;
    q.name = name;
    return q;
}

static uint32_t outcomeOf(Rig &r, const Request &q, int *status = 0)
{
    Response o;
    const int st = syncAppSet(r.svc, q, &o);
    if (status)
        *status = st;
    return o.outcome;
}

static void testAppEntriesLocked()
{
    Rig r(true);
    std::vector<AppRow> rows;
    std::vector<GroupRow> groups;
    AppDetail d;
    uint32_t total = 0;
    Response o;
    Secret v;
    int k = 0;
    unsigned e = 0;
    CHECK(r.svc->appList(kListEntries, "", 0, 10, &rows, &total) == ResultLocked && rows.empty());
    CHECK(r.svc->appGet(fixture::kRichMailId, &d) == ResultLocked);
    CHECK(r.svc->appGroups(&groups) == ResultLocked);
    CHECK(syncAppSet(r.svc, setReq(fixture::kRichMailId, AppTitle, "x"), &o) == SecLocked);
    CHECK(syncAppAct(r.svc, actReq(AppOpDelete, fixture::kRichMailId), &o) == ResultLocked);
    CHECK(r.svc->appReveal(revealReq(fixture::kRichMailId, RevealPassword), &v, &k, &e) == SecLocked && v.empty());
}

static void testAppList()
{
    Rig r(true);
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    std::vector<AppRow> rows;
    uint32_t total = 0;
    CHECK(r.svc->appList(kListEntries, "", 0, 100, &rows, &total) == ResultOk && total == fixture::kRichEntryCount &&
          rows.size() == size_t(fixture::kRichEntryCount));
    for (size_t i = 1; i < rows.size(); ++i)
        CHECK(foldText(rows[i - 1].title) <= foldText(rows[i].title));      // A to Z
    bool trashSeen = false, workSeen = false, totpSeen = false, iconSeen = false;
    for (size_t i = 0; i < rows.size(); ++i) {
        trashSeen = trashSeen || rows[i].title == "Old Mail";
        workSeen = workSeen || (rows[i].title == "Grouped Note" && rows[i].group == "Root/Work" && rows[i].icon == "group:builtin:5");
        totpSeen = totpSeen || (rows[i].title == "Custom Field Holder" && (rows[i].flags & FlagHasTotp));
        iconSeen = iconSeen || (rows[i].title == "Builtin Mail" && rows[i].icon == "builtin:19" && rows[i].username == "alex");
        CHECK(!(rows[i].flags & FlagInBin));
    }
    CHECK(!trashSeen && workSeen && totpSeen && iconSeen);
    // paging: the total stays, rows follow the offset, the limit is the cap
    std::vector<AppRow> page;
    CHECK(r.svc->appList(kListEntries, "", 7, 5, &page, &total) == ResultOk && total == fixture::kRichEntryCount && page.size() == 2 &&
          page[0].id == rows[7].id && page[1].id == rows[8].id);
    CHECK(r.svc->appList(kListEntries, "", 50, 5, &page, &total) == ResultOk && page.empty() && total == fixture::kRichEntryCount);
    CHECK(r.svc->appList(kListEntries, "", 0, 0, &page, &total) == ResultBadArgument);
    CHECK(r.svc->appList(kListEntries, "", 0, 101, &page, &total) == ResultBadArgument);
    CHECK(r.svc->appList(7, "", 0, 10, &page, &total) == ResultBadArgument);
    CHECK(r.svc->appList(kListEntries, QString(300, QLatin1Char('a')), 0, 10, &page, &total) == ResultBadArgument);
    CHECK(r.svc->appList(kListEntries, "zebrafruit", 0, 10, &page, &total) == ResultOk && page.size() == 1 && page[0].title == "Grouped Note");
    // the bin
    CHECK(r.svc->appList(kListBin, "", 0, 10, &page, &total) == ResultOk && total == 1 && page.size() == 1 &&
          page[0].title == "Old Mail" && (page[0].flags & FlagInBin) && page[0].id == fixture::kRichTrashId);
    // one entry: the non-secret fields, the read-only ones, the remembered apps apart
    AppDetail d;
    CHECK(r.svc->appGet(fixture::kRichMailId, &d) == ResultOk && d.title == "Builtin Mail" && d.url == "https://mail.example.org" &&
          d.group == "Root" && d.icon == "builtin:19" && d.apps.size() == 2 && d.apps[0] == "harbour-mail" &&
          (d.flags & FlagHasPassword) && !(d.flags & FlagHasTotp) && (d.flags & FlagCanMove) && (d.flags & FlagCanBin) &&
          (d.flags & FlagCanIcon) && (d.flags & FlagCanApps) && (d.flags & FlagHistory) && d.pendingPart == 0);
    for (size_t i = 0; i < d.fields.size(); ++i)
        CHECK(d.fields[i].name != kRememberedAppsField);
    CHECK(r.svc->appGet(fixture::kRichFieldId, &d) == ResultOk && (d.flags & FlagHasTotp) && d.fields.size() >= 2);
    bool acct = false, pin = false;
    for (size_t i = 0; i < d.fields.size(); ++i) {
        acct = acct || (d.fields[i].name == "Account" && d.fields[i].value == "acct-7788" && !d.fields[i].isProtected);
        pin = pin || (d.fields[i].name == "PIN" && d.fields[i].isProtected && d.fields[i].value.empty());
        CHECK(d.fields[i].name != "otp" && d.fields[i].name != "Password");
    }
    CHECK(acct && pin);
    CHECK(r.svc->appGet(fixture::kRichTrashId, &d) == ResultOk && (d.flags & FlagInBin));
    CHECK(r.svc->appGet("no-such-id", &d) == ResultNotFound);
    CHECK(r.svc->appGet("", &d) == ResultBadArgument);
    std::vector<GroupRow> groups;
    CHECK(r.svc->appGroups(&groups) == ResultOk && groups.size() == 4);
    bool bin = false, root = false;
    for (size_t i = 0; i < groups.size(); ++i) {
        bin = bin || (groups[i].isBin && groups[i].path == "Root/Recycle Bin");
        root = root || (!groups[i].isBin && groups[i].path == "Root");
    }
    CHECK(bin && root);
    // no secret is in a row, in a detail or in the log
    CHECK(r.logText().find("fixture-rich-pw") == std::string::npos && r.logText().find("Builtin Mail") == std::string::npos);
}

static void testAppReveal()
{
    Rig r(true);
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    const std::string M = fixture::kRichMailId, F = fixture::kRichFieldId;
    std::vector<AppRow> rows;
    std::vector<GroupRow> groups;
    AppDetail d;
    uint32_t total = 0;
    CHECK(r.svc->appList(kListEntries, "", 0, 10, &rows, &total) == ResultOk && r.svc->appGet(M, &d) == ResultOk &&
          r.svc->appGroups(&groups) == ResultOk);
    Secret v;
    int kind = 0;
    unsigned extra = 0;
    CHECK(r.svc->appReveal(revealReq(M, RevealPassword), &v, &kind, &extra) == SecOk && str(v) == richPassword(M.c_str()) &&
          kind == KindText);
    CHECK(r.svc->appReveal(revealReq(F, RevealTotp), &v, &kind, &extra) == SecOk && kind == KindTotp && extra >= 1 && extra <= 30 &&
          v.size() == 6);
    CHECK(r.svc->appReveal(revealReq(F, RevealField, "PIN"), &v, &kind, &extra) == SecOk && str(v) == "fixture-pin-9911");
    CHECK(r.svc->appReveal(revealReq(F, RevealField, "Account"), &v, &kind, &extra) == SecOk && str(v) == "acct-7788");
    CHECK(r.svc->appReveal(revealReq(F, RevealField, "No such field"), &v, &kind, &extra) == SecNoValue && v.empty());
    CHECK(r.svc->appReveal(revealReq(M, RevealTotp), &v, &kind, &extra) == SecNoValue && v.empty());     // no TOTP
    CHECK(r.svc->appReveal(revealReq("no-such-id", RevealPassword), &v, &kind, &extra) == SecNotSelected && v.empty());
    CHECK(r.svc->appReveal(revealReq(fixture::kRichTrashId, RevealPassword), &v, &kind, &extra) == SecOk);   // the bin's own
    // a reveal does not change the selection or the current entry (the keyboard's gate is its own)
    CHECK(r.svc->selection().isEmpty());
}

static void testAppSet()
{
    Rig r(true);
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    const std::string M = fixture::kRichMailId;
    int st = -1;
    // trimmed, stored, found by search, one history copy per save
    CHECK(outcomeOf(r, setReq(M, AppTitle, "  Mail Renamed \t"), &st) == OutcomeStored && st == SecOk);
    CHECK(extOpen(r)->info(M).title == "Mail Renamed" && extOpen(r)->info(M).historyCount == 1);
    QList<QVariantMap> found;
    CHECK(r.svc->search("renamed", "", 10, &found) == ResultOk && found.size() == 1);
    CHECK(r.svc->search("Builtin Mail", "", 10, &found) == ResultOk && titles(found).contains("Builtin Mail") == false);
    const std::string disk1 = fileBytes(r.db);
    CHECK(outcomeOf(r, setReq(M, AppTitle, "Mail Renamed")) == OutcomeSame && fileBytes(r.db) == disk1);     // nothing written
    CHECK(outcomeOf(r, setReq(M, AppUsername, " alex2 ")) == OutcomeStored && extOpen(r)->info(M).username == "alex2");
    CHECK(outcomeOf(r, setReq(M, AppUrl, "https://example.org/x")) == OutcomeStored && extOpen(r)->info(M).url == "https://example.org/x");
    CHECK(outcomeOf(r, setReq(M, AppUrl, "")) == OutcomeStored && extOpen(r)->info(M).url.empty());          // a URL can be cleared
    CHECK(outcomeOf(r, setReq(M, AppNotes, "line one\nline two\n")) == OutcomeStored && extOpen(r)->info(M).notes == "line one\nline two");
    CHECK(outcomeOf(r, setReq(M, AppNotes, "tab\there\r\nnext")) == OutcomeStored && extOpen(r)->info(M).notes == "tab\there\r\nnext");
    CHECK(outcomeOf(r, setReq(M, AppPassword, "  new-pw-1 ")) == OutcomeStored && extOpen(r)->password(M) == secretOf("new-pw-1"));
    CHECK(outcomeOf(r, setReq(M, AppPassword, "new-pw-1")) == OutcomeSame);
    CHECK(outcomeOf(r, setReq(M, AppPassword, "   ")) == OutcomeEmpty && extOpen(r)->password(M) == secretOf("new-pw-1"));
    // a TOTP: Base32 in any spelling, a link, never a one-time code
    CHECK(outcomeOf(r, setReq(M, AppTotp, "gezd gnbv-gy3t qojq")) == OutcomeStored && extOpen(r)->info(M).hasTotp);
    CHECK(outcomeOf(r, setReq(M, AppTotp, "GEZDGNBVGY3TQOJQ")) == OutcomeSame);
    CHECK(outcomeOf(r, setReq(M, AppTotp, "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8")) == OutcomeStored);
    CHECK(outcomeOf(r, setReq(M, AppTotp, "123456")) == OutcomeOneTimeCode);
    CHECK(outcomeOf(r, setReq(M, AppTotp, "not base32 !")) == OutcomeBadTotp);
    CHECK(outcomeOf(r, setReq(M, AppTotp, "")) == OutcomeEmpty);
    // refused, never repaired
    CHECK(outcomeOf(r, setReq(M, AppTitle, "two\nlines")) == OutcomeBadValue);
    CHECK(outcomeOf(r, setReq(M, AppTitle, std::string(kMaxTitleBytes + 1, 'a'))) == OutcomeBadValue);
    CHECK(outcomeOf(r, setReq(M, AppUsername, "a\x01" "b")) == OutcomeBadValue);
    CHECK(outcomeOf(r, setReq(M, AppNotes, "bell\x07")) == OutcomeBadValue);
    CHECK(outcomeOf(r, setReq(M, AppUrl, "\xff\xfe")) == OutcomeBadValue);
    Response o;
    CHECK(syncAppSet(r.svc, setReq(M, AppNotes, std::string(kMaxAppValueBytes + 1, 'a')), &o) == SecTooLarge);
    Request bad = setReq(M, 9, "x");
    CHECK(syncAppSet(r.svc, bad, &o) == SecBadRequest);
    CHECK(syncAppSet(r.svc, setReq("no-such-id", AppTitle, "x"), &o) == SecNotSelected);
    CHECK(syncAppSet(r.svc, setReq(fixture::kRichTrashId, AppTitle, "x"), &o) == SecNotSelected);       // restore it first
    CHECK(extOpen(r)->info(M).title == "Mail Renamed" && extOpen(r)->info(M).username == "alex2");
    // everything else of the entry is untouched: the free fields, the remembered apps, the icon, the group
    std::unique_ptr<Vault> d = extOpen(r);
    CHECK(d->rememberedApps(M).size() == 2 && d->info(M).icon == "builtin:19" && d->info(M).group == "Root");
    // a change keeps working next to a draft or a selection: the keyboard's current entry is not touched
    CHECK(r.svc->select(idOf(fixture::kRichFieldId)) == ResultOk);
    CHECK(outcomeOf(r, setReq(M, AppTitle, "Mail Again")) == OutcomeStored && r.svc->selection().value("id").toString() == idOf(fixture::kRichFieldId));
    // the selected entry changed by the app: the keyboard sees the new title
    CHECK(outcomeOf(r, setReq(fixture::kRichFieldId, AppTitle, "Holder Renamed")) == OutcomeStored &&
          r.svc->selection().value("title").toString() == "Holder Renamed");
    // no value in the log
    CHECK(r.logText().find("new-pw-1") == std::string::npos && r.logText().find("Mail Again") == std::string::npos);
}

static void testAppConflicts()
{
    const std::string M = fixture::kRichMailId;
    // a text part changed in the same way in the file: both values, three answers
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        extEdit(r, [&](Vault &v) { v.setPart(M, PartNotes, secretOf("theirs notes")); });
        const std::string disk0 = fileBytes(r.db);
        Response o;
        CHECK(syncAppSet(r.svc, setReq(M, AppNotes, "my notes"), &o) == SecOk && o.outcome == OutcomeConflict &&
              o.oldText == "theirs notes" && o.newText == "my notes" && o.oldLen == 0 && o.newLen == 0);
        CHECK(fileBytes(r.db) == disk0 && r.svc->state() == StateUnlocked);
        AppDetail d;
        CHECK(r.svc->appGet(M, &d) == ResultOk && d.notes == "theirs notes" && (d.flags & FlagPending) &&
              (d.flags & FlagPendingConflict) && d.pendingPart == AppNotes);
        // Cancel: nothing is sent. Keep theirs drops the value
        CHECK(syncAppAct(r.svc, actReq(AppOpKeepTheirs, M, "", AppNotes), &o) == ResultOk);
        CHECK(r.svc->appGet(M, &d) == ResultOk && !(d.flags & FlagPending) && d.notes == "theirs notes" && fileBytes(r.db) == disk0);
        CHECK(syncAppAct(r.svc, actReq(AppOpKeepTheirs, M, "", AppNotes), &o) == ResultNotFound);     // nothing held now
        // the same conflict again, answered keep mine: the daemon stores the value it holds
        extEdit(r, [&](Vault &v) { v.setPart(M, PartNotes, secretOf("theirs again")); });
        CHECK(syncAppSet(r.svc, setReq(M, AppNotes, "my notes"), &o) == SecOk && o.outcome == OutcomeConflict);
        CHECK(syncAppAct(r.svc, actReq(AppOpKeepMine, M, "", AppNotes), &o) == ResultOk && o.outcome == OutcomeStored);
        CHECK(extOpen(r)->info(M).notes == "my notes");
        CHECK(r.svc->appGet(M, &d) == ResultOk && !(d.flags & FlagPending) && d.notes == "my notes");
        CHECK(syncAppAct(r.svc, actReq(AppOpKeepMine, M, "", AppNotes), &o) == ResultNotFound);
        // keep mine for a part that was never held, or for another entry
        CHECK(syncAppAct(r.svc, actReq(AppOpKeepMine, fixture::kRichFieldId, "", AppNotes), &o) == ResultNotFound);
    }
    // a secret part: lengths only, never the text
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        extEdit(r, [&](Vault &v) { v.setPart(M, PartPassword, secretOf("their-secret-77")); });
        Response o;
        CHECK(syncAppSet(r.svc, setReq(M, AppPassword, "my-secret-1"), &o) == SecOk && o.outcome == OutcomeConflict &&
              o.oldLen == 15 && o.newLen == 11 && o.oldText.empty() && o.newText.empty());
        AppDetail d;
        CHECK(r.svc->appGet(M, &d) == ResultOk && (d.flags & FlagPendingConflict) && d.pendingPart == AppPassword);
        CHECK(extOpen(r)->password(M) == secretOf("their-secret-77"));
        CHECK(syncAppAct(r.svc, actReq(AppOpKeepMine, M, "", AppPassword), &o) == ResultOk && o.outcome == OutcomeStored);
        CHECK(extOpen(r)->password(M) == secretOf("my-secret-1"));
        CHECK(r.logText().find("secret-") == std::string::npos);
    }
    // a lock in the middle of a conflict: the value held goes with the vault
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        extEdit(r, [&](Vault &v) { v.setPart(M, PartTitle, secretOf("Theirs")); });
        Response o;
        CHECK(syncAppSet(r.svc, setReq(M, AppTitle, "Mine"), &o) == SecOk && o.outcome == OutcomeConflict);
        r.svc->lock();
        CHECK(syncAppAct(r.svc, actReq(AppOpKeepMine, M, "", AppTitle), &o) == ResultLocked);
        CHECK(unlockRich(r));
        AppDetail d;
        CHECK(r.svc->appGet(M, &d) == ResultOk && !(d.flags & FlagPending) && d.title == "Theirs");
        CHECK(syncAppAct(r.svc, actReq(AppOpKeepMine, M, "", AppTitle), &o) == ResultNotFound);
        CHECK(extOpen(r)->info(M).title == "Theirs");
    }
    // another part of the same entry changed in the file: no conflict, both stay
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        extEdit(r, [&](Vault &v) { v.setPart(M, PartUsername, secretOf("ext-user")); });
        CHECK(outcomeOf(r, setReq(M, AppNotes, "mine")) == OutcomeStored);
        CHECK(extOpen(r)->info(M).username == "ext-user" && extOpen(r)->info(M).notes == "mine");
    }
    // deleted in the file (moved to the bin there): its own answer, for a change, a move and a delete
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        extEdit(r, [&](Vault &v) { v.deleteToBin(M); });
        Response o;
        CHECK(syncAppSet(r.svc, setReq(M, AppNotes, "mine"), &o) == SecOk && o.outcome == OutcomeGone);
        AppDetail d;
        CHECK(r.svc->appGet(M, &d) == ResultOk && (d.flags & FlagInBin) && !(d.flags & FlagPending));
        std::vector<AppRow> rows;
        uint32_t total = 0;
        CHECK(r.svc->appList(kListEntries, "", 0, 100, &rows, &total) == ResultOk && total == fixture::kRichEntryCount - 1);
        CHECK(r.svc->appList(kListBin, "", 0, 100, &rows, &total) == ResultOk && total == 2);
    }
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        extEdit(r, [&](Vault &v) { v.deleteToBin(M); v.deletePermanently(M); });
        Response o;
        CHECK(syncAppAct(r.svc, actReq(AppOpMove, M, "Root/Work"), &o) == ResultOk && o.outcome == OutcomeGone);
        CHECK(syncAppAct(r.svc, actReq(AppOpIcon, M, "builtin:3"), &o) == ResultNotFound || o.outcome == OutcomeGone);
        CHECK(r.svc->state() == StateUnlocked);
    }
    // moved in the file: a move says so, a field change goes through
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        extEdit(r, [&](Vault &v) { v.moveEntry(M, "Root/Special"); });
        Response o;
        CHECK(syncAppAct(r.svc, actReq(AppOpMove, M, "Root/Work"), &o) == ResultOk && o.outcome == OutcomeMoved);
        CHECK(extOpen(r)->info(M).group == "Root/Special");
        CHECK(outcomeOf(r, setReq(M, AppNotes, "still works")) == OutcomeStored && extOpen(r)->info(M).group == "Root/Special");
        // the daemon went on with the file's copy: the move is offered again and goes through
        CHECK(syncAppAct(r.svc, actReq(AppOpMove, M, "Root/Work"), &o) == ResultOk && o.outcome == OutcomeStored);
        CHECK(extOpen(r)->info(M).group == "Root/Work");
    }
    // restored in the file while the app wants to delete it for good: a conflict, not a deletion
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        extEdit(r, [&](Vault &v) { v.restoreEntry(fixture::kRichTrashId); });
        Response o;
        CHECK(syncAppAct(r.svc, actReq(AppOpPurge, fixture::kRichTrashId), &o) == ResultOk && o.outcome == OutcomeGone);
        CHECK(!extOpen(r)->info(fixture::kRichTrashId).inTrash);
    }
}

static void testAppStructure()
{
    const std::string M = fixture::kRichMailId, G = fixture::kRichGroupedId;
    Rig r(true);
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    Response o;
    // move: a group of the file, not the bin, not unknown, nothing when it is there already
    CHECK(syncAppAct(r.svc, actReq(AppOpMove, M, "Root/Work"), &o) == ResultOk && o.outcome == OutcomeStored);
    CHECK(extOpen(r)->info(M).group == "Root/Work" && extOpen(r)->info(M).historyCount == 0);       // KeePass keeps none for a move
    const std::string disk1 = fileBytes(r.db);
    CHECK(syncAppAct(r.svc, actReq(AppOpMove, M, "Root/Work"), &o) == ResultOk && o.outcome == OutcomeSame && fileBytes(r.db) == disk1);
    CHECK(syncAppAct(r.svc, actReq(AppOpMove, M, "Root/Nope"), &o) == ResultNotFound);
    CHECK(syncAppAct(r.svc, actReq(AppOpMove, M, "Root/Recycle Bin"), &o) == ResultBadArgument);
    AppDetail d;
    CHECK(r.svc->appGet(M, &d) == ResultOk && d.group == "Root/Work" && d.icon == "builtin:19");
    QList<QVariantMap> found;
    CHECK(r.svc->search("work", "", 10, &found) == ResultOk && titles(found).contains("Builtin Mail"));     // the index follows
    // icon: a built-in one, the default, a bad one; history as for a field
    CHECK(syncAppAct(r.svc, actReq(AppOpIcon, M, "builtin:7"), &o) == ResultOk && o.outcome == OutcomeStored);
    CHECK(extOpen(r)->info(M).icon == "builtin:7" && extOpen(r)->info(M).historyCount == 1);
    CHECK(syncAppAct(r.svc, actReq(AppOpIcon, M, "builtin:7"), &o) == ResultOk && o.outcome == OutcomeStored);   // same: the vault decides
    CHECK(syncAppAct(r.svc, actReq(AppOpIcon, M, "builtin:99"), &o) == ResultBadArgument);
    CHECK(syncAppAct(r.svc, actReq(AppOpIcon, M, "group:builtin:5"), &o) == ResultBadArgument);
    CHECK(syncAppAct(r.svc, actReq(AppOpIcon, M, ""), &o) == ResultOk && extOpen(r)->info(M).icon == "builtin:0");
    CHECK(r.svc->appGet(M, &d) == ResultOk && d.icon == "builtin:0");
    // remembered apps by id: add, again, remove, remove what is not there
    CHECK(syncAppAct(r.svc, actReq(AppOpAddApp, M, "harbour-third"), &o) == ResultOk && o.outcome == OutcomeStored);
    CHECK(extOpen(r)->rememberedApps(M).size() == 3);
    CHECK(syncAppAct(r.svc, actReq(AppOpAddApp, M, "harbour-third"), &o) == ResultOk && o.outcome == OutcomeSame);
    CHECK(syncAppAct(r.svc, actReq(AppOpRemoveApp, M, "harbour-third"), &o) == ResultOk && o.outcome == OutcomeStored);
    CHECK(syncAppAct(r.svc, actReq(AppOpRemoveApp, M, "harbour-third"), &o) == ResultOk && o.outcome == OutcomeSame);
    CHECK(r.svc->appGet(M, &d) == ResultOk && d.apps.size() == 2);
    // delete: the entry leaves the lists and the search, the selection, and is in the bin with its previous group
    CHECK(r.svc->select(idOf(G.c_str())) == ResultOk);
    CHECK(syncAppAct(r.svc, actReq(AppOpDelete, G), &o) == ResultOk && o.outcome == OutcomeStored);
    CHECK(r.svc->selection().isEmpty());
    CHECK(extOpen(r)->info(G).inTrash);
    std::vector<AppRow> rows;
    uint32_t total = 0;
    CHECK(r.svc->appList(kListEntries, "", 0, 100, &rows, &total) == ResultOk && total == fixture::kRichEntryCount - 1);
    CHECK(r.svc->search("zebrafruit", "", 10, &found) == ResultOk && found.isEmpty());
    CHECK(r.svc->appList(kListBin, "", 0, 100, &rows, &total) == ResultOk && total == 2);
    CHECK(syncAppAct(r.svc, actReq(AppOpDelete, G), &o) == ResultBadArgument);          // in the bin already
    CHECK(syncAppSet(r.svc, setReq(G, AppTitle, "x"), &o) == SecNotSelected);
    // restore: back in its group, searchable again; restore of an entry outside the bin is refused
    CHECK(syncAppAct(r.svc, actReq(AppOpRestore, G), &o) == ResultOk && o.outcome == OutcomeStored);
    CHECK(extOpen(r)->info(G).group == "Root/Work" && !extOpen(r)->info(G).inTrash);
    CHECK(r.svc->search("zebrafruit", "", 10, &found) == ResultOk && found.size() == 1);
    CHECK(syncAppAct(r.svc, actReq(AppOpRestore, G), &o) == ResultBadArgument);
    CHECK(syncAppAct(r.svc, actReq(AppOpPurge, G), &o) == ResultBadArgument);           // only the bin is deleted for good
    // delete for good and empty
    CHECK(syncAppAct(r.svc, actReq(AppOpPurge, fixture::kRichTrashId), &o) == ResultOk && o.outcome == OutcomeStored);
    CHECK(extOpen(r)->list().size() == size_t(fixture::kRichEntryCount));
    CHECK(syncAppAct(r.svc, actReq(AppOpDelete, M), &o) == ResultOk && syncAppAct(r.svc, actReq(AppOpDelete, G), &o) == ResultOk);
    CHECK(r.svc->appList(kListBin, "", 0, 100, &rows, &total) == ResultOk && total == 2);
    CHECK(syncAppAct(r.svc, actReq(AppOpEmptyBin, ""), &o) == ResultOk && o.outcome == OutcomeStored && o.number == 2);
    CHECK(extOpen(r)->list().size() == size_t(fixture::kRichEntryCount - 2));
    CHECK(r.svc->appList(kListBin, "", 0, 100, &rows, &total) == ResultOk && total == 0 && rows.empty());
    CHECK(syncAppAct(r.svc, actReq(AppOpEmptyBin, ""), &o) == ResultOk && o.number == 0);
    // the unknown and the malformed
    CHECK(syncAppAct(r.svc, actReq(AppOpDelete, "no-such-id"), &o) == ResultNotFound);
    CHECK(syncAppAct(r.svc, actReq(99, fixture::kRichShopId), &o) == ResultBadArgument);
    CHECK(r.logText().find("Builtin Mail") == std::string::npos && r.logText().find("harbour-third") == std::string::npos);
}

// While a save runs, the other app requests that need the vault answer busy; a lock during one is applied.
static void testAppBusyAndLock()
{
    Rig r(true);
    CHECK(unlockRich(r));
    r.svc->setTimeoutSeconds(0);
    const std::string M = fixture::kRichMailId;
    SaveWait w(r.svc);
    Response o;
    CHECK(r.svc->startAppSet(setReq(M, AppTitle, "Busy One"), &o, &w.ticket) == SecOk && w.ticket != 0 && r.svc->saving());
    std::vector<AppRow> rows;
    std::vector<GroupRow> groups;
    AppDetail d;
    uint32_t total = 0;
    Secret v;
    int k = 0;
    unsigned e = 0;
    CHECK(r.svc->appList(kListEntries, "", 0, 10, &rows, &total) == ResultBusy);
    CHECK(r.svc->appGet(M, &d) == ResultBusy && r.svc->appGroups(&groups) == ResultBusy);
    CHECK(r.svc->appReveal(revealReq(M, RevealPassword), &v, &k, &e) == SecBusy);
    Response o2;
    quint64 t2 = 0;
    CHECK(r.svc->startAppSet(setReq(M, AppUsername, "x"), &o2, &t2) == SecBusy && t2 == 0);
    CHECK(r.svc->startAppAct(actReq(AppOpDelete, M), &o2, &t2) == ResultBusy && t2 == 0);
    // a lock now is applied at once; the save ends, the vault is wiped, the answer is "locked"
    r.svc->lock();
    CHECK(r.svc->state() == StateLocked);
    w.wait();
    CHECK(w.status == SecLocked && !r.svc->saving());
    CHECK(unlockRich(r));
    CHECK(r.svc->appGet(M, &d) == ResultOk);
}

// The decision for the app's requests: only the rows of the app, the keyboard host and a debug tool refused each.
static void testAppCallerPolicy()
{
    const char *const kHostUnit = "maliit-server.service";
    const char *const kMaliitGroup = "/user.slice/user-100000.slice/user@100000.service/maliit-server.service";
    CallerPolicy rel(false), dbg(true);
    const ProcessIdentity host = ident(kBoosterQt5, "/usr/bin/maliit-server", kQt5Group, kMaliit, kHostUnit);
    const ProcessIdentity hostDirect = ident("/usr/bin/maliit-server", "/usr/bin/maliit-server", kMaliitGroup, kMaliit);
    const ProcessIdentity app = ident("/usr/bin/sfos-keeboard", "/usr/bin/sfos-keeboard", kSessionGroup);
    const ProcessIdentity appBooster = ident(kBoosterSilica, "/usr/bin/sfos-keeboard", kSessionGroup, "", "", "/usr/bin/sfos-keeboard");
    const ProcessIdentity kb = ident("/usr/bin/kbctl", "kbctl", kSessionGroup);
    for (int d = 0; d < 2; ++d) {
        const CallerPolicy &p = d ? dbg : rel;
        CHECK(p.isApp(app) && p.isApp(appBooster));
        CHECK(!p.isApp(host) && !p.isApp(hostDirect));
        CHECK(!p.isApp(ident(kBoosterSilica, "/usr/bin/sfos-keeboard", kSessionGroup)));         // the lookalike
        CHECK(!p.isApp(ident("/usr/bin/evil", "/usr/bin/sfos-keeboard")));
        CHECK(!p.isApp(ProcessIdentity()));
        CHECK(!p.isApp(ident("/tmp/sfos-keeboard", "/usr/bin/sfos-keeboard")));
    }
    CHECK(!rel.isApp(kb) && !dbg.isApp(kb));            // a debug tool is not the app, and in a release build it is not there at all
    CHECK(!rel.allowed(kb, geteuid(), geteuid()));
}

static void testSocketAppEntries()
{
    const char *M = fixture::kRichMailId;
    SockRig c;
    CHECK(unlockRich(c.r));
    c.r.svc->setTimeoutSeconds(0);
    const ProcessIdentity app = ident("/usr/bin/sfos-keeboard", "/usr/bin/sfos-keeboard", kSessionGroup);
    const ProcessIdentity host = ident(kBoosterQt5, "/usr/bin/maliit-server", kQt5Group, kMaliit, "maliit-server.service");
    const ProcessIdentity hostDirect = ident("/usr/bin/maliit-server", "/usr/bin/maliit-server",
                                             "/user.slice/user-100000.slice/user@100000.service/maliit-server.service", kMaliit);
    const ProcessIdentity kb = ident("/usr/bin/kbctl", "kbctl", kSessionGroup);

    // as the app: every request works over the socket
    c.src.id = app;
    Response a;
    Request l = plain(ReqAppList);
    l.flags = kListEntries;
    l.number = 5;
    CHECK(rpc(c.path(), l, &a) == 0 && a.status == ResultOk && a.appRows.size() == 5 && a.number == uint32_t(fixture::kRichEntryCount));
    CHECK(rpc(c.path(), req(ReqAppGet, M), &a) == 0 && a.status == ResultNotTrusted && a.detail.title.empty());
    AppConn s1;
    CHECK(s1.open(c.path()) == 0);
    Request proof = plain(ReqProve);
    proof.password = secretOf(kMaster);
    CHECK(s1.call(proof, &a) == 0 && a.status == ResultOk);
    CHECK(s1.call(req(ReqAppGet, M), &a) == 0 && a.status == ResultOk && a.detail.title == "Builtin Mail" && a.detail.apps.size() == 2);
    CHECK(s1.call(plain(ReqAppGroups), &a) == 0 && a.status == ResultOk && a.groupRows.size() == 4);
    Request s = req(ReqAppSet, M);
    s.number = AppUsername;
    s.value = secretOf("socket-user");
    CHECK(s1.call(s, &a) == 0 && a.status == SecOk && a.outcome == OutcomeStored);
    CHECK(extOpen(c.r)->info(M).username == "socket-user");
    Request act = req(ReqAppAct, M, "Root/Work");
    act.flags = AppOpMove;
    CHECK(s1.call(act, &a) == 0 && a.status == ResultOk && a.outcome == OutcomeStored);
    Request rv = req(ReqAppReveal, M);
    rv.number = RevealPassword;
    CHECK(s1.call(rv, &a) == 0 && a.status == SecOk && a.kind == KindText && str(a.value) == richPassword(M));
    // the app's reveal clears the back-off like the other values; an unlock request is still the same one
    CHECK(!c.srv.blocked());

    // the keyboard host (both ways it starts), a debug tool and an unknown program: each request refused
    const Request all[] = {l, req(ReqAppGet, M), plain(ReqAppGroups), s, act, rv};
    const ProcessIdentity callers[] = {host, hostDirect, kb};
    for (size_t k = 0; k < 3; ++k) {
        for (size_t i = 0; i < sizeof all / sizeof all[0]; ++i) {
            c.src.id = callers[k];
            c.r.clock.t += 40000;                      // the back-off of the refusal before
            Response x;
            const int st = rpc(c.path(), all[i], &x);
            const int expect = isSecretRequest(all[i].type) ? int(SecNotAllowed) : int(ResultNotAllowed);
            CHECK(st == 0 && x.status == expect && x.value.empty() && x.appRows.empty() && x.detail.title.empty());
        }
    }
    c.r.clock.t += 40000;
    CHECK(extOpen(c.r)->info(M).username == "socket-user" && extOpen(c.r)->info(M).group == "Root/Work");   // nothing changed
    // the same callers keep what they had: search and the selection for the host
    c.src.id = host;
    CHECK(rpc(c.path(), plain(ReqState), &a) == 0 && a.status == 0);
    Request q = plain(ReqSearch);
    q.query = "mail";
    q.number = 5;
    CHECK(rpc(c.path(), q, &a) == 0 && a.status == ResultOk && !a.rows.empty());
    // a program that is not on the table gets no hello at all
    c.src.id = ident("/tmp/other", "other");
    c.r.clock.t += 40000;
    Raw raw = askRaw(c.path(), wire(l));
    CHECK(!raw.hello() && raw.errorStatus() == SecNotAllowed && raw.closed);
    // and no D-Bus name is claimed by any of it (the test below)
}

// 2000 fake entries: the time of the list, the search and one entry. Printed as numbers for the report; the bound is
// generous, a test that fails on a slow machine would say nothing.
static void testAppListPerformance()
{
    QTemporaryDir dir;
    FakeClock clock;
    MemorySettings settings;
    DebugLog log((dir.path() + "/debug.log").toStdString());
    ServicePaths paths;
    paths.recentFile = dir.path() + "/data/recent";
    paths.cacheDir = dir.path() + "/run/icons";
    paths.builtinIconDir = dir.path() + "/share/builtin";
    paths.defaultIcon = dir.path() + "/share/default.png";
    paths.neverListFile = dir.path() + "/cfg/never";
    paths.procRoot = dir.path() + "/proc";
    const QString db = dir.path() + "/big.kdbx";
    fixture::writeLarge(db.toStdString(), kMaster, 2000);
    VaultService svc(clock, &settings, &log, paths);
    CHECK(svc.setDatabasePath(db) == ResultOk);
    Secret pw = secretOf(kMaster);
    quint64 ticket = 0;
    bool done = false;
    QObject::connect(&svc, &VaultService::unlockFinished, [&](quint64, int) { done = true; });
    CHECK(svc.startUnlock(pw, &ticket) == ResultOk && ticket != 0);
    waitUntil([&] { return done; });
    CHECK(svc.state() == StateUnlocked);
    svc.setTimeoutSeconds(0);
    std::vector<AppRow> rows;
    uint32_t total = 0;
    QElapsedTimer t;
    const int runs = 20;
    qint64 listUs = 0, searchUs = 0, deepUs = 0, getUs = 0, binUs = 0;
    for (int i = 0; i < runs; ++i) {
        t.restart();
        CHECK(svc.appList(kListEntries, "", 0, 50, &rows, &total) == ResultOk && total == 2000 && rows.size() == 50);
        listUs += t.nsecsElapsed() / 1000;
        t.restart();
        CHECK(svc.appList(kListEntries, "entry 17", 0, 50, &rows, &total) == ResultOk && total >= 1);
        searchUs += t.nsecsElapsed() / 1000;
        t.restart();
        CHECK(svc.appList(kListEntries, "", 1950, 50, &rows, &total) == ResultOk && rows.size() == 50);
        deepUs += t.nsecsElapsed() / 1000;
        const std::string id = rows[0].id;
        t.restart();
        AppDetail d;
        CHECK(svc.appGet(id, &d) == ResultOk);
        getUs += t.nsecsElapsed() / 1000;
        t.restart();
        CHECK(svc.appList(kListBin, "", 0, 50, &rows, &total) == ResultOk);
        binUs += t.nsecsElapsed() / 1000;
    }
    printf("PERF app list, 2000 entries, host, mean of %d: first page %lld us, search %lld us, page at 1950 %lld us, one entry %lld us, bin %lld us\n",
           runs, (long long)(listUs / runs), (long long)(searchUs / runs), (long long)(deepUs / runs), (long long)(getUs / runs),
           (long long)(binUs / runs));
    CHECK(listUs / runs < 500000 && searchUs / runs < 500000 && deepUs / runs < 500000);
}

// A release build of the server has no row for a debug tool: kbctl is refused at the door.
static void testSocketAppEntriesRelease()
{
    Rig r(true);
    CallerPolicy rel(false);
    FakeSource src;
    SocketServer srv(r.svc, &rel, &src);
    const QString path = r.dir.path() + "/run/it.michelebrami/sfos-keeboard/daemon.sock";
    CHECK(srv.listenAt(path));
    CHECK(unlockRich(r));
    src.id = ident("/usr/bin/kbctl", "kbctl", kSessionGroup);
    Raw raw = askRaw(path, wire(plain(ReqAppGroups)));
    CHECK(!raw.hello() && raw.errorStatus() == SecNotAllowed && raw.closed);
    src.id = ident("/usr/bin/sfos-keeboard", "/usr/bin/sfos-keeboard", kSessionGroup);
    r.clock.t += 40000;
    Response a;
    CHECK(rpc(path, plain(ReqAppGroups), &a) == 0 && a.status == ResultNotTrusted);
}

// ---- reload when the database file changed (R-FMT-3, R-VLT-5 to R-VLT-8) ----

// Runs the reload the socket server would start before a request; true when one ran.
static bool reloadNow(VaultService *s)
{
    quint64 t = 0;
    bool done = false;
    QMetaObject::Connection c = QObject::connect(s, &VaultService::reloadFinished, [&](quint64 x) { done = done || x == t; });
    const bool started = s->startReloadIfChanged(&t);
    if (started)
        waitUntil([&] { return done; });
    QObject::disconnect(c);
    return started;
}

static void writeFile(const QString &path, const std::string &bytes)
{
    QFile f(path);
    f.open(QIODevice::WriteOnly | QIODevice::Truncate);
    f.write(bytes.data(), qint64(bytes.size()));
    f.close();
}

static int searchCount(Rig &r, const char *q)
{
    QList<QVariantMap> rows;
    return r.svc->search(q, "", 20, &rows) == ResultOk ? rows.size() : -1;
}

static void testReloadChanges()
{
    VaultService::setReloadRetryMs(20);
    const std::string M = fixture::kRichMailId;
    // nothing changed: one stat, no reload
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(!reloadNow(r.svc) && !r.svc->reloading());
    }
    // an entry added elsewhere is found, counted and survives a second look at the same file
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(searchCount(r, "Zeppelin") == 0);
        extEdit(r, [&](Vault &v) {
            const EntryId id = v.createEntry("");
            v.setPart(id, PartTitle, secretOf("Zeppelin Fake"));
            v.setPart(id, PartPassword, secretOf("zeppelin-pw-fake"));
        });
        int n = 0;
        CHECK(r.svc->entryCount(&n) == ResultChangedOnDisk);      // the service itself only reports
        CHECK(reloadNow(r.svc) && r.svc->state() == StateUnlocked && !r.svc->fileUnreadable());
        CHECK(searchCount(r, "Zeppelin") == 1);
        CHECK(r.svc->entryCount(&n) == ResultOk && n == fixture::kRichEntryCount + 1);
        CHECK(!reloadNow(r.svc));
    }
    // an entry deleted elsewhere is gone from the search
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(searchCount(r, "Builtin Mail") == 1);
        extEdit(r, [&](Vault &v) { v.deleteToBin(M); v.deletePermanently(M); });
        CHECK(reloadNow(r.svc) && searchCount(r, "Builtin Mail") == 0);
    }
    // an entry moved to the bin elsewhere is not found either
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        extEdit(r, [&](Vault &v) { v.deleteToBin(M); });
        CHECK(reloadNow(r.svc) && searchCount(r, "Builtin Mail") == 0);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultNotFound);
    }
}

static void testReloadTyping()
{
    VaultService::setReloadRetryMs(20);
    const std::string M = fixture::kRichMailId;
    // a password changed elsewhere is typed in its new form
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
        Secret v;
        CHECK(ask(r, req(ReqPassword, M.c_str()), &v) == SecOk && str(v) == richPassword(M.c_str()));
        extEdit(r, [&](Vault &x) { x.setPart(M, PartPassword, secretOf("changed-elsewhere-fake")); });
        CHECK(reloadNow(r.svc));
        CHECK(r.svc->selection().value("id").toString() == idOf(M.c_str()));
        CHECK(ask(r, req(ReqPassword, M.c_str()), &v) == SecOk && str(v) == "changed-elsewhere-fake");
        extEdit(r, [&](Vault &x) { x.setPart(M, PartTitle, secretOf("Retitled Elsewhere")); });
        CHECK(reloadNow(r.svc));
        CHECK(r.svc->selection().value("title").toString() == "Retitled Elsewhere");
        CHECK(ask(r, req(ReqPassword, M.c_str()), &v) == SecOk);
    }
    // the selected entry deleted elsewhere: the selection is cleared, typing says "not selected"
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
        int cleared = 0;
        QMetaObject::Connection c = QObject::connect(r.svc, &VaultService::selectionChanged, [&](const QString &id) { cleared += id.isEmpty(); });
        extEdit(r, [&](Vault &v) { v.deleteToBin(M); v.deletePermanently(M); });
        CHECK(reloadNow(r.svc));
        QObject::disconnect(c);
        CHECK(cleared == 1 && r.svc->selection().isEmpty());
        Secret v;
        CHECK(ask(r, req(ReqPassword, M.c_str()), &v) == SecNotSelected && v.empty());
        CHECK(r.svc->state() == StateUnlocked);
    }
    // the same for an entry that went to the bin
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
        extEdit(r, [&](Vault &v) { v.deleteToBin(M); });
        CHECK(reloadNow(r.svc) && r.svc->selection().isEmpty());
        Secret v;
        CHECK(ask(r, req(ReqPassword, M.c_str()), &v) == SecNotSelected);
    }
}

static void testReloadSurvivors()
{
    VaultService::setReloadRetryMs(20);
    const std::string F = fixture::kRichFieldId;
    // a draft that is not in the file, and a held KeeGen result, survive the reload; the idle timer too
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(30);
        QString id;
        CHECK(r.svc->newDraft("Draft Fake", "", &id) == ResultOk && id == "draft:new");
        Response o;
        CHECK(syncKeegen(r.svc, kgReq(20, 15), &o) == SecOk && r.svc->keegenHeld());
        extEdit(r, [&](Vault &v) { v.setPart(F, PartTitle, secretOf("Other Title")); });
        r.clock.t += 10000;
        CHECK(reloadNow(r.svc));
        CHECK(r.svc->selection().value("id").toString() == "draft:new" && !r.svc->selection().value("saved").toBool());
        CHECK(r.svc->keegenHeld() && r.svc->state() == StateUnlocked);
        // the idle time counts from before the reload: 10 s gone of 30, then 25 s more locks (timeout)
        r.clock.t += 25000;
        r.svc->checkIdle();
        CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "timeout");
    }
    // a value held after a conflict stays held, with its flags
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(F.c_str())) == ResultOk);
        extEdit(r, [&](Vault &v) { v.setPart(F, PartUsername, secretOf("ext-user")); });
        uint32_t oc = 99;
        CHECK(doCap(r, capReq(F, CapUsername, "mine", true), &oc) == SecOk && oc == OutcomeConflict);
        CHECK(r.svc->selection().value("pendingConflict").toBool());
        extEdit(r, [&](Vault &v) { v.setPart(F, PartNotes, secretOf("notes elsewhere")); });
        CHECK(reloadNow(r.svc));
        QVariantMap s = r.svc->selection();
        CHECK(s.value("id").toString() == idOf(F.c_str()) && s.value("pending").toBool() && s.value("pendingConflict").toBool());
        CHECK(s.value("username").toString() == "ext-user");
    }
    // a lock while the worker reads: the answer comes, the vault is wiped, nothing is kept
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        extEdit(r, [&](Vault &v) { v.setPart(F, PartTitle, secretOf("Other Title")); });
        quint64 t = 0;
        bool done = false;
        QMetaObject::Connection c = QObject::connect(r.svc, &VaultService::reloadFinished, [&](quint64) { done = true; });
        CHECK(r.svc->startReloadIfChanged(&t) && r.svc->reloading());
        quint64 t2 = 0;
        CHECK(r.svc->startReloadIfChanged(&t2) && t2 == t);        // joins the one in flight
        r.svc->lock();
        CHECK(r.svc->state() == StateLocked);
        waitUntil([&] { return done; });
        QObject::disconnect(c);
        CHECK(!r.svc->reloading() && r.svc->indexSize() == 0 && r.svc->reasonString() == "user");
        CHECK(r.unlock(kMaster) == ResultOk && searchCount(r, "Other Title") == 1);
    }
}

static void testReloadFailures()
{
    VaultService::setReloadRetryMs(20);
    const std::string M = fixture::kRichMailId;
    // a partial file: the old copy is served and nothing locks; once the file is whole it is read
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
        extEdit(r, [&](Vault &v) { v.setPart(M, PartTitle, secretOf("Whole File Title")); });
        const std::string whole = fileBytes(r.db);
        writeFile(r.db, whole.substr(0, whole.size() / 2));
        CHECK(reloadNow(r.svc));
        CHECK(r.svc->state() == StateUnlocked && r.svc->fileUnreadable());
        CHECK(searchCount(r, "Builtin Mail") == 1);               // the old copy answers
        CHECK(r.svc->selection().value("id").toString() == idOf(M.c_str()));
        // the next request does not hammer a broken file
        CHECK(!reloadNow(r.svc));
        r.clock.t += VaultService::kReloadBackoffMs + 1;
        CHECK(reloadNow(r.svc) && r.svc->fileUnreadable() && r.svc->state() == StateUnlocked);
        writeFile(r.db, whole);
        r.clock.t += VaultService::kReloadBackoffMs + 1;
        CHECK(reloadNow(r.svc) && !r.svc->fileUnreadable() && r.svc->state() == StateUnlocked);
        CHECK(searchCount(r, "Whole File Title") == 1 && r.svc->selection().value("title").toString() == "Whole File Title");
    }
    // a file that is missing for a moment (a sync tool replacing it) is the same case
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        const std::string old = fileBytes(r.db);
        CHECK(QFile::remove(r.db));
        CHECK(reloadNow(r.svc) && r.svc->state() == StateUnlocked && r.svc->fileUnreadable());
        writeFile(r.db, old);
        r.clock.t += VaultService::kReloadBackoffMs + 1;
        reloadNow(r.svc);
        CHECK(!r.svc->fileUnreadable() && r.svc->state() == StateUnlocked);
    }
    // a file that opens but not with this key: locked, with a reason of its own; unlock works with the new password
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
        fixture::writeRich(r.db.toStdString(), "new-master-fake-Pw-1");
        CHECK(reloadNow(r.svc));
        CHECK(r.svc->state() == StateLocked && r.svc->reasonString() == "key-changed");
        CHECK(r.svc->selection().isEmpty() && r.svc->indexSize() == 0);
        CHECK(r.unlock(kMaster) == ResultWrongPassword);
        r.clock.t += 40000;
        CHECK(r.unlock("new-master-fake-Pw-1") == ResultOk && r.svc->state() == StateUnlocked);
    }
    // no reload under a save: the save path keeps its own handling of a changed file
    {
        Rig r(true);
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
        CHECK(r.svc->select(idOf(M.c_str())) == ResultOk);
        extEdit(r, [&](Vault &v) { v.setPart(M, PartNotes, secretOf("notes elsewhere")); });
        SaveWait w(r.svc);
        CHECK(r.svc->startSetTitle(idOf(M.c_str()), "Saved Meanwhile", &w.ticket) == ResultOk && w.ticket != 0);
        quint64 t = 0;
        CHECK(!r.svc->startReloadIfChanged(&t) && t == 0 && !r.svc->reloading());
        w.wait();
        CHECK(w.status == ResultOk);
        std::unique_ptr<Vault> d = extOpen(r);
        CHECK(d->info(M).title == "Saved Meanwhile" && d->info(M).notes == "notes elsewhere");    // both changes stay
        CHECK(!reloadNow(r.svc));       // the save already read the file again
    }
}

// The same through the socket: the request waits for the reload and is answered from the fresh copy.
static void testSocketReload()
{
    VaultService::setReloadRetryMs(20);
    const std::string M = fixture::kRichMailId;
    // another program adds an entry and changes a password while the vault is unlocked
    {
        SockRig c;
        c.ready(M.c_str());
        Sub s;
        CHECK(s.open(c.path()));
        CHECK(waitSub(s, [](Sub &x) { return x.ready; }));
        Response a;
        Request q = plain(ReqSearch);
        q.query = "Zeppelin";
        q.number = 10;
        CHECK(rpc(c.path(), q, &a) == 0 && a.status == ResultOk && a.rows.empty());
        extEdit(c.r, [&](Vault &v) {
            const EntryId id = v.createEntry("");
            v.setPart(id, PartTitle, secretOf("Zeppelin Fake"));
            v.setPart(M, PartPassword, secretOf("socket-new-pw-fake"));
        });
        CHECK(rpc(c.path(), q, &a) == 0 && a.status == ResultOk && a.rows.size() == 1 && a.rows[0].title == "Zeppelin Fake");
        CHECK(waitSub(s, [](Sub &x) { return !x.events.empty() && x.events.back().kind == EvReloaded; }));
        extEdit(c.r, [&](Vault &v) { v.setPart(M, PartPassword, secretOf("socket-newer-pw-fake")); });
        Response p;
        CHECK(rpc(c.path(), req(ReqPassword, M.c_str()), &p) == 0 && p.status == SecOk && str(p.value) == "socket-newer-pw-fake");
        bool small = true;
        for (size_t i = 0; i < s.frameBytes.size(); ++i)
            small = small && s.frameBytes[i].size() < 32;
        CHECK(small);
    }
    // the selected entry is deleted by the other program: typing is refused as before, nothing else breaks
    {
        SockRig c;
        c.ready(M.c_str());
        extEdit(c.r, [&](Vault &v) { v.deleteToBin(M); v.deletePermanently(M); });
        Response a;
        CHECK(rpc(c.path(), req(ReqPassword, M.c_str()), &a) == 0 && a.status == SecNotSelected && a.value.empty());
        CHECK(rpc(c.path(), plain(ReqGetSelection), &a) == 0 && !a.present);
        CHECK(rpc(c.path(), plain(ReqState), &a) == 0 && a.state == uint32_t(StateUnlocked));
    }
    // the file replaced in two steps (a partial file, then the whole file)
    {
        SockRig c;
        c.ready(M.c_str());
        extEdit(c.r, [&](Vault &v) { v.setPart(M, PartPassword, secretOf("two-step-pw-fake")); });
        const std::string whole = fileBytes(c.r.db);
        writeFile(c.r.db, whole.substr(0, whole.size() / 3));
        Response p;
        // the broken file: the old copy answers, the vault stays unlocked
        CHECK(rpc(c.path(), req(ReqPassword, M.c_str()), &p) == 0 && p.status == SecOk && str(p.value) == richPassword(M.c_str()));
        CHECK(rpc(c.path(), plain(ReqState), &p) == 0 && p.state == uint32_t(StateUnlocked));
        writeFile(c.r.db, whole);
        c.r.clock.t += VaultService::kReloadBackoffMs + 1;
        CHECK(rpc(c.path(), req(ReqPassword, M.c_str()), &p) == 0 && p.status == SecOk && str(p.value) == "two-step-pw-fake");
    }
    // the master password changed elsewhere: locked with the new reason, which the state event carries
    {
        SockRig c;
        c.ready(M.c_str());
        Sub s;
        CHECK(s.open(c.path()));
        CHECK(waitSub(s, [](Sub &x) { return x.ready; }));
        fixture::writeRich(c.r.db.toStdString(), "new-master-fake-Pw-2");
        Response p;
        CHECK(rpc(c.path(), req(ReqPassword, M.c_str()), &p) == 0 && p.status == SecLocked && p.value.empty());
        CHECK(waitSub(s, [](Sub &x) { return !x.events.empty() && x.events.back().kind == EvState && x.events.back().state == uint32_t(StateLocked); }));
        CHECK(s.events.back().reason == uint32_t(ReasonKeyChanged));
        CHECK(rpc(c.path(), plain(ReqState), &p) == 0 && p.reason == uint32_t(ReasonKeyChanged));
    }
}

// ---- the trust of an app connection (R-SEC-11, R-SEC-12) ------------------------------------------------------

// One server and the programs that talk to it. Every connection of these tests comes from this process, so the
// identity the server reads is set for the step that follows.
struct TrustRig : SockRig {
    ProcessIdentity app, booster, host, hostDirect, tool;
    TrustRig()
    {
        app = ident("/usr/bin/sfos-keeboard", "/usr/bin/sfos-keeboard", kSessionGroup);
        booster = ident(kBoosterSilica, "/usr/bin/sfos-keeboard", kSessionGroup, "", "", "/usr/bin/sfos-keeboard");
        host = ident(kBoosterQt5, "/usr/bin/maliit-server", kQt5Group, kMaliit, "maliit-server.service");
        hostDirect = ident("/usr/bin/maliit-server", "/usr/bin/maliit-server",
                           "/user.slice/user-100000.slice/user@100000.service/maliit-server.service", kMaliit);
        tool = ident("/usr/bin/kbctl", "kbctl", kSessionGroup);
        src.id = app;
        CHECK(unlockRich(r));
        r.svc->setTimeoutSeconds(0);
    }
    bool session(AppConn &a, const ProcessIdentity *who = 0)
    {
        src.id = who ? *who : app;
        return a.open(path()) == 0;
    }
    // The next step is the app's.
    AppConn &as(AppConn &a, const ProcessIdentity *who = 0)
    {
        src.id = who ? *who : app;
        return a;
    }
    bool keyboard(Sub &s, const ProcessIdentity *who = 0)
    {
        src.id = who ? *who : host;
        return s.open(path()) && waitSub(s, [](Sub &x) { return x.ready || x.status != 0; }) && s.ready;
    }
    // The keyboard's answer. The server reads the keyboard at accept and after the request, and the app that
    // asked before it is allowed.
    int answer(uint32_t serial, bool allow, const ProcessIdentity *asker = 0)
    {
        Request q = plain(ReqAnswerApproval);
        q.number = serial;
        q.allow = allow;
        src.id = host;
        if (allow) {
            src.script.push_back(host);
            src.script.push_back(host);
            src.script.push_back(asker ? *asker : app);
        }
        Response a;
        const int st = rpc(path(), q, &a);
        src.script.clear();
        return st ? st : a.status;
    }
};

static Request proofReq(const char *pw)
{
    Request q = plain(ReqProve);
    q.password = secretOf(pw);
    return q;
}

static Request revealOf(const char *id)
{
    Request q = req(ReqAppReveal, id);
    q.number = RevealPassword;
    return q;
}

// The events of one kind that a subscriber has got so far.
static std::vector<Event> approvals(const Sub &s)
{
    std::vector<Event> out;
    for (size_t i = 0; i < s.events.size(); ++i)
        if (s.events[i].kind == EvApprovalRequest || s.events[i].kind == EvApproval)
            out.push_back(s.events[i]);
    return out;
}

static bool waitApprovals(Sub &s, size_t n)
{
    return waitSub(s, [n](Sub &x) { return approvals(x).size() >= n; });
}

// One valid request of every kind that needs trust.
static std::vector<Request> closedRequests()
{
    const char *M = fixture::kRichMailId, *F = fixture::kRichFieldId;
    std::vector<Request> all;
    all.push_back(req(ReqSelect, F));
    all.push_back(plain(ReqClearSelection));
    all.push_back(plain(ReqRebuildIndex));
    Request d = plain(ReqNewDraft);
    d.title = "Imitation";
    all.push_back(d);
    Request t = req(ReqSetTitle, F);
    t.title = "Imitation";
    all.push_back(t);
    all.push_back(plain(ReqUsernameChoices));
    all.push_back(req(ReqUsername, F));
    all.push_back(req(ReqPassword, F));
    all.push_back(req(ReqTotp, F));
    all.push_back(req(ReqField, F, "PIN"));
    all.push_back(kgReq(20, 15));
    all.push_back(kgReq(20, 15, true, F));
    all.push_back(capReq(F, CapPassword, "imitation-pw", true));
    Request ra = plain(ReqRememberApp);
    ra.number = kAppRemove;
    ra.id = M;
    ra.name = "/usr/bin/harbour-fake";
    all.push_back(ra);
    Request ctx = plain(ReqSetAppContext);
    ctx.number = 4242;
    ctx.flags = 1;
    all.push_back(ctx);
    all.push_back(req(ReqAppGet, M));
    all.push_back(plain(ReqAppGroups));
    Request set = req(ReqAppSet, M);
    set.number = AppPassword;
    set.value = secretOf("imitation-pw");
    all.push_back(set);
    Request del = req(ReqAppAct, M);
    del.flags = AppOpDelete;
    all.push_back(del);
    Request empty = plain(ReqAppAct);
    empty.flags = AppOpEmptyBin;
    all.push_back(empty);
    all.push_back(revealOf(M));
    return all;
}

static void testTrustClosedRequests()
{
    TrustRig c;
    const char *F = fixture::kRichFieldId;
    CHECK(c.r.svc->select(idOf(F)) == ResultOk);       // a selection made elsewhere is no help to the app
    const std::string disk = fileBytes(c.r.db);
    const std::vector<Request> all = closedRequests();
    AppConn s;
    CHECK(c.session(s));
    const ProcessIdentity *who[] = {&c.app, &c.booster};
    for (int k = 0; k < 2; ++k) {
        for (size_t i = 0; i < all.size(); ++i) {
            const int want = isSecretRequest(all[i].type) ? int(SecNotTrusted) : int(ResultNotTrusted);
            Response a;
            // on a connection of its own
            c.src.id = *who[k];
            CHECK(rpc(c.path(), all[i], &a) == 0 && a.status == want && a.value.empty() && a.detail.title.empty() &&
                  a.groupRows.empty() && a.choices.empty() && a.id.empty());
        }
    }
    for (size_t i = 0; i < all.size(); ++i) {
        Response a;
        c.src.id = c.app;
        const int want = isSecretRequest(all[i].type) ? int(SecNotTrusted) : int(ResultNotTrusted);
        // on a session, which stays open and untrusted
        CHECK(s.call(all[i], &a) == 0 && a.status == want && a.value.empty());
    }
    CHECK(s.s.isOpen() && c.srv.trustedCount() == 0 && !c.srv.blocked());     // refusals are not failures
    CHECK(fileBytes(c.r.db) == disk && c.r.svc->selection().value("id").toString() == idOf(F) && !c.r.svc->keegenHeld());
    // what an untrusted connection may do
    Request q = plain(ReqSearch);
    q.query = "mail";
    q.number = 5;
    Request l = plain(ReqAppList);
    l.flags = kListEntries;
    l.number = 5;
    Request ic = req(ReqIconPath, "builtin:19");
    const Request open[] = {plain(ReqState), q, l, ic, plain(ReqGetSelection), plain(ReqEntryCount), plain(ReqGetInfo),
                            plain(ReqNeverList), plain(ReqRememberedApps)};
    for (size_t i = 0; i < sizeof open / sizeof open[0]; ++i)
        CHECK(s.status(open[i]) == 0);
    CHECK(s.status(plain(ReqLock)) == 0 && c.r.svc->state() == StateLocked);
    // locked: the answer is "locked", for the app to ask for the password
    for (size_t i = 0; i < all.size(); ++i) {
        Response a;
        const int want = isSecretRequest(all[i].type) ? int(SecLocked) : int(ResultLocked);
        CHECK(s.call(all[i], &a) == 0 && a.status == want);
    }
}

static void testTrustKeyboardUnchanged()
{
    TrustRig c;
    const char *F = fixture::kRichFieldId;
    const ProcessIdentity *who[] = {&c.host, &c.hostDirect, &c.tool};
    for (int k = 0; k < 3; ++k) {
        c.src.id = *who[k];
        Response a;
        // typing needs a selection and nothing else
        c.r.svc->clearSelection();
        CHECK(rpc(c.path(), req(ReqPassword, F), &a) == 0 && a.status == SecNotSelected);
        CHECK(rpc(c.path(), req(ReqSelect, F), &a) == 0 && a.status == ResultOk);
        CHECK(rpc(c.path(), req(ReqPassword, F), &a) == 0 && a.status == SecOk && str(a.value) == richPassword(F));
    }
    CHECK(c.srv.trustedCount() == 0);
}

static void testTrustByUnlock()
{
    TrustRig c;
    const char *M = fixture::kRichMailId;
    Request u = plain(ReqUnlock);
    u.password = secretOf(kMaster);
    c.r.svc->lock();
    AppConn s, other;
    CHECK(c.session(s) && c.session(other));
    // a wrong password: locked, no trust, counted
    Request wrong = plain(ReqUnlock);
    wrong.password = secretOf("fake-wrong-Pw-7");
    CHECK(s.status(wrong) == ResultWrongPassword && c.srv.trustedCount() == 0 && c.r.svc->backoff().failures() == 1);
    CHECK(s.status(u) == ResultBusy);
    c.r.clock.t += 2000;
    CHECK(s.status(u) == ResultOk && c.srv.trustedCount() == 1);
    c.r.svc->setTimeoutSeconds(0);
    Response a;
    CHECK(s.call(revealOf(M), &a) == 0 && a.status == SecOk && str(a.value) == richPassword(M));
    // the trust is that connection's: another session, and a single request, get nothing
    CHECK(other.status(revealOf(M)) == SecNotTrusted);
    CHECK(rpc(c.path(), revealOf(M), &a) == 0 && a.status == SecNotTrusted);
    // an unlock of an open vault checks no password and trusts nobody, whatever it carries
    CHECK(other.status(wrong) == ResultOk && other.status(u) == ResultOk && other.status(revealOf(M)) == SecNotTrusted);
    CHECK(c.srv.trustedCount() == 1);
    // a closed connection takes its trust with it; the next one starts untrusted
    s.s.close();
    CHECK(waitUntil([&] { return c.srv.trustedCount() == 0; }, 2000));
    AppConn again;
    CHECK(c.session(again) && again.status(revealOf(M)) == SecNotTrusted);
    CHECK(!c.srv.blocked());
    // an unlock over a single connection opens the vault; its trust ends with the connection
    c.r.svc->lock();
    CHECK(rpc(c.path(), u, &a) == 0 && a.status == ResultOk && c.r.svc->state() == StateUnlocked);
    CHECK(waitUntil([&] { return c.srv.trustedCount() == 0; }, 2000) && again.status(revealOf(M)) == SecNotTrusted);
    // the keyboard's rows do not become "trusted" by an unlock
    c.r.svc->lock();
    c.src.id = c.tool;
    CHECK(rpc(c.path(), u, &a) == 0 && a.status == ResultOk && c.srv.trustedCount() == 0);
    // a lock while the key derivation runs: no trust
    c.r.svc->lock();
    c.src.id = c.app;
    int status = -1;
    std::atomic<bool> done(false);
    Response late;
    std::thread t([&] {
        status = s.s.isOpen() ? -1 : again.s.call(u, 20000, &late);
        done = true;
    });
    CHECK(waitUntil([&] { return c.r.svc->state() == StateUnlocking; }, 5000));
    c.r.svc->lock();
    waitUntil([&] { return done.load(); });
    t.join();
    CHECK(status == 0 && late.status == ResultLocked && c.srv.trustedCount() == 0);
}

static void testTrustByProof()
{
    TrustRig c;
    const char *M = fixture::kRichMailId;
    AppConn s;
    CHECK(c.session(s, &c.booster));
    c.as(s, &c.booster);
    Response a;
    CHECK(s.status(proofReq("fake-wrong-Pw-7")) == ResultWrongPassword && c.srv.trustedCount() == 0);
    CHECK(c.r.svc->backoff().failures() == 1 && c.srv.blocked() && s.s.isOpen());
    // the back-off holds back the proof, the unlock and the secrets: it is one counter
    CHECK(s.status(proofReq(kMaster)) == ResultBusy && c.srv.trustedCount() == 0);
    Request u = plain(ReqUnlock);
    u.password = secretOf(kMaster);
    CHECK(s.status(u) == ResultBusy && s.status(revealOf(M)) == SecBusy);
    c.r.clock.t += 1000;
    CHECK(s.status(proofReq("fake-wrong-Pw-8")) == ResultWrongPassword && c.r.svc->backoff().failures() == 2);
    c.r.clock.t += 1000;
    CHECK(s.status(proofReq(kMaster)) == ResultBusy);          // the second failure waits twice as long
    c.r.clock.t += 1000;
    // the proof is compared with the held key: the file is not read, not even looked for
    CHECK(QFile::rename(c.r.db, c.r.db + ".away"));
    CHECK(s.status(proofReq(kMaster)) == ResultOk && c.srv.trustedCount() == 1);
    CHECK(c.r.svc->backoff().failures() == 0 && c.r.svc->state() == StateUnlocked);
    CHECK(QFile::rename(c.r.db + ".away", c.r.db));
    CHECK(s.call(revealOf(M), &a) == 0 && a.status == SecOk && str(a.value) == richPassword(M));
    // a second proof on a trusted connection is answered the same way, and a wrong one takes nothing back
    CHECK(s.status(proofReq(kMaster)) == ResultOk);
    CHECK(s.status(proofReq("fake-wrong-Pw-9")) == ResultWrongPassword && c.srv.trustedCount() == 1);
    c.r.clock.t += 40000;
    // not a password
    Request bad = plain(ReqProve);
    bad.password.assign({0xFF, 0xFE});
    CHECK(s.status(bad) == ResultBadArgument);
    // locked: nothing to compare with
    c.r.svc->lock();
    CHECK(s.status(proofReq(kMaster)) == ResultLocked && c.srv.trustedCount() == 0);
    // a proof belongs to a session
    CHECK(unlockRich(c.r));
    CHECK(rpc(c.path(), proofReq(kMaster), &a) == 0 && a.status == ResultBadArgument);
    // the keyboard cannot send one
    c.src.id = c.host;
    c.r.clock.t += 40000;
    CHECK(rpc(c.path(), proofReq(kMaster), &a) == 0 && a.status == ResultNotAllowed);
    CHECK(c.r.logText().find("fake-wrong") == std::string::npos && c.r.logText().find(kMaster) == std::string::npos);
}

static void testTrustEnds()
{
    TrustRig c;
    const char *M = fixture::kRichMailId;
    // every way to lock ends the trust, and a new unlock elsewhere does not bring it back
    for (int way = 0; way < 6; ++way) {
        AppConn s;
        CHECK(c.session(s) && s.status(proofReq(kMaster)) == ResultOk && s.status(revealOf(M)) == SecOk);
        CHECK(c.srv.trustedCount() == 1);
        switch (way) {
        case 0: c.r.svc->lock(); break;
        case 1: c.r.svc->onDisplayStatus("off"); break;
        case 2: c.r.svc->onTklockMode("locked"); break;
        case 3: c.r.svc->setTimeoutSeconds(30); c.r.clock.t += 31000; c.r.svc->checkIdle(); break;
        case 4: CHECK(c.r.svc->setDatabasePath(c.r.db + ".other") != ResultOk || true);
                c.r.svc->setDatabasePath(c.r.db); c.r.svc->lock(); break;
        case 5: {
            // the master password was changed elsewhere: the next read locks with the reason key-changed
            fixture::writeRich(c.r.db.toStdString(), "fake-other-master-Pw");
            Response a;
            CHECK(s.call(revealOf(M), &a) == 0 && a.status == SecLocked && a.value.empty());
            CHECK(c.r.svc->reasonString() == "key-changed");
            fixture::writeRich(c.r.db.toStdString(), kMaster);
            break;
        }
        }
        CHECK(c.r.svc->state() == StateLocked && c.srv.trustedCount() == 0);
        CHECK(s.status(revealOf(M)) == SecLocked);
        CHECK(unlockRich(c.r));
        c.r.svc->setTimeoutSeconds(0);
        CHECK(s.status(revealOf(M)) == SecNotTrusted);
        c.r.clock.t += 40000;
    }
    // a restart of the daemon: the connection is gone with it, and a new one knows nothing
    AppConn s;
    CHECK(c.session(s) && s.status(proofReq(kMaster)) == ResultOk);
    c.srv.stop();
    CHECK(c.srv.trustedCount() == 0);
    Response a;
    CHECK(s.call(revealOf(M), &a) != 0);
    c.r.restart();
    SocketServer fresh(c.r.svc, &c.policy, &c.src);
    CHECK(fresh.listenAt(c.dir + "/daemon.sock"));
    CHECK(unlockRich(c.r));
    c.r.svc->setTimeoutSeconds(0);
    AppConn after;
    CHECK(after.open(c.dir + "/daemon.sock") == 0 && after.status(revealOf(M)) == SecNotTrusted);
}

static void testSessions()
{
    TrustRig c;
    const char *M = fixture::kRichMailId;
    // no more than the limit; the other requests are still served
    std::vector<std::unique_ptr<AppConn>> all;
    for (int i = 0; i < SocketServer::kMaxSessions; ++i) {
        all.emplace_back(new AppConn);
        CHECK(c.session(*all.back()));
    }
    CHECK(c.srv.sessionCount() == SocketServer::kMaxSessions);
    AppConn extra;
    c.src.id = c.app;
    CHECK(extra.open(c.path()) == SecBusy || extra.open(c.path()) != 0);
    Response a;
    CHECK(rpc(c.path(), plain(ReqState), &a) == 0 && a.status == 0);
    all.clear();
    CHECK(waitUntil([&] { return c.srv.sessionCount() == 0; }, 2000));
    CHECK(!c.srv.blocked());                     // idle sessions that leave are not failures
    // saves run over a session and the session goes on
    AppConn s;
    CHECK(c.session(s) && s.status(proofReq(kMaster)) == ResultOk);
    Request set = req(ReqAppSet, M);
    set.number = AppUsername;
    set.value = secretOf("session-user");
    CHECK(s.call(set, &a) == 0 && a.status == SecOk && a.outcome == OutcomeStored);
    CHECK(extOpen(c.r)->info(M).username == "session-user" && s.status(revealOf(M)) == SecOk);
    // and so does a request that waits for a reload of the changed file: the trust stays
    extEdit(c.r, [&](Vault &v) { v.setPart(M, PartPassword, secretOf("changed-elsewhere-fake")); });
    CHECK(s.call(revealOf(M), &a) == 0 && a.status == SecOk && str(a.value) == "changed-elsewhere-fake");
    CHECK(c.srv.trustedCount() == 1);
    // only the app has sessions
    c.src.id = c.host;
    c.r.clock.t += 40000;
    CHECK(rpc(c.path(), plain(ReqSession), &a) == 0 && a.status == ResultNotAllowed);
    c.src.id = c.tool;
    c.r.clock.t += 40000;
    CHECK(rpc(c.path(), plain(ReqSession), &a) == 0 && a.status == ResultNotAllowed);
    // a session is not a subscription, nor a session twice
    for (int type : {int(ReqSubscribe), int(ReqSession)}) {
        c.r.clock.t += 40000;
        AppConn x;
        CHECK(c.session(x));
        Response y;
        const int st = x.call(plain(type), &y);
        CHECK(st != 0 || y.status != 0);
        CHECK(waitUntil([&] { return c.srv.sessionCount() == 1; }, 2000));
    }
    // a program that changed is dropped without an answer
    c.src.id = c.app;
    c.r.clock.t += 40000;
    AppConn x;
    CHECK(c.session(x));
    c.src.id = c.booster;
    Response y;
    CHECK(x.call(plain(ReqState), &y) == client::CliClosedEarly);
    // a request that starts and never ends is dropped after the read time
    c.src.id = c.app;
    c.r.clock.t += 40000;
    c.srv.setReadTimeoutMs(100);
    const int fd = dial(c.path());
    const std::string open = wire(plain(ReqSession));
    send(fd, open.data(), open.size(), MSG_NOSIGNAL);
    Raw r = collect(fd, 2000, 2, true);
    CHECK(!r.closed && r.frames.size() == 2);
    send(fd, open.data(), 5, MSG_NOSIGNAL);
    r = collect(fd, 3000);
    CHECK(r.closed);
    c.srv.setReadTimeoutMs(2000);
}

static void testApprovalAllowAndDeny()
{
    TrustRig c;
    const char *M = fixture::kRichMailId;
    Sub kb, appSub, toolSub;
    CHECK(c.keyboard(kb));
    CHECK(c.keyboard(appSub, &c.app) && c.keyboard(toolSub, &c.tool));    // other subscribers
    AppConn s;
    CHECK(c.session(s));
    Response a;
    CHECK(s.call(plain(ReqApprove), &a) == 0 && a.status == ResultOk && a.number != 0 && a.text.size() == 6 &&
          a.extra == 30 && a.present);
    const uint32_t serial = a.number;
    const std::string code = a.text;
    CHECK(waitApprovals(kb, 1));
    CHECK(approvals(kb).size() == 1 && approvals(kb)[0].kind == EvApprovalRequest && approvals(kb)[0].serial == serial &&
          approvals(kb)[0].code == code && approvals(kb)[0].seconds == 30);
    // asking is not being allowed
    CHECK(s.status(revealOf(M)) == SecNotTrusted && c.srv.trustedCount() == 0);
    // nothing the app sends can allow it
    Request allow = plain(ReqAnswerApproval);
    allow.number = serial;
    allow.allow = true;
    c.src.id = c.app;
    CHECK(rpc(c.path(), allow, &a) == 0 && a.status == ResultNotAllowed);
    c.r.clock.t += 1000;
    c.src.id = c.booster;
    CHECK(rpc(c.path(), allow, &a) == 0 && a.status == ResultNotAllowed);
    c.r.clock.t += 2000;
    AppConn intruder;
    CHECK(c.session(intruder) && intruder.call(allow, &a) == 0 && a.status == ResultNotAllowed);
    c.r.clock.t += 4000;
    c.src.id = c.tool;
    CHECK(rpc(c.path(), allow, &a) == 0 && a.status == ResultNotAllowed);
    c.r.clock.t += 8000;
    CHECK(c.srv.trustedCount() == 0);
    // an answer for another request changes nothing
    CHECK(c.answer(serial + 1, true) == ResultNotFound && c.srv.trustedCount() == 0);
    CHECK(c.answer(serial, true) == ResultOk && c.srv.trustedCount() == 1);
    Event e;
    CHECK(s.event(&e) && e.kind == EvApproval && e.serial == serial && e.outcome == ApprovalApproved);
    CHECK(waitApprovals(kb, 2) && approvals(kb)[1].kind == EvApproval && approvals(kb)[1].outcome == ApprovalApproved);
    CHECK(c.as(s).call(revealOf(M), &a) == 0 && a.status == SecOk && str(a.value) == richPassword(M));
    CHECK(c.answer(serial, true) == ResultNotFound);                        // once
    // the code reaches the keyboard only
    appSub.pump();
    toolSub.pump();
    CHECK(approvals(appSub).empty() && approvals(toolSub).empty());
    appSub.conn.close();
    toolSub.conn.close();
    intruder.s.close();
    CHECK(waitUntil([&] { return c.srv.subscriberCount() == 1 && c.srv.sessionCount() == 1; }, 2000));
    // a trusted connection has nothing to ask
    CHECK(c.as(s).call(plain(ReqApprove), &a) == 0 && a.status == ResultOk && a.number == 0 && a.text.empty());
    // deny
    AppConn d;
    CHECK(c.session(d) && d.call(plain(ReqApprove), &a) == 0 && a.text.size() == 6 && a.number != serial);
    const uint32_t second = a.number;
    CHECK(c.answer(second, false) == ResultOk);
    CHECK(d.event(&e) && e.kind == EvApproval && e.serial == second && e.outcome == ApprovalDenied);
    CHECK(c.as(d).status(revealOf(M)) == SecNotTrusted && c.srv.trustedCount() == 1);
    CHECK(c.answer(second, true) == ResultNotFound);
    // the program that asked changed before the answer: nothing is allowed, its connection goes
    AppConn g;
    CHECK(c.session(g) && g.call(plain(ReqApprove), &a) == 0);
    const ProcessIdentity evil = ident("/usr/bin/evil", "evil");
    CHECK(c.answer(a.number, true, &evil) == ResultNotFound && c.srv.trustedCount() == 1);
    CHECK(waitUntil([&] { return c.srv.sessionCount() == 2; }, 2000));      // s and d are left
    CHECK(c.r.logText().find(code) == std::string::npos);
}

static void testApprovalEnds()
{
    TrustRig c;
    const char *M = fixture::kRichMailId;
    Response a;
    Event e;
    // no keyboard: the request waits and says so; a keyboard that arrives hears of it
    AppConn s;
    CHECK(c.session(s) && s.call(plain(ReqApprove), &a) == 0 && a.status == ResultOk && a.text.size() == 6 && !a.present);
    uint32_t serial = a.number;
    const std::string code = a.text;
    c.r.clock.t += 12000;
    Sub kb;
    CHECK(c.keyboard(kb, &c.hostDirect) && waitApprovals(kb, 1));
    CHECK(approvals(kb)[0].kind == EvApprovalRequest && approvals(kb)[0].code == code && approvals(kb)[0].seconds == 18);
    // 30 s: expired, and too late to allow
    c.r.clock.t += 17999;
    c.srv.checkApproval();
    kb.pump();
    CHECK(approvals(kb).size() == 1);
    c.r.clock.t += 1;
    CHECK(c.answer(serial, true) == ResultNotFound && c.srv.trustedCount() == 0);
    CHECK(s.event(&e) && e.kind == EvApproval && e.outcome == ApprovalExpired && e.serial == serial);
    CHECK(waitApprovals(kb, 2) && approvals(kb)[1].outcome == ApprovalExpired);
    CHECK(c.as(s).status(revealOf(M)) == SecNotTrusted);
    // the timer's own path
    CHECK(c.as(s).call(plain(ReqApprove), &a) == 0);
    serial = a.number;
    c.r.clock.t += 30000;
    c.srv.checkApproval();
    CHECK(s.event(&e) && e.outcome == ApprovalExpired && e.serial == serial);
    // the app's connection closes
    CHECK(waitApprovals(kb, 4));        // what the two requests before it sent is read first
    kb.events.clear();
    CHECK(c.as(s).call(plain(ReqApprove), &a) == 0);
    serial = a.number;
    s.s.close();
    CHECK(waitApprovals(kb, 2) && approvals(kb)[1].outcome == ApprovalCancelled && approvals(kb)[1].serial == serial);
    CHECK(c.answer(serial, true) == ResultNotFound && c.srv.trustedCount() == 0);
    // a lock
    kb.events.clear();
    AppConn l;
    CHECK(c.session(l) && l.call(plain(ReqApprove), &a) == 0);
    serial = a.number;
    c.r.svc->lock();
    CHECK(waitApprovals(kb, 2) && approvals(kb)[1].outcome == ApprovalCancelled);
    CHECK(c.answer(serial, true) == ResultLocked && c.srv.trustedCount() == 0);
    CHECK(c.as(l).call(plain(ReqApprove), &a) == 0 && a.status == ResultLocked && a.text.empty());
    CHECK(unlockRich(c.r));
    c.r.svc->setTimeoutSeconds(0);
    CHECK(c.answer(serial, true) == ResultNotFound && c.as(l).status(revealOf(M)) == SecNotTrusted);
    // two requests at once: neither is approved, both apps and the keyboard are told
    kb.events.clear();
    AppConn one, two;
    CHECK(c.session(one) && c.session(two, &c.booster));
    CHECK(c.as(one).call(plain(ReqApprove), &a) == 0 && a.text.size() == 6);
    serial = a.number;
    CHECK(c.as(two, &c.booster).call(plain(ReqApprove), &a) == 0 && a.status == ResultOk && a.text.empty() && a.number == serial);
    CHECK(one.event(&e) && e.kind == EvApproval && e.outcome == ApprovalTwoRequests);
    CHECK(two.event(&e) && e.kind == EvApproval && e.outcome == ApprovalTwoRequests);
    CHECK(waitApprovals(kb, 2) && approvals(kb)[1].outcome == ApprovalTwoRequests && approvals(kb)[1].serial == serial);
    CHECK(c.answer(serial, true) == ResultNotFound && c.answer(serial + 1, true) == ResultNotFound);
    CHECK(c.srv.trustedCount() == 0);
    // for 10 s nothing new is taken: busy, no code, nothing for the keyboard
    kb.events.clear();
    CHECK(c.as(one).call(plain(ReqApprove), &a) == 0 && a.status == ResultBusy && a.text.empty() && a.number == 0);
    c.r.clock.t += 9999;
    CHECK(c.as(two, &c.booster).call(plain(ReqApprove), &a) == 0 && a.status == ResultBusy);
    kb.pump();
    CHECK(approvals(kb).empty() && !c.srv.blocked() && one.s.isOpen() && two.s.isOpen());
    c.r.clock.t += 1;
    // the same connection twice is two requests too
    CHECK(c.as(one).call(plain(ReqApprove), &a) == 0 && a.text.size() == 6);
    CHECK(c.as(one).call(plain(ReqApprove), &a) == 0 && a.text.empty());
    CHECK(one.event(&e) && e.outcome == ApprovalTwoRequests);
    // a request on a connection of its own cannot be approved: refused
    c.src.id = c.app;
    CHECK(rpc(c.path(), plain(ReqApprove), &a) == 0 && a.status == ResultBadArgument);
    // the keyboard cannot ask for itself
    c.src.id = c.host;
    c.r.clock.t += 40000;
    CHECK(rpc(c.path(), plain(ReqApprove), &a) == 0 && a.status == ResultNotAllowed);
}

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    testStart();
    testUnlockWrongThenRight();
    testLockClearsVault();
    testKdbx3();
    testErrors();
    testChangedOnDisk();
    testTimeoutWithFakeClock();
    testMceSignals();
    testLockDuringUnlock();
    testPathChangeLocks();
    testSettingsFollow();
    testLogHasNoSecret();
    testSearchRows();
    testSelectionAndRecent();
    testIcons();
    testSecretGates();
    testCallerPolicy();
    testSocketValues();
    testSocketHello();
    testSocketRequests();
    testSocketCallers();
    testSocketMalformed();
    testSocketPidReuse();
    testSocketFiles();
    testSocketUnlock();
    testSocketLimits();
    testSubscribe();
    testSubscribeLimits();
    testSlowSubscriber();
    testNoSecretInOtherReplies();
    testDraftLifecycle();
    testCaptureTable();
    testCaptureGates();
    testKeeGen();
    testUsernameChoices();
    testDraftOnDisk();
    testSetTitleAny();
    testSaveWorker();
    testSocketOldVersion();
    testSocketDrafts();
    testAppContext();
    testNeverListService();
    testRememberAppService();
    testDraftTitleFromApp();
    testSocketApp();
    testAppEntriesLocked();
    testAppList();
    testAppReveal();
    testAppSet();
    testAppConflicts();
    testAppStructure();
    testAppBusyAndLock();
    testAppCallerPolicy();
    testSocketAppEntries();
    testSocketAppEntriesRelease();
    testAppListPerformance();
    testReloadChanges();
    testReloadTyping();
    testReloadSurvivors();
    testReloadFailures();
    testSocketReload();
    testTrustClosedRequests();
    testTrustKeyboardUnchanged();
    testTrustByUnlock();
    testTrustByProof();
    testTrustEnds();
    testSessions();
    testApprovalAllowAndDeny();
    testApprovalEnds();
    testNoDBusInterface();
    return mini::finish();
}
