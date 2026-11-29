// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The layout's client against the real daemon code in one event loop: requests and replies, stale answers,
// the event connection and its reconnection, every status the layout can see (the daemon's 0 to 9 and the
// client's 100 and up), and how the value reaches the input method in each mode. Fake data only.
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtTest>

#include <atomic>
#include <thread>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "callerpolicy.h"
#include "daemonclient.h"
#include "secretbuffer.h"
#include "fixture.h"
#include "socketserver.h"
#include "vaultservice.h"

using namespace keeboard;
using namespace keeboard::core;

namespace {

const char *const kMaster = "fake-master-Pw-9F3k";

// Stands in for MInputMethodQuick: the invokable method the client calls, and a record of what arrived.
class FakeInput : public QObject
{
    Q_OBJECT
public:
    QStringList commits;
    QString field = QStringLiteral("A");     // the field that has focus now
    QStringList fields;                      // the field that had focus at each commit
public slots:
    // A deep copy: the client overwrites its string in place, as it does after a real commit (the framework copies).
    void sendCommit(const QString &text, int, int, int) { fields << field; commits << QString(text.constData(), text.size()); }
};
class BareInput : public QObject { Q_OBJECT };

// Stands in for SecretLabel: an item that is given a value to draw.
class FakeSink : public QObject, public SecretSink
{
    Q_OBJECT
public:
    int ticket = 0;
    QStringList got;
    int secretTicket() const override { return ticket; }
    void showSecret(const uint8_t *p, size_t n) override { got << QString::fromUtf8(reinterpret_cast<const char *>(p), int(n)); }
};

// The clipboard of the test: text, nothing, something that is not text, something too large, or no clipboard.
class FakeClipboard : public ClipboardSource
{
public:
    int kind;
    std::string text;
    int cleared;
    bool clearWorks;
    int looked = 0;
    FakeClipboard() : kind(Text), cleared(0), clearWorks(true) {}
    bool hasText() override
    {
        ++looked;
        return (kind == Text && !text.empty()) || kind == TooLarge;
    }
    int read(Secret *out) override
    {
        if (kind == Text)
            out->assign(text.begin(), text.end());
        return kind;
    }
    bool clear() override
    {
        ++cleared;
        if (!clearWorks)
            return true;                    // asked, but the platform keeps the text
        kind = NoText;
        text.clear();
        return true;
    }
    bool isClear() override { return kind != Text; }
};

struct FakeClock : Clock {
    int64_t t;
    FakeClock() : t(1000) {}
    int64_t nowMs() const override { return t; }
};
struct SameProgram : ProcessSource {
    mutable std::vector<ProcessIdentity> script;     // the next reads, before `id` counts again
    ProcessIdentity id;
    SameProgram()
    {
        id.valid = true;
        id.exe = "/usr/bin/kbctl";
        id.argv0 = "kbctl";
    }
    ProcessIdentity read(pid_t) const override
    {
        if (script.empty())
            return id;
        const ProcessIdentity next = script.front();
        script.erase(script.begin());
        return next;
    }
};
struct Trust : client::PeerChecker {
    bool answer;
    Trust() : answer(true) {}
    bool trusted(pid_t, uid_t, pid_t) const override { return answer; }
};

QString idOf(const char *id) { return QString::fromLatin1(id); }

// Counts the wiped blocks that are released, and those that were not zero.
std::atomic<int> g_released, g_dirty;
void releaseSpy(const void *p, size_t n)
{
    const unsigned char *b = static_cast<const unsigned char *>(p);
    ++g_released;
    for (size_t i = 0; i < n; ++i)
        if (b[i]) {
            ++g_dirty;
            return;
        }
}

// A fake daemon in a thread, for the answers a real one gives only when it is slow or stuck: it says hello,
// then (by mode) reads the request and answers late, closes without an answer, or says nothing at all.
class FakeDaemon
{
public:
    enum Mode { LateReply, CloseAfterRequest, Frozen };
    std::atomic<int> requestBytes;
    FakeDaemon(const QString &path, Mode mode, int delayMs) : requestBytes(0), fd_(-1), mode_(mode), delayMs_(delayMs)
    {
        unlink(path.toLocal8Bit().constData());
        lfd_ = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a;
        memset(&a, 0, sizeof a);
        a.sun_family = AF_UNIX;
        snprintf(a.sun_path, sizeof a.sun_path, "%s", path.toLocal8Bit().constData());
        if (bind(lfd_, reinterpret_cast<struct sockaddr *>(&a), sizeof a) != 0 || listen(lfd_, 4) != 0)
            abort();
        th_ = std::thread([this]() { serve(); });
    }
    ~FakeDaemon()
    {
        stop_ = true;
        shutdown(lfd_, SHUT_RDWR);
        close(lfd_);
        th_.join();
    }

private:
    void serve()
    {
        struct pollfd lp = {lfd_, POLLIN, 0};
        while (!stop_ && poll(&lp, 1, 100) <= 0) {}
        if (stop_)
            return;
        const int fd = accept(lfd_, 0, 0);
        if (fd < 0)
            return;
        if (mode_ == Frozen) {
            // accepted by the kernel, never spoken to: a daemon that is stopped
            while (!stop_)
                usleep(20000);
            close(fd);
            return;
        }
        Secret out;
        encodeHello(&out);
        send(fd, out.data(), out.size(), MSG_NOSIGNAL);
        uint8_t b[512];
        size_t got = 0;
        struct pollfd pf = {fd, POLLIN, 0};
        while (!stop_ && poll(&pf, 1, 100) >= 0 && got < sizeof b) {
            if (!(pf.revents & POLLIN))
                continue;
            const ssize_t n = recv(fd, b + got, sizeof b - got, 0);
            if (n <= 0)
                break;
            got += size_t(n);
            requestBytes = int(got);
            if (got >= 12 && got >= 12 + ((size_t(b[8]) << 24) | (size_t(b[9]) << 16) | (size_t(b[10]) << 8) | b[11]))
                break;
        }
        if (mode_ == LateReply) {
            for (int i = 0; i < delayMs_ / 20 && !stop_; ++i)
                usleep(20000);
            Response r;
            r.outcome = OutcomeStored;
            const uint32_t seq = got >= 8 ? ((uint32_t(b[4]) << 24) | (uint32_t(b[5]) << 16) | (uint32_t(b[6]) << 8) | b[7]) : 0;
            encodeReply(ReqSetPart, seq, r, &out);
            send(fd, out.data(), out.size(), MSG_NOSIGNAL);
        }
        close(fd);
    }
    int lfd_, fd_;
    Mode mode_;
    int delayMs_;
    std::atomic<bool> stop_{false};
    std::thread th_;
};

}  // namespace

class TstDaemonClient : public QObject
{
    Q_OBJECT
    QTemporaryDir dir;
    FakeClock clock;
    MemorySettings settings;
    DebugLog *log;
    VaultService *svc;
    CallerPolicy policy;
    SameProgram src;
    SocketServer *srv;
    Trust trust;
    QString sock;

    bool unlockNow()
    {
        Secret pw(kMaster, kMaster + strlen(kMaster));
        quint64 ticket = 0;
        QSignalSpy done(svc, SIGNAL(unlockFinished(quint64, int)));
        if (svc->startUnlock(pw, &ticket) != ResultOk)
            return false;
        if (ticket && done.isEmpty() && !done.wait(20000))
            return false;
        svc->setTimeoutSeconds(0);
        return svc->state() == StateUnlocked;
    }
    DaemonClient *client()
    {
        DaemonClient *c = new DaemonClient(this);
        c->setSocketPath(sock);
        c->setPeerChecker(&trust);
        return c;
    }
    bool waitState(DaemonClient *c, const char *state, int ms = 5000)
    {
        QElapsedTimer t;
        t.start();
        while (c->daemonState() != QLatin1String(state) && t.elapsed() < ms)
            QTest::qWait(20);
        return c->daemonState() == QLatin1String(state);
    }

public:
    TstDaemonClient() : log(0), svc(0), policy(true), srv(0) {}

private slots:
    void initTestCase()
    {
        QVERIFY(dir.isValid());
        const QString db = dir.path() + "/test.kdbx";
        fixture::writeRich(db.toStdString(), kMaster);
        ServicePaths paths;
        paths.recentFile = dir.path() + "/data/recent";
        paths.cacheDir = dir.path() + "/run/icons";
        paths.builtinIconDir = dir.path() + "/share/builtin";
        paths.defaultIcon = dir.path() + "/share/default.png";
        // A fake process tree: one native app (4242), one that is not recognised (4243).
        paths.procRoot = dir.path() + "/proc";
        paths.neverListFile = dir.path() + "/cfg/never-list";
        const struct { int pid; const char *exe; } procs[] = {{4242, "harbour-mail"}, {4243, "/usr/bin/sailfish-browser"}};
        for (size_t i = 0; i < 2; ++i) {
            const QString p = paths.procRoot + QStringLiteral("/%1").arg(procs[i].pid);
            QDir().mkpath(p);
            QVERIFY(symlink(procs[i].exe, (p + "/exe").toLocal8Bit().constData()) == 0);
            QFile f(p + "/stat");
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write(QByteArray::number(procs[i].pid) + " (fake) S 1 1 1 0 -1 0 0 0 0 0 5 1 0 0 20 0 3 0 500 1 1 1\n");
            f.close();
        }
        QDir().mkpath(paths.builtinIconDir);
        QFile d(paths.defaultIcon);
        QVERIFY(d.open(QIODevice::WriteOnly));
        d.close();
        log = new DebugLog((dir.path() + "/debug.log").toStdString());
        svc = new VaultService(clock, &settings, log, paths);
        QCOMPARE(svc->setDatabasePath(db), int(ResultOk));
        srv = new SocketServer(svc, &policy, &src);
        sock = dir.path() + "/s/d.sock";   // short: the build tool rewrites paths and a socket path has a limit
        QVERIFY(srv->listenAt(sock));
    }
    void cleanupTestCase()
    {
        delete srv;
        delete svc;
        delete log;
    }
    void init() { trust.answer = true; srv->stop(); QVERIFY(srv->listenAt(sock)); clock.t += 100000; }

    void appContext()
    {
        QVERIFY(unlockNow());
        DaemonClient *c = client();
        QSignalSpy ctx(c, SIGNAL(appContextReady(int, int, bool, QString, bool)));
        const int a = c->reportApp(4242);
        QTRY_VERIFY(ctx.size() == 1);
        QVERIFY(ctx.last().at(0).toInt() == a && ctx.last().at(2).toBool());
        // a browser or an unknown pid is "no app"
        const int b = c->reportApp(4243);
        QTRY_VERIFY(ctx.size() == 2);
        QVERIFY(ctx.last().at(0).toInt() == b && ctx.last().at(1).toInt() == 0 && !ctx.last().at(2).toBool() &&
                ctx.last().at(3).toString().isEmpty());
        c->reportApp(99999);
        QTRY_VERIFY(ctx.size() == 3 && !ctx.last().at(2).toBool());
        // never list and remember over the same client; the daemon names the app, not the layout
        QCOMPARE(c->reportApp(4242) > 0, true);
        QTRY_VERIFY(ctx.size() == 4 && ctx.last().at(2).toBool());
        QSignalSpy nv(c, SIGNAL(neverRemembered(int)));
        c->neverRemember();
        QTRY_VERIFY(nv.size() == 1);
        QCOMPARE(nv.last().at(0).toInt(), 0);
        c->reportApp(4242);
        QTRY_VERIFY(ctx.size() == 5 && ctx.last().at(4).toBool());
        QSignalSpy rm(c, SIGNAL(appRemembered(int)));
        QSignalSpy sel(c, SIGNAL(selected(QString, int)));
        c->select(idOf(fixture::kRichShopId));
        QTRY_VERIFY(sel.size() == 1);
        c->rememberApp(idOf(fixture::kRichShopId));
        QTRY_VERIFY(rm.size() == 1);
        QCOMPARE(rm.last().at(0).toInt(), 0);
        c->rememberApp(idOf(fixture::kRichMailId));                  // not the selected entry
        QTRY_VERIFY(rm.size() == 2);
        QCOMPARE(rm.last().at(0).toInt(), int(ResultNotFound));
        c->rememberApp(QString());
        QTRY_VERIFY(rm.size() == 3);
        QCOMPARE(rm.last().at(0).toInt(), int(DaemonClient::BadArgument));
        // only the latest report answers
        ctx.clear();
        c->reportApp(4242);
        const int last = c->reportApp(0);
        QTRY_VERIFY(!ctx.isEmpty());
        QTest::qWait(300);
        QCOMPARE(ctx.size(), 1);
        QCOMPARE(ctx.last().at(0).toInt(), last);
        // the answer is not dropped by clear() (the panel closing does not change the app in front)
        ctx.clear();
        const int t = c->reportApp(4242);
        c->clear();
        QTRY_VERIFY(!ctx.isEmpty());
        QCOMPARE(ctx.last().at(0).toInt(), t);
        // no daemon: a client code, no app
        c->setSocketPath(dir.path() + "/s/none.sock");
        ctx.clear();
        c->reportApp(4242);
        QTRY_VERIFY(!ctx.isEmpty());
        QVERIFY(ctx.last().at(1).toInt() >= 100 && !ctx.last().at(2).toBool());
        delete c;
        // leave the fake vault and the never list as they were
        bool saved = false;
        const QMetaObject::Connection conn =
            connect(svc, &VaultService::saveFinished, [&](quint64, int, const Response &) { saved = true; });
        quint64 tk = 0;
        QCOMPARE(svc->startRememberApp(kAppRemove, idOf(fixture::kRichShopId), QStringLiteral("harbour-mail"), &tk), int(ResultOk));
        if (tk)
            QTRY_VERIFY(saved);
        disconnect(conn);
        QCOMPARE(svc->neverRemove(QStringLiteral("harbour-mail")), int(ResultOk));
        svc->lock();
    }

    void statusNames()
    {
        DaemonClient c;
        QCOMPARE(c.statusName(0), QStringLiteral("ok"));
        QCOMPARE(c.statusName(1), QStringLiteral("locked"));
        QCOMPARE(c.statusName(100), QStringLiteral("no-daemon"));
        QCOMPARE(c.statusName(105), QStringLiteral("not-the-daemon"));
        QCOMPARE(c.statusName(108), QStringLiteral("no-input"));
        QCOMPARE(c.statusName(110), QStringLiteral("field-changed"));
        QCOMPARE(c.statusName(DaemonClient::Timeout), QStringLiteral("timeout"));
    }

    void marks()
    {
        std::vector<uint16_t> m;
        m.push_back(0); m.push_back(3);       // good
        m.push_back(2); m.push_back(2);       // overlaps the one before: dropped
        m.push_back(5); m.push_back(0);       // empty: dropped
        m.push_back(8); m.push_back(9);       // beyond the text: dropped
        m.push_back(4); m.push_back(2);       // good
        const QVariantList l = DaemonClient::cleanMarks(m, 10);
        QCOMPARE(l, (QVariantList() << 0 << 3 << 4 << 2));
        keeboard::core::Row r;
        r.id = "i"; r.title = "Caf\xC3\xA9"; r.username = "u"; r.titleMarks.push_back(0); r.titleMarks.push_back(4);
        const QVariantMap v = DaemonClient::rowToVariant(r);
        QCOMPARE(v["title"].toString(), QString::fromUtf8("Caf\xC3\xA9"));
        QCOMPARE(v["titleMarks"].toList(), (QVariantList() << 0 << 4));
    }

    void stateAndEvents()
    {
        DaemonClient *c = client();
        QSignalSpy sel(c, SIGNAL(selectionEvent(bool)));
        QCOMPARE(c->daemonState(), QStringLiteral("unknown"));
        c->start();
        QVERIFY(waitState(c, "locked"));
        QVERIFY(unlockNow());
        QVERIFY(waitState(c, "unlocked"));
        // an event for the selection, never which
        QCOMPARE(svc->select(idOf(fixture::kRichMailId)), int(ResultOk));
        QTRY_VERIFY(!sel.isEmpty());
        QCOMPARE(sel.last().at(0).toBool(), true);
        QSignalSpy ready(c, SIGNAL(selectionReady(int, QVariantMap)));
        c->refreshSelection();
        QTRY_VERIFY(!ready.isEmpty());
        QCOMPARE(ready.last().at(0).toInt(), 0);
        const QVariantMap m = ready.last().at(1).toMap();
        QCOMPARE(m["title"].toString(), QStringLiteral("Builtin Mail"));
        QCOMPARE(m["username"].toString(), QStringLiteral("alex"));
        QVERIFY(!m["hasTotp"].toBool());
        svc->lock();
        QVERIFY(waitState(c, "locked"));
        QTRY_COMPARE(sel.last().at(0).toBool(), false);
        // refreshState gives the same answer as the event
        QSignalSpy rep(c, SIGNAL(stateReported(QString)));
        c->refreshState();
        QTRY_VERIFY(!rep.isEmpty());
        QCOMPARE(rep.last().at(0).toString(), QStringLiteral("locked"));
        delete c;
    }

    void reconnects()
    {
        DaemonClient *c = client();
        c->start();
        QVERIFY(waitState(c, "locked"));
        // the daemon goes away: noticed at once, no polling
        srv->stop();
        QVERIFY(waitState(c, "unreachable"));
        // and comes back: the client finds it again by itself, within the back-off
        QVERIFY(srv->listenAt(sock));
        QVERIFY(waitState(c, "locked", 8000));
        // stop() ends the connection and the retries
        c->stop();
        QTRY_COMPARE(srv->subscriberCount(), 0);
        delete c;
    }

    void searchAndSelect()
    {
        QVERIFY(unlockNow());
        DaemonClient *c = client();
        QSignalSpy res(c, SIGNAL(resultsReady(int, int, QVariantList)));
        // The daemon ranks for the app it recognised from the pid; the app named in the request does not count.
        QSignalSpy ctx(c, SIGNAL(appContextReady(int, int, bool, QString, bool)));
        const int t1 = c->reportApp(4242);
        QTRY_VERIFY(!ctx.isEmpty());
        QCOMPARE(ctx.last().at(0).toInt(), t1);
        QCOMPARE(ctx.last().at(1).toInt(), 0);
        QVERIFY(ctx.last().at(2).toBool() && !ctx.last().at(4).toBool());
        QCOMPARE(ctx.last().at(3).toString(), QStringLiteral("harbour-mail"));
        const int s1 = c->search(QStringLiteral("mail"), QStringLiteral("not-this-one"), 10);
        QTRY_VERIFY(!res.isEmpty());
        QCOMPARE(res.last().at(0).toInt(), s1);
        QCOMPARE(res.last().at(1).toInt(), 0);
        QVariantList rows = res.last().at(2).toList();
        QCOMPARE(rows.size(), 1);
        QVariantMap row = rows[0].toMap();
        QCOMPARE(row["title"].toString(), QStringLiteral("Builtin Mail"));
        QCOMPARE(row["username"].toString(), QStringLiteral("alex"));
        QCOMPARE(row["icon"].toString(), QStringLiteral("builtin:19"));
        QVERIFY(row["forThisApp"].toBool());
        QVERIFY(!row["titleMarks"].toList().isEmpty());
        // several searches in a row: only the latest answers; the stale ones are dropped here
        res.clear();
        c->search(QStringLiteral("a"), QString(), 5);
        c->search(QStringLiteral("shop"), QString(), 5);
        const int last = c->search(QStringLiteral("mail"), QString(), 5);
        QTRY_VERIFY(!res.isEmpty());
        QTest::qWait(300);
        QCOMPARE(res.size(), 1);
        QCOMPARE(res.last().at(0).toInt(), last);
        // clear() makes an answer on its way stale
        res.clear();
        c->search(QStringLiteral("mail"), QString(), 5);
        c->clear();
        QTest::qWait(300);
        QVERIFY(res.isEmpty());
        // a bad limit is the daemon's answer, not a failure
        c->search(QStringLiteral("mail"), QString(), 101);
        QTRY_VERIFY(!res.isEmpty());
        QCOMPARE(res.last().at(1).toInt(), int(ResultBadArgument));
        QVERIFY(res.last().at(2).toList().isEmpty());
        // select, and the icon of a row
        QSignalSpy picked(c, SIGNAL(selected(QString, int)));
        c->select(idOf(fixture::kRichMailId));
        QTRY_VERIFY(!picked.isEmpty());
        QCOMPARE(picked.last().at(1).toInt(), 0);
        c->select(QStringLiteral("no-such-entry"));
        QTRY_COMPARE(picked.size(), 2);
        QCOMPARE(picked.last().at(1).toInt(), int(ResultNotFound));
        QSignalSpy icon(c, SIGNAL(iconReady(QString, QString)));
        c->resolveIcon(QStringLiteral("builtin:19"));
        c->resolveIcon(QStringLiteral("builtin:19"));       // asked once
        QTRY_VERIFY(!icon.isEmpty());
        QTest::qWait(200);
        QCOMPARE(icon.size(), 1);
        c->clear();
        c->resolveIcon(QStringLiteral("default"));          // asks again after clear()
        QTRY_COMPARE(icon.size(), 2);
        svc->lock();
        delete c;
    }

    void failures()
    {
        DaemonClient *c = client();
        QSignalSpy failed(c, SIGNAL(failed(QString)));
        srv->stop();
        c->search(QStringLiteral("x"), QString(), 5);
        QTRY_VERIFY(!failed.isEmpty());
        QCOMPARE(failed.last().at(0).toString(), QStringLiteral("search"));
        c->refreshSelection();
        QTRY_COMPARE(failed.size(), 2);
        QCOMPARE(failed.last().at(0).toString(), QStringLiteral("selection"));
        c->lockVault();
        QTRY_COMPARE(failed.size(), 3);
        // a daemon that is not the daemon: nothing is sent, and the client says so
        QVERIFY(srv->listenAt(sock));
        trust.answer = false;
        QSignalSpy comm(c, SIGNAL(committed(int, int)));
        FakeInput in;
        QVERIFY(c->commitTo(&in, DaemonClient::Password, idOf(fixture::kRichFieldId)));
        QTRY_VERIFY(!comm.isEmpty());
        QCOMPARE(comm.last().at(0).toInt(), int(DaemonClient::NotTheDaemon));
        QVERIFY(in.commits.isEmpty());
        QVERIFY(!c->busy());
        delete c;
    }

    void typing()
    {
        QVERIFY(unlockNow());
        const char *F = fixture::kRichFieldId;
        DaemonClient *c = client();
        QSignalSpy comm(c, SIGNAL(committed(int, int)));
        FakeInput in;
        // nothing selected
        QVERIFY(c->commitTo(&in, DaemonClient::Password, idOf(F)));
        QTRY_VERIFY(!comm.isEmpty());
        QCOMPARE(comm.last().at(0).toInt(), int(DaemonClient::NotSelected));
        QVERIFY(in.commits.isEmpty());
        QCOMPARE(svc->select(idOf(F)), int(ResultOk));
        // the whole value in one commit
        c->setCommitMode(DaemonClient::CommitWhole);
        QVERIFY(c->commitTo(&in, DaemonClient::Password, idOf(F)));
        QVERIFY(c->busy());
        QTRY_COMPARE(comm.size(), 2);
        QCOMPARE(comm.last().at(0).toInt(), 0);
        QCOMPARE(in.commits.size(), 1);
        QCOMPARE(in.commits[0], QStringLiteral("fixture-rich-pw-") + QString::fromLatin1(F).mid(18, 4));
        QVERIFY(!c->busy());
        // one commit per code point
        in.commits.clear();
        c->setCommitMode(DaemonClient::CommitChars);
        QVERIFY(c->commitTo(&in, DaemonClient::Username, idOf(F)));
        QTRY_COMPARE(comm.size(), 3);
        QCOMPARE(in.commits, (QStringList() << "a" << "l" << "e" << "x"));
        c->setCommitMode(DaemonClient::CommitWhole);
        in.commits.clear();
        // a field and a TOTP code with the seconds left
        QVERIFY(c->commitTo(&in, DaemonClient::Field, idOf(F), QStringLiteral("Account")));
        QTRY_COMPARE(comm.size(), 4);
        QCOMPARE(in.commits, (QStringList() << "acct-7788"));
        in.commits.clear();
        QVERIFY(c->commitTo(&in, DaemonClient::Totp, idOf(F)));
        QTRY_COMPARE(comm.size(), 5);
        QCOMPARE(comm.last().at(0).toInt(), 0);
        QVERIFY(comm.last().at(1).toInt() >= 1 && comm.last().at(1).toInt() <= 30);
        QCOMPARE(in.commits.size(), 1);
        QCOMPARE(in.commits[0].size(), 6);
        // a value that is not there; a field that does not exist
        in.commits.clear();
        QVERIFY(c->commitTo(&in, DaemonClient::Field, idOf(F), QStringLiteral("Missing")));
        QTRY_COMPARE(comm.size(), 6);
        QCOMPARE(comm.last().at(0).toInt(), int(DaemonClient::NoValue));
        QVERIFY(in.commits.isEmpty());
        // a second request while one runs
        QVERIFY(c->commitTo(&in, DaemonClient::Username, idOf(F)));
        QVERIFY(!c->commitTo(&in, DaemonClient::Password, idOf(F)));
        QTRY_COMPARE(comm.size(), 8);
        QVERIFY(comm.at(6).at(0).toInt() == int(DaemonClient::ClientBusy) || comm.at(7).at(0).toInt() == int(DaemonClient::ClientBusy));
        // arguments are checked before anything is sent
        QVERIFY(c->commitTo(&in, DaemonClient::Password, QString()));
        QTRY_COMPARE(comm.size(), 9);
        QCOMPARE(comm.last().at(0).toInt(), int(DaemonClient::BadArgument));
        QVERIFY(c->commitTo(&in, DaemonClient::Field, idOf(F), QString()));
        QTRY_COMPARE(comm.size(), 10);
        QCOMPARE(comm.last().at(0).toInt(), int(DaemonClient::BadArgument));
        QVERIFY(c->commitTo(&in, 9, idOf(F)));
        QTRY_COMPARE(comm.size(), 11);
        QCOMPARE(comm.last().at(0).toInt(), int(DaemonClient::BadArgument));
        // no input method object, or one without the method
        BareInput bare;
        QVERIFY(c->commitTo(&bare, DaemonClient::Password, idOf(F)));
        QTRY_COMPARE(comm.size(), 12);
        QCOMPARE(comm.last().at(0).toInt(), int(DaemonClient::NoInput));
        QVERIFY(c->commitTo(0, DaemonClient::Password, idOf(F)));
        QTRY_COMPARE(comm.size(), 13);
        QCOMPARE(comm.last().at(0).toInt(), int(DaemonClient::NoInput));
        // locked
        svc->lock();
        in.commits.clear();
        QVERIFY(c->commitTo(&in, DaemonClient::Password, idOf(F)));
        QTRY_COMPARE(comm.size(), 14);
        QCOMPARE(comm.last().at(0).toInt(), int(DaemonClient::Locked));
        QVERIFY(in.commits.isEmpty());
        // no daemon at all
        srv->stop();
        QVERIFY(c->commitTo(&in, DaemonClient::Password, idOf(F)));
        QTRY_COMPARE(comm.size(), 15);
        QCOMPARE(comm.last().at(0).toInt(), int(DaemonClient::NoDaemon));
        delete c;
    }


    // ---- drafts and capture (T9b) -------------------------------------------------------------------------
    void draftAndCapture()
    {
        QVERIFY(unlockNow());
        DaemonClient *c = client();
        FakeClipboard clip;
        c->setClipboardSource(&clip);
        c->start();
        QVERIFY(waitState(c, "unlocked"));
        QSignalSpy started(c, SIGNAL(draftStarted(int, QString)));
        QSignalSpy titled(c, SIGNAL(titleSet(int)));
        QSignalSpy sel(c, SIGNAL(selectionReady(int, QVariantMap)));
        QSignalSpy ev(c, SIGNAL(draftEvent()));
        QSignalSpy cap(c, SIGNAL(captured(int, int, int, int, int, int, QString, QString, int, bool)));
        c->newDraft(QStringLiteral("Fake draft"));
        QTRY_VERIFY(!started.isEmpty());
        QCOMPARE(started.last().at(0).toInt(), 0);
        const QString id = started.last().at(1).toString();
        QCOMPARE(id, QStringLiteral("draft:new"));
        c->setTitle(id, QStringLiteral("Fake draft two"));
        QTRY_VERIFY(!titled.isEmpty());
        QCOMPARE(titled.last().at(0).toInt(), 0);
        QTRY_VERIFY(!ev.isEmpty());                     // the daemon's draft event reached us
        c->refreshSelection();
        QTRY_VERIFY(!sel.isEmpty());
        QVariantMap m = sel.last().at(1).toMap();
        QCOMPARE(m["title"].toString(), QStringLiteral("Fake draft two"));
        QVERIFY(m["draft"].toBool());
        QVERIFY(!m["saved"].toBool());
        QVERIFY(!m["hasUsername"].toBool());
        QVERIFY(!m["hasPassword"].toBool());
        QVERIFY(m.contains("pendingConflict") && !m["pendingConflict"].toBool());
        // an empty title is refused before the daemon sees it
        c->setTitle(id, QString());
        QTRY_COMPARE(titled.size(), 2);
        QCOMPARE(titled.last().at(0).toInt(), int(DaemonClient::BadArgument));

        // a user name from the clipboard: stored, the clipboard is cleared afterwards
        clip.kind = ClipboardSource::Text;
        clip.text = "  alex-draft  \n";
        QVERIFY(c->captureFromClipboard(id, DaemonClient::PartUsername));
        QTRY_VERIFY(!cap.isEmpty());
        QCOMPARE(cap.last().at(1).toInt(), 0);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Stored));
        QCOMPARE(cap.last().at(8).toInt(), int(DaemonClient::FromClipboard));
        QVERIFY(cap.last().at(9).toBool());
        QCOMPARE(clip.cleared, 1);
        c->refreshSelection();
        QTRY_COMPARE(sel.size(), 2);
        m = sel.last().at(1).toMap();
        const QString real = m["id"].toString();
        QVERIFY(real != id && !real.isEmpty());
        QVERIFY(m["draft"].toBool() && m["saved"].toBool() && m["hasUsername"].toBool());
        // the same value again: same, and cleared again
        clip.kind = ClipboardSource::Text; clip.text = "alex-draft";
        QVERIFY(c->captureFromClipboard(real, DaemonClient::PartUsername));
        QTRY_COMPARE(cap.size(), 2);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Same));
        QCOMPARE(clip.cleared, 2);
        // another value: differs with both names, nothing is stored, the clipboard stays
        clip.kind = ClipboardSource::Text; clip.text = "blake-draft";
        QVERIFY(c->captureFromClipboard(real, DaemonClient::PartUsername));
        QTRY_COMPARE(cap.size(), 3);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Differs));
        QCOMPARE(cap.last().at(6).toString(), QStringLiteral("alex-draft"));
        QCOMPARE(cap.last().at(7).toString(), QStringLiteral("blake-draft"));
        QCOMPARE(clip.cleared, 2);
        QVERIFY(c->hasHeld());
        // Cancel drops it; a second confirm has nothing to send
        c->discardHeld();
        QVERIFY(!c->hasHeld());
        QVERIFY(!c->confirmHeld());
        // differs again, then the answer is Store: the held value (not the clipboard) is sent with confirm
        clip.kind = ClipboardSource::Text; clip.text = "blake-draft";
        QVERIFY(c->captureFromClipboard(real, DaemonClient::PartUsername));
        QTRY_COMPARE(cap.size(), 4);
        clip.text = "changed-meanwhile";            // the clipboard changes while the question is open
        QVERIFY(c->confirmHeld());
        QTRY_COMPARE(cap.size(), 5);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Stored));
        QCOMPARE(clip.cleared, 3);
        QVERIFY(!c->hasHeld());
        FakeInput in;
        QSignalSpy comm(c, SIGNAL(committed(int, int)));
        QVERIFY(c->commitTo(&in, DaemonClient::Username, real));
        QTRY_VERIFY(!comm.isEmpty());
        QCOMPARE(in.commits, (QStringList() << "blake-draft"));

        // a hand-typed password in a SecretBuffer: bytes leave the buffer, the entry gets them
        SecretBuffer buf;
        QVERIFY(buf.append(QStringLiteral("pw-9")));
        QVERIFY(buf.append(QString::fromUtf8("\xC3\xA9")));
        QVERIFY(buf.append(QString::fromUtf8("\xF0\x9F\x94\x91")));
        QCOMPARE(buf.length(), 6);
        buf.backspace();
        QCOMPARE(buf.length(), 5);
        QVERIFY(buf.append(QString::fromUtf8("\xF0\x9F\x94\x91")));
        QVERIFY(c->captureFrom(real, DaemonClient::PartPassword, &buf));
        QCOMPARE(buf.length(), 0);                       // taken out of the buffer at once
        QVERIFY(buf.bytes().empty());
        QTRY_COMPARE(cap.size(), 6);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Stored));
        QCOMPARE(cap.last().at(8).toInt(), int(DaemonClient::FromBuffer));
        QCOMPARE(clip.cleared, 3);                       // not from the clipboard: nothing cleared
        in.commits.clear();
        QVERIFY(c->commitTo(&in, DaemonClient::Password, real));
        QTRY_COMPARE(comm.size(), 2);
        QCOMPARE(in.commits, (QStringList() << QString::fromUtf8("pw-9\xC3\xA9\xF0\x9F\x94\x91")));
        c->refreshSelection();
        QTRY_COMPARE(sel.size(), 3);
        QVERIFY(sel.last().at(1).toMap()["hasPassword"].toBool());
        QVERIFY(!sel.last().at(1).toMap()["draft"].toBool());      // title, user name and password: no longer a draft
        // a password that differs: lengths, no text
        QVERIFY(buf.append(QStringLiteral("other-pw-77")));
        QVERIFY(c->captureFrom(real, DaemonClient::PartPassword, &buf));
        QTRY_COMPARE(cap.size(), 7);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Differs));
        QCOMPARE(cap.last().at(5).toInt(), 11);
        QVERIFY(cap.last().at(6).toString().isEmpty() && cap.last().at(7).toString().isEmpty());
        c->discardHeld();
        // not a buffer
        QVERIFY(c->captureFrom(real, DaemonClient::PartPassword, c));
        QTRY_COMPARE(cap.size(), 8);
        QCOMPARE(cap.last().at(1).toInt(), int(DaemonClient::BadArgument));

        // a TOTP that is not one is refused and the clipboard keeps its content; a Base32 secret is stored
        clip.kind = ClipboardSource::Text; clip.text = "hello world!";
        const int before = clip.cleared;
        QVERIFY(c->captureFromClipboard(real, DaemonClient::PartTotp));
        QTRY_COMPARE(cap.size(), 9);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::BadTotp));
        QCOMPARE(clip.cleared, before);
        clip.text = "JBSWY3DPEHPK3PXP";
        QVERIFY(c->captureFromClipboard(real, DaemonClient::PartTotp));
        QTRY_COMPARE(cap.size(), 10);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Stored));
        // an empty clipboard, a clipboard with another kind of data, a clipboard that is too large, no clipboard
        clip.kind = ClipboardSource::NoText;
        QVERIFY(c->captureFromClipboard(real, DaemonClient::PartUsername));
        QTRY_COMPARE(cap.size(), 11);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Empty));
        QCOMPARE(cap.last().at(8).toInt(), int(DaemonClient::FromEmptyClipboard));
        clip.kind = ClipboardSource::TooLarge;
        QVERIFY(c->captureFromClipboard(real, DaemonClient::PartPassword));
        QTRY_COMPARE(cap.size(), 12);
        QCOMPARE(cap.last().at(1).toInt(), int(DaemonClient::TooLarge));
        QCOMPARE(cap.last().at(8).toInt(), int(DaemonClient::FromHugeClipboard));
        clip.kind = ClipboardSource::Unavailable;
        QVERIFY(c->captureFromClipboard(real, DaemonClient::PartPassword));
        QTRY_COMPARE(cap.size(), 13);
        QCOMPARE(cap.last().at(1).toInt(), int(DaemonClient::NoClipboard));
        // a clipboard that cannot be cleared is reported, the capture itself stands
        clip.clearWorks = false;
        clip.kind = ClipboardSource::Text; clip.text = "blake-draft";
        QVERIFY(c->captureFromClipboard(real, DaemonClient::PartUsername));
        QTRY_COMPARE(cap.size(), 14);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Same));
        QVERIFY(!cap.last().at(9).toBool());
        clip.clearWorks = true;
        // a held value is dropped by a lock, and the answer then finds nothing
        QSignalSpy dropped(c, SIGNAL(heldDropped()));
        clip.kind = ClipboardSource::Text; clip.text = "third-user";
        QVERIFY(c->captureFromClipboard(real, DaemonClient::PartUsername));
        QTRY_COMPARE(cap.size(), 15);
        QVERIFY(c->hasHeld());
        svc->lock();
        QTRY_VERIFY(!dropped.isEmpty());
        QVERIFY(!c->hasHeld());
        QVERIFY(!c->confirmHeld());
        // locked: the capture says so
        QVERIFY(c->captureText(real, DaemonClient::PartUsername, QStringLiteral("x")));
        QTRY_COMPARE(cap.size(), 16);
        QCOMPARE(cap.last().at(1).toInt(), int(DaemonClient::Locked));
        // only a user name may come as text
        QVERIFY(c->captureText(real, DaemonClient::PartPassword, QStringLiteral("x")));
        QTRY_COMPARE(cap.size(), 17);
        QCOMPARE(cap.last().at(1).toInt(), int(DaemonClient::BadArgument));
        delete c;
    }

    void keegenAndChoices()
    {
        QVERIFY(unlockNow());
        DaemonClient *c = client();
        c->start();
        QVERIFY(waitState(c, "unlocked"));
        QSignalSpy gen(c, SIGNAL(generated(int, int, int, int, int, int)));
        QSignalSpy started(c, SIGNAL(draftStarted(int, QString)));
        QSignalSpy sel(c, SIGNAL(selectionReady(int, QVariantMap)));
        QSignalSpy ch(c, SIGNAL(choicesReady(int, QString, QStringList)));
        c->loadUsernameChoices();
        QTRY_VERIFY(!ch.isEmpty());
        QCOMPARE(ch.last().at(0).toInt(), 0);
        QVERIFY(ch.last().at(2).toStringList().size() <= 3);
        FakeInput in;
        // only generated: typed into the field, nothing stored
        const int flags = DaemonClient::GenLower | DaemonClient::GenDigits;
        QVERIFY(c->generateTo(&in, QString(), 24, flags, false, false));
        QVERIFY(c->busy());
        QTRY_VERIFY(!gen.isEmpty());
        QCOMPARE(gen.last().at(0).toInt(), 0);
        QCOMPARE(gen.last().at(5).toInt(), 0);
        QCOMPARE(in.commits.size(), 1);
        QCOMPARE(in.commits[0].size(), 24);
        QVERIFY(!c->busy());
        // a draft: generated, stored, and the stored value typed (the id of the draft changes when it is stored)
        in.commits.clear();
        c->newDraft(QStringLiteral("Fake KeeGen draft"));
        QTRY_VERIFY(!started.isEmpty());
        const QString id = started.last().at(1).toString();
        QVERIFY(c->generateTo(&in, id, 16, flags, true, false));
        QTRY_COMPARE(gen.size(), 2);
        QCOMPARE(gen.last().at(0).toInt(), 0);
        QCOMPARE(gen.last().at(1).toInt(), int(DaemonClient::Stored));
        QCOMPARE(gen.last().at(5).toInt(), 0);
        QCOMPARE(in.commits.size(), 1);
        QCOMPARE(in.commits[0].size(), 16);
        // a second one differs: nothing typed, nothing replaced; with confirm it replaces and types
        const QString first = in.commits[0];
        in.commits.clear();
        c->refreshSelection();
        QTRY_VERIFY(!sel.isEmpty());
        const QString real = sel.last().at(1).toMap()["id"].toString();
        QVERIFY(c->generateTo(&in, real, 16, flags, true, false));
        QTRY_COMPARE(gen.size(), 3);
        QCOMPARE(gen.last().at(1).toInt(), int(DaemonClient::Differs));
        QCOMPARE(gen.last().at(5).toInt(), -1);
        QVERIFY(in.commits.isEmpty());
        QVERIFY(c->generateTo(&in, real, 16, flags, true, true));
        QTRY_COMPARE(gen.size(), 4);
        QCOMPARE(gen.last().at(1).toInt(), int(DaemonClient::Stored));
        QCOMPARE(in.commits.size(), 1);
        QVERIFY(in.commits[0] != first);
        // arguments are checked before anything is sent
        QVERIFY(c->generateTo(&in, real, 5, flags, true, false));
        QTRY_COMPARE(gen.size(), 5);
        QCOMPARE(gen.last().at(0).toInt(), int(DaemonClient::BadArgument));
        QVERIFY(c->generateTo(&in, real, 20, 0, true, false));
        QTRY_COMPARE(gen.size(), 6);
        QCOMPARE(gen.last().at(0).toInt(), int(DaemonClient::BadArgument));
        QVERIFY(c->generateTo(0, real, 20, flags, false, false));
        QTRY_COMPARE(gen.size(), 7);
        QCOMPARE(gen.last().at(0).toInt(), int(DaemonClient::NoInput));
        QVERIFY(!c->busy());
        // locked
        svc->lock();
        QVERIFY(c->generateTo(&in, real, 20, flags, false, false));
        QTRY_COMPARE(gen.size(), 8);
        QCOMPARE(gen.last().at(0).toInt(), int(DaemonClient::Locked));
        delete c;
    }


    // The clipboard indicator (R-LAY-16): empty, text, a capture that clears, lock, and nothing looked at while
    // the keyboard is hidden or the vault is not open.
    void clipboardIndicator()
    {
        QVERIFY(unlockNow());
        DaemonClient *c = client();
        FakeClipboard clip;
        clip.kind = ClipboardSource::NoText;
        c->setClipboardSource(&clip);
        QSignalSpy changed(c, SIGNAL(clipboardTextChanged()));
        c->setClipboardWatch(true);
        QVERIFY(!c->clipboardText());                    // state not known yet
        clip.kind = ClipboardSource::Text; clip.text = "fake-indicator-1";
        c->refreshClipboard();
        QVERIFY(!c->clipboardText());                    // text, but the vault is not known to be open
        QCOMPARE(clip.looked, 0);
        c->start();
        QVERIFY(waitState(c, "unlocked"));
        QTRY_VERIFY(c->clipboardText());
        QCOMPARE(changed.size(), 1);
        // emptied, then filled again: the platform's notification is this call
        clip.kind = ClipboardSource::NoText; clip.text.clear();
        c->refreshClipboard();
        QVERIFY(!c->clipboardText());
        // an empty text is not text
        clip.kind = ClipboardSource::Text;
        c->refreshClipboard();
        QVERIFY(!c->clipboardText());
        // another kind of data, no clipboard
        clip.kind = ClipboardSource::Unavailable; clip.text = "x";
        c->refreshClipboard();
        QVERIFY(!c->clipboardText());
        clip.kind = ClipboardSource::Text;
        c->refreshClipboard();
        QVERIFY(c->clipboardText());
        // hidden keyboard: false, and the clipboard is not looked at
        c->setClipboardWatch(false);
        QVERIFY(!c->clipboardText());
        int looked = clip.looked;
        c->refreshClipboard();
        QCOMPARE(clip.looked, looked);
        c->setClipboardWatch(true);
        QVERIFY(c->clipboardText());
        // a paste that stores clears the clipboard: the indicator goes without another notification
        QSignalSpy started(c, SIGNAL(draftStarted(int, QString)));
        QSignalSpy cap(c, SIGNAL(captured(int, int, int, int, int, int, QString, QString, int, bool)));
        c->newDraft(QStringLiteral("Fake indicator draft"));
        QTRY_VERIFY(!started.isEmpty());
        QVERIFY(c->captureFromClipboard(started.last().at(1).toString(), DaemonClient::PartUsername));
        QTRY_COMPARE(cap.size(), 1);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Stored));
        QVERIFY(!c->clipboardText());
        // lock: gone, and no look while locked
        clip.kind = ClipboardSource::Text; clip.text = "fake-indicator-2";
        c->refreshClipboard();
        QVERIFY(c->clipboardText());
        svc->lock();
        QTRY_VERIFY(!c->clipboardText());
        looked = clip.looked;
        c->refreshClipboard();
        QVERIFY(!c->clipboardText());
        QCOMPARE(clip.looked, looked);
        delete c;
    }

    // A paste key with nothing in the clipboard sends nothing, so an empty password never asks the daemon for
    // the last generated value (R-NEW-1).
    void pasteWithEmptyClipboard()
    {
        const QString fsock = dir.path() + "/s/f.sock";
        FakeDaemon fd(fsock, FakeDaemon::CloseAfterRequest, 0);
        DaemonClient *c = new DaemonClient(this);
        c->setSocketPath(fsock);
        c->setPeerChecker(&trust);
        FakeClipboard clip;
        clip.kind = ClipboardSource::NoText;
        c->setClipboardSource(&clip);
        QSignalSpy cap(c, SIGNAL(captured(int, int, int, int, int, int, QString, QString, int, bool)));
        const int parts[] = { DaemonClient::PartUsername, DaemonClient::PartPassword, DaemonClient::PartTotp };
        for (int i = 0; i < 3; ++i) {
            QVERIFY(c->captureFromClipboard(QStringLiteral("some-entry"), parts[i]));
            QTRY_COMPARE(cap.size(), i + 1);
            QCOMPARE(cap.last().at(0).toInt(), parts[i]);
            QCOMPARE(cap.last().at(1).toInt(), 0);
            QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Empty));
            QCOMPARE(cap.last().at(8).toInt(), int(DaemonClient::FromEmptyClipboard));
        }
        QCOMPARE(fd.requestBytes.load(), 0);
        QCOMPARE(clip.cleared, 0);
        delete c;
    }

    // The clipboard rule after a capture (R-NEW-4), independent of the reply: when the request was written and
    // no usable answer came, the clipboard is cleared, because the daemon may store the value afterwards.
    void clipboardAfterLateReply()
    {
        const QString fsock = dir.path() + "/s/f.sock";
        const QString id = QStringLiteral("some-entry");
        // 1. a daemon that answers after the client gave up: the request was written, so the clipboard is cleared
        {
            FakeDaemon fd(fsock, FakeDaemon::LateReply, 1500);
            DaemonClient *c = new DaemonClient(this);
            c->setSocketPath(fsock);
            c->setPeerChecker(&trust);
            c->setCaptureTimeoutMs(500);
            FakeClipboard clip;
            clip.text = "fake-clip-password-1";
            c->setClipboardSource(&clip);
            QSignalSpy cap(c, SIGNAL(captured(int, int, int, int, int, int, QString, QString, int, bool)));
            QVERIFY(c->captureFromClipboard(id, DaemonClient::PartPassword));
            QTRY_COMPARE_WITH_TIMEOUT(cap.size(), 1, 3000);
            QCOMPARE(cap.last().at(1).toInt(), int(DaemonClient::Timeout));
            QVERIFY(fd.requestBytes > 0);
            QCOMPARE(clip.cleared, 1);
            QVERIFY(cap.last().at(9).toBool());                       // reported as cleared
            QVERIFY(clip.kind != ClipboardSource::Text);
            QTest::qWait(1500);                                       // the late answer reaches nobody
            QCOMPARE(cap.size(), 1);
            delete c;
        }
        // 2. a daemon that closes after reading the request: the same
        {
            FakeDaemon fd(fsock, FakeDaemon::CloseAfterRequest, 0);
            DaemonClient *c = new DaemonClient(this);
            c->setSocketPath(fsock);
            c->setPeerChecker(&trust);
            FakeClipboard clip;
            clip.text = "fake-clip-password-2";
            c->setClipboardSource(&clip);
            QSignalSpy cap(c, SIGNAL(captured(int, int, int, int, int, int, QString, QString, int, bool)));
            QVERIFY(c->captureFromClipboard(id, DaemonClient::PartPassword));
            QTRY_COMPARE_WITH_TIMEOUT(cap.size(), 1, 3000);
            QCOMPARE(cap.last().at(1).toInt(), int(DaemonClient::ClosedEarly));
            QCOMPARE(clip.cleared, 1);
            QVERIFY(cap.last().at(9).toBool());
            delete c;
        }
        // 3. a daemon that is stopped before it says hello: the request never left, nothing was taken
        {
            FakeDaemon fd(fsock, FakeDaemon::Frozen, 0);
            DaemonClient *c = new DaemonClient(this);
            c->setSocketPath(fsock);
            c->setPeerChecker(&trust);
            c->setCaptureTimeoutMs(500);
            FakeClipboard clip;
            clip.text = "fake-clip-password-3";
            c->setClipboardSource(&clip);
            QSignalSpy cap(c, SIGNAL(captured(int, int, int, int, int, int, QString, QString, int, bool)));
            QVERIFY(c->captureFromClipboard(id, DaemonClient::PartPassword));
            QTRY_COMPARE_WITH_TIMEOUT(cap.size(), 1, 3000);
            QCOMPARE(cap.last().at(1).toInt(), int(DaemonClient::Timeout));
            QCOMPARE(fd.requestBytes.load(), 0);
            QCOMPARE(clip.cleared, 0);
            QVERIFY(!cap.last().at(9).toBool() && clip.kind == ClipboardSource::Text);
            delete c;
        }
        // 4. a refusal that says nothing was stored (locked): the clipboard stays for the next try
        {
            QVERIFY(unlockNow());
            svc->lock();
            DaemonClient *c = client();
            FakeClipboard clip;
            clip.text = "fake-clip-password-4";
            c->setClipboardSource(&clip);
            QSignalSpy cap(c, SIGNAL(captured(int, int, int, int, int, int, QString, QString, int, bool)));
            QVERIFY(c->captureFromClipboard(idOf(fixture::kRichMailId), DaemonClient::PartPassword));
            QTRY_COMPARE(cap.size(), 1);
            QCOMPARE(cap.last().at(1).toInt(), int(DaemonClient::Locked));
            QCOMPARE(clip.cleared, 0);
            QVERIFY(clip.kind == ClipboardSource::Text);
            delete c;
        }
    }

    // The keyboard's side of the approval (R-SEC-12): the request arrives as properties, only the answer from
    // here allows, and every end of a request closes it.
    void approval()
    {
        QVERIFY(unlockNow());
        const ProcessIdentity before = src.id;
        ProcessIdentity keyboard;
        keyboard.valid = true;
        keyboard.exe = keyboard.argv0 = "/usr/bin/maliit-server";
        keyboard.cgroup = "/user.slice/user-100000.slice/user@100000.service/maliit-server.service";
        keyboard.busNames.push_back("org.maliit.server");
        src.id = keyboard;
        DaemonClient c;
        c.setSocketPath(sock);
        c.setPeerChecker(&trust);
        QSignalSpy changed(&c, SIGNAL(approvalChanged()));
        QSignalSpy answered(&c, SIGNAL(approvalAnswered(int)));
        c.start();
        QTRY_COMPARE(c.daemonState(), QStringLiteral("unlocked"));
        QCOMPARE(c.approvalState(), QStringLiteral("none"));
        c.answerApproval(true);                              // nothing is shown: nothing is sent
        QTest::qWait(100);
        QCOMPARE(answered.count(), 0);

        // an app asks, on a session of its own, in a thread: the server runs in this one
        auto asApp = [&](client::Session &s, Response *r) {
            std::atomic<bool> done(false);
            int st = -1;
            ProcessIdentity app;
            app.valid = true;
            app.exe = app.argv0 = "/usr/bin/sfos-keeboard";
            src.id = app;
            std::thread t([&] {
                int status = -1;
                st = s.open(sock.toStdString(), 5000, &status);
                Request q;
                q.type = ReqApprove;
                if (st == 0)
                    st = s.call(q, 5000, r);
                done = true;
            });
            while (!done)
                QTest::qWait(10);
            t.join();
            return st;
        };
        // The events of the request reach the keyboard; its answer is read as the keyboard.
        client::Session one(&trust), two(&trust);
        Response r;
        QCOMPARE(asApp(one, &r), 0);
        const ProcessIdentity app = src.id;
        QTRY_COMPARE(c.approvalState(), QStringLiteral("request"));
        QCOMPARE(c.approvalCode(), QString::fromStdString(r.text));
        QCOMPARE(c.approvalSerial(), int(r.number));
        QCOMPARE(c.approvalSeconds(), 30);
        QTRY_VERIFY(c.approvalSeconds() < 30);
        // a second one: the warning, which stays until it is closed
        QCOMPARE(asApp(two, &r), 0);
        QTRY_COMPARE(c.approvalState(), QStringLiteral("two"));
        QVERIFY(c.approvalCode().isEmpty());
        c.dismissApproval();
        one.close();
        two.close();
        QCOMPARE(c.approvalState(), QStringLiteral("none"));
        QCOMPARE(srv->trustedCount(), 0);
        clock.t += 10000;                                    // the pause after two requests
        // allow
        client::Session three(&trust);
        QCOMPARE(asApp(three, &r), 0);
        QTRY_COMPARE(c.approvalState(), QStringLiteral("request"));
        src.id = keyboard;
        src.script.push_back(keyboard);
        src.script.push_back(keyboard);
        src.script.push_back(app);
        c.answerApproval(true);
        QTRY_COMPARE(answered.count(), 1);
        QCOMPARE(answered.at(0).at(0).toInt(), int(ResultOk));
        QTRY_COMPARE(c.approvalState(), QStringLiteral("approved"));
        QCOMPARE(srv->trustedCount(), 1);
        three.close();
        // deny
        client::Session four(&trust);
        QCOMPARE(asApp(four, &r), 0);
        QTRY_COMPARE(c.approvalState(), QStringLiteral("request"));
        src.id = keyboard;
        c.answerApproval(false);
        QTRY_COMPARE(c.approvalState(), QStringLiteral("denied"));
        four.close();
        // expired
        client::Session five(&trust);
        QCOMPARE(asApp(five, &r), 0);
        QTRY_COMPARE(c.approvalState(), QStringLiteral("request"));
        clock.t += 30000;
        srv->checkApproval();
        QTRY_COMPARE(c.approvalState(), QStringLiteral("expired"));
        five.close();
        // the app goes
        client::Session six(&trust);
        QCOMPARE(asApp(six, &r), 0);
        QTRY_COMPARE(c.approvalState(), QStringLiteral("request"));
        six.close();
        QTRY_COMPARE(c.approvalState(), QStringLiteral("none"));
        // a lock
        client::Session seven(&trust);
        QCOMPARE(asApp(seven, &r), 0);
        QTRY_COMPARE(c.approvalState(), QStringLiteral("request"));
        svc->lock();
        QTRY_COMPARE(c.approvalState(), QStringLiteral("none"));
        QCOMPARE(srv->trustedCount(), 0);
        // the daemon goes
        QVERIFY(unlockNow());
        client::Session eight(&trust);
        QCOMPARE(asApp(eight, &r), 0);
        QTRY_COMPARE(c.approvalState(), QStringLiteral("request"));
        srv->stop();
        QTRY_COMPARE(c.approvalState(), QStringLiteral("none"));
        c.stop();
        src.id = before;
        QVERIFY(srv->listenAt(sock));
    }
    // R-SEL-12, R-SEL-13: the other properties of the selected entry, and a protected one on request.
    void otherFields()
    {
        QVERIFY(unlockNow());
        DaemonClient *c = client();
        QSignalSpy sel(c, SIGNAL(selected(QString, int)));
        QSignalSpy fields(c, SIGNAL(fieldsReady(QString, int, QVariantList)));
        QSignalSpy shown(c, SIGNAL(revealed(int)));
        QSignalSpy done(c, SIGNAL(committed(int, int)));
        const QString mail = idOf(fixture::kRichMailId);
        c->loadFields(mail);                                       // nothing selected
        QTRY_COMPARE(fields.size(), 1);
        QCOMPARE(fields.last().at(1).toInt(), int(DaemonClient::NotSelected));
        QVERIFY(fields.last().at(2).toList().isEmpty());
        c->select(mail);
        QTRY_COMPARE(sel.size(), 1);
        c->loadFields(mail);                                       // its remembered apps are not listed
        QTRY_COMPARE(fields.size(), 2);
        QCOMPARE(fields.last().at(2).toList().size(), 1);
        QCOMPARE(fields.last().at(2).toList().at(0).toMap().value("name").toString(), QStringLiteral("URL"));
        FakeInput in;
        QVERIFY(c->commitTo(&in, DaemonClient::Field, mail, "URL"));
        QTRY_COMPARE(done.size(), 1);
        QCOMPARE(done.last().at(0).toInt(), 0);
        QCOMPARE(in.commits, QStringList() << "https://mail.example.org");
        const QString holder = idOf(fixture::kRichFieldId);
        c->select(holder);
        QTRY_COMPARE(sel.size(), 2);
        c->loadFields(holder);
        QTRY_COMPARE(fields.size(), 3);
        QCOMPARE(fields.last().at(1).toInt(), 0);
        QMap<QString, QVariantMap> got;
        const QVariantList list = fields.last().at(2).toList();
        for (int i = 0; i < list.size(); ++i)
            got[list[i].toMap().value("name").toString()] = list[i].toMap();
        QCOMPARE(got.value("Account").value("value").toString(), QStringLiteral("acct-7788"));
        QVERIFY(!got.value("Account").value("secret").toBool());
        QVERIFY(got.value("PIN").value("secret").toBool());
        QVERIFY(got.value("PIN").value("value").toString().isEmpty());         // never with the list
        QVERIFY(!got.contains("Password") && !got.contains("Title") && !got.contains("UserName") && !got.contains("otp"));
        QVERIFY(!got.contains("KeeBoard apps"));
        // shown on request
        FakeSink sink;
        c->revealField(holder, "PIN", &sink);
        QTRY_COMPARE(shown.size(), 1);
        QCOMPARE(sink.got, QStringList() << "fixture-pin-9911");
        // the item dropped what it shows before the answer came: not shown
        c->revealField(holder, "PIN", &sink);
        ++sink.ticket;
        QTRY_COMPARE(shown.size(), 2);
        QCOMPARE(sink.got.size(), 1);
        // the stored password, and what was typed into a buffer
        sink.got.clear();
        c->revealPassword(holder, &sink);
        QTRY_COMPARE(shown.size(), 3);
        QCOMPARE(shown.last().at(0).toInt(), 0);
        QCOMPARE(sink.got.size(), 1);
        QVERIFY(!sink.got.at(0).isEmpty());
        c->revealPassword(mail, &sink);                            // not the selected entry
        QTRY_COMPARE(shown.size(), 4);
        QCOMPARE(shown.last().at(0).toInt(), int(DaemonClient::NotSelected));
        QCOMPARE(sink.got.size(), 1);
        SecretBuffer typed;
        typed.append("f");
        typed.append("k");
        sink.got.clear();
        c->revealBuffer(&typed, &sink);
        QCOMPARE(sink.got, QStringList() << "fk");
        c->revealBuffer(&in, &sink);
        QCOMPARE(sink.got.size(), 1);
        sink.got = QStringList() << "fixture-pin-9911";
        // not a sink, and a locked vault
        c->revealField(holder, "PIN", &in);
        QTRY_COMPARE(shown.size(), 5);
        QCOMPARE(shown.last().at(0).toInt(), int(DaemonClient::BadArgument));
        svc->lock();
        c->loadFields(holder);
        QTRY_COMPARE(fields.size(), 4);
        QCOMPARE(fields.last().at(1).toInt(), int(DaemonClient::Locked));
        delete c;
    }

    // R-PWD-6: a password that is looked at is the one that is typed or stored.
    void lookedAtPassword()
    {
        QVERIFY(unlockNow());
        DaemonClient *c = client();
        FakeSink sink;
        FakeInput in;
        QSignalSpy shown(c, SIGNAL(revealed(int)));
        QSignalSpy gen(c, SIGNAL(generated(int, int, int, int, int, int)));
        QVERIFY(!c->typeCandidate(&in));
        c->showCandidate(&sink, 20, 15);
        QTRY_COMPARE(shown.size(), 1);
        QVERIFY(c->hasCandidate());
        QCOMPARE(sink.got.size(), 1);
        QCOMPARE(sink.got.at(0).size(), 20);
        c->showCandidate(&sink, 20, 15);                            // the same again
        QTRY_COMPARE(shown.size(), 2);
        QCOMPARE(sink.got.at(1), sink.got.at(0));
        QVERIFY(c->typeCandidate(&in));
        QTRY_COMPARE(gen.size(), 1);
        QCOMPARE(gen.last().at(5).toInt(), 0);
        QCOMPARE(in.commits, QStringList() << sink.got.at(0));
        QVERIFY(!c->hasCandidate());
        // dropped while on its way, and at a lock
        c->showCandidate(&sink, 20, 15);
        c->dropCandidate();
        QTest::qWait(200);
        QVERIFY(!c->hasCandidate());
        c->start();
        QVERIFY(waitState(c, "unlocked"));
        c->showCandidate(&sink, 24, 15);
        QTRY_VERIFY(c->hasCandidate());
        svc->lock();
        QTRY_VERIFY(!c->hasCandidate());
        // stored in a draft
        QVERIFY(unlockNow());
        QVERIFY(waitState(c, "unlocked"));
        QSignalSpy started(c, SIGNAL(draftStarted(int, QString)));
        QSignalSpy cap(c, SIGNAL(captured(int, int, int, int, int, int, QString, QString, int, bool)));
        c->newDraft(QStringLiteral("Fake candidate draft"));
        QTRY_COMPARE(started.size(), 1);
        const QString id = started.last().at(1).toString();
        sink.got.clear();
        c->showCandidate(&sink, 16, 15);
        QTRY_VERIFY(c->hasCandidate());
        QVERIFY(c->storeCandidate(id));
        QVERIFY(!c->hasCandidate());
        QTRY_COMPARE(cap.size(), 1);
        QCOMPARE(cap.last().at(1).toInt(), 0);
        QCOMPARE(cap.last().at(2).toInt(), int(DaemonClient::Stored));
        delete c;
    }

    // R-TYP-5: the paths that wait for an answer, with the context changed before delivery and without.
    void contextChange_data()
    {
        QTest::addColumn<int>("path");          // 0 type, 1 type after a change of the file, 2 generate, store, type,
        QTest::addColumn<bool>("cancel");       // 3 generate and type with nothing stored
        QTest::addColumn<int>("mode");
        const char *const paths[] = {"type", "type after file change", "generate store type", "generate type"};
        for (int p = 0; p < 4; ++p)
            for (int x = 0; x < 4; ++x)
                QTest::newRow(qPrintable(QStringLiteral("%1, %2, %3").arg(paths[p]).arg(x & 1 ? "cancelled" : "unchanged")
                                         .arg(x & 2 ? "chars" : "whole")))
                    << p << bool(x & 1) << int(x & 2 ? DaemonClient::CommitChars : DaemonClient::CommitWhole);
    }
    void contextChange()
    {
        QFETCH(int, path);
        QFETCH(bool, cancel);
        QFETCH(int, mode);
        fixture::writeRich((dir.path() + "/test.kdbx").toStdString(), kMaster);
        QVERIFY(unlockNow());
        QScopedPointer<DaemonClient> c(client());
        c->setCommitMode(mode);
        QSignalSpy sel(c.data(), SIGNAL(selected(QString, int)));
        c->select(idOf(fixture::kRichShopId));
        QTRY_COMPARE(sel.size(), 1);
        if (path == 1) {
            QTest::qWait(20);
            fixture::writeRich((dir.path() + "/test.kdbx").toStdString(), kMaster);
        }
        FakeInput in;
        QSignalSpy done(c.data(), SIGNAL(committed(int, int)));
        QSignalSpy gen(c.data(), SIGNAL(generated(int, int, int, int, int, int)));
        g_released = 0;
        g_dirty = 0;
        wipeSpy() = &releaseSpy;
        if (path >= 2)
            QVERIFY(c->generateTo(&in, path == 2 ? idOf(fixture::kRichShopId) : QString(), 20, 7, path == 2, true));
        else
            QVERIFY(c->commitTo(&in, DaemonClient::Password, idOf(fixture::kRichShopId)));
        if (cancel) {
            in.field = QStringLiteral("B");     // focus moves while the request is pending
            c->cancelTyping();
        }
        QTRY_COMPARE_WITH_TIMEOUT(done.size() + gen.size(), 1, 20000);
        wipeSpy() = 0;
        QVERIFY(g_released > 0);                // buffers that held the exchange were released, all of them wiped
        QCOMPARE(g_dirty.load(), 0);
        QVERIFY(!c->busy());
        const int status = path >= 2 ? gen.last().at(0).toInt() : done.last().at(0).toInt();
        const int typed = path >= 2 ? gen.last().at(5).toInt() : status;
        if (path >= 2)
            QCOMPARE(status, int(DaemonClient::Ok));
        if (path == 2)
            QCOMPARE(gen.last().at(1).toInt(), int(DaemonClient::Stored));     // the store completes
        if (cancel) {
            QCOMPARE(typed, int(DaemonClient::FieldChanged));
            QVERIFY(in.commits.isEmpty());
        } else {
            QCOMPARE(typed, int(DaemonClient::Ok));
            QVERIFY(!in.commits.isEmpty());
            QCOMPARE(in.fields.count(QStringLiteral("A")), in.fields.size());
        }
        // an earlier change does not touch the next request
        QSignalSpy again(c.data(), SIGNAL(committed(int, int)));
        c->refreshSelection();
        QSignalSpy now(c.data(), SIGNAL(selectionReady(int, QVariantMap)));
        QTRY_VERIFY(!now.isEmpty());
        in.commits.clear();
        QVERIFY(c->commitTo(&in, DaemonClient::Password, now.last().at(1).toMap()["id"].toString()));
        QTRY_COMPARE(again.size(), 1);
        QCOMPARE(again.last().at(0).toInt(), int(DaemonClient::Ok));
        QVERIFY(!in.commits.isEmpty());
        svc->lock();
        fixture::writeRich((dir.path() + "/test.kdbx").toStdString(), kMaster);
    }

    // R-NEW-14: the paste key of the title.
    void pasteTitle()
    {
        QVERIFY(unlockNow());
        DaemonClient *c = client();
        FakeClipboard clip;
        c->setClipboardSource(&clip);
        QSignalSpy started(c, SIGNAL(draftStarted(int, QString)));
        QSignalSpy done(c, SIGNAL(titlePasted(int, bool, bool)));
        c->newDraft(QStringLiteral("Fake title draft"));
        QTRY_COMPARE(started.size(), 1);
        const QString id = started.last().at(1).toString();
        clip.text = "  \n";
        c->pasteTitle(id);
        QTRY_COMPARE(done.size(), 1);
        QVERIFY(done.last().at(1).toBool() && clip.cleared == 0);
        clip.kind = ClipboardSource::Text; clip.text = "two\nlines";
        c->pasteTitle(id);
        QTRY_COMPARE(done.size(), 2);
        QCOMPARE(done.last().at(0).toInt(), int(DaemonClient::BadArgument));
        QCOMPARE(clip.cleared, 0);
        clip.text = " Pasted Title \n";
        c->pasteTitle(id);
        QTRY_COMPARE(done.size(), 3);
        QCOMPARE(done.last().at(0).toInt(), 0);
        QVERIFY(done.last().at(2).toBool());
        QCOMPARE(clip.cleared, 1);
        QSignalSpy sel(c, SIGNAL(selectionReady(int, QVariantMap)));
        c->refreshSelection();
        QTRY_COMPARE(sel.size(), 1);
        QCOMPARE(sel.last().at(1).toMap().value("title").toString(), QStringLiteral("Pasted Title"));
        delete c;
    }

    void timeoutProperty()
    {
        DaemonClient c;
        c.setTimeoutMs(1);
        QCOMPARE(c.timeoutMs(), 50);
        c.setTimeoutMs(99999);
        QCOMPARE(c.timeoutMs(), 10000);
        c.setCommitMode(7);
        QCOMPARE(c.commitMode(), int(DaemonClient::CommitWhole));
    }
    // Edit in app (R-NEW-12): the layout starts the launcher program and passes nothing about the entry.
    void openAppStartsTheLauncher()
    {
        QTemporaryDir d;
        QVERIFY(d.isValid());
        DaemonClient c;
        const QString marker = d.path() + "/started";
        c.setAppLauncher(QStringLiteral("/bin/sh"), QStringList() << QStringLiteral("-c") << QStringLiteral("echo \"$#\" > ") + marker + QStringLiteral(" #"));
        QVERIFY(c.openApp());
        QTRY_VERIFY(QFile::exists(marker));
        c.setAppLauncher(QStringLiteral("/nonexistent/program"), QStringList());
        QVERIFY(!c.openApp());
    }
};

QTEST_GUILESS_MAIN(TstDaemonClient)
#include "tst_daemonclient.moc"
