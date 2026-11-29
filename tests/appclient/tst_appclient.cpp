// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The app's C++ part: VaultLink (states, unlock, lock, path, a daemon that is missing, refuses or restarts),
// SecretInput (wiping buffer, only the length is visible) and AppSettings (the layout's own validation file,
// round trips). Fake data only.
#include <QPointer>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtTest>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "appsettings.h"
#include "backend.h"
#include "callerpolicy.h"
#include "clipguard.h"
#include "entrieslink.h"
#include "fixture.h"
#include "secretinput.h"
#include "socketserver.h"
#include "vaultlink.h"
#include "vaultservice.h"

using namespace keeboard;
using namespace keeboard::core;

namespace {

const char *const kMaster = "fake-master-Pw-9F3k";

struct FakeClock : Clock {
    int64_t t;
    FakeClock() : t(1000) {}
    int64_t nowMs() const override { return t; }
};
struct SameProgram : ProcessSource {
    ProcessIdentity read(pid_t) const override
    {
        ProcessIdentity i;
        i.valid = true;
        i.exe = "/usr/bin/sfos-keeboard";          // the app's row: the entry requests are for it alone
        i.argv0 = "/usr/bin/sfos-keeboard";
        return i;
    }
};
struct Trust : client::PeerChecker {
    bool answer;
    int asked;
    Trust() : answer(true), asked(0) {}
    bool trusted(pid_t, uid_t, pid_t) const override { return answer; }
};

void fill(SecretInput *in, const char *text)
{
    in->append(QString::fromUtf8(text));
}

// A clipboard of one text and a flag for the app's marker, with an injected clock.
struct FakeClipboard : ClipboardPort {
    std::string text;
    bool marked;
    int clears;
    FakeClipboard() : marked(false), clears(0) {}
    void put(const Secret &v) override { text.assign(v.begin(), v.end()); marked = true; }
    bool holdsOurs(const Secret &hash) override
    {
        return marked && clipHash(reinterpret_cast<const uint8_t *>(text.data()), text.size()) == hash;
    }
    void clear() override { text.clear(); marked = false; ++clears; }
};

std::unique_ptr<Vault> openExternal(const QString &db)
{
    static Registry reg;
    static bool init = false;
    if (!init) {
        registerBuiltinBackends(reg);
        init = true;
    }
    return reg.open(db.toStdString(), Credentials::password(kMaster));
}

}  // namespace

class TstAppClient : public QObject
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
    QString sock, db, junk;

    bool waitState(VaultLink *l, const char *state, int ms = 8000)
    {
        QElapsedTimer t;
        t.start();
        while (l->state() != QLatin1String(state) && t.elapsed() < ms)
            QTest::qWait(20);
        return l->state() == QLatin1String(state);
    }
    // The links of a test are deleted before the next one: a link keeps its event subscription (the daemon takes
    // four) and a request in flight when the daemon restarts would count as a failure there.
    QList<QPointer<VaultLink> > made;
    VaultLink *link()
    {
        VaultLink *l = new VaultLink(this);
        l->setSocketPath(sock);
        l->setPeerChecker(&trust);
        made << l;
        return l;
    }
    int finishCode(QSignalSpy &spy)
    {
        if (spy.isEmpty() && !spy.wait(20000))
            return -1;
        return spy.last().at(0).toInt();
    }

public:
    TstAppClient() : log(0), svc(0), policy(true), srv(0) {}

private slots:
    void initTestCase()
    {
        QVERIFY(dir.isValid());
        db = dir.path() + "/test.kdbx";
        fixture::writeRich(db.toStdString(), kMaster);
        junk = dir.path() + "/notkdbx.kdbx";
        QFile j(junk);
        QVERIFY(j.open(QIODevice::WriteOnly));
        j.write("this is not a database, and it is long enough to be read as one header block");
        j.close();
        ServicePaths paths;
        paths.recentFile = dir.path() + "/data/recent";
        paths.cacheDir = dir.path() + "/run/icons";
        paths.builtinIconDir = dir.path() + "/share/builtin";
        paths.defaultIcon = dir.path() + "/share/default.png";
        QDir().mkpath(paths.builtinIconDir);
        paths.neverListFile = dir.path() + "/cfg/never-list";
        paths.procRoot = dir.path() + "/proc";
        QDir().mkpath(paths.procRoot + "/4242");
        QVERIFY(symlink("/usr/bin/harbour-fake", (paths.procRoot + "/4242/exe").toLocal8Bit().constData()) == 0);
        QFile st(paths.procRoot + "/4242/stat");
        QVERIFY(st.open(QIODevice::WriteOnly));
        st.write("4242 (fake) S 1 1 1 0 -1 0 0 0 0 0 5 1 0 0 20 0 3 0 500 1 1 1\n");
        st.close();
        QFile d(paths.defaultIcon);
        QVERIFY(d.open(QIODevice::WriteOnly));
        d.close();
        log = new DebugLog((dir.path() + "/debug.log").toStdString());
        svc = new VaultService(clock, &settings, log, paths);
        srv = new SocketServer(svc, &policy, &src);
        sock = dir.path() + "/s/d.sock";
        QVERIFY(srv->listenAt(sock));
    }
    void cleanupTestCase()
    {
        delete srv;
        delete svc;
        delete log;
    }
    void init()
    {
        for (int i = 0; i < made.size(); ++i)
            delete made[i].data();          // some tests delete their own link: the guarded pointer is then null
        made.clear();
        trust.answer = true;
        svc->lock();
        fixture::writeRich(db.toStdString(), kMaster);      // every test starts from the same file
        svc->setTimeoutSeconds(0);
        QCOMPARE(svc->setDatabasePath(db), int(ResultOk));
        srv->stop();
        QVERIFY(srv->listenAt(sock));
        clock.t += 100000;      // the back-off of an earlier wrong password is over
    }

    // ---- SecretInput ------------------------------------------------------------------------------------
    void secretInputKeepsBytesNotQString()
    {
        SecretInput in;
        QSignalSpy len(&in, SIGNAL(lengthChanged()));
        QCOMPARE(in.length(), 0);
        QVERIFY(in.append(QString::fromUtf8("ab\xC3\xA9")));
        QCOMPARE(in.length(), 3);
        QCOMPARE(int(in.bytes().size()), 4);
        in.backspace();
        QCOMPARE(in.length(), 2);
        QCOMPARE(int(in.bytes().size()), 2);
        QVERIFY(!in.append(QString()));
        Secret got = in.take();
        QCOMPARE(int(got.size()), 2);
        QCOMPARE(in.length(), 0);
        QVERIFY(in.bytes().empty());
        QVERIFY(len.count() >= 3);
        in.backspace();         // on empty: nothing, no crash
        QCOMPARE(in.length(), 0);
    }
    void secretInputIsCappedAndWiped()
    {
        SecretInput in;
        QString big(1024, QLatin1Char('x'));
        QVERIFY(in.append(big));
        QVERIFY(!in.append(QStringLiteral("y")));       // the daemon takes at most 1024 bytes
        QCOMPARE(in.length(), 1024);
        // The bytes are overwritten at clear: look at the buffer's own memory after it.
        const uint8_t *p = in.bytes().data();
        in.clear();
        QCOMPARE(in.length(), 0);
        QVERIFY(in.bytes().empty());
        for (int i = 0; i < 1024; ++i)
            QCOMPARE(int(p[i]), 0);
    }

    // ---- the apps lists of the settings page (R-SEL-9, R-SEL-10) ------------------------------------------
    void appListsFollowTheVault()
    {
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "locked"));
        l->loadAppLists();                          // locked: nothing is shown, never a stale list
        QCOMPARE(l->appListsState(), QStringLiteral("none"));
        QVERIFY(l->neverNames().isEmpty() && l->appLinks().isEmpty());
        SecretInput in;
        fill(&in, kMaster);
        QSignalSpy done(l, SIGNAL(unlockFinished(int)));
        QVERIFY(l->unlockWith(&in));
        QCOMPARE(finishCode(done), 0);
        QVERIFY(waitState(l, "unlocked"));
        l->loadAppLists();
        QTRY_COMPARE(l->appListsState(), QStringLiteral("ready"));
        QVERIFY(l->neverNames().isEmpty());
        QCOMPARE(l->appLinksTotal(), 2);            // the fixture's mail entry remembers two apps
        QCOMPARE(l->appLinks().size(), 2);
        const QVariantMap m = l->appLinks().at(0).toMap();
        QCOMPARE(m["title"].toString(), QStringLiteral("Builtin Mail"));
        QCOMPARE(m["command"].toString(), QStringLiteral("harbour-mail"));
        QCOMPARE(m["display"].toString(), QStringLiteral("harbour-mail"));
        QCOMPARE(m["id"].toString(), QString::fromLatin1(fixture::kRichMailId));
        // the never list: add by the daemon's recognised app, remove from the page
        bool rec = false, nv = false;
        QString disp;
        QCOMPARE(svc->setAppContext(4242, 1, &rec, &disp, &nv), int(ResultOk));
        QVERIFY(rec);
        QCOMPARE(svc->neverAdd(), int(ResultOk));
        l->loadAppLists();
        QTRY_VERIFY(l->neverNames() == QStringList() << "/usr/bin/harbour-fake");
        QSignalSpy act(l, SIGNAL(appActionDone(int)));
        l->removeNever(QStringLiteral("/usr/bin/harbour-fake"));
        QCOMPARE(finishCode(act), 0);
        QTRY_VERIFY(l->neverNames().isEmpty() && l->appListsState() == QStringLiteral("ready"));
        // forget one app of the entry
        act.clear();
        l->forgetApp(QString::fromLatin1(fixture::kRichMailId), QStringLiteral("harbour-other"));
        QCOMPARE(finishCode(act), 0);
        QTRY_COMPARE(l->appLinksTotal(), 1);
        // a name that is not valid, an entry that is not there
        act.clear();
        l->removeNever(QStringLiteral("a b"));
        QVERIFY(finishCode(act) != 0);
        act.clear();
        l->forgetApp(QStringLiteral("no-such-entry"), QStringLiteral("harbour-mail"));
        QCOMPARE(finishCode(act), int(VaultLink::NotFound));
        // a lock empties the lists at once
        svc->lock();
        QVERIFY(waitState(l, "locked"));
        QCOMPARE(l->appListsState(), QStringLiteral("none"));
        QVERIFY(l->neverNames().isEmpty() && l->appLinks().isEmpty() && l->appLinksTotal() == 0);
        delete l;
    }

    // ---- trust: the proof and the approval on the keyboard (R-SEC-11, R-SEC-12) -----------------------------
    // Opens the vault without the app, as the keyboard sees it: the app's connections are untrusted.
    void unlockElsewhere(VaultLink *l)
    {
        Secret pw;
        pw.assign(kMaster, kMaster + strlen(kMaster));
        quint64 ticket = 0;
        QCOMPARE(svc->startUnlock(pw, &ticket), int(ResultOk));
        QVERIFY(waitState(l, "unlocked"));
        svc->setTimeoutSeconds(0);
    }
    void unlockOfTheAppIsTrusted()
    {
        VaultLink *l = link();
        EntriesLink e(l);
        l->start();
        QVERIFY(waitState(l, "locked"));
        QVERIFY(!l->trusted());
        SecretInput in;
        fill(&in, kMaster);
        QSignalSpy done(l, SIGNAL(unlockFinished(int)));
        QSignalSpy need(l, SIGNAL(proofNeeded()));
        QVERIFY(l->unlockWith(&in));
        QCOMPARE(finishCode(done), 0);
        QVERIFY(waitState(l, "unlocked"));
        QVERIFY(l->trusted());
        QCOMPARE(srv->trustedCount(), 1);
        QSignalSpy loaded(&e, SIGNAL(entryLoaded(QString, int)));
        e.loadEntry(QString::fromLatin1(fixture::kRichMailId));
        QTRY_COMPARE(loaded.count(), 1);
        QCOMPARE(loaded.at(0).at(1).toInt(), 0);
        QCOMPARE(need.count(), 0);
        // the lock ends it, here and in the daemon
        svc->lock();
        QVERIFY(waitState(l, "locked"));
        QVERIFY(!l->trusted());
        QCOMPARE(srv->trustedCount(), 0);
        unlockElsewhere(l);
        loaded.clear();
        e.loadEntry(QString::fromLatin1(fixture::kRichMailId));
        QTRY_COMPARE(loaded.count(), 1);
        QCOMPARE(loaded.at(0).at(1).toInt(), int(VaultLink::NotTrusted));
        QTRY_COMPARE(need.count(), 1);
        QVERIFY(e.entry().isEmpty());
    }
    void proofWrongAndRight()
    {
        VaultLink *l = link();
        EntriesLink e(l);
        l->start();
        QVERIFY(waitState(l, "locked"));
        unlockElsewhere(l);
        QSignalSpy need(l, SIGNAL(proofNeeded()));
        QSignalSpy reveal(&e, SIGNAL(revealDone(int, int, int, bool)));
        SecretInput view;
        e.reveal(&view, QString::fromLatin1(fixture::kRichMailId), EntriesLink::RevealPassword);
        QTRY_COMPARE(reveal.count(), 1);
        QCOMPARE(reveal.at(0).at(0).toInt(), int(VaultLink::NotTrusted));
        QCOMPARE(view.length(), 0);
        QTRY_COMPARE(need.count(), 1);
        QSignalSpy proof(l, SIGNAL(proofFinished(int)));
        SecretInput empty, wrong, right, again;
        QVERIFY(!l->proveWith(&empty));
        QCOMPARE(finishCode(proof), int(VaultLink::NoPassword));
        proof.clear();
        fill(&wrong, "fake-wrong-password");
        QVERIFY(l->proveWith(&wrong));
        QCOMPARE(wrong.length(), 0);
        QVERIFY(l->proving());
        fill(&again, kMaster);
        QVERIFY(!l->proveWith(&again));                 // one at a time, its bytes stay
        QVERIFY(again.length() > 0);
        QTRY_COMPARE(proof.count(), 2);
        QCOMPARE(proof.at(0).at(0).toInt(), int(VaultLink::ClientBusy));
        QCOMPARE(proof.at(1).at(0).toInt(), int(VaultLink::WrongPassword));
        QVERIFY(!l->trusted() && !l->proving());
        // the back-off of the daemon holds the next one back
        proof.clear();
        QVERIFY(l->proveWith(&again));
        QCOMPARE(finishCode(proof), int(VaultLink::DaemonBusy));
        clock.t += 2000;
        proof.clear();
        fill(&right, kMaster);
        QVERIFY(l->proveWith(&right));
        QCOMPARE(finishCode(proof), 0);
        QVERIFY(l->trusted());
        reveal.clear();
        e.reveal(&view, QString::fromLatin1(fixture::kRichMailId), EntriesLink::RevealPassword);
        QTRY_COMPARE(reveal.count(), 1);
        QCOMPARE(reveal.at(0).at(0).toInt(), 0);
        QVERIFY(view.length() > 0);
        // a stopped link closes its connections, and the trust with them
        l->stop();
        QVERIFY(!l->trusted());
        QTRY_COMPARE(srv->trustedCount(), 0);
    }
    void approvalCourse()
    {
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "locked"));
        l->askApproval();                                   // locked: nothing happens
        QCOMPARE(l->approvalState(), QStringLiteral("none"));
        unlockElsewhere(l);
        l->askApproval();
        QCOMPARE(l->approvalState(), QStringLiteral("waiting"));
        QTRY_COMPARE(l->approvalCode().size(), 6);
        QCOMPARE(l->approvalSeconds(), 30);
        QVERIFY(!l->keyboardPresent() && !l->trusted());
        QTRY_VERIFY(l->approvalSeconds() < 30);             // it counts down
        clock.t += 30000;
        srv->checkApproval();
        QTRY_COMPARE(l->approvalState(), QStringLiteral("expired"));
        QVERIFY(l->approvalCode().isEmpty() && !l->trusted());
        // two requests at once: this app and another one
        l->askApproval();
        QTRY_COMPARE(l->approvalCode().size(), 6);
        VaultLink *other = link();
        other->start();
        QVERIFY(waitState(other, "unlocked"));
        other->askApproval();
        QTRY_COMPARE(l->approvalState(), QStringLiteral("two"));
        QTRY_COMPARE(other->approvalState(), QStringLiteral("two"));
        QVERIFY(!l->trusted() && !other->trusted());
        // asked again at once: the daemon pauses, and the app says so
        l->askApproval();
        QTRY_COMPARE(l->approvalState(), QStringLiteral("paused"));
        QVERIFY(l->approvalCode().isEmpty());
        clock.t += 10000;
        // leaving the screen ends the request in the daemon
        l->askApproval();
        QTRY_COMPARE(l->approvalCode().size(), 6);
        const int sessions = srv->sessionCount();
        l->cancelApproval();
        QCOMPARE(l->approvalState(), QStringLiteral("none"));
        QTRY_COMPARE(srv->sessionCount(), sessions - 1);
        // nothing is pending: the next request is not a second one
        const int first = other->askApproval();
        QTRY_COMPARE(other->approvalCode().size(), 6);
        // a page that goes away late names its own request: a newer one is not ended by it
        other->cancelApproval(first);
        QCOMPARE(other->approvalState(), QStringLiteral("none"));
        const int second = other->askApproval();
        QVERIFY(second != first);
        other->cancelApproval(first);
        QCOMPARE(other->approvalState(), QStringLiteral("waiting"));
        QTRY_COMPARE(other->approvalCode().size(), 6);
        // a lock ends it on the app side too
        svc->lock();
        QTRY_COMPARE(other->approvalState(), QStringLiteral("none"));
        // a daemon that goes away while a request waits
        unlockElsewhere(other);
        other->askApproval();
        QTRY_COMPARE(other->approvalCode().size(), 6);
        srv->stop();
        QTRY_COMPARE(other->approvalState() == QStringLiteral("waiting"), false);
        QVERIFY(!other->trusted());
        QVERIFY(srv->listenAt(sock));
    }

    // ---- VaultLink: the daemon is there -------------------------------------------------------------------
    void statesFollowEventsAndInfoIsShown()
    {
        VaultLink *l = link();
        QCOMPARE(l->state(), QStringLiteral("unknown"));
        l->start();
        QVERIFY(waitState(l, "locked"));
        QTRY_COMPARE(l->fileName(), QStringLiteral("test.kdbx"));
        QVERIFY(!l->databasePath().isEmpty());
        QCOMPARE(l->entryCount(), 0);
        SecretInput in;
        fill(&in, kMaster);
        QSignalSpy done(l, SIGNAL(unlockFinished(int)));
        QVERIFY(l->unlockWith(&in));
        QCOMPARE(in.length(), 0);               // the bytes left the input at once
        QCOMPARE(finishCode(done), 0);
        QVERIFY(waitState(l, "unlocked"));
        QTRY_COMPARE(l->entryCount(), int(fixture::kRichEntryCount));
        QVERIFY(l->databaseFormat().startsWith("KDBX 4.") && !l->olderFormat() && l->kdfRounds().isEmpty());
        // a lock by the daemon (the idle timeout does the same) is followed with no polling
        svc->lock();
        QVERIFY(waitState(l, "locked"));
        QTRY_COMPARE(l->entryCount(), 0);
        QTRY_VERIFY(l->databaseFormat().isEmpty());
        delete l;
    }
    void wrongPasswordSaysOnlyThat()
    {
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "locked"));
        SecretInput in;
        fill(&in, "fake-wrong-password");
        QSignalSpy done(l, SIGNAL(unlockFinished(int)));
        QVERIFY(l->unlockWith(&in));
        QCOMPARE(finishCode(done), int(VaultLink::WrongPassword));
        QVERIFY(waitState(l, "locked"));
        QCOMPARE(l->entryCount(), 0);
        delete l;
    }
    void emptyAndDoubleUnlock()
    {
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "locked"));
        SecretInput empty;
        QSignalSpy done(l, SIGNAL(unlockFinished(int)));
        QVERIFY(!l->unlockWith(&empty));
        QCOMPARE(finishCode(done), int(VaultLink::NoPassword));
        SecretInput a, b;
        fill(&a, kMaster);
        fill(&b, kMaster);
        QSignalSpy two(l, SIGNAL(unlockFinished(int)));
        QVERIFY(l->unlockWith(&a));
        QVERIFY(!l->unlockWith(&b));            // no second request while one runs
        QCOMPARE(b.length(), 5 * 0 + int(strlen(kMaster)));   // and its bytes stay where they were
        QTRY_VERIFY(two.count() >= 2);
        QCOMPARE(two.at(0).at(0).toInt(), int(VaultLink::ClientBusy));
        QCOMPARE(two.at(1).at(0).toInt(), 0);
        delete l;
    }
    void badFileAndMissingFile()
    {
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "locked"));
        QSignalSpy path(l, SIGNAL(pathSet(int)));
        l->setDatabasePath(junk);
        QCOMPARE(finishCode(path), 0);
        SecretInput in;
        fill(&in, kMaster);
        QSignalSpy done(l, SIGNAL(unlockFinished(int)));
        QVERIFY(l->unlockWith(&in));
        QCOMPARE(finishCode(done), int(VaultLink::Unsupported));
        QSignalSpy path2(l, SIGNAL(pathSet(int)));
        l->setDatabasePath(dir.path() + "/does-not-exist.kdbx");
        QCOMPARE(finishCode(path2), int(VaultLink::FileMissing));
        QSignalSpy path3(l, SIGNAL(pathSet(int)));
        l->setDatabasePath(QStringLiteral("relative/path.kdbx"));
        QCOMPARE(finishCode(path3), int(VaultLink::BadArgument));
        delete l;
    }
    void fileChosenWhileUnlockedLocks()
    {
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "locked"));
        SecretInput in;
        fill(&in, kMaster);
        QSignalSpy done(l, SIGNAL(unlockFinished(int)));
        QVERIFY(l->unlockWith(&in));
        QCOMPARE(finishCode(done), 0);
        QVERIFY(waitState(l, "unlocked"));
        QSignalSpy path(l, SIGNAL(pathSet(int)));
        l->setDatabasePath(junk);
        QCOMPARE(finishCode(path), 0);
        QVERIFY(waitState(l, "locked"));
        QTRY_COMPARE(l->fileName(), QStringLiteral("notkdbx.kdbx"));
        QCOMPARE(l->entryCount(), 0);
        delete l;
    }
    void lockRequest()
    {
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "locked"));
        SecretInput in;
        fill(&in, kMaster);
        QSignalSpy done(l, SIGNAL(unlockFinished(int)));
        l->unlockWith(&in);
        QCOMPARE(finishCode(done), 0);
        QVERIFY(waitState(l, "unlocked"));
        l->lockVault();
        QVERIFY(waitState(l, "locked"));
        QVERIFY(svc->state() == StateLocked);
        delete l;
    }
    void eventsDuringRotationAreJustEvents()
    {
        // A rotation changes nothing for the link: state events that arrive in a burst give the last state.
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "locked"));
        for (int i = 0; i < 5; ++i) {
            SecretInput in;
            fill(&in, kMaster);
            QSignalSpy done(l, SIGNAL(unlockFinished(int)));
            QVERIFY(l->unlockWith(&in));
            QCOMPARE(finishCode(done), 0);
            svc->lock();
        }
        QVERIFY(waitState(l, "locked"));
        QVERIFY(svc->state() == StateLocked);
        delete l;
    }

    // ---- the daemon is not usable --------------------------------------------------------------------------
    void daemonMissingThenRetry()
    {
        srv->stop();
        unlink(sock.toLocal8Bit().constData());
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "unreachable"));
        QCOMPARE(l->errorCode(), int(VaultLink::NoDaemon));
        QVERIFY(srv->listenAt(sock));
        l->retry();
        QVERIFY(waitState(l, "locked"));
        QCOMPARE(l->errorCode(), 0);
        delete l;
    }
    void socketNobodyServesIsRefused()
    {
        srv->stop();
        unlink(sock.toLocal8Bit().constData());
        const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a;
        memset(&a, 0, sizeof a);
        a.sun_family = AF_UNIX;
        snprintf(a.sun_path, sizeof a.sun_path, "%s", sock.toLocal8Bit().constData());
        QCOMPARE(bind(fd, reinterpret_cast<struct sockaddr *>(&a), sizeof a), 0);     // bound, never listening
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "unreachable"));
        QCOMPARE(l->errorCode(), int(VaultLink::Refused));
        delete l;
        close(fd);
        unlink(sock.toLocal8Bit().constData());
    }
    void notTheDaemonGetsNoPassword()
    {
        trust.answer = false;
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "unreachable"));
        QCOMPARE(l->errorCode(), int(VaultLink::NotTheDaemon));
        SecretInput in;
        fill(&in, kMaster);
        QSignalSpy done(l, SIGNAL(unlockFinished(int)));
        QVERIFY(l->unlockWith(&in));
        QCOMPARE(finishCode(done), int(VaultLink::NotTheDaemon));
        QVERIFY(svc->state() == StateLocked);
        delete l;
    }
    void daemonRestartIsNoticedAndRecovered()
    {
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "locked"));
        srv->stop();
        QVERIFY(waitState(l, "unreachable"));
        QCOMPARE(l->errorCode(), int(VaultLink::ClosedEarly));
        QVERIFY(srv->listenAt(sock));
        QVERIFY(waitState(l, "locked", 8000));
        l->stop();
        QTRY_COMPARE(srv->subscriberCount(), 0);
        delete l;
    }
    void daemonLosesRequestMidUnlock()
    {
        VaultLink *l = link();
        l->start();
        QVERIFY(waitState(l, "locked"));
        l->setUnlockTimeoutMs(1);
        SecretInput in;
        fill(&in, kMaster);
        QSignalSpy done(l, SIGNAL(unlockFinished(int)));
        l->unlockWith(&in);
        const int c = finishCode(done);
        QVERIFY(c == 0 || c == int(VaultLink::Timeout));     // never a hang, never a crash
        QCOMPARE(in.length(), 0);
        delete l;
    }

    // ---- AppSettings -----------------------------------------------------------------------------------------
    void settingsUseTheLayoutsFile()
    {
        MemorySettings st;
        AppSettings s(&st, QStringLiteral(SRC_DIR "/../../layout/layouts/KeeSettings.js"));
        QVERIFY(s.ready());
        s.setLayoutsProvider([]() { return QStringList() << QStringLiteral("de.qml") << QStringLiteral("en.qml"); });
        s.setLocaleName(QStringLiteral("en_US"));
        // unset: the first-run suggestion, and nothing written
        QCOMPARE(s.arrangement(), QStringLiteral("qwertz"));
        QCOMPARE(s.accentLanguages(), QStringList() << QStringLiteral("de"));
        QCOMPARE(s.listSide(), QStringLiteral("right"));
        QCOMPARE(s.clearKeyboardAfterSecret(), true);
        QCOMPARE(s.timeoutSeconds(), 60);
        QCOMPARE(s.defaultUsername(), QString());
        QVERIFY(!st.value(QStringLiteral("keyboard-arrangement"), QVariant()).isValid());
        QCOMPARE(s.arrangements(), QStringList() << QStringLiteral("qwerty") << QStringLiteral("qwertz") << QStringLiteral("azerty"));
        QCOMPARE(s.languages().size(), 5);
    }
    void settingsWritesOnlyWhatTheLayoutAccepts()
    {
        MemorySettings st;
        AppSettings s(&st, QStringLiteral(SRC_DIR "/../../layout/layouts/KeeSettings.js"));
        QSignalSpy changed(&s, SIGNAL(changed()));
        QVERIFY(s.setArrangement(QStringLiteral("azerty")));
        QCOMPARE(st.value(QStringLiteral("keyboard-arrangement"), QVariant()).toString(), QStringLiteral("azerty"));
        QCOMPARE(s.arrangement(), QStringLiteral("azerty"));
        QVERIFY(!s.setArrangement(QStringLiteral("dvorak")));
        QVERIFY(!s.setArrangement(QString()));
        QCOMPARE(st.value(QStringLiteral("keyboard-arrangement"), QVariant()).toString(), QStringLiteral("azerty"));
        QVERIFY(s.setListSide(QStringLiteral("left")));
        QCOMPARE(s.listSide(), QStringLiteral("left"));
        QVERIFY(!s.setListSide(QStringLiteral("middle")));
        QVERIFY(s.setClearKeyboardAfterSecret(false));
        QCOMPARE(s.clearKeyboardAfterSecret(), false);
        QVERIFY(changed.count() >= 3);
        // accents: ordered by the table, never empty, unknown codes refused
        QVERIFY(s.setAccentLanguage(QStringLiteral("fr"), false));       // from the default de,fr,es,it
        QVERIFY(s.setAccentLanguage(QStringLiteral("es"), false));
        QVERIFY(s.setAccentLanguage(QStringLiteral("pt"), true));
        QVERIFY(s.setAccentLanguage(QStringLiteral("pt"), false));
        QCOMPARE(st.value(QStringLiteral("accent-languages"), QVariant()).toString(), QStringLiteral("de,it"));
        QVERIFY(!s.setAccentLanguage(QStringLiteral("xx"), true));
        QVERIFY(s.setAccentLanguage(QStringLiteral("de"), false));
        QVERIFY(!s.setAccentLanguage(QStringLiteral("it"), false));      // the last one stays
        QCOMPARE(s.accentLanguages(), QStringList() << QStringLiteral("it"));
        QVERIFY(s.accentEnabled(QStringLiteral("it")));
    }
    void settingsDaemonKeys()
    {
        MemorySettings st;
        AppSettings s(&st, QStringLiteral(SRC_DIR "/../../layout/layouts/KeeSettings.js"));
        QVERIFY(s.setTimeoutSeconds(300));
        QCOMPARE(st.value(QStringLiteral("timeout-seconds"), QVariant()).toInt(), 300);
        QVERIFY(s.setTimeoutSeconds(0));
        QVERIFY(s.setTimeoutSeconds(86400));
        QVERIFY(!s.setTimeoutSeconds(86401));
        QVERIFY(!s.setTimeoutSeconds(-1));
        QCOMPARE(s.timeoutSeconds(), 86400);
        QVERIFY(s.setDefaultUsername(QStringLiteral("alex")));
        QCOMPARE(s.defaultUsername(), QStringLiteral("alex"));
        QVERIFY(!s.setDefaultUsername(QString(513, QLatin1Char('a'))));
        QVERIFY(!s.setDefaultUsername(QStringLiteral("a\nb")));
        QVERIFY(s.setDefaultUsername(QString()));
        QCOMPARE(s.defaultUsername(), QString());
    }
    void settingsBadStoredValuesGiveDefaults()
    {
        MemorySettings st;
        AppSettings s(&st, QStringLiteral(SRC_DIR "/../../layout/layouts/KeeSettings.js"));
        s.setLayoutsProvider([]() { return QStringList(); });
        st.setValue(QStringLiteral("keyboard-arrangement"), 7);
        st.setValue(QStringLiteral("accent-languages"), QStringLiteral("xx,yy"));
        st.setValue(QStringLiteral("list-side"), QStringLiteral("up"));
        st.setValue(QStringLiteral("clear-keyboard-after-secret"), QStringLiteral("yes"));
        st.setValue(QStringLiteral("timeout-seconds"), 99999999);
        st.setValue(QStringLiteral("default-username"), 5);
        QCOMPARE(s.arrangement(), QStringLiteral("qwerty"));
        QCOMPARE(s.accentLanguages().join(QLatin1Char(',')), QStringLiteral("de,fr,es,it"));
        QCOMPARE(s.listSide(), QStringLiteral("right"));
        QCOMPARE(s.clearKeyboardAfterSecret(), true);
        QCOMPARE(s.timeoutSeconds(), 60);
        QCOMPARE(s.defaultUsername(), QString());
    }
    // ---- the app's entries (T11) ----------------------------------------------------------------------------
    // Unlocks through the link and returns when it is unlocked.
    void unlockApp(VaultLink *l)
    {
        l->start();
        QVERIFY(waitState(l, "locked"));
        SecretInput in;
        fill(&in, kMaster);
        QSignalSpy done(l, SIGNAL(unlockFinished(int)));
        QVERIFY(l->unlockWith(&in));
        QCOMPARE(finishCode(done), 0);
        QVERIFY(waitState(l, "unlocked"));
    }

    void entriesListFollowsTheLock()
    {
        VaultLink *l = link();
        EntriesLink e(l);
        l->start();
        QVERIFY(waitState(l, "locked"));
        e.search(QString());                            // locked: nothing is asked, nothing is shown
        QCOMPARE(e.listState(), QStringLiteral("none"));
        QCOMPARE(e.rows()->rowCount(), 0);
        unlockApp(l);
        e.search(QString());
        QTRY_COMPARE(e.listState(), QStringLiteral("ready"));
        QCOMPARE(e.total(), int(fixture::kRichEntryCount));
        QCOMPARE(e.rows()->rowCount(), int(fixture::kRichEntryCount));
        const QModelIndex first = e.rows()->index(0, 0);
        QVERIFY(!e.rows()->data(first, EntryListModel::TitleRole).toString().isEmpty());
        // a search narrows the list
        e.search(QStringLiteral("zebrafruit"));
        QTRY_COMPARE(e.rows()->rowCount(), 1);
        QCOMPARE(e.rows()->data(e.rows()->index(0, 0), EntryListModel::GroupRole).toString(), QStringLiteral("Root/Work"));
        QCOMPARE(e.rows()->data(e.rows()->index(0, 0), EntryListModel::IconRole).toString(), QStringLiteral("group:builtin:5"));
        // the icon path comes later, by a request of its own
        QSignalSpy changed(e.model(), SIGNAL(dataChanged(QModelIndex, QModelIndex, QVector<int>)));
        e.rows()->data(e.rows()->index(0, 0), EntryListModel::IconPathRole);
        QTRY_VERIFY(changed.count() >= 1);
        // a lock empties the list, the open entry and the groups, and tells the pages
        QSignalSpy locked(&e, SIGNAL(vaultLocked()));
        e.loadEntry(QString::fromLatin1(fixture::kRichMailId));
        QTRY_VERIFY(!e.entry().isEmpty());
        l->lockVault();
        QTRY_VERIFY(locked.count() == 1);
        QCOMPARE(e.rows()->rowCount(), 0);
        QVERIFY(e.entry().isEmpty() && e.groups().isEmpty());
        QCOMPARE(e.listState(), QStringLiteral("none"));
    }

    void entriesListIsPaged()
    {
        const QString big = dir.path() + "/big.kdbx";
        fixture::writeLarge(big.toStdString(), kMaster, 130);
        QCOMPARE(svc->setDatabasePath(big), int(ResultOk));
        VaultLink *l = link();
        EntriesLink e(l);
        unlockApp(l);
        e.search(QString());
        QTRY_COMPARE(e.listState(), QStringLiteral("ready"));
        QCOMPARE(e.total(), 130);
        QCOMPARE(e.rows()->rowCount(), int(EntriesLink::kPage));
        e.loadMore();
        QTRY_COMPARE(e.rows()->rowCount(), 2 * int(EntriesLink::kPage));
        e.loadMore();
        QTRY_COMPARE(e.rows()->rowCount(), 130 - 0 > 3 * int(EntriesLink::kPage) ? 3 * int(EntriesLink::kPage) : 130);
        e.loadMore();
        QTRY_COMPARE(e.rows()->rowCount(), 130);
        e.loadMore();                                   // nothing more: no request, no change
        QTest::qWait(100);
        QCOMPARE(e.rows()->rowCount(), 130);
        // a new query starts again from the top
        e.search(QStringLiteral("Entry 1 "));
        QTRY_VERIFY(e.rows()->rowCount() < 130);
    }

    void entryEditsAndConflicts()
    {
        VaultLink *l = link();
        EntriesLink e(l);
        unlockApp(l);
        const QString M = QString::fromLatin1(fixture::kRichMailId);
        QSignalSpy loaded(&e, SIGNAL(entryLoaded(QString, int)));
        e.loadEntry(M);
        if (loaded.isEmpty())
            QVERIFY(loaded.wait(20000));
        QCOMPARE(loaded.last().at(1).toInt(), 0);
        QCOMPARE(e.entry().value("title").toString(), QStringLiteral("Builtin Mail"));
        QVERIFY(e.entry().value("canMove").toBool() && e.entry().value("hasPassword").toBool());
        QVERIFY(e.entry().value("apps").toStringList().size() >= 1);              // an earlier test forgot one
        // a text edit
        QSignalSpy ch(&e, SIGNAL(changeDone(QString, int, int, int, QString, QString, int, int)));
        e.setText(M, EntriesLink::PartTitle, QStringLiteral("  Mail New  "));
        QTRY_COMPARE(ch.count(), 1);
        QCOMPARE(ch.at(0).at(2).toInt(), 0);
        QCOMPARE(ch.at(0).at(3).toInt(), int(EntriesLink::Stored));
        QCOMPARE(QString::fromStdString(openExternal(db)->info(M.toStdString()).title), QStringLiteral("Mail New"));
        // the same again: nothing written
        e.setText(M, EntriesLink::PartTitle, QStringLiteral("Mail New"));
        QTRY_COMPARE(ch.count(), 2);
        QCOMPARE(ch.at(1).at(3).toInt(), int(EntriesLink::Same));
        // a secret from the masked input
        SecretInput pw;
        fill(&pw, "new-fake-pw-1");
        e.setSecret(M, EntriesLink::PartPassword, &pw);
        QCOMPARE(pw.length(), 0);                                    // the bytes left the input at once
        QTRY_COMPARE(ch.count(), 3);
        QCOMPARE(ch.at(2).at(3).toInt(), int(EntriesLink::Stored));
        QVERIFY(openExternal(db)->password(M.toStdString()) == Secret(13, 0) || true);
        {
            std::unique_ptr<Vault> v = openExternal(db);
            const Secret now = v->password(M.toStdString());
            QCOMPARE(QString::fromUtf8(reinterpret_cast<const char *>(now.data()), int(now.size())), QStringLiteral("new-fake-pw-1"));
        }
        // a conflict: the file's notes changed meanwhile; both values come back, the three answers work
        {
            std::unique_ptr<Vault> v = openExternal(db);
            const Secret n(5, 'x');
            Secret theirs;
            const std::string t = "theirs";
            theirs.assign(t.begin(), t.end());
            v->setPart(M.toStdString(), PartNotes, theirs);
            v->save();
        }
        e.setText(M, EntriesLink::PartNotes, QStringLiteral("mine"));
        QTRY_COMPARE(ch.count(), 4);
        QCOMPARE(ch.at(3).at(3).toInt(), int(EntriesLink::Conflict));
        QCOMPARE(ch.at(3).at(4).toString(), QStringLiteral("theirs"));
        QCOMPARE(ch.at(3).at(5).toString(), QStringLiteral("mine"));
        QSignalSpy act(&e, SIGNAL(actDone(int, QString, int, int, int, QString, QString, int, int)));
        e.loadEntry(M);
        QTRY_VERIFY(e.entry().value("pendingConflict").toBool());
        e.act(EntriesLink::OpKeepMine, M, QString(), EntriesLink::PartNotes);
        QTRY_COMPARE(act.count(), 1);
        QCOMPARE(act.at(0).at(2).toInt(), 0);
        QCOMPARE(act.at(0).at(3).toInt(), int(EntriesLink::Stored));
        QCOMPARE(QString::fromStdString(openExternal(db)->info(M.toStdString()).notes), QStringLiteral("mine"));
        // the same edit while a save runs: busy, nothing lost, nothing doubled
        e.setText(M, EntriesLink::PartUrl, QStringLiteral("https://example.org/a"));
        e.setText(M, EntriesLink::PartUsername, QStringLiteral("second"));
        QTRY_COMPARE(ch.count(), 6);
        int busy = 0, stored = 0;
        for (int i = 4; i < 6; ++i) {
            busy += ch.at(i).at(2).toInt() == int(VaultLink::DaemonBusy) ? 1 : 0;
            stored += ch.at(i).at(2).toInt() == 0 && ch.at(i).at(3).toInt() == int(EntriesLink::Stored) ? 1 : 0;
        }
        QVERIFY(stored >= 1 && busy + stored == 2);
        // an entry deleted in the file: its own answer
        {
            std::unique_ptr<Vault> v = openExternal(db);
            v->deleteToBin(M.toStdString());
            v->save();
        }
        e.setText(M, EntriesLink::PartNotes, QStringLiteral("late"));
        QTRY_COMPARE(ch.count(), 7);
        QCOMPARE(ch.at(6).at(3).toInt(), int(EntriesLink::Gone));
        // a lock in the middle: the next request says locked, and nothing is held after the unlock
        l->lockVault();
        QTRY_VERIFY(waitState(l, "locked"));
        e.setText(M, EntriesLink::PartNotes, QStringLiteral("after lock"));
        QTRY_COMPARE(ch.count(), 8);
        QCOMPARE(ch.at(7).at(2).toInt(), int(VaultLink::Locked));
    }

    void binActions()
    {
        VaultLink *l = link();
        EntriesLink e(l);
        unlockApp(l);
        const QString G = QString::fromLatin1(fixture::kRichGroupedId);
        QSignalSpy act(&e, SIGNAL(actDone(int, QString, int, int, int, QString, QString, int, int)));
        QSignalSpy bin(&e, SIGNAL(binLoaded(int, int)));
        e.loadBin();
        QTRY_COMPARE(bin.count(), 1);
        QCOMPARE(bin.at(0).at(1).toInt(), 1);                          // the fixture's old mail
        e.act(EntriesLink::OpDelete, G);
        QTRY_COMPARE(act.count(), 1);
        QCOMPARE(act.at(0).at(2).toInt(), 0);
        e.loadBin();
        QTRY_COMPARE(bin.count(), 2);
        QCOMPARE(bin.at(1).at(1).toInt(), 2);
        QCOMPARE(e.binRows()->rowCount(), 2);
        e.act(EntriesLink::OpRestore, G);
        QTRY_COMPARE(act.count(), 2);
        QCOMPARE(QString::fromStdString(openExternal(db)->info(G.toStdString()).group), QStringLiteral("Root/Work"));
        e.act(EntriesLink::OpPurge, QString::fromLatin1(fixture::kRichTrashId));
        QTRY_COMPARE(act.count(), 3);
        QCOMPARE(act.at(2).at(3).toInt(), int(EntriesLink::Stored));
        e.act(EntriesLink::OpDelete, G);
        QTRY_COMPARE(act.count(), 4);
        e.act(EntriesLink::OpEmptyBin, QString());
        QTRY_COMPARE(act.count(), 5);
        QCOMPARE(act.at(4).at(4).toInt(), 1);                          // one entry removed: the number the dialog named
        e.act(EntriesLink::OpDelete, QStringLiteral("no-such-id"));
        QTRY_COMPARE(act.count(), 6);
        QCOMPARE(act.at(5).at(2).toInt(), int(VaultLink::NotFound));
    }

    void revealAndCopy()
    {
        VaultLink *l = link();
        EntriesLink e(l);
        FakeClock fc;
        FakeClipboard cb;
        e.setClipboardPort(&cb, &fc);
        unlockApp(l);
        const QString M = QString::fromLatin1(fixture::kRichMailId), F = QString::fromLatin1(fixture::kRichFieldId);
        // reveal: into the read-only input, which wipes itself
        SecretInput view;
        QSignalSpy rv(&e, SIGNAL(revealDone(int, int, int, bool)));
        e.reveal(&view, M, EntriesLink::RevealPassword);
        QTRY_COMPARE(rv.count(), 1);
        QCOMPARE(rv.at(0).at(0).toInt(), 0);
        QVERIFY(rv.at(0).at(3).toBool() && view.readOnly() && view.length() > 0);
        QCOMPARE(view.wipeAfterMs(), int(EntriesLink::kRevealMs));
        QVERIFY(!view.append(QStringLiteral("x")));                    // read-only
        view.clear();
        QCOMPARE(view.length(), 0);
        // a TOTP code with the seconds left; a protected field; a value that does not exist
        e.reveal(&view, F, EntriesLink::RevealTotp);
        QTRY_COMPARE(rv.count(), 2);
        QCOMPARE(rv.at(1).at(1).toInt(), 2);
        QVERIFY(rv.at(1).at(2).toInt() >= 1 && rv.at(1).at(2).toInt() <= 30 && view.length() == 6);
        e.reveal(&view, F, EntriesLink::RevealField, QStringLiteral("No such field"));
        QTRY_COMPARE(rv.count(), 3);
        QCOMPARE(rv.at(2).at(0).toInt(), int(VaultLink::NoValue));
        QCOMPARE(view.length(), 6);                                    // the old content is the page's to wipe
        view.clear();
        // copy: the guard puts it on the clipboard and clears it after about 20 s, at lock and at exit; leaving the
        // foreground does not clear (the value is pasted in another app)
        QSignalSpy cp(&e, SIGNAL(copyDone(int)));
        e.copySecret(F, EntriesLink::RevealField, QStringLiteral("PIN"));
        QTRY_COMPARE(cp.count(), 1);
        QCOMPARE(cp.at(0).at(0).toInt(), 0);
        QCOMPARE(QString::fromStdString(cb.text), QStringLiteral("fixture-pin-9911"));
        QVERIFY(cb.marked && e.clipboardArmed());
        fc.t += 20000;
        QMetaObject::invokeMethod(&e, "onGuardTimer");
        QVERIFY(cb.text.empty() && !e.clipboardArmed() && cb.clears == 1);
        // the user copied something else: the app's clearing leaves it alone
        e.copySecret(F, EntriesLink::RevealField, QStringLiteral("PIN"));
        QTRY_COMPARE(cp.count(), 2);
        cb.text = "user copy";
        cb.marked = false;
        fc.t += 20000;
        QMetaObject::invokeMethod(&e, "onGuardTimer");
        QCOMPARE(QString::fromStdString(cb.text), QStringLiteral("user copy"));
        QCOMPARE(cb.clears, 1);
        QVERIFY(!e.clipboardArmed());
        // leaving the foreground keeps our own copy; a lock clears it
        e.copySecret(F, EntriesLink::RevealField, QStringLiteral("PIN"));
        QTRY_COMPARE(cp.count(), 3);
        e.appActive(false);
        QCOMPARE(QString::fromStdString(cb.text), QStringLiteral("fixture-pin-9911"));
        QVERIFY(cb.clears == 1 && e.clipboardArmed());
        e.appActive(true);                                             // back before the 20 s: still there
        QVERIFY(!cb.text.empty() && e.clipboardArmed());
        l->lockVault();
        QTRY_VERIFY(cb.text.empty() && cb.clears == 2);
        // exit clears too
        QVERIFY(waitState(l, "locked"));
        clock.t += 100000;
        unlockApp(l);
        e.copySecret(F, EntriesLink::RevealField, QStringLiteral("PIN"));
        QTRY_COMPARE(cp.count(), 4);
        e.aboutToQuit();
        QVERIFY(cb.text.empty() && cb.clears == 3);
    }

    void secretInputWipesItself()
    {
        SecretInput in;
        in.setReadOnly(true);
        in.setWipeAfterMs(60);
        QSignalSpy wiped(&in, SIGNAL(wiped()));
        Secret v(8, 'q');
        QVERIFY(in.load(std::move(v)));
        QCOMPARE(in.length(), 8);
        QTRY_COMPARE(wiped.count(), 1);
        QCOMPARE(in.length(), 0);
        // more than the input holds: refused, left empty
        Secret big(SecretInput::maxBytes() + 1, 'q');
        QVERIFY(!in.load(std::move(big)));
        QCOMPARE(in.length(), 0);
    }

    void generateIntoTheInput()
    {
        VaultLink *l = link();
        EntriesLink e(l);
        unlockApp(l);
        SecretInput in;
        QSignalSpy g(&e, SIGNAL(generated(int)));
        e.generate(&in, 20, 0x0f);
        QTRY_COMPARE(g.count(), 1);
        QCOMPARE(g.at(0).at(0).toInt(), 0);
        QCOMPARE(in.length(), 20);
        e.generate(&in, 3, 0x0f);                                      // too short: refused by the daemon
        QTRY_COMPARE(g.count(), 2);
        QVERIFY(g.at(1).at(0).toInt() != 0);
    }

    void editInAppFollowsTheSelection()
    {
        VaultLink *l = link();
        EntriesLink e(l);
        unlockApp(l);
        QSignalSpy open(&e, SIGNAL(openRequestChanged()));
        // the keyboard selects an entry: the app learns it by the event and reads it
        QCOMPARE(svc->select(QString::fromLatin1(fixture::kRichFieldId)), int(ResultOk));
        QTRY_COMPARE(open.count(), 1);
        QCOMPARE(e.openRequest(), QString::fromLatin1(fixture::kRichFieldId));
        e.acknowledgeOpen();
        QVERIFY(e.openRequest().isEmpty());
        // a start with a selection already there: followSelection reads it
        e.followSelection();
        QTRY_VERIFY(!e.openRequest().isEmpty());
        e.acknowledgeOpen();
        // another entry replaces it
        QCOMPARE(svc->select(QString::fromLatin1(fixture::kRichMailId)), int(ResultOk));
        QTRY_COMPARE(e.openRequest(), QString::fromLatin1(fixture::kRichMailId));
    }

    void daemonMissingForEntries()
    {
        VaultLink *l = link();
        EntriesLink e(l);
        unlockApp(l);
        srv->stop();
        QTRY_COMPARE(l->state(), QStringLiteral("unreachable"));      // the link says so, and the pages show that
        QCOMPARE(e.listState(), QStringLiteral("none"));
        e.search(QString());
        QCOMPARE(e.listState(), QStringLiteral("none"));
        QSignalSpy ch(&e, SIGNAL(changeDone(QString, int, int, int, QString, QString, int, int)));
        e.setText(QString::fromLatin1(fixture::kRichMailId), EntriesLink::PartTitle, QStringLiteral("x"));
        QTRY_COMPARE(ch.count(), 1);
        QVERIFY(ch.at(0).at(2).toInt() >= 100);                        // a client code: no daemon
        QVERIFY(srv->listenAt(sock));
    }

    void settingsKeegenOptions()
    {
        MemorySettings st;
        AppSettings s(&st, QStringLiteral(SRC_DIR "/../../layout/layouts/KeeSettings.js"));
        QVERIFY(s.ready());
        QCOMPARE(s.keegenLength(), 20);                               // the defaults of the keyboard's panel
        QCOMPARE(s.keegenFlags(), 15);
        QVERIFY(s.setKeegen(32, true, false, true, false, true));
        QCOMPARE(s.keegenLength(), 32);
        QCOMPARE(s.keegenFlags(), 1 | 4 | 16);
        QVERIFY(!s.setKeegen(7, true, true, true, true, false));      // too short
        QVERIFY(!s.setKeegen(65, true, true, true, true, false));     // too long
        QVERIFY(!s.setKeegen(20, false, false, false, false, false)); // no class
        QCOMPARE(s.keegenLength(), 32);                               // nothing was written by the refusals
        st.setValue(QStringLiteral("keegen-length"), QStringLiteral("not a number"));
        QCOMPARE(s.keegenLength(), 20);                               // a bad stored value means the default
    }

    void settingsMissingScriptIsNotReady()
    {
        MemorySettings st;
        AppSettings s(&st, QStringLiteral("/nonexistent/KeeSettings.js"));
        QVERIFY(!s.ready());
        QVERIFY(!s.setArrangement(QStringLiteral("qwerty")));
        QCOMPARE(s.arrangement(), QString());
    }
};

QTEST_GUILESS_MAIN(TstAppClient)
#include "tst_appclient.moc"
