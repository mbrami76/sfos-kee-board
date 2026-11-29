// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The vault daemon: owns the vault and the lock state and serves them on one private Unix socket
// (R-PLT-4, R-SEC-3). It exports no D-Bus object and owns no bus name. It is a D-Bus client in two
// places only: the system bus for the lock signals of mce, and one query to the session bus for the
// holder of the keyboard host's bus name. Neither carries entry text.
#include "busowner.h"
#include "callerpolicy.h"
#include "mcewatcher.h"
#include "settings_mlite.h"
#include "socketserver.h"
#include "vaultservice.h"

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QSocketNotifier>

#include <fcntl.h>
#include <malloc.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace keeboard;

namespace {

int g_signalFd[2] = {-1, -1};

void onSignal(int)
{
    char c = 1;
    ssize_t r = write(g_signalFd[0], &c, 1);
    (void)r;
}

// Memory of this process must not reach a core file or another process (R-SEC-5).
void harden()
{
    prctl(PR_SET_DUMPABLE, 0);
    struct rlimit none = {0, 0};
    setrlimit(RLIMIT_CORE, &none);
    // Safety net, not a guarantee: the allocator fills memory it hands back to the heap with a fixed
    // byte, so most stale copies of freed text are gone. It does not reach blocks kept in the
    // per-thread cache, stack copies or memory a library never frees. Blocks from 32 KiB get their
    // own mapping, which returns to the kernel at free.
    mallopt(M_PERTURB, 0x01);
    mallopt(M_MMAP_THRESHOLD, 32768);
}

// The listening socket of the socket unit (sd_listen_fds protocol: LISTEN_PID names this process,
// LISTEN_FDS says how many descriptors start at 3). Exactly one, and it must be a listening Unix
// stream socket. -1 otherwise: the daemon does not bind a path of its own.
int takeListenFd()
{
    const char *pid = getenv("LISTEN_PID"), *fds = getenv("LISTEN_FDS");
    int fd = -1;
    if (pid && fds && atol(pid) == long(getpid()) && atoi(fds) == 1) {
        int accepting = 0, type = 0;
        socklen_t len = sizeof accepting;
        socklen_t len2 = sizeof type;
        if (getsockopt(3, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &len) == 0 && accepting &&
            getsockopt(3, SOL_SOCKET, SO_TYPE, &type, &len2) == 0 && type == SOCK_STREAM) {
            fd = 3;
            fcntl(fd, F_SETFD, FD_CLOEXEC);
        }
    }
    unsetenv("LISTEN_PID");
    unsetenv("LISTEN_FDS");
    unsetenv("LISTEN_FDNAMES");
    return fd;
}

}  // namespace

int main(int argc, char *argv[])
{
    harden();
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        printf("sfos-keeboard-daemon %s\n", core::version());
        return 0;
    }
    QCoreApplication app(argc, argv);

    // The session bus is used for one question only (who owns the keyboard host's name). Without it
    // no caller can be recognised as the keyboard host; the daemon still serves the others.
    QDBusConnection bus = QDBusConnection::sessionBus();

    core::DebugLog log(core::DebugLog::defaultPath());
    core::SystemClock clock;
    MliteSettings settings;
    VaultService service(clock, &settings, &log);
    // Who may call (R-SEC-6): one policy and one source for every connection.
    const CallerPolicy policy = CallerPolicy::system();
    const DBusOwnerSource owners(bus);
    const ProcFsSource procFs;
    const BusAwareSource procSource(&procFs, &owners, policy.busNames());

    // The socket: the one the socket unit listens on. Without it the daemon has no interface at all,
    // so it ends and the log says why.
    SocketServer server(&service, &policy, &procSource);
    const int listenFd = takeListenFd();
    if (listenFd < 0 || !server.start(listenFd)) {
        log.log("socket", "no listening socket from the socket unit");
        fprintf(stderr, "sfos-keeboard-daemon: no listening socket (start it through sfos-keeboard-daemon.socket)\n");
        return 1;
    }

    // Lock sources on the system bus. Without mce the idle timeout is the only one.
    MceWatcher mce;
    QObject::connect(&mce, SIGNAL(displayStatus(QString)), &service, SLOT(onDisplayStatus(QString)));
    QObject::connect(&mce, SIGNAL(tklockMode(QString)), &service, SLOT(onTklockMode(QString)));
    QObject::connect(&mce, &MceWatcher::initialState, [&](const QString &display, const QString &tklock) {
        log.log("mce-initial", std::string("display=") + (display.isEmpty() ? "?" : qPrintable(display)) + " tklock=" +
                                   (tklock.isEmpty() ? "?" : qPrintable(tklock)));
        service.onDisplayStatus(display);
        service.onTklockMode(tklock);
    });
    QObject::connect(&mce, &MceWatcher::unavailable, [&](const QString &why) {
        log.log("mce-missing", qPrintable(why));
    });
    mce.start();

    log.log("ready");

    // SIGTERM and SIGINT end the loop, so that the destructors lock and wipe.
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_signalFd) == 0) {
        QSocketNotifier notifier(g_signalFd[1], QSocketNotifier::Read);
        QObject::connect(&notifier, &QSocketNotifier::activated, [&](int) { app.quit(); });
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = onSignal;
        sigaction(SIGTERM, &sa, 0);
        sigaction(SIGINT, &sa, 0);
        return app.exec();
    }
    return app.exec();
}
