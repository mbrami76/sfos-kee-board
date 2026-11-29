// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// kbctl: command-line client of the vault daemon, over the daemon's private socket and the client
// library (client/kbclient.h). The password is read from standard input only, never from an argument
// or the environment, and is never printed. The daemon is verified before anything is sent.
#include "kbclient.h"
#include "capture.h"
#include "keegen.h"
#include "secretproto.h"
#ifdef KEEBOARD_DEBUG_TOOLS
#include <QCoreApplication>
#include <QDBusConnection>

#include "busowner.h"
#include "callerpolicy.h"
#endif

#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/sha.h>

using namespace keeboard;
using namespace keeboard::core;

namespace {

const char *const kResultNames[] = {"ok", "wrong-password", "file-missing", "file-unreadable", "unsupported-format",
                                    "changed-on-disk", "busy", "bad-argument", "locked", "not-found", "not-allowed",
                                    "unavailable", "save-failed", "not-trusted", "keepass-1-file",
                                    "unsupported-version", "too-many-rounds"};
const char *const kStateNames[] = {"locked", "unlocking", "unlocked"};
const char *const kReasonNames[] = {"timeout", "screen", "user", "restart", "error", "key-changed"};

std::string socketPath()
{
    const char *over = getenv("KEEBOARD_SOCKET");     // tests
    if (over && *over)
        return over;
    const char *rt = getenv("XDG_RUNTIME_DIR");
    char buf[64];
    if (!rt || !*rt) {
        snprintf(buf, sizeof buf, "/run/user/%lu", (unsigned long)geteuid());
        rt = buf;
    }
    return std::string(rt) + "/it.michelebrami/sfos-keeboard/daemon.sock";
}

void printResult(int code)
{
    printf("result=%d (%s)\n", code, code >= 0 && code <= 16 ? kResultNames[code] : "unknown");
}

const char *clientError(int s)
{
    switch (s) {
    case client::CliNoDaemon: return "no daemon (no socket)";
    case client::CliRefused: return "connection refused";
    case client::CliTimeout: return "timeout";
    case client::CliBadReply: return "bad reply";
    case client::CliClosedEarly: return "closed before a whole reply";
    case client::CliPeerRejected: return "the other end is not the daemon; nothing was sent";
    default: return "error";
    }
}

// One request and its reply. False after printing the reason; the exit status then is 100.
bool ask(const Request &req, Response *resp, int timeoutMs = 30000)
{
    const int s = client::call(socketPath(), req, timeoutMs, resp);
    if (s != client::CliOk) {
        fprintf(stderr, "error: %s: %s\n", reqName(req.type), clientError(s));
        return false;
    }
    return true;
}

// A request that answers with one result code. The exit status is the code.
int resultCall(Request req, int timeoutMs = 30000)
{
    Response r;
    if (!ask(req, &r, timeoutMs))
        return 100;
    printResult(r.status);
    return r.status;
}

int plainCall(int type)
{
    Request req;
    req.type = type;
    Response r;
    return ask(req, &r) ? 0 : 100;
}

std::string marksText(const std::vector<uint16_t> &m)
{
    std::string out;
    char buf[32];
    for (size_t i = 0; i + 1 < m.size(); i += 2) {
        snprintf(buf, sizeof buf, "%s%u+%u", i ? "," : "", unsigned(m[i]), unsigned(m[i + 1]));
        out += buf;
    }
    return out;
}

// One line per row. Titles and usernames are shown; nothing secret is in a row.
void printRows(const std::vector<Row> &rows)
{
    for (size_t i = 0; i < rows.size(); ++i) {
        const Row &m = rows[i];
        std::string match = m.matchField;
        if (!m.matchLabel.empty())
            match += ":" + m.matchLabel;
        printf("row id=%s title=\"%s\" user=\"%s\" icon=%s match=%s app=%d recent=%d tmarks=%s umarks=%s\n",
               m.id.c_str(), m.title.c_str(), m.username.c_str(), m.icon.c_str(), match.empty() ? "-" : match.c_str(),
               m.forThisApp ? 1 : 0, m.recent ? 1 : 0, marksText(m.titleMarks).c_str(), marksText(m.usernameMarks).c_str());
    }
}

long long nowUs()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

// Search and recent. With repeat > 1 the call is made again and again and the round trip (connect,
// verification, request and reply, without starting this program) is reported.
int rowsCall(const Request &req, int repeat)
{
    Response r;
    long long mn = -1, mx = 0, sum = 0;
    for (int i = 0; i < repeat; ++i) {
        const long long t0 = nowUs();
        if (!ask(req, &r))
            return 100;
        const long long us = nowUs() - t0;
        mn = mn < 0 || us < mn ? us : mn;
        mx = us > mx ? us : mx;
        sum += us;
    }
    if (r.status == 0)
        printRows(r.rows);
    printf("rows=%d ", r.status == 0 ? int(r.rows.size()) : 0);
    if (repeat > 1)
        printf("calls=%d rtt_us_min=%lld rtt_us_avg=%lld rtt_us_max=%lld ", repeat, mn, sum / repeat, mx);
    printResult(r.status);
    return r.status;
}

int showState()
{
    Request req;
    req.type = ReqState;
    Response st, info;
    if (!ask(req, &st))
        return 100;
    req.type = ReqGetInfo;
    if (!ask(req, &info))
        return 100;
    printf("state=%s reason=%s timeout=%u path=%s backend=%s format=%s rounds=%s\n",
           st.state <= 2 ? kStateNames[st.state] : "?", st.reason <= 5 ? kReasonNames[st.reason] : "?", info.number,
           info.path.c_str(), info.backend.c_str(), info.format.c_str(), info.rounds.c_str());
    return 0;
}

// unlock: the password is read from standard input and goes only to the daemon's socket.
int unlockCmd()
{
    Request req;
    req.type = ReqUnlock;
    char line[4096];
    if (!fgets(line, sizeof line, stdin)) {
        fprintf(stderr, "error: no password on standard input\n");
        return 2;
    }
    const size_t n = strcspn(line, "\r\n");
    req.password.assign(line, line + n);
    OPENSSL_cleanse(line, sizeof line);
    Response r;
    // An unlock answers after the key derivation, so the wait is longer than for the other requests.
    if (!ask(req, &r, 130000))
        return 100;
    printResult(r.status);
    return r.status;
}

#ifdef KEEBOARD_DEBUG_TOOLS
// who <pid>: what the system says about a process and what the caller policy of the daemon makes of it.
// Same table, same sources; nothing is sent to the daemon.
int whoCmd(const std::vector<std::string> &a)
{
    if (a.size() != 2)
        return 200;
    char *end = 0;
    const long pid = strtol(a[1].c_str(), &end, 10);
    if (!end || *end || pid <= 0)
        return 200;
    const CallerPolicy policy = CallerPolicy::system();
    const DBusOwnerSource owners(QDBusConnection::sessionBus());
    const ProcFsSource procFs;
    const BusAwareSource source(&procFs, &owners, policy.busNames());
    const ProcessIdentity id = source.read(pid_t(pid));
    if (!id.valid) {
        printf("pid=%ld unreadable\n", pid);
        return 1;
    }
    printf("pid=%ld exe=%s\n  cmdline0=%s\n  cgroup=%s\n  launched-by=%s\n  bus-names=", pid, id.exe.c_str(),
           id.argv0.c_str(), id.cgroup.c_str(), id.launchedBy.empty() ? "-" : id.launchedBy.c_str());
    for (size_t i = 0; i < id.busNames.size(); ++i)
        printf("%s%s", i ? "," : "", id.busNames[i].c_str());
    const CallerRule *r = policy.match(id);
    printf("\n  rule=%s\n", r ? r->name : "none");
    return r ? 0 : 1;
}

// type-test: fetches one value over the socket and prints only its length and the first eight hex
// digits of its SHA-256, never the value, unless --show was given. Debug builds only. --socket PATH
// connects there instead (the daemon is still verified: this is how the squatter test is run).
int typeTest(const std::vector<std::string> &a)
{
    Request req;
    bool show = false, haveId = false;
    std::string path = socketPath();
    if (a.size() < 2)
        return 200;
    if (a[1] == "username") req.type = ReqUsername;
    else if (a[1] == "password") req.type = ReqPassword;
    else if (a[1] == "totp") req.type = ReqTotp;
    else if (a[1] == "field") req.type = ReqField;
    else
        return 200;
    size_t i = 2;
    if (req.type == ReqField) {
        if (a.size() < 3)
            return 200;
        req.name = a[2];
        i = 3;
    }
    for (; i < a.size(); ++i) {
        if (a[i] == "--show")
            show = true;
        else if (a[i] == "--socket" && i + 1 < a.size()) {
            path = a[++i];
            if (!haveId) {
                req.id = "none";
                haveId = true;
            }
        } else if (a[i] == "--id" && i + 1 < a.size()) {
            req.id = a[++i];
            haveId = true;
        } else
            return 200;
    }
    if (!haveId) {
        Request g;
        g.type = ReqGetSelection;
        Response sel;
        if (!ask(g, &sel))
            return 100;
        // Nothing selected, or the caller was refused: the daemon answers the same way for "none".
        req.id = sel.status == 0 && sel.present ? sel.id : "none";
    }
    Response r;
    const int s = client::call(path, req, 30000, &r);
    if (s != client::CliOk) {
        printf("reply=none (%s)\n", clientError(s));
        return 100;
    }
    printf("status=%d (%s) kind=%u len=%u", r.status, statusName(r.status), r.kind, unsigned(r.value.size()));
    if (r.status == SecOk) {
        unsigned char digest[SHA256_DIGEST_LENGTH];
        SHA256(r.value.data(), r.value.size(), digest);
        printf(" sha256_8=%02x%02x%02x%02x", digest[0], digest[1], digest[2], digest[3]);
        if (r.kind == KindTotp)
            printf(" seconds_left=%u", r.extra);
        if (show)
            printf(" value=%.*s", int(r.value.size()), reinterpret_cast<const char *>(r.value.data()));
    }
    printf("\n");
    return r.status;
}
#endif

// The id of the current entry (the selected one or the draft), or empty.
std::string currentId()
{
    Request g;
    g.type = ReqGetSelection;
    Response sel;
    if (!ask(g, &sel) || sel.status != 0 || !sel.present)
        return std::string();
    return sel.id;
}

// new-draft [title]
int newDraftCmd(const std::vector<std::string> &a)
{
    Request req;
    req.type = ReqNewDraft;
    if (a.size() > 2)
        return 200;
    if (a.size() == 2)
        req.title = a[1];
    Response r;
    if (!ask(req, &r))
        return 100;
    printf("%s", r.status == 0 ? ("id=" + r.id + " ").c_str() : "");
    printResult(r.status);
    return r.status;
}

// set-title <title>: for the current entry, a draft or not.
int setTitleCmd(const std::vector<std::string> &a)
{
    if (a.size() != 2)
        return 200;
    const std::string id = currentId();
    if (id.empty()) {
        printf("selection=none\n");
        return 1;
    }
    Request req;
    req.type = ReqSetTitle;
    req.id = id;
    req.title = a[1];
    return resultCall(req);
}

// What a set-part or keegen reply says, without any value: the outcome, the user names or the lengths.
void printOutcome(const Response &r, int part)
{
    printf("status=%d (%s)", r.status, statusName(r.status));
    if (r.status != SecOk) {
        printf("\n");
        return;
    }
    printf(" outcome=%s", outcomeName(int(r.outcome)));
    if (r.outcome == OutcomeDiffers) {
        if (part == CapUsername)
            printf(" old=\"%s\" new=\"%s\"", r.oldText.c_str(), r.newText.c_str());
        else
            printf(" old_len=%u new_len=%u", r.oldLen, r.newLen);
    }
    if (r.flags & 1)
        printf(" no-undo");
    printf("\n");
}

// set-part <username|password|totp> [--confirm]: the value comes from standard input only (one line), and
// is never printed. An empty line for a password takes the last KeeGen result.
int setPartCmd(const std::vector<std::string> &a)
{
    if (a.size() < 2 || a.size() > 3)
        return 200;
    Request req;
    req.type = ReqSetPart;
    if (a[1] == "username") req.number = CapUsername;
    else if (a[1] == "password") req.number = CapPassword;
    else if (a[1] == "totp") req.number = CapTotp;
    else
        return 200;
    if (a.size() == 3) {
        if (a[2] != "--confirm")
            return 200;
        req.confirm = true;
    }
    char line[8192];
    if (!fgets(line, sizeof line, stdin))
        line[0] = 0;
    const size_t n = strcspn(line, "\r\n");
    req.value.assign(line, line + n);
    OPENSSL_cleanse(line, sizeof line);
    req.id = currentId();
    if (req.id.empty()) {
        printf("selection=none\n");
        return 1;
    }
    Response r;
    if (!ask(req, &r))
        return 100;
    printOutcome(r, int(req.number));
    return r.status;
}

// keegen [--length n] [--no-lower] [--no-upper] [--no-digits] [--no-symbols] [--no-lookalike] [--store] [--confirm]
// Prints the length and a hash prefix of the result, never the result (debug-tools builds: --show).
int keegenCmd(const std::vector<std::string> &a)
{
    Request req;
    req.type = ReqKeeGen;
    KeeGenOptions o;
    bool show = false;
    for (size_t i = 1; i < a.size(); ++i) {
        if (a[i] == "--length" && i + 1 < a.size()) {
            char *end = 0;
            const long v = strtol(a[++i].c_str(), &end, 10);
            if (!end || *end)
                return 200;
            o.length = v < 0 ? -1 : int(v);
        } else if (a[i] == "--no-lower") o.lower = false;
        else if (a[i] == "--no-upper") o.upper = false;
        else if (a[i] == "--no-digits") o.digits = false;
        else if (a[i] == "--no-symbols") o.symbols = false;
        else if (a[i] == "--no-lookalike") o.noLookAlike = true;
        else if (a[i] == "--store") req.store = true;
        else if (a[i] == "--confirm") req.confirm = true;
#ifdef KEEBOARD_DEBUG_TOOLS
        else if (a[i] == "--show") show = true;
#endif
        else
            return 200;
    }
    req.number = o.length < 0 ? 0xFFFFFFFFu : uint32_t(o.length);
    req.flags = keeGenFlags(o);
    if (req.store) {
        req.id = currentId();
        if (req.id.empty()) {
            printf("selection=none\n");
            return 1;
        }
    }
    Response r;
    if (!ask(req, &r))
        return 100;
    printOutcome(r, CapPassword);
    if (r.status == SecOk && !r.value.empty()) {
        unsigned char digest[SHA256_DIGEST_LENGTH];
        SHA256(r.value.data(), r.value.size(), digest);
        printf("len=%u sha256_8=%02x%02x%02x%02x", unsigned(r.value.size()), digest[0], digest[1], digest[2], digest[3]);
        if (show)
            printf(" value=%.*s", int(r.value.size()), reinterpret_cast<const char *>(r.value.data()));
        printf("\n");
    }
    return r.status;
}

// choices: the default user name and the most frequent ones.
int choicesCmd()
{
    Request req;
    req.type = ReqUsernameChoices;
    Response r;
    if (!ask(req, &r))
        return 100;
    if (r.status == 0) {
        printf("default=\"%s\"", r.text.c_str());
        for (size_t i = 0; i < r.choices.size(); ++i)
            printf(" choice%u=\"%s\"", unsigned(i + 1), r.choices[i].c_str());
        printf(" ");
    }
    printResult(r.status);
    return r.status;
}

// watch: the state now, then every event of the daemon, one line each.
int watchCmd()
{
    if (showState() != 0)
        return 100;
    fflush(stdout);
    client::Connection c;
    int s = c.open(socketPath());
    if (s != client::CliOk) {
        fprintf(stderr, "error: watch: %s\n", clientError(s));
        return 100;
    }
    Request req;
    req.type = ReqSubscribe;
    Secret frame;
    encodeRequest(req, 1, &frame);
    c.queue(frame);
    bool ready = false;
    for (;;) {
        struct pollfd pf;
        pf.fd = c.fd();
        pf.events = POLLIN | (c.wantsWrite() ? POLLOUT : 0);
        pf.revents = 0;
        if (poll(&pf, 1, -1) < 0)
            continue;
        s = client::CliOk;
        if (pf.revents & POLLOUT)
            s = c.onWritable();
        if (s == client::CliOk && (pf.revents & (POLLIN | POLLHUP | POLLERR)))
            s = c.onReadable();
        if (s == client::CliOk && c.wantsWrite())
            s = c.onWritable();
        client::Message m;
        while (s == client::CliOk && c.takeMessage(&m)) {
            const Frame f = m.frame();
            if (!ready) {
                Response r;
                if (!decodeReply(ReqSubscribe, f, &r) || r.status != 0) {
                    fprintf(stderr, "error: watch: the daemon refused the subscription\n");
                    return 100;
                }
                ready = true;
                continue;
            }
            Event e;
            if (!decodeEvent(f, &e)) {
                s = client::CliBadReply;
                break;
            }
            const long long ms = (long long)time(0) * 1000;
            if (e.kind == EvState)
                printf("%lld state=%s reason=%s\n", ms, e.state <= 2 ? kStateNames[e.state] : "?",
                       e.reason <= 5 ? kReasonNames[e.reason] : "?");
            else if (e.kind == EvDraft)
                printf("%lld draft=changed\n", ms);
            else if (e.kind == EvReloaded)
                printf("%lld reloaded=1\n", ms);
            else if (e.kind == EvSelection)
                printf("%lld selection=%s\n", ms, e.present ? "present" : "none");
            fflush(stdout);
        }
        if (s == client::CliOk && c.closedByPeer())
            s = client::CliClosedEarly;
        if (s != client::CliOk) {
            fprintf(stderr, "error: watch: %s\n", clientError(s));
            return 100;
        }
    }
}

}  // namespace

int main(int argc, char *argv[])
{
#ifdef KEEBOARD_DEBUG_TOOLS
    QCoreApplication app(argc, argv);
#endif
    std::vector<std::string> a;
    for (int i = 1; i < argc; ++i)
        a.push_back(argv[i]);
    if (a.empty()) {
        fprintf(stderr, "usage: kbctl state | version | unlock (password on stdin, debug build) | lock | timeout <s> | path <file> | count |\n"
                        "       search <query> [--app <name>] [--limit n] [--repeat n] | recent [n] | clear-recent |\n"
                        "       select <id> | selection | clear-selection | icon <reference> | rebuild-index | watch |\n"
                        "       new-draft [title] | set-title <title> | set-part <username|password|totp> [--confirm] (value on stdin) |\n"
                        "       keegen [--length n] [--no-lower] [--no-upper] [--no-digits] [--no-symbols] [--no-lookalike] [--store] [--confirm] |\n"
                        "       choices\n"
#ifdef KEEBOARD_DEBUG_TOOLS
                        "       who <pid>   (debug build: the caller policy applied to a process)\n"
                        "       type-test <username|password|totp|field NAME> [--id ID] [--socket PATH] [--show]   (debug build: prints length\n"
                        "       and a hash prefix of the value; the value only with --show)\n"
#endif
                        );
        return 2;
    }
    const std::string &cmd = a[0];
    if (cmd == "state")
        return showState();
    if (cmd == "version") {
        Request req;
        req.type = ReqGetInfo;
        Response r;
        if (!ask(req, &r))
            return 100;
        printf("%s\n", r.text.c_str());
        return 0;
    }
    if (cmd == "unlock") {
#ifdef KEEBOARD_DEBUG_TOOLS
        return unlockCmd();
#else
        fprintf(stderr, "error: unlock is available in the debug-tools build only; the password goes over the private socket\n");
        return 2;
#endif
    }
    if (cmd == "lock")
        return plainCall(ReqLock);
    if (cmd == "timeout" && a.size() == 2) {
        char *end = 0;
        const long s = strtol(a[1].c_str(), &end, 10);
        if (!end || *end) {
            fprintf(stderr, "error: not a number\n");
            return 2;
        }
        Request req;
        req.type = ReqSetTimeout;
        req.number = s < 0 ? 0xFFFFFFFFu : uint32_t(s);     // a negative value is refused by the daemon
        return resultCall(req);
    }
    if (cmd == "path" && a.size() == 2) {
        Request req;
        req.type = ReqSetDatabasePath;
        req.path = a[1];
        return resultCall(req);
    }
    if (cmd == "count") {
        Request req;
        req.type = ReqEntryCount;
        Response r;
        if (!ask(req, &r))
            return 100;
        printf("count=%d ", r.status == 0 ? int(r.number) : -1);
        printResult(r.status);
        return r.status;
    }
    if (cmd == "rebuild-index") {
        Request req;
        req.type = ReqRebuildIndex;
        return resultCall(req);
    }
    if (cmd == "search" && a.size() >= 2) {
        Request req;
        req.type = ReqSearch;
        req.query = a[1];
        int limit = 20, repeat = 1;
        for (size_t i = 2; i < a.size(); i += 2) {
            char *end = 0;
            const long v = i + 1 < a.size() ? strtol(a[i + 1].c_str(), &end, 10) : 0;
            const bool num = i + 1 < a.size() && end && !*end;
            if (a[i] == "--app" && i + 1 < a.size())
                req.app = a[i + 1];
            else if (a[i] == "--limit" && num)
                limit = int(v);
            else if (a[i] == "--repeat" && num && v >= 1)
                repeat = int(v);
            else {
                fprintf(stderr, "error: unknown option or missing value: %s\n", a[i].c_str());
                return 2;
            }
        }
        req.number = limit < 0 ? 0xFFFFFFFFu : uint32_t(limit);
        return rowsCall(req, repeat);
    }
    if (cmd == "recent") {
        Request req;
        req.type = ReqRecent;
        long n = 20;
        if (a.size() > 1) {
            char *end = 0;
            n = strtol(a[1].c_str(), &end, 10);
            if (!end || *end) {
                fprintf(stderr, "error: not a number\n");
                return 2;
            }
        }
        req.number = n < 0 ? 0xFFFFFFFFu : uint32_t(n);
        return rowsCall(req, 1);
    }
    if (cmd == "clear-recent")
        return plainCall(ReqClearRecent);
    if (cmd == "select" && a.size() == 2) {
        Request req;
        req.type = ReqSelect;
        req.id = a[1];
        return resultCall(req);
    }
    if (cmd == "clear-selection")
        return plainCall(ReqClearSelection);
    if (cmd == "selection") {
        Request req;
        req.type = ReqGetSelection;
        Response r;
        if (!ask(req, &r))
            return 100;
        if (r.status != 0 || !r.present)
            printf("selection=none\n");
        else
            printf("selection id=%s title=\"%s\" user=\"%s\" totp=%d draft=%d saved=%d has_user=%d has_password=%d pending=%d pending_conflict=%d\n",
                   r.id.c_str(), r.title.c_str(), r.username.c_str(), r.hasTotp ? 1 : 0, r.draft ? 1 : 0,
                   r.saved ? 1 : 0, r.hasUsername ? 1 : 0, r.hasPassword ? 1 : 0, r.pending ? 1 : 0,
                   r.pendingConflict ? 1 : 0);
        return 0;
    }
    if (cmd == "new-draft" || cmd == "set-title" || cmd == "set-part" || cmd == "keegen") {
        const int rc = cmd == "new-draft" ? newDraftCmd(a) : cmd == "set-title" ? setTitleCmd(a)
                     : cmd == "set-part" ? setPartCmd(a) : keegenCmd(a);
        if (rc == 200) {
            fprintf(stderr, "error: usage: kbctl new-draft [title] | set-title <title> | set-part <username|password|totp> [--confirm] "
                            "(value on standard input) | keegen [--length n] [--no-lower] [--no-upper] [--no-digits] [--no-symbols] "
                            "[--no-lookalike] [--store] [--confirm]\n");
            return 2;
        }
        return rc;
    }
    if (cmd == "choices")
        return choicesCmd();
    // App recognition and remembered apps (T12).
    if (cmd == "app-context" && a.size() == 3) {
        char *e1 = 0, *e2 = 0;
        const long pid = strtol(a[1].c_str(), &e1, 10), seq = strtol(a[2].c_str(), &e2, 10);
        if (!e1 || *e1 || !e2 || *e2 || pid < 0 || seq < 0) {
            fprintf(stderr, "error: not a number\n");
            return 2;
        }
        Request req;
        req.type = ReqSetAppContext;
        req.number = uint32_t(pid);
        req.flags = uint32_t(seq);
        Response r;
        if (!ask(req, &r))
            return 100;
        printf("recognised=%d never=%d display=\"%s\" ", r.present ? 1 : 0, r.neverApp ? 1 : 0, r.text.c_str());
        printResult(r.status);
        return r.status;
    }
    if (cmd == "never" && a.size() >= 2) {
        Request req;
        if (a[1] == "list" && a.size() == 2) {
            req.type = ReqNeverList;
            Response r;
            if (!ask(req, &r))
                return 100;
            for (size_t i = 0; i < r.names.size(); ++i)
                printf("never=\"%s\"\n", r.names[i].c_str());
            printf("count=%u ", unsigned(r.names.size()));
            printResult(r.status);
            return r.status;
        }
        req.type = ReqNeverEdit;
        if (a[1] == "add" && a.size() == 2)
            req.number = kAppAdd;
        else if (a[1] == "remove" && a.size() == 3) {
            req.number = kAppRemove;
            req.name = a[2];
        } else {
            fprintf(stderr, "error: usage: kbctl never list | add | remove <name>\n");
            return 2;
        }
        return resultCall(req);
    }
    if (cmd == "remember" && a.size() == 2) {
        Request req;
        req.type = ReqRememberApp;
        req.number = kAppAdd;
        req.id = a[1];
        return resultCall(req);
    }
    if (cmd == "forget" && a.size() == 3) {
        Request req;
        req.type = ReqRememberApp;
        req.number = kAppRemove;
        req.id = a[1];
        req.name = a[2];
        return resultCall(req);
    }
    if (cmd == "remembered") {
        Request req;
        req.type = ReqRememberedApps;
        Response r;
        if (!ask(req, &r))
            return 100;
        for (size_t i = 0; i < r.links.size(); ++i)
            printf("link id=%s title=\"%s\" app=\"%s\" display=\"%s\"\n", r.links[i].id.c_str(),
                   r.links[i].title.c_str(), r.links[i].command.c_str(), r.links[i].display.c_str());
        printf("total=%u ", unsigned(r.status == 0 ? r.number : 0));
        printResult(r.status);
        return r.status;
    }
    if (cmd == "icon" && a.size() == 2) {
        Request req;
        req.type = ReqIconPath;
        req.id = a[1];
        Response r;
        if (!ask(req, &r))
            return 100;
        printf("path=%s\n", r.status == 0 ? r.text.c_str() : "");
        return 0;
    }
#ifdef KEEBOARD_DEBUG_TOOLS
    if (cmd == "who") {
        const int rc = whoCmd(a);
        if (rc == 200)
            fprintf(stderr, "error: usage: kbctl who <pid>\n");
        return rc;
    }
    if (cmd == "type-test") {
        const int rc = typeTest(a);
        if (rc == 200) {
            fprintf(stderr, "error: usage: kbctl type-test <username|password|totp|field NAME> [--id ID] [--socket PATH] [--show]\n");
            return 2;
        }
        return rc;
    }
#endif
    if (cmd == "watch")
        return watchCmd();
    fprintf(stderr, "error: unknown command or wrong arguments\n");
    return 2;
}
