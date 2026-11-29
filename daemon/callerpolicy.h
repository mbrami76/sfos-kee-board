// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Who may use the daemon (R-SEC-6): one table of allowed programs, used by the accept path of the
// daemon's socket. No Qt, so the host tests run it with a fake source
// of process information. The table lives here and not in the core on purpose.
//
// A process can change its own command line and its name, so neither decides. What decides is a
// property it cannot set by itself: the executable that was started (/proc/<pid>/exe), the control
// group the system placed it in, the D-Bus names the bus says it owns and, for a program that a launcher
// loaded, the service unit whose own launcher client started it (core/procident.h).
#ifndef KEEBOARD_CALLERPOLICY_H
#define KEEBOARD_CALLERPOLICY_H

#include "procident.h"

#include <string>
#include <sys/types.h>
#include <vector>

namespace keeboard {

// What the system says about a process. On Sailfish OS the keyboard host and many apps are started
// through a booster (mapplauncherd): `exe` is then the booster and the command line is the program the
// booster loaded, which that program can rewrite.
using core::ProcessIdentity;

class ProcessSource {
public:
    virtual ~ProcessSource() {}
    virtual ProcessIdentity read(pid_t pid) const = 0;
};

// Reads /proc.
class ProcFsSource : public ProcessSource {
public:
    ProcessIdentity read(pid_t pid) const override;
};

// Which process owns a bus name. The daemon asks the bus; tests inject a table.
class BusOwnerSource {
public:
    virtual ~BusOwnerSource() {}
    // False when nobody owns the name or the bus does not answer.
    virtual bool ownerPid(const std::string &name, pid_t *pid) const = 0;
};

// Adds the bus names of `watch` that the process owns to what another source read.
class BusAwareSource : public ProcessSource {
public:
    BusAwareSource(const ProcessSource *inner, const BusOwnerSource *owners, const std::vector<std::string> &watch)
        : inner_(inner), owners_(owners), watch_(watch) {}
    ProcessIdentity read(pid_t pid) const override;

private:
    const ProcessSource *inner_;
    const BusOwnerSource *owners_;
    std::vector<std::string> watch_;
};

// One row of the table. Every non-empty property must match.
struct CallerRule {
    const char *name;
    const char *exe;            // exact
    const char *cgroupSuffix;   // the cgroup path ends with this (it starts with the user's slice, which has the uid in it)
    const char *busName;        // the process must own this name on the session bus
    const char *launchedBy;     // started through a launcher on behalf of this unit (ProcessIdentity::launchedBy)
    const char *image;          // this program file is mapped as executable code in the process (ProcessIdentity::images)
};

class CallerPolicy {
public:
    // debugTools: also allow kbctl (builds with KEEBOARD_DEBUG_TOOLS).
    explicit CallerPolicy(bool debugTools);
    // The policy of this build.
    static CallerPolicy system();

    const std::vector<CallerRule> &rules() const { return rules_; }
    // The bus names the rules need to know about, for BusAwareSource.
    std::vector<std::string> busNames() const;
    // The matching rule or null.
    const CallerRule *match(const ProcessIdentity &id) const;
    // The app's rows only (T11): the requests that read and change entries by id are for the app, never for the
    // keyboard host or a debug tool. The decision is by the row that matched.
    bool isApp(const ProcessIdentity &id) const;
    // The keyboard host's rows: only they may answer an approval request and see its code (R-SEC-12).
    bool isKeyboard(const ProcessIdentity &id) const;
    // Same user as the daemon and a program of the table. An invalid identity is never allowed.
    bool allowed(const ProcessIdentity &id, uid_t peerUid, uid_t ownUid) const;

private:
    std::vector<CallerRule> rules_;
};

}  // namespace keeboard

#endif
