// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// What the system says about a process, read from /proc. Shared by the daemon (who may call) and the
// client library (is this the daemon). No Qt. A process can change its own command line and its name,
// so neither decides: what decides is the executable that was started, the control group the service
// manager placed it in, and (daemon side only) the bus names the bus says it owns.
#ifndef KEEBOARD_PROCIDENT_H
#define KEEBOARD_PROCIDENT_H

#include <string>
#include <sys/types.h>
#include <vector>

namespace keeboard {
namespace core {

struct ProcessIdentity {
    bool valid;
    std::string exe;       // target of /proc/<pid>/exe; empty when the process hides it (not dumpable)
    std::string argv0;     // first word of /proc/<pid>/cmdline: a hint for logs, never a decision
    std::string cgroup;    // the unified hierarchy entry of /proc/<pid>/cgroup ("0::<path>")
    std::vector<std::string> busNames;   // names of the watch list that this process owns on the bus
    // For a process started through a launcher (booster): the service unit whose own process shares
    // this process's standard output, a stream the service manager made for that unit. The launcher's
    // client (`invoker`) passes its standard descriptors on, so the program that the unit's invoker
    // started has the same one, and a program that someone else's invoker started has another. Empty
    // when the process was not started through a launcher or no such unit was found.
    std::string launchedBy;
    // The program files under /usr/bin that the process has mapped as executable code (from /proc/<pid>/maps).
    // Not filled by readProcessIdentity (a big process has a long listing and most callers do not need it);
    // the caller policy asks for it with readExecutableImages when a row needs it.
    // A program that a launcher loaded into a booster has the booster as its executable, and its own file
    // mapped here: the command line says the same, but anyone can rewrite that, whereas the mapping
    // exists only because the file was loaded. A process can still map a file on purpose (see
    // docs/daemon-api.md, Caller table). At most 16 names.
    std::vector<std::string> images;
    ProcessIdentity() : valid(false) {}
    bool operator==(const ProcessIdentity &o) const
    {
        return valid == o.valid && exe == o.exe && argv0 == o.argv0 && cgroup == o.cgroup &&
               busNames == o.busNames && launchedBy == o.launchedBy && images == o.images;
    }
    bool operator!=(const ProcessIdentity &o) const { return !(*this == o); }
};

// Reads /proc/<pid>; valid is false when the process is gone or unreadable.
ProcessIdentity readProcessIdentity(pid_t pid);

// The service unit (for example "maliit-server.service") whose processes include one with the same
// standard output socket as `pid`, looked for among the sibling units of the group of `pid`; empty
// when none. `cgroup` is the unified path of `pid`; `root` is where the hierarchy is mounted (tests
// pass a temporary tree, the system uses the default of "").
std::string findLaunchingUnit(pid_t pid, const std::string &cgroup, const std::string &root = std::string());

// The files under /usr/bin that the text of a /proc/<pid>/maps file lists as mapped with execute permission:
// each name once, in order of first appearance, never a name that ends in " (deleted)", at most 16.
std::vector<std::string> executableImages(const std::string &mapsText);

// executableImages of /proc/<pid>/maps (empty when it cannot be read).
std::vector<std::string> readExecutableImages(pid_t pid);

// True when `s` ends with `suffix` (an empty suffix always matches).
bool endsWith(const std::string &s, const char *suffix);

}  // namespace core
}  // namespace keeboard

#endif
