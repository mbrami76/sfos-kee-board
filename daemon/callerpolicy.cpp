// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "callerpolicy.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace keeboard {

namespace {
const char *const kBoosterSilica = "/usr/libexec/mapplauncherd/booster-silica-qt5";
}

ProcessIdentity ProcFsSource::read(pid_t pid) const
{
    ProcessIdentity id = core::readProcessIdentity(pid);
    // The loaded program is only looked at for the booster that loads the app: reading a map listing for every
    // caller (the keyboard host's is long) costs time on every request.
    if (id.valid && id.exe == kBoosterSilica)
        id.images = core::readExecutableImages(pid);
    return id;
}

ProcessIdentity BusAwareSource::read(pid_t pid) const
{
    ProcessIdentity id = inner_->read(pid);
    if (!id.valid)
        return id;
    for (size_t i = 0; i < watch_.size(); ++i) {
        pid_t holder = 0;
        if (owners_->ownerPid(watch_[i], &holder) && holder == pid)
            id.busNames.push_back(watch_[i]);
    }
    return id;
}

namespace {

const char *const kBoosterQt5 = "/usr/libexec/mapplauncherd/booster-qt5";

}  // namespace

// Where every value comes from (R-SEC-6; observed on Sailfish OS 5.1.0.11):
//  - the keyboard host is maliit-server, started by `invoker --type=qt5` through the qt5 booster, so
//    its exe is booster-qt5 and its group is booster-qt5.service; it owns org.maliit.server on the
//    session bus. The group alone does not tell it from any other program started through the same
//    booster, and the command line can be rewritten, so the bus name is what decides.
//  - the app runs either as its own executable (a direct start: the file cannot be replaced by the user) or,
//    when the launcher loads it into the silica booster, as the booster with the app's own file mapped as
//    executable code. A rewritten command line does not make a program load the app's file.
CallerPolicy::CallerPolicy(bool debugTools)
{
    const CallerRule rules[] = {
        {"keyboard-host", kBoosterQt5, "/booster-qt5.service", "org.maliit.server", "maliit-server.service", ""},
        {"keyboard-host-direct", "/usr/bin/maliit-server", "/maliit-server.service", "org.maliit.server", "", ""},
        {"app", "/usr/bin/sfos-keeboard", "", "", "", ""},
        {"app-booster", kBoosterSilica, "", "", "", "/usr/bin/sfos-keeboard"},
    };
    for (size_t i = 0; i < sizeof rules / sizeof rules[0]; ++i)
        rules_.push_back(rules[i]);
    if (debugTools) {
        const CallerRule tool = {"kbctl", "/usr/bin/kbctl", "", "", "", ""};
        rules_.push_back(tool);
    }
}

std::vector<std::string> CallerPolicy::busNames() const
{
    std::vector<std::string> out;
    for (size_t i = 0; i < rules_.size(); ++i) {
        if (!rules_[i].busName[0])
            continue;
        bool have = false;
        for (size_t k = 0; k < out.size(); ++k)
            have = have || out[k] == rules_[i].busName;
        if (!have)
            out.push_back(rules_[i].busName);
    }
    return out;
}

CallerPolicy CallerPolicy::system()
{
#ifdef KEEBOARD_DEBUG_TOOLS
    return CallerPolicy(true);
#else
    return CallerPolicy(false);
#endif
}

const CallerRule *CallerPolicy::match(const ProcessIdentity &id) const
{
    if (!id.valid)
        return 0;
    for (size_t i = 0; i < rules_.size(); ++i) {
        const CallerRule &r = rules_[i];
        if (id.exe != r.exe)
            continue;
        const size_t sl = strlen(r.cgroupSuffix);
        if (sl && (id.cgroup.size() < sl || id.cgroup.compare(id.cgroup.size() - sl, sl, r.cgroupSuffix) != 0))
            continue;
        bool owns = r.busName[0] == 0;
        for (size_t k = 0; k < id.busNames.size(); ++k)
            owns = owns || id.busNames[k] == r.busName;
        bool mapped = r.image[0] == 0;
        for (size_t k = 0; k < id.images.size(); ++k)
            mapped = mapped || id.images[k] == r.image;
        if (owns && mapped && (r.launchedBy[0] == 0 || id.launchedBy == r.launchedBy))
            return &r;
    }
    return 0;
}

bool CallerPolicy::isApp(const ProcessIdentity &id) const
{
    const CallerRule *r = match(id);
    return r && (strcmp(r->name, "app") == 0 || strcmp(r->name, "app-booster") == 0);
}

bool CallerPolicy::isKeyboard(const ProcessIdentity &id) const
{
    const CallerRule *r = match(id);
    return r && (strcmp(r->name, "keyboard-host") == 0 || strcmp(r->name, "keyboard-host-direct") == 0);
}

bool CallerPolicy::allowed(const ProcessIdentity &id, uid_t peerUid, uid_t ownUid) const
{
    return peerUid == ownUid && match(id) != 0;
}

}  // namespace keeboard
