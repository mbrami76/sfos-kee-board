// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Opt-in debug log (R-SEC-2): a size-capped file with events, state changes, result codes and
// timings. Callers pass names and numbers only; no API here takes a secret.
#ifndef KEEBOARD_DEBUGLOG_H
#define KEEBOARD_DEBUGLOG_H

#include <stddef.h>
#include <string>

namespace keeboard {
namespace core {

class DebugLog {
public:
    // The file is `path`; when it reaches `maxBytes` it becomes `path`.1 (one old file is kept).
    DebugLog(const std::string &path, size_t maxBytes = 256 * 1024);
    void setEnabled(bool on) { enabled_ = on; }
    bool enabled() const { return enabled_; }
    // One line: milliseconds since the epoch, the event, optional detail such as "code=1".
    void log(const char *event, const std::string &detail = std::string());
    // The default file: ~/.cache/it.michelebrami/sfos-keeboard/debug.log
    static std::string defaultPath();

private:
    std::string path_;
    size_t maxBytes_;
    bool enabled_;
};

}  // namespace core
}  // namespace keeboard

#endif
