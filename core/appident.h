// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Recognising the focused native app from the process id that the keyboard host reads from the compositor
// (R-SEL-7, R-SEL-8). The result is used for ranking, for naming a new draft and for the "Remember for this
// app?" question, and for nothing else: it never selects an entry and never widens what a caller may do. No Qt.
// Everything read from the system is bounded, and the places it is read from are parameters so that the tests
// can use fake trees.
#ifndef KEEBOARD_APPIDENT_H
#define KEEBOARD_APPIDENT_H

#include <stdint.h>
#include <string>
#include <sys/types.h>
#include <vector>

namespace keeboard {
namespace core {

const size_t kMaxCommandBytes = 256;
const size_t kMaxDisplayBytes = 128;
const size_t kMaxDesktopFileBytes = 64 * 1024;
const size_t kMaxDesktopFiles = 2000;     // per directory

// The stable name of a program: an absolute path, or a path followed by ":" and one word for the programs that
// host other programs (sailfish-qml). Letters, digits and . _ + - / : only, no "..", no "//", at most 256 bytes.
// Narrow on purpose: the name is written into a vault field, one name per line, and read by other clients.
bool validCommandName(const std::string &s);

struct AppInfo {
    bool recognised;
    std::string command;     // the command name: the program, never its arguments
    std::string display;     // the name the user knows (desktop file), else the last part of the command
    AppInfo() : recognised(false) {}
};

// Where the facts come from. The system values are /proc and the application directories.
struct AppSources {
    std::string procRoot;                       // "/proc"
    std::vector<std::string> desktopDirs;       // "/usr/share/applications"
    std::vector<std::string> locales;           // most specific first: "it_IT", "it"
    uid_t uid;                                  // the user of the daemon
    AppSources() : procRoot("/proc"), uid(0) {}
};
// The real places, with the locales of the environment (LC_ALL, LC_MESSAGES, LANG).
AppSources systemAppSources();
// "it_IT.UTF-8@euro" gives "it_IT", "it"; "C", "POSIX" and an empty value give none.
std::vector<std::string> localesOf(const std::string &value);

// Programs that are not recognised (R-SEL-8): the browser, the Android runtime and the sandbox wrappers, where
// the process does not tell which page or app is in front; also the keyboard host itself. An entry ending in "/"
// is a directory prefix. Kept as data in one place (appident.cpp).
bool isNotRecognised(const std::string &exeOrCommand);

// The process behind `pid`, or "no app": not a number, not the same user, gone, not readable, a program of the
// table above, a name that is not valid, or a process that was replaced while it was read (the start time of
// the process is read before and after). At most a few kilobytes are read.
AppInfo identifyApp(long pid, const AppSources &src);

// The display name of the app with this command name, from the first desktop file of the directories whose
// Exec line starts this program. The localised Name of the first locale that has one, else Name, else empty.
std::string desktopDisplayName(const std::string &command, const AppSources &src);

// What one desktop file says (the group [Desktop Entry] only). False when the text is not usable (too large,
// no such group). `name` is "" when no Name matches; `execTokens` are the words of the Exec line without the
// field codes (%f, %u, ...), at most 32.
bool parseDesktopFile(const std::string &text, const std::vector<std::string> &locales, std::string *name,
                      std::vector<std::string> *execTokens);

// True when the Exec words start the program `command` (an exact path, or its base name for a program found
// by name; for a hosting program "sailfish-qml:<word>" the word must follow the program).
bool execStartsProgram(const std::vector<std::string> &execTokens, const std::string &command);

// Overwrites the part of the calling thread's stack below the caller, where short strings (they live inside the
// object) of the calls that just returned may still be. Called after a request that handled app names.
void scrubStack();

// What the daemon knows about the focused app now. The sequence number orders the keyboard host's reports:
// a report that is not newer than the last one (a late one that was overtaken) is dropped, and so is one for
// "no app" that is older than the app it would clear. Lock and keyboard hide clear it; the sequence stays.
class AppFocus {
public:
    AppFocus() : seq_(0) {}
    // True when the report was newer and is now the context (an unrecognised app or a zero pid clears it).
    bool report(uint32_t seq, const AppInfo &info);
    void clear();                      // forgets the app; the sequence stays
    bool has() const { return info_.recognised; }
    const AppInfo &info() const { return info_; }
    uint32_t sequence() const { return seq_; }
    ~AppFocus() { clear(); }
private:
    uint32_t seq_;
    AppInfo info_;
};

}  // namespace core
}  // namespace keeboard

#endif
