// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "appident.h"
#include "argcheck.h"
#include "procident.h"
#include "secret.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace keeboard {
namespace core {

namespace {

// R-SEL-8: where the process does not say which page or app is in front, nothing is recognised. An entry that
// ends in "/" is a directory prefix, the others are exact names. The empty executable (a sandboxed or hidden
// process) never reaches this table: it is "no app" before.
const char *const kNotRecognised[] = {
    "/usr/bin/sailfish-browser",
    "/usr/libexec/mapplauncherd/booster-browser",
    "/usr/bin/firejail",
    "/usr/bin/sailjail",
    "/usr/libexec/appsupport/",       // the Android runtime: apkd, apkd-bridge, apkd-bridge-hw
    "/system/",
    "/vendor/",
    "/opt/alien/",
    "/usr/bin/maliit-server",         // the keyboard host is never the field's app
    "/usr/bin/lipstick",              // the home screen
};

// Programs that host other programs: the name alone would be shared by many apps, so the word after it names
// the app.
const char *const kHosts[] = {"/usr/bin/sailfish-qml"};

const char kBoosterPrefix[] = "/usr/libexec/mapplauncherd/booster-";

bool readBounded(const std::string &path, size_t max, std::string *out)
{
    out->clear();
    FILE *f = fopen(path.c_str(), "rb");
    if (!f)
        return false;
    char buf[4096];
    size_t n;
    while (out->size() < max && (n = fread(buf, 1, sizeof buf, f)) > 0)
        out->append(buf, out->size() + n > max ? max - out->size() : n);
    fclose(f);
    return true;
}

// Field 22 of /proc/<pid>/stat: the start of the process in ticks after boot. It changes when a pid is reused.
bool startTimeOf(const std::string &root, long pid, std::string *out)
{
    std::string s;
    if (!readBounded(root + "/" + std::to_string(pid) + "/stat", 4096, &s))
        return false;
    const size_t close = s.rfind(')');
    if (close == std::string::npos)
        return false;
    size_t pos = close + 1;
    for (int field = 1; field <= 20; ++field) {
        while (pos < s.size() && s[pos] == ' ')
            ++pos;
        const size_t b = pos;
        while (pos < s.size() && s[pos] != ' ' && s[pos] != '\n')
            ++pos;
        if (b == pos)
            return false;
        if (field == 20) {
            *out = s.substr(b, pos - b);
            return true;
        }
    }
    return false;
}

std::string baseName(const std::string &p)
{
    const size_t slash = p.rfind('/');
    return slash == std::string::npos ? p : p.substr(slash + 1);
}

bool hostWord(const std::string &w)
{
    if (w.empty() || w.size() > 64)
        return false;
    for (size_t i = 0; i < w.size(); ++i) {
        const char c = w[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
              c == '-'))
            return false;
    }
    return true;
}

std::string trim(const std::string &s)
{
    size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r'))
        ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r'))
        --e;
    return s.substr(b, e - b);
}

// A name the user can be shown: valid UTF-8, no control characters, not empty, not long.
bool usableName(const std::string &s)
{
    if (s.empty() || s.size() > kMaxDisplayBytes || !validUtf8(s.data(), s.size()))
        return false;
    for (size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c < 0x20 || c == 0x7f)
            return false;
    }
    return true;
}

std::vector<std::string> splitExec(const std::string &v)
{
    std::vector<std::string> out;
    std::string cur;
    bool quoted = false, have = false;
    for (size_t i = 0; i < v.size() && out.size() < 32; ++i) {
        const char c = v[i];
        if (c == '"') {
            quoted = !quoted;
            have = true;
        } else if ((c == ' ' || c == '\t') && !quoted) {
            if (have)
                out.push_back(cur);
            cur.clear();
            have = false;
        } else {
            if (cur.size() < 512)
                cur += c;
            have = true;
        }
    }
    if (have && out.size() < 32)
        out.push_back(cur);
    std::vector<std::string> words;
    for (size_t i = 0; i < out.size(); ++i)
        if (!(out[i].size() == 2 && out[i][0] == '%'))      // field codes: %f %u ...
            words.push_back(out[i]);
    return words;
}

}  // namespace

bool validCommandName(const std::string &s)
{
    if (s.empty() || s.size() > kMaxCommandBytes)
        return false;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
                        c == '_' || c == '+' || c == '-' || c == '/' || c == ':';
        if (!ok)
            return false;
    }
    if (s[0] == '-' || s[0] == '.' || s[0] == ':')
        return false;
    if (s.find("..") != std::string::npos || s.find("//") != std::string::npos)
        return false;
    // One colon at most, and then a word of the hosting kind after a path.
    const size_t colon = s.find(':');
    if (colon != std::string::npos) {
        if (s.find(':', colon + 1) != std::string::npos || s[0] != '/' || !hostWord(s.substr(colon + 1)) ||
            s.find('/', colon) != std::string::npos)
            return false;
    }
    return true;
}

bool isNotRecognised(const std::string &name)
{
    for (size_t i = 0; i < sizeof kNotRecognised / sizeof kNotRecognised[0]; ++i) {
        const std::string e = kNotRecognised[i];
        if (e[e.size() - 1] == '/' ? name.compare(0, e.size(), e) == 0 : name == e)
            return true;
    }
    return false;
}

std::vector<std::string> localesOf(const std::string &value)
{
    std::string v = value.substr(0, value.find_first_of(".@"));
    std::vector<std::string> out;
    if (v.empty() || v == "C" || v == "POSIX")
        return out;
    out.push_back(v);
    const size_t us = v.find('_');
    if (us != std::string::npos && us > 0)
        out.push_back(v.substr(0, us));
    return out;
}

AppSources systemAppSources()
{
    AppSources s;
    s.procRoot = "/proc";
    s.desktopDirs.push_back("/usr/share/applications");
    s.uid = getuid();
    const char *const vars[] = {"LC_ALL", "LC_MESSAGES", "LANG"};
    for (size_t i = 0; i < sizeof vars / sizeof vars[0] && s.locales.empty(); ++i)
        if (const char *v = getenv(vars[i]))
            s.locales = localesOf(v);
    return s;
}

bool parseDesktopFile(const std::string &text, const std::vector<std::string> &locales, std::string *name,
                      std::vector<std::string> *execTokens)
{
    name->clear();
    execTokens->clear();
    if (text.size() > kMaxDesktopFileBytes)
        return false;
    bool inEntry = false, found = false;
    std::string generic, localized;
    int bestLocale = int(locales.size());   // index of the best locale seen so far; larger is worse
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos)
            eol = text.size();
        const std::string line = trim(text.substr(pos, eol - pos));
        pos = eol + 1;
        if (line.empty() || line[0] == '#')
            continue;
        if (line[0] == '[') {
            inEntry = line == "[Desktop Entry]";
            found = found || inEntry;
            continue;
        }
        if (!inEntry)
            continue;
        const size_t eq = line.find('=');
        if (eq == std::string::npos)
            continue;
        const std::string key = trim(line.substr(0, eq)), value = trim(line.substr(eq + 1));
        if (key == "Exec") {
            if (execTokens->empty())
                *execTokens = splitExec(value);
        } else if (key == "Name") {
            if (generic.empty() && usableName(value))
                generic = value;
        } else if (key.compare(0, 5, "Name[") == 0 && key[key.size() - 1] == ']') {
            const std::string loc = key.substr(5, key.size() - 6);
            for (size_t i = 0; i < locales.size() && int(i) < bestLocale; ++i)
                if (locales[i] == loc && usableName(value)) {
                    localized = value;
                    bestLocale = int(i);
                }
        }
    }
    if (!found)
        return false;
    *name = !localized.empty() ? localized : generic;
    return true;
}

bool execStartsProgram(const std::vector<std::string> &t, const std::string &command)
{
    const size_t colon = command.find(':');
    const std::string path = colon == std::string::npos ? command : command.substr(0, colon);
    const std::string base = baseName(path);
    for (size_t i = 0; i < t.size(); ++i) {
        if (t[i].empty() || t[i][0] == '-')
            continue;
        const bool same = t[i] == path || (t[i].find('/') == std::string::npos && t[i] == base);
        if (!same)
            continue;
        if (colon == std::string::npos)
            return true;
        if (i + 1 < t.size() && t[i + 1] == command.substr(colon + 1))
            return true;
    }
    return false;
}

std::string desktopDisplayName(const std::string &command, const AppSources &src)
{
    for (size_t d = 0; d < src.desktopDirs.size(); ++d) {
        DIR *dir = opendir(src.desktopDirs[d].c_str());
        if (!dir)
            continue;
        size_t seen = 0;
        std::string result;
        while (struct dirent *e = readdir(dir)) {
            const std::string file = e->d_name;
            if (++seen > kMaxDesktopFiles)
                break;
            if (file.size() < 9 || file.compare(file.size() - 8, 8, ".desktop") != 0 ||
                file.find('/') != std::string::npos)
                continue;
            const std::string path = src.desktopDirs[d] + "/" + file;
            struct stat st;
            // A plain file only: a link could point at anything.
            if (lstat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > off_t(kMaxDesktopFileBytes))
                continue;
            std::string text;
            if (!readBounded(path, kMaxDesktopFileBytes + 1, &text))
                continue;
            std::string name;
            std::vector<std::string> exec;
            if (parseDesktopFile(text, src.locales, &name, &exec) && !name.empty() && execStartsProgram(exec, command)) {
                result = name;
                break;
            }
        }
        closedir(dir);
        if (!result.empty())
            return result;
    }
    return std::string();
}

AppInfo identifyApp(long pid, const AppSources &src)
{
    AppInfo none;
    if (pid <= 0 || pid > 4194304)
        return none;
    const std::string base = src.procRoot + "/" + std::to_string(pid);
    struct stat st;
    if (stat(base.c_str(), &st) != 0 || st.st_uid != src.uid)
        return none;
    std::string started;
    if (!startTimeOf(src.procRoot, pid, &started))
        return none;
    char buf[4096];
    const ssize_t n = readlink((base + "/exe").c_str(), buf, sizeof buf - 1);
    if (n <= 0)
        return none;
    std::string command(buf, size_t(n));
    if (endsWith(command, " (deleted)") || isNotRecognised(command))
        return none;
    if (command.compare(0, sizeof kBoosterPrefix - 1, kBoosterPrefix) == 0) {
        // A program that a launcher loaded: its own file is mapped as code (the method of the caller policy).
        std::string maps;
        readBounded(base + "/maps", 1u << 20, &maps);
        const std::vector<std::string> images = executableImages(maps);
        if (images.empty())
            return none;
        command = images[0];
        if (isNotRecognised(command))
            return none;
    }
    for (size_t i = 0; i < sizeof kHosts / sizeof kHosts[0]; ++i)
        if (command == kHosts[i]) {
            std::string args;
            readBounded(base + "/cmdline", 4096, &args);
            // argv[1] is the second word after the first NUL.
            const size_t z = args.find('\0');
            if (z == std::string::npos)
                return none;
            const std::string word = args.substr(z + 1, args.find('\0', z + 1) == std::string::npos
                                                            ? std::string::npos
                                                            : args.find('\0', z + 1) - z - 1);
            if (!hostWord(word))
                return none;
            command += ":" + word;
        }
    if (!validCommandName(command))
        return none;
    // The pid must still be the same process: a pid can be reused while this is being read.
    std::string again;
    if (!startTimeOf(src.procRoot, pid, &again) || again != started)
        return none;
    AppInfo out;
    out.recognised = true;
    out.command = command;
    out.display = desktopDisplayName(command, src);
    if (out.display.empty()) {
        const size_t colon = command.find(':');
        out.display = colon == std::string::npos ? baseName(command) : command.substr(colon + 1);
    }
    return out;
}

void scrubStack()
{
    // 32 KiB is more than the calls of one request use; the compiler is not allowed to drop the writes.
    volatile unsigned char buf[32 * 1024];
    for (size_t i = 0; i < sizeof buf; ++i)
        buf[i] = 0;
    __asm__ __volatile__("" : : "r"(&buf[0]) : "memory");
}

bool AppFocus::report(uint32_t seq, const AppInfo &info)
{
    if (seq == 0 || seq <= seq_)
        return false;
    clear();
    seq_ = seq;
    if (info.recognised)
        info_ = info;
    return true;
}

void AppFocus::clear()
{
    wipeString(info_.command);
    wipeString(info_.display);
    info_ = AppInfo();
}

}  // namespace core
}  // namespace keeboard
