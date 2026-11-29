// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Recognising the focused app (R-SEL-7, R-SEL-8): the rules on fake /proc trees and fake desktop files, and the
// hostile cases (huge, not UTF-8, control characters, path tricks, links).
#include "appident.h"
#include "mini.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>

using namespace keeboard::core;

namespace {

std::string g_root;

void mk(const std::string &p) { mkdir(p.c_str(), 0700); }

void put(const std::string &path, const std::string &text)
{
    FILE *f = fopen(path.c_str(), "wb");
    if (f) {
        fwrite(text.data(), 1, text.size(), f);
        fclose(f);
    }
}

// A fake process: exe link, cmdline (words separated by NUL), stat with a start time, optional maps listing.
void proc(long pid, const std::string &exe, const std::string &cmdline, const std::string &maps = std::string(),
          const std::string &started = "1000")
{
    const std::string d = g_root + "/proc/" + std::to_string(pid);
    mk(d);
    if (!exe.empty())
        if (symlink(exe.c_str(), (d + "/exe").c_str()) != 0) {}
    put(d + "/cmdline", cmdline);
    put(d + "/maps", maps);
    put(d + "/stat", std::to_string(pid) + " (some app) S 1 1 1 0 -1 4194560 100 0 0 0 5 1 0 0 20 0 3 0 " + started +
                          " 1000 100 18446744073709551615\n");
}

std::string mapLine(const std::string &path)
{
    return "b6f00000-b6f20000 r-xp 00000000 08:01 1234 " + path + "\n";
}

AppSources sources()
{
    AppSources s;
    s.procRoot = g_root + "/proc";
    s.desktopDirs.push_back(g_root + "/apps");
    s.locales = localesOf("it_IT.UTF-8");
    s.uid = getuid();
    return s;
}

void desktop(const std::string &file, const std::string &body) { put(g_root + "/apps/" + file, body); }

void testNames()
{
    CHECK(validCommandName("/usr/bin/harbour-fake"));
    CHECK(validCommandName("/usr/bin/sailfish-qml:s4fieldapp"));
    CHECK(validCommandName("jolla-notes"));
    CHECK(!validCommandName(""));
    CHECK(!validCommandName(std::string(257, 'a')));
    CHECK(validCommandName(std::string(256, 'a')));
    CHECK(!validCommandName("/usr/bin/a b"));            // no spaces: no arguments
    CHECK(!validCommandName("/usr/bin/a\nb"));
    CHECK(!validCommandName("/usr/bin/../bin/x"));
    CHECK(!validCommandName("/usr//bin/x"));
    CHECK(!validCommandName("-rf"));
    CHECK(!validCommandName("/usr/bin/{TITLE}"));        // no placeholders of other clients
    CHECK(!validCommandName("/usr/bin/\303\244"));       // ASCII only
    CHECK(!validCommandName("/usr/bin/x:a:b"));
    CHECK(!validCommandName("/usr/bin/x:a/b"));
    CHECK(!validCommandName("x:y"));                     // a hosting word follows a path
    CHECK(!validCommandName(".hidden"));
    std::vector<std::string> l = localesOf("it_IT.UTF-8@euro");
    CHECK(l.size() == 2 && l[0] == "it_IT" && l[1] == "it");
    CHECK(localesOf("de").size() == 1 && localesOf("C").empty() && localesOf("POSIX").empty() && localesOf("").empty());
}

void testNotRecognised()
{
    CHECK(isNotRecognised("/usr/bin/sailfish-browser"));
    CHECK(isNotRecognised("/usr/libexec/mapplauncherd/booster-browser"));
    CHECK(isNotRecognised("/usr/libexec/appsupport/apkd-bridge"));
    CHECK(isNotRecognised("/system/bin/app_process"));
    CHECK(isNotRecognised("/usr/bin/maliit-server"));
    CHECK(!isNotRecognised("/usr/bin/jolla-notes"));
    CHECK(!isNotRecognised("/usr/libexec/mapplauncherd/booster-qt5"));
}

void testDesktopParse()
{
    std::string name;
    std::vector<std::string> ex;
    const std::vector<std::string> it = localesOf("it_IT.UTF-8");
    CHECK(parseDesktopFile("[Desktop Entry]\nName=Notes\nName[it]=Note\nName[it_IT]=Appunti\nName[de]=Notizen\n"
                           "Exec=invoker --type=silica-qt5 -s /usr/bin/jolla-notes %u\n", it, &name, &ex));
    CHECK(name == "Appunti");                                   // the most specific locale
    CHECK(ex.size() == 4 && ex[0] == "invoker" && ex[3] == "/usr/bin/jolla-notes");
    CHECK(parseDesktopFile("[Desktop Entry]\nName=Notes\nName[it]=Note\nExec=x\n", it, &name, &ex) && name == "Note");
    CHECK(parseDesktopFile("[Desktop Entry]\nName=Notes\nName[de]=Notizen\nExec=x\n", it, &name, &ex) && name == "Notes");
    CHECK(parseDesktopFile("[Desktop Entry]\nExec=x\n", it, &name, &ex) && name.empty());      // missing Name
    CHECK(!parseDesktopFile("Name=Notes\nExec=x\n", it, &name, &ex));                          // no group
    // keys of other groups do not count
    CHECK(parseDesktopFile("[Desktop Action a]\nName=Fake\n[Desktop Entry]\nName=Real\nExec=x\n[X-Sailjail]\nName=Other\n",
                           it, &name, &ex) && name == "Real");
    // hostile values are ignored, the next best one is used
    CHECK(parseDesktopFile("[Desktop Entry]\nName=Plain\nName[it]=Bad\001name\nExec=x\n", it, &name, &ex) && name == "Plain");
    CHECK(parseDesktopFile("[Desktop Entry]\nName=Plain\nName[it]=Bad\377name\nExec=x\n", it, &name, &ex) && name == "Plain");
    CHECK(parseDesktopFile("[Desktop Entry]\nName=" + std::string(129, 'a') + "\nExec=x\n", it, &name, &ex) && name.empty());
    CHECK(parseDesktopFile("[Desktop Entry]\nName=" + std::string(128, 'a') + "\nExec=x\n", it, &name, &ex) && name.size() == 128);
    CHECK(parseDesktopFile("[Desktop Entry]\nName=Tab\tName\nExec=x\n", it, &name, &ex) && name.empty());
    CHECK(!parseDesktopFile(std::string(70000, 'x'), it, &name, &ex));                         // too large
    // quotes and field codes
    CHECK(parseDesktopFile("[Desktop Entry]\nName=A\nExec=\"/usr/bin/a b\" --x %F %%\n", it, &name, &ex));
    CHECK(ex.size() == 2 && ex[0] == "/usr/bin/a b" && ex[1] == "--x");      // field codes are dropped
    // many words: bounded
    std::string many = "[Desktop Entry]\nName=A\nExec=";
    for (int i = 0; i < 100; ++i)
        many += "w ";
    CHECK(parseDesktopFile(many + "\n", it, &name, &ex) && ex.size() == 32);
}

void testExec()
{
    std::vector<std::string> t;
    t.push_back("invoker"); t.push_back("--type=silica-qt5"); t.push_back("/usr/bin/jolla-notes");
    CHECK(execStartsProgram(t, "/usr/bin/jolla-notes"));
    CHECK(!execStartsProgram(t, "/usr/bin/jolla-clock"));
    CHECK(!execStartsProgram(t, "/opt/other/jolla-notes"));        // another path is another program
    std::vector<std::string> byName;
    byName.push_back("jolla-notes");
    CHECK(execStartsProgram(byName, "/usr/bin/jolla-notes"));      // a program started by name
    std::vector<std::string> qml;
    qml.push_back("sailfish-qml"); qml.push_back("s4fieldapp");
    CHECK(execStartsProgram(qml, "/usr/bin/sailfish-qml:s4fieldapp"));
    CHECK(!execStartsProgram(qml, "/usr/bin/sailfish-qml:other"));  // the word decides for a hosting program
    std::vector<std::string> opt;
    opt.push_back("-/usr/bin/x");
    CHECK(!execStartsProgram(opt, "/usr/bin/x"));
}

void testIdentify()
{
    const AppSources s = sources();
    // a native app started directly
    proc(100, "/usr/bin/harbour-fake", std::string("/usr/bin/harbour-fake\0--flag", 28));
    desktop("harbour-fake.desktop", "[Desktop Entry]\nName=Fake App\nName[it]=App Finta\nExec=/usr/bin/harbour-fake\n");
    AppInfo a = identifyApp(100, s);
    CHECK(a.recognised && a.command == "/usr/bin/harbour-fake" && a.display == "App Finta");
    // the command name has no arguments, and the display name follows the locale
    AppSources en = s;
    en.locales.clear();
    CHECK(identifyApp(100, en).display == "Fake App");
    // a program loaded by a booster: its own file is mapped as code
    proc(101, "/usr/libexec/mapplauncherd/booster-silica-qt5", std::string("harbour-other\0", 14),
         mapLine("/usr/lib/libx.so") + mapLine("/usr/bin/harbour-other"));
    a = identifyApp(101, s);
    CHECK(a.recognised && a.command == "/usr/bin/harbour-other" && a.display == "harbour-other");   // no desktop file
    // a booster with nothing mapped from /usr/bin: unknown
    proc(102, "/usr/libexec/mapplauncherd/booster-qt5", "x", mapLine("/usr/lib/libx.so"));
    CHECK(!identifyApp(102, s).recognised);
    // a program that hosts others: the word after it names the app
    proc(103, "/usr/bin/sailfish-qml", std::string("sailfish-qml\0s4fieldapp\0", 24));
    desktop("s4.desktop", "[Desktop Entry]\nName=Field App\nExec=sailfish-qml s4fieldapp\n");
    a = identifyApp(103, s);
    CHECK(a.recognised && a.command == "/usr/bin/sailfish-qml:s4fieldapp" && a.display == "Field App");
    proc(104, "/usr/bin/sailfish-qml", std::string("sailfish-qml\0../../etc/x\0", 25));
    CHECK(!identifyApp(104, s).recognised);                          // a word that is not a name
    proc(105, "/usr/bin/sailfish-qml", std::string("sailfish-qml", 12));
    CHECK(!identifyApp(105, s).recognised);                          // no word
    // not recognised (R-SEL-8)
    proc(110, "/usr/bin/sailfish-browser", "sailfish-browser");
    CHECK(!identifyApp(110, s).recognised);
    proc(111, "/usr/libexec/mapplauncherd/booster-browser", "x", mapLine("/usr/bin/sailfish-browser"));
    CHECK(!identifyApp(111, s).recognised);
    proc(112, "/usr/libexec/appsupport/apkd-bridge", "x");
    CHECK(!identifyApp(112, s).recognised);
    proc(113, "/usr/libexec/mapplauncherd/booster-qt5", "x", mapLine("/usr/bin/maliit-server"));
    CHECK(!identifyApp(113, s).recognised);
    // no exe (hidden or sandboxed), exe of a deleted file, a name that is not valid
    proc(120, "", "x");
    CHECK(!identifyApp(120, s).recognised);
    proc(121, "/usr/bin/gone (deleted)", "x");
    CHECK(!identifyApp(121, s).recognised);
    proc(122, "/usr/bin/with space", "x");
    CHECK(!identifyApp(122, s).recognised);
    proc(123, "/usr/bin/b\303\244d", "x");
    CHECK(!identifyApp(123, s).recognised);
    // unknown, vanished, not a number, other user
    CHECK(!identifyApp(99999, s).recognised);
    CHECK(!identifyApp(0, s).recognised && !identifyApp(-5, s).recognised && !identifyApp(4194305, s).recognised);
    AppSources other = s;
    other.uid = getuid() + 1;
    CHECK(!identifyApp(100, other).recognised);
    // a broken stat file: the process cannot be told from a reused pid, so it is not an app
    proc(130, "/usr/bin/harbour-fake", "x");
    put(g_root + "/proc/130/stat", "garbage");
    CHECK(!identifyApp(130, s).recognised);
    put(g_root + "/proc/130/stat", "130 (a) S 1 1 1\n");
    CHECK(!identifyApp(130, s).recognised);
    // a hostile process name in stat does not confuse the field count
    proc(131, "/usr/bin/harbour-fake", "x");
    put(g_root + "/proc/131/stat", "131 (a) b) c (d) S 1 1 1 0 -1 4194560 100 0 0 0 5 1 0 0 20 0 3 0 777 1 1 1\n");
    CHECK(identifyApp(131, s).recognised);
}

void testDesktopHostile()
{
    AppSources s = sources();
    // path tricks: a link to a file outside, a directory named like a desktop file, a huge file
    mk(g_root + "/outside");
    put(g_root + "/outside/evil.desktop", "[Desktop Entry]\nName=Evil\nExec=/usr/bin/harbour-linked\n");
    if (symlink((g_root + "/outside/evil.desktop").c_str(), (g_root + "/apps/link.desktop").c_str()) != 0) {}
    mk(g_root + "/apps/dir.desktop");
    put(g_root + "/apps/huge.desktop", "[Desktop Entry]\nName=Huge\nExec=/usr/bin/harbour-huge\n" + std::string(70000, '#'));
    put(g_root + "/apps/binary.desktop", std::string("\0\1\2\3[Desktop Entry]\0\n", 20));
    CHECK(desktopDisplayName("/usr/bin/harbour-linked", s).empty());
    CHECK(desktopDisplayName("/usr/bin/harbour-huge", s).empty());
    // a name with a control character is not used
    put(g_root + "/apps/ctl.desktop", "[Desktop Entry]\nName=Bad\033[31mred\nExec=/usr/bin/harbour-ctl\n");
    CHECK(desktopDisplayName("/usr/bin/harbour-ctl", s).empty());
    proc(140, "/usr/bin/harbour-ctl", "x");
    AppInfo a = identifyApp(140, s);
    CHECK(a.recognised && a.display == "harbour-ctl");                // falls back to the base of the command
    // a missing directory is no error
    s.desktopDirs.push_back(g_root + "/nowhere");
    CHECK(desktopDisplayName("/usr/bin/harbour-fake", s) == "App Finta");
}

void testFocus()
{
    AppFocus f;
    AppInfo a;
    a.recognised = true;
    a.command = "/usr/bin/x";
    a.display = "X";
    CHECK(!f.has());
    CHECK(!f.report(0, a));                                           // sequence 0 is never valid
    CHECK(f.report(10, a) && f.has() && f.info().command == "/usr/bin/x");
    AppInfo b = a;
    b.command = "/usr/bin/y";
    CHECK(!f.report(10, b) && !f.report(9, b));                       // an overtaken report is dropped
    CHECK(f.info().command == "/usr/bin/x");
    CHECK(f.report(11, AppInfo()) && !f.has());                       // a newer "no app" clears
    CHECK(!f.report(10, a) && !f.has());                              // and an older app cannot come back
    CHECK(f.report(12, b) && f.has() && f.info().command == "/usr/bin/y");
    f.clear();
    CHECK(!f.has() && f.sequence() == 12);                            // lock or hide: forgotten, order kept
    CHECK(!f.report(12, a));
}

}  // namespace

int main()
{
    char tmpl[] = "/tmp/kb-appident-XXXXXX";
    if (!mkdtemp(tmpl))
        return 2;
    g_root = tmpl;
    mk(g_root + "/proc");
    mk(g_root + "/apps");
    testNames();
    testNotRecognised();
    testDesktopParse();
    testExec();
    testIdentify();
    testDesktopHostile();
    testFocus();
    const std::string cmd = "rm -rf " + g_root;
    if (system(cmd.c_str())) {}
    return mini::finish();
}
