// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Argument validation of the daemon (R-SEC-3) and the debug log (R-SEC-2).
#include "argcheck.h"
#include "debuglog.h"
#include "mini.h"

#include <stdio.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fstream>
#include <sstream>

using namespace keeboard::core;

static bool utf8(const char *s) { return validUtf8(s, strlen(s)); }

static void testUtf8()
{
    CHECK(utf8("plain"));
    CHECK(utf8("caf\xc3\xa9"));                 // U+00E9
    CHECK(utf8("\xe2\x82\xac"));                // U+20AC
    CHECK(utf8("\xf0\x9f\x94\x91"));            // U+1F511
    CHECK(utf8("\xf4\x8f\xbf\xbf"));            // U+10FFFF
    CHECK(!utf8("\xc3"));                       // truncated
    CHECK(!utf8("\xc0\x80"));                   // overlong NUL
    CHECK(!utf8("\xe0\x80\xaf"));               // overlong slash
    CHECK(!utf8("\xed\xa0\x80"));               // surrogate
    CHECK(!utf8("\xf4\x90\x80\x80"));           // above U+10FFFF
    CHECK(!utf8("\xff"));
    CHECK(!utf8("\x80"));
    CHECK(!validUtf8("a\0b", 3));
}

static void testPassword()
{
    CHECK(checkPassword("x", 1) == ResultOk);
    CHECK(checkPassword("", 0) == ResultBadArgument);
    std::string max(kMaxPasswordBytes, 'a');
    CHECK(checkPassword(max.data(), max.size()) == ResultOk);
    max += 'a';
    CHECK(checkPassword(max.data(), max.size()) == ResultBadArgument);
    CHECK(checkPassword("\xff\xfe", 2) == ResultBadArgument);
}

static void testTimeout()
{
    CHECK(checkTimeout(0) == ResultOk);
    CHECK(checkTimeout(kMaxTimeoutSeconds) == ResultOk);
    CHECK(checkTimeout(-1) == ResultBadArgument);
    CHECK(checkTimeout(kMaxTimeoutSeconds + 1) == ResultBadArgument);
}

static void testPath()
{
    char dir[] = "/tmp/kbargXXXXXX";
    CHECK(mkdtemp(dir) != 0);
    std::string d = dir, f = d + "/file.kdbx";
    { std::ofstream o(f.c_str()); o << "x"; }
    CHECK(checkDatabasePath(f) == ResultOk);
    CHECK(checkDatabasePath("") == ResultBadArgument);
    CHECK(checkDatabasePath("relative/file") == ResultBadArgument);
    CHECK(checkDatabasePath(d + "/../" + "file") == ResultBadArgument);
    CHECK(checkDatabasePath("/..") == ResultBadArgument);
    CHECK(checkDatabasePath("/tmp/\xff") == ResultBadArgument);
    CHECK(checkDatabasePath("/" + std::string(kMaxPathBytes, 'a')) == ResultBadArgument);
    CHECK(checkDatabasePath(d + "/missing") == ResultFileMissing);
    CHECK(checkDatabasePath(f + "/below") == ResultFileMissing);
    CHECK(checkDatabasePath(d) == ResultFileUnreadable);      // a folder
    CHECK(checkDatabasePath(d + "/..x") == ResultFileMissing); // a name that only starts with dots
    if (geteuid() != 0) {
        chmod(f.c_str(), 0);
        CHECK(checkDatabasePath(f) == ResultFileUnreadable);
        chmod(f.c_str(), 0600);
    }
    unlink(f.c_str());
    rmdir(d.c_str());
}

static std::string slurp(const std::string &p)
{
    std::ifstream i(p.c_str());
    std::stringstream s;
    s << i.rdbuf();
    return s.str();
}

static void testDebugLog()
{
    char dir[] = "/tmp/kblogXXXXXX";
    CHECK(mkdtemp(dir) != 0);
    std::string p = std::string(dir) + "/sub/deeper/debug.log";
    DebugLog log(p, 2000);
    log.log("off");
    CHECK(access(p.c_str(), F_OK) != 0);       // opt-in: nothing is written
    log.setEnabled(true);
    log.log("start", "version=0.1.0");
    log.log("unlock", "code=1");
    std::string body = slurp(p);
    CHECK(body.find("start version=0.1.0\n") != std::string::npos);
    CHECK(body.find("unlock code=1\n") != std::string::npos);
    struct stat st;
    CHECK(stat(p.c_str(), &st) == 0 && (st.st_mode & 077) == 0);
    for (int i = 0; i < 300; ++i)
        log.log("filler", "n=0123456789");
    CHECK(access((p + ".1").c_str(), F_OK) == 0);
    CHECK(stat(p.c_str(), &st) == 0 && st.st_size < 2200);
    CHECK(stat((p + ".1").c_str(), &st) == 0 && st.st_size < 2200);
    system((std::string("rm -rf ") + dir).c_str());
}

static void testSearchArgs()
{
    CHECK(checkSearchArgs("", "", 1) == ResultOk);
    CHECK(checkSearchArgs("two words\tand tab", "harbour-mail", 100) == ResultOk);
    CHECK(checkSearchArgs("caf\xc3\xa9 \xf0\x9f\x94\x91", "", 20) == ResultOk);
    CHECK(checkSearchArgs("a", "", 0) == ResultBadArgument);              // the limit has bounds, nothing is clamped
    CHECK(checkSearchArgs("a", "", -1) == ResultBadArgument);
    CHECK(checkSearchArgs("a", "", kMaxSearchLimit + 1) == ResultBadArgument);
    CHECK(checkSearchArgs(std::string(kMaxQueryBytes, 'a'), "", 1) == ResultOk);
    CHECK(checkSearchArgs(std::string(kMaxQueryBytes + 1, 'a'), "", 1) == ResultBadArgument);
    CHECK(checkSearchArgs("", std::string(kMaxAppBytes + 1, 'a'), 1) == ResultBadArgument);
    CHECK(checkSearchArgs("bad\xc3", "", 1) == ResultBadArgument);         // not UTF-8
    CHECK(checkSearchArgs("line\nbreak", "", 1) == ResultBadArgument);     // control characters
    CHECK(checkSearchArgs("a", "tab\tin-app", 1) == ResultBadArgument);
    CHECK(checkSearchArgs("a", "app\x7f", 1) == ResultBadArgument);
    CHECK(checkSearchArgs(std::string("nul\0byte", 8), "", 1) == ResultBadArgument);
    CHECK(checkEntryId("AAAAAAAAAAAAAAAAAAAAAg==") == ResultOk);
    CHECK(checkEntryId("") == ResultBadArgument && checkEntryId("a\nb") == ResultBadArgument);
    CHECK(checkEntryId(std::string(kMaxIdBytes + 1, 'x')) == ResultBadArgument);
    CHECK(checkIconRef("builtin:3") == ResultOk && checkIconRef("") == ResultBadArgument);
    CHECK(checkIconRef(std::string(kMaxIconRefBytes + 1, 'x')) == ResultBadArgument);
    CHECK(ResultNotFound == 9 && ResultNotAllowed == 10);
}

int main()
{
    testSearchArgs();
    testUtf8();
    testPassword();
    testTimeout();
    testPath();
    testDebugLog();
    return mini::finish();
}
