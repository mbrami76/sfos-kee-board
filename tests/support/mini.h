// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// A tiny check framework: tests print "FAIL!" lines and a "Totals" line in the format
// tools/host-test.sh looks for.
#ifndef KEEBOARD_TESTS_MINI_H
#define KEEBOARD_TESTS_MINI_H

#include <stdio.h>

namespace mini {

inline int &passed() { static int n = 0; return n; }
inline int &failed() { static int n = 0; return n; }

inline void check(bool ok, const char *what, const char *file, int line)
{
    if (ok) {
        ++passed();
    } else {
        ++failed();
        printf("FAIL!  : %s (%s:%d)\n", what, file, line);
    }
}

inline int finish()
{
    printf("Totals: %d passed, %d failed, 0 skipped, 0 blacklisted\n", passed(), failed());
    return failed() == 0 ? 0 : 1;
}

} // namespace mini

#define CHECK(c) mini::check((c), #c, __FILE__, __LINE__)
// True when the expression throws keeboard::core::Error with this code.
#define THROWS(expr, errcode) \
    do { \
        int code_ = 0; \
        try { expr; } catch (const keeboard::core::Error &e_) { code_ = e_.code; } \
        mini::check(code_ == (errcode), #expr " throws " #errcode, __FILE__, __LINE__); \
    } while (0)

#endif
