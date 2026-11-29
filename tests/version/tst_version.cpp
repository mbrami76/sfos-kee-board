// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// A plain test program without a framework. It prints "FAIL" lines and a "Totals" line in the
// format tools/host-test.sh looks for, and exits non-zero when a check failed.
#include "vault.h"

#include <stdio.h>
#include <string.h>

static int passed = 0;
static int failed = 0;

static void check(bool ok, const char *what)
{
    if (ok) {
        ++passed;
    } else {
        ++failed;
        printf("FAIL!  : %s\n", what);
    }
}

int main()
{
    const char *v = keeboard::core::version();
    check(v != 0, "version is not null");
    check(v != 0 && strlen(v) > 0, "version is not empty");
    // major.minor.patch: digits and two dots
    int dots = 0;
    bool shape = v != 0 && v[0] >= '0' && v[0] <= '9';
    for (const char *p = v; p && *p; ++p) {
        if (*p == '.')
            ++dots;
        else if (*p < '0' || *p > '9')
            shape = false;
    }
    check(shape && dots == 2, "version has the form major.minor.patch");

    printf("Totals: %d passed, %d failed, 0 skipped, 0 blacklisted\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
