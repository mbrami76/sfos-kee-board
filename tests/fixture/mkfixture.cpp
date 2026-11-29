// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// mkfixture <file> <master password>: writes a fake database of tests/support/fixture.h: the small one, the rich
// search and icon one, or a large one for timing. A leading "--kdbx3 <minor> <aes> <gzip|none> <rounds>"
// makes it a KDBX 3 file; "--features" (KDBX 3 only) writes the database with one of everything.
// Test data only; the password is a fake value chosen by the caller.
#include "backend.h"
#include "fixture.h"
#include "secret.h"

#include <stdio.h>
#include <stdlib.h>
#include <memory>
#include <string>

using namespace keeboard::core;

static Secret secretOf(const std::string &s) { return Secret(s.begin(), s.end()); }

// mkfixture <file> <master> --ext <op> ...: another program that edits the open file (the reload tests).
//   add-entry <title> <password> [user name]   a new entry in the root group
//   set-password <id> <password>
//   set-title <id> <title>
//   delete <id>                       to the recycle bin, then for good
//   bin <id>                          to the recycle bin only
//   set-url <id> <url>, set-notes <id> <text>, set-username <id> <name>, set-totp <id> <secret or link>
//   draft <title>                     a new entry that carries the draft tag
//   set-field <id> <name> <value> [protected]   a named field
static int external(int argc, char **argv)
{
    Registry reg;
    registerBuiltinBackends(reg);
    std::unique_ptr<Vault> v = reg.open(argv[1], Credentials::password(argv[2]));
    const std::string op = argv[4];
    if (op == "add-entry" && (argc == 7 || argc == 8)) {
        const EntryId id = v->createEntry("");
        v->setPart(id, PartTitle, secretOf(argv[5]));
        v->setPart(id, PartPassword, secretOf(argv[6]));
        if (argc == 8)
            v->setPart(id, PartUsername, secretOf(argv[7]));
    } else if (op == "set-password" && argc == 7) {
        v->setPart(argv[5], PartPassword, secretOf(argv[6]));
    } else if (op == "set-title" && argc == 7) {
        v->setPart(argv[5], PartTitle, secretOf(argv[6]));
    } else if (op == "delete" && argc == 6) {
        v->deleteToBin(argv[5]);
        v->deletePermanently(argv[5]);
    } else if (op == "set-username" && argc == 7) {
        v->setPart(argv[5], PartUsername, secretOf(argv[6]));
    } else if (op == "set-totp" && argc == 7) {
        v->setPart(argv[5], PartTotp, secretOf(argv[6]));
    } else if (op == "draft" && argc == 6) {
        const EntryId id = v->createEntry("");
        v->setPart(id, PartTitle, secretOf(argv[5]));
        v->addTag(id, kDraftTag);
    } else if (op == "bin" && argc == 6) {
        v->deleteToBin(argv[5]);
    } else if (op == "set-url" && argc == 7) {
        v->setPart(argv[5], PartUrl, secretOf(argv[6]));
    } else if (op == "set-notes" && argc == 7) {
        v->setPart(argv[5], PartNotes, secretOf(argv[6]));
    } else if (op == "set-field" && (argc == 8 || argc == 9)) {
        v->setField(argv[5], argv[6], secretOf(argv[7]), argc == 9 && std::string(argv[8]) == "protected");
    } else {
        fprintf(stderr, "bad --ext operation\n");
        return 2;
    }
    v->save();
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 6 && std::string(argv[1]) == "--kdbx3") {
        if (std::string(argv[3]) != "aes") {
            fprintf(stderr, "only the aes cipher is made for KDBX 3\n");
            return 2;
        }
        fixture::useKdbx3(atoi(argv[2]), std::string(argv[4]) != "none",
                          strtoull(argv[5], 0, 10));
        argv[5] = argv[0];
        argv += 5;
        argc -= 5;
        if (argc == 4 && std::string(argv[3]) == "--features") {
            fixture::writeFeatures(argv[1], argv[2]);
            return 0;
        }
    }
    if (argc >= 5 && std::string(argv[3]) == "--ext")
        return external(argc, argv);
    if (argc == 3) {
        fixture::write(argv[1], argv[2]);
        return 0;
    }
    if (argc == 4 && std::string(argv[3]) == "--rich") {
        fixture::writeRich(argv[1], argv[2]);
        return 0;
    }
    if (argc == 4 && std::string(argv[3]) == "--markers") {
        fixture::writeMarkers(argv[1], argv[2]);
        return 0;
    }
    if (argc == 5 && std::string(argv[3]) == "--large") {
        fixture::writeLarge(argv[1], argv[2], atoi(argv[4]));
        return 0;
    }
    fprintf(stderr, "usage: mkfixture [--kdbx3 <minor> <cipher> <compression> <rounds>] <file> <fake password> [--rich | --markers | --large <count> | --ext <op> ...]\n");
    return 2;
}
