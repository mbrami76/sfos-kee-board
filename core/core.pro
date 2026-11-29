# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# The core library: C++11, no Qt, so that it can be tested and reused anywhere. Backends are
# chosen by switches, both on by default: backend_kdbx3 and backend_kdbx4 (CONFIG -= switches one off).
TEMPLATE = lib
CONFIG += staticlib backend_kdbx3 backend_kdbx4
CONFIG -= qt
TARGET = keeboardcore
include(../common.pri)

INCLUDEPATH += $$PWD

# HMAC and the other OpenSSL calls used here exist in 1.1.1 and 3.x (R-FMT-6); the 3.x headers mark
# some of them deprecated, which is no reason to give up 1.1.1.
QMAKE_CXXFLAGS += -Wno-deprecated-declarations
# The only C code in this library is the vendored Argon2, which is not ours to reformat.
QMAKE_CFLAGS_WARN_ON = -w
HEADERS += secret.h crypto.h filesave.h totp.h model.h vault.h backend.h featuretable.h searchindex.h keegen.h \
           lockstate.h argcheck.h debuglog.h icons.h recentlist.h approval.h secretproto.h procident.h capture.h appident.h neverlist.h clipguard.h
SOURCES += version.cpp crypto.cpp filesave.cpp totp.cpp backend.cpp featuretable.cpp searchindex.cpp keegen.cpp \
           lockstate.cpp argcheck.cpp debuglog.cpp icons.cpp recentlist.cpp approval.cpp secretproto.cpp procident.cpp \
           capture.cpp appident.cpp neverlist.cpp clipguard.cpp

# The KeePass XML tree, entries and vault adapter, shared by the two KeePass backends.
backend_kdbx3|backend_kdbx4 {
    HEADERS += formats/keepass/xml.h formats/keepass/database.h formats/keepass/keepassvault.h
    SOURCES += formats/keepass/xml.cpp formats/keepass/database.cpp formats/keepass/keepassvault.cpp
}

backend_kdbx3 {
    # Dependencies and licences: OpenSSL (Apache-2.0), zlib (zlib licence); Salsa20 is in salsa20.cpp.
    DEFINES += KEEBOARD_BACKEND_KDBX3
    HEADERS += salsa20.h formats/kdbx3/kdbx3.h formats/kdbx3/kdbx3backend.h
    SOURCES += salsa20.cpp formats/kdbx3/kdbx3.cpp formats/kdbx3/kdbx3backend.cpp
}

backend_kdbx4 {
    # Dependencies and licences: OpenSSL (Apache-2.0), zlib (zlib licence), the reference Argon2
    # in third_party/argon2 (CC0 or Apache-2.0, see its LICENSE).
    DEFINES += KEEBOARD_BACKEND_KDBX4
    HEADERS += formats/kdbx4/xml.h formats/kdbx4/kdbx.h formats/kdbx4/kdbx4backend.h
    SOURCES += formats/kdbx4/kdbx.cpp formats/kdbx4/kdbx4backend.cpp
    ARGON2 = third_party/argon2
    INCLUDEPATH += $$PWD/$$ARGON2/include
    SOURCES += $$ARGON2/src/argon2.c $$ARGON2/src/core.c $$ARGON2/src/ref.c \
               $$ARGON2/src/thread.c $$ARGON2/src/encoding.c $$ARGON2/src/blake2/blake2b.c
}
