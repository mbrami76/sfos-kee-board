// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Small fake databases for tests, made with the core's own writers: KDBX 4, or KDBX 3 after useKdbx3().
// Fake data only.
#ifndef KEEBOARD_TESTS_FIXTURE_H
#define KEEBOARD_TESTS_FIXTURE_H

#include <stdint.h>
#include <string>

namespace fixture {

// Values the memory scan looks for. All fake.
extern const char *const kTitle;        // plain text inside the decrypted database
extern const char *const kEntryPassword;
extern const char *const kProtectedField;
const int kEntryCount = 2;              // entries outside the recycle bin

// A database for search, selection and icon tests (fake data). Entry ids are listed below; titles
// are unique. See fixture.cpp for the layout: built-in, custom, broken, oversized, group and no
// icons; a remembered app; matches in notes and in a custom field; a protected field.
extern const char *const kRichMailId;        // "Builtin Mail", remembered for "harbour-mail", icon builtin:19
extern const char *const kRichShopId;        // "Custom Shop", custom icon
extern const char *const kRichBrokenId;      // custom icon that is not an image
extern const char *const kRichHugeId;        // custom icon over the size limit
extern const char *const kRichGroupedId;     // no icon of its own, group icon builtin:5, notes hold "zebrafruit"
extern const char *const kRichPlainId;       // no icon, group icon builtin:48
extern const char *const kRichAccentId;      // "Caf\xc3\xa9 S\xc3\xa9curit\xc3\xa9 <key emoji>"
extern const char *const kRichFieldId;       // custom field "Account" = "acct-7788", protected "PIN"
extern const char *const kRichTrashId;       // in the recycle bin
extern const char *const kRichGroupIconId;   // group with a custom icon
const int kRichEntryCount = 9;                // outside the recycle bin
extern const char *const kRichCustomIconUuid;
void writeRich(const std::string &path, const std::string &masterPassword);
// `count` entries with generated fake titles, usernames, URLs and notes, for timing. One in 50 is
// remembered for "harbour-mail". Titles: "Entry <n> <word>".
// The entry of the memory scan: one marker per kind of value. The master password is chosen by the
// caller. Id "AAAAAAAAAAAAAAAAAAAAYQ==".
extern const char *const kMarkerTitle, *const kMarkerUser, *const kMarkerPassword, *const kMarkerProtected,
    *const kMarkerPlain, *const kMarkerNote, *const kMarkerSeed;   // field names: PIN (protected), Account (plain)
extern const char *const kMarkerAttachment;   // the body of an attachment (KDBX 4 files only)
void writeMarkers(const std::string &path, const std::string &masterPassword);
void writeLarge(const std::string &path, const std::string &masterPassword, int count);

// Writes the database to `path` (mode 0600) protected by `masterPassword`. Cheap key derivation.
void write(const std::string &path, const std::string &masterPassword);

// From here on the writers above make KDBX 3.<minor> files (AES-KDF) in place of KDBX 4.
void useKdbx3(int minor, bool gzip = true, uint64_t rounds = 6000);
// A database with one of everything that a KDBX 3 save must keep: history, attachments (one of them
// protected), a custom icon, tags, custom data, a recycle bin, deleted objects and elements that no
// reader knows. Entry "Feature Entry", id kFeatureId; KDBX 3 only (useKdbx3 first).
extern const char *const kFeatureId;
std::string featureXml();
// Back to KDBX 4.
void useKdbx4();
void writeFeatures(const std::string &path, const std::string &masterPassword);

}  // namespace fixture

#endif
