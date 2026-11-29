// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// KDBX 3.0 and 3.1 container reader and writer (password only). Sources of the format: the KeePass
// pages on KDBX 4, which name the differences to 3.1, and on KDBX 4.1 with its XML schema
// (keepass.info/help/kb/kdbx_4.html, kdbx.html); everything those pages leave open was established
// with KeePassXC's command-line tool as an independent writer and reader.
#pragma once
#include "../keepass/database.h"
#include "crypto.h"

namespace keeboard {
namespace kdbx3 {
using namespace core;

// The most AES-KDF rounds a file may ask for. The number comes from the file and the work grows with
// it; at this limit the unlock takes some seconds on current phones and stays below the time a client
// waits for the answer.
const uint64_t kMaxRounds = 500000000ull;

// Throws for the files the KDBX backends cannot open but can name: a KeePass 1 database
// (ErrKeePass1) and a version of the format that is not supported (ErrVersion). KDBX 3.0, 3.1 and
// 4.x pass, and so does anything that is no KeePass file.
void refuseUnsupported(const Bytes &head);
// True for the start of a KDBX 3.0 or 3.1 file.
bool isKdbx3(const Bytes &head);

struct CreateOptions {
    uint64_t rounds;
    uint16_t minor;        // 0 or 1
    bool gzip;
    CreateOptions() : rounds(60000), minor(1), gzip(true) {}
};

class Database : public kpxml::XmlDatabase {
public:
    // Parses and decrypts. Throws Error: ErrWrongKey when the stream start bytes do not match,
    // ErrFormat for damage, ErrUnsupported, ErrKeePass1, ErrVersion, ErrKdfRounds.
    static Database open(const Bytes &file, const Secret &password);
    static Database openWithKey(const Bytes &file, const Secret &compositeKey);
    // Builds a new database from plain XML in which Protected="True" elements hold plaintext.
    static Database create(const std::string &plainXml, const CreateOptions &opt);

    // Writes the file in its own version, with the same cipher, compression and number of rounds and
    // with new seeds, IV, inner stream key and stream start bytes. Unknown header fields are kept.
    Bytes saveWithKey(const Secret &compositeKey) override;
    FormatInfo formatInfo() const override
    {
        FormatInfo f;
        f.name = "KDBX 3." + std::to_string(minor_);
        f.kdfRounds = rounds_;
        f.older = true;
        return f;
    }

    uint64_t rounds() const { return rounds_; }
    bool gzip() const { return gzip_; }
    uint16_t versionMinor() const { return minor_; }

protected:
    // KDBX 3 may protect attachment bodies in Meta/Binaries as well as values; both take their place
    // in the inner stream in document order.
    bool isProtected(const kpxml::Node &n) const override
    {
        return n.type == kpxml::Node::Element && (n.name == "Value" || n.name == "Binary") &&
               n.hasAttr("Protected", "True");
    }
    // A KDBX 4.1 element would make other programs save the file as KDBX 4.
    bool storesPreviousParent() const override { return false; }
    void streamXor(const Secret &key, uint64_t offset, const uint8_t *in, uint8_t *out, size_t n) const override;

private:
    Database() : minor_(1), gzip_(true), rounds_(0) {}
    // Writes Meta/HeaderHash, creating it (and Meta) when the document has none.
    void setHeaderHash(const std::string &text);

    uint16_t minor_;
    bool gzip_;
    uint64_t rounds_;
    std::vector<std::pair<uint8_t, Bytes> > headerFields_;   // unknown fields, kept as they are
};

}  // namespace kdbx3
}  // namespace keeboard
