// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// KDBX 4 container reader and writer (password only). Format: KeePass KDBX 4 file format
// description (keepass.info/help/kb/kdbx_4.html and the KDBX specification linked there).
#pragma once
#include <map>
#include "crypto.h"
#include "filesave.h"
#include "../keepass/database.h"
#include "xml.h"

namespace keeboard {
namespace kdbx4 {
using namespace core;
using kpxml::EntryView;

struct KdfSettings {
    enum Kind { Argon2d, Argon2id, AesKdf } kind;
    uint64_t rounds;      // AES-KDF rounds
    uint32_t iterations;  // Argon2 t
    uint32_t lanes;       // Argon2 p
    uint64_t memoryBytes; // Argon2 m
    uint32_t version;     // Argon2 version, 0x10 or 0x13
    KdfSettings() : kind(Argon2d), rounds(60000), iterations(2), lanes(2), memoryBytes(64ull << 20), version(0x13) {}
};

struct CreateOptions {
    KdfSettings kdf;
    bool chacha20Cipher;   // outer cipher: ChaCha20 instead of AES-256
    bool gzip;
    CreateOptions() : chacha20Cipher(false), gzip(true) {}
};

class Database : public kpxml::XmlDatabase {
public:
    // Parses and decrypts. Throws Error (ErrWrongKey when the HMAC does not match).
    static Database open(const Bytes &file, const Secret &password);
    static Database openWithKey(const Bytes &file, const Secret &compositeKey);
    // Builds a new database from plain XML in which Protected="True" values hold plaintext.
    static Database create(const std::string &plainXml, const std::vector<Bytes> &attachments,
                           const CreateOptions &opt);

    // Re-keys every random value (seeds, IV, KDF salt, inner stream) and returns the file.
    // Unknown header fields and KDF parameters are kept.
    Bytes saveWithKey(const Secret &compositeKey) override;
    FormatInfo formatInfo() const override
    {
        FormatInfo f;
        f.name = "KDBX 4." + std::to_string(minor_);
        f.kdfRounds = kdf_.kind == KdfSettings::AesKdf ? kdf_.rounds : 0;
        return f;
    }

    KdfSettings kdfSettings() const { return kdf_; }
    bool chacha20Cipher() const { return cipherChacha_; }
    bool gzip() const { return gzip_; }
    uint16_t versionMinor() const { return minor_; }
    size_t attachmentCount() const { return attachments_; }

protected:
    void streamXor(const Secret &key, uint64_t offset, const uint8_t *in, uint8_t *out, size_t n) const override;

private:
    Database() : minor_(0), cipherChacha_(false), gzip_(true), streamId_(3), attachments_(0) {}

    uint16_t minor_;
    bool cipherChacha_, gzip_;
    std::vector<std::pair<uint8_t, Bytes> > headerFields_;   // unknown fields, kept as they are
    // KDF parameters as an ordered variant dictionary, kept whole
    struct VItem { std::string key; uint8_t type; Bytes data; };
    std::vector<VItem> kdfDict_;
    KdfSettings kdf_;
    uint32_t streamId_;
    // Attachment bodies are database content: wiped buffers.
    std::vector<std::pair<uint8_t, Secret> > innerFields_;    // type 3 attachments etc., in order
    size_t attachments_;

    friend struct Codec;
};

}  // namespace kdbx4
}  // namespace keeboard
