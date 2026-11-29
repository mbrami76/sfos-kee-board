// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "keepassvault.h"
#include "database.h"
#include "filesave.h"
#include "crypto.h"

#include <map>

namespace keeboard {
namespace kpxml {

using namespace core;

namespace {

bool isReserved(const std::string &name)
{
    return name == "Title" || name == "UserName" || name == "Password" || name == "URL" ||
           name == "Notes" || name == "otp" || name.compare(0, 8, "TimeOtp-") == 0;
}

std::vector<std::string> splitTags(const std::string &t)
{
    std::vector<std::string> out;
    std::string cur;
    for (size_t i = 0; i <= t.size(); ++i) {
        if (i == t.size() || t[i] == ';' || t[i] == ',') {
            size_t b = cur.find_first_not_of(' '), e = cur.find_last_not_of(' ');
            if (b != std::string::npos)
                out.push_back(cur.substr(b, e - b + 1));
            cur.clear();
        } else {
            cur += t[i];
        }
    }
    return out;
}

class KeePassVault : public Vault {
public:
    // The master password is turned into the composite key at once and goes no further: the vault
    // keeps the key (what saving and reopening need), never the password.
    KeePassVault(const char *id, Opener opener, const std::string &path, const Credentials &cred)
        : id_(id), opener_(opener), path_(path), dirty_(false), locked_(false)
    {
        const Secret *pw = cred.find("password");
        if (!pw)
            throw Error(ErrUsage, "a KDBX vault needs a password credential");
        key_ = XmlDatabase::compositeKey(*pw);
        load();
    }
    KeePassVault(const char *id, Opener opener, const std::string &path, const Secret &key)
        : id_(id), opener_(opener), path_(path), key_(key), dirty_(false), locked_(false)
    {
        load();
    }

    void load()
    {
        // Read the bytes once and stamp that same content, so a change between the two is caught.
        stamp_ = stampOf(path_);
        const Bytes data = readFile(path_);
        if (hex(sha256(data)) != stamp_.sha256Hex)
            throw Error(ErrChanged, "the file changed while it was read");
        db_ = opener_(data, key_);
        indexEntries();
    }

    std::string backendId() const override { return id_; }
    Capabilities capabilities() const override { return keepassCapabilities(); }
    FormatInfo formatInfo() const override
    {
        requireOpen();
        return db_->formatInfo();
    }

    std::vector<EntryId> list() const override
    {
        requireOpen();
        std::vector<EntryId> out;
        for (size_t i = 0; i < order_.size(); ++i)
            out.push_back(order_[i]);
        return out;
    }

    EntryInfo info(const EntryId &id) const override
    {
        const Slot &s = slot(id);
        XmlDatabase &db = *db_;
        Node *n = s.node;
        EntryInfo e;
        e.id = id;
        e.title = db.fieldText(n, "Title");
        e.username = db.fieldText(n, "UserName");
        e.url = db.fieldText(n, "URL");
        e.notes = db.fieldText(n, "Notes");
        e.group = s.group;
        e.inTrash = s.trash;
        if (Node *tg = n->child("Tags"))
            e.tags = splitTags(tg->text());
        e.icon = XmlDatabase::iconOf(n);
        e.groupIcon = s.groupIcon;
        e.modified = db.entryModified(n);
        if (Node *h = n->child("History"))
            e.historyCount = h->children("Entry").size();
        std::vector<Node *> bin = n->children("Binary");
        for (size_t i = 0; i < bin.size(); ++i)
            if (Node *k = bin[i]->child("Key"))
                e.attachments.push_back(k->text());
        std::vector<Node *> str = n->children("String");
        for (size_t i = 0; i < str.size(); ++i) {
            Node *k = str[i]->child("Key"), *v = str[i]->child("Value");
            if (!k || !v)
                continue;
            const std::string name = k->text();
            if (name == "otp" || name == "TimeOtp-Secret-Base32")
                e.hasTotp = true;
            if (isReserved(name))
                continue;
            Field f;
            f.name = name;
            f.isProtected = v->prot.get() != 0;
            if (!f.isProtected)
                f.value = v->text();
            e.fields.push_back(f);
        }
        return e;
    }

    Bytes customIcon(const std::string &id) const override
    {
        requireOpen();
        return db_->customIconData(id);
    }

    Secret password(const EntryId &id) const override
    {
        Node *n = slot(id).node;       // first: a locked vault has no database
        return db_->field(n, "Password");
    }

    bool totp(const EntryId &id, TotpParams &out) const override
    {
        Node *n = slot(id).node;
        Secret otp = db_->field(n, "otp");
        if (!otp.empty()) {
            std::string link(otp.begin(), otp.end());
            out = parseOtpValue(link);
            wipeString(link);
            return true;
        }
        Secret sec = db_->field(n, "TimeOtp-Secret-Base32");
        if (sec.empty())
            return false;
        // Legacy fields: rebuild a link and let the common parser check every value.
        std::string uri = "otpauth://totp/x?secret=" + std::string(sec.begin(), sec.end());
        const std::string alg = db_->fieldText(n, "TimeOtp-Algorithm");
        const std::string len = db_->fieldText(n, "TimeOtp-Length");
        const std::string per = db_->fieldText(n, "TimeOtp-Period");
        if (!alg.empty()) uri += "&algorithm=" + alg;
        if (!len.empty()) uri += "&digits=" + len;
        if (!per.empty()) uri += "&period=" + per;
        out = parseOtpValue(uri);
        wipeString(uri);
        return true;
    }

    Secret fieldValue(const EntryId &id, const std::string &name) const override
    {
        if (isReserved(name))
            throw Error(ErrUsage, "not a named field: " + name);
        Node *n = slot(id).node;
        return db_->field(n, name);
    }

    void setPart(const EntryId &id, Part part, const Secret &value) override
    {
        Node *n = writableSlot(id).node;
        switch (part) {
        case PartTitle:    db_->setField(n, "Title", value, false); break;
        case PartUsername: db_->setField(n, "UserName", value, false); break;
        case PartPassword: db_->setField(n, "Password", value, true); break;
        case PartUrl:      db_->setField(n, "URL", value, false); break;
        case PartNotes:    db_->setField(n, "Notes", value, false); break;
        case PartTotp:
            parseOtpValue(std::string(value.begin(), value.end()));   // refuse what cannot be read back
            db_->setField(n, "otp", value, true);
            break;
        case PartTags:     db_->setTags(n, std::string(value.begin(), value.end())); break;
        default:           throw Error(ErrUnsupported, "unknown part");
        }
        dirty_ = true;
    }

    void setField(const EntryId &id, const std::string &name, const Secret &value, bool protect) override
    {
        Node *n = writableSlot(id).node;
        if (name.empty() || isReserved(name))
            throw Error(ErrUsage, "reserved or empty field name");
        db_->setField(n, name, value, protect);
        dirty_ = true;
    }

    void removeField(const EntryId &id, const std::string &name) override
    {
        Node *n = writableSlot(id).node;
        if (name.empty() || isReserved(name))
            throw Error(ErrUsage, "reserved or empty field name");
        if (db_->removeField(n, name))
            dirty_ = true;
    }

    EntryId createEntry(const std::string &group) override
    {
        requireOpen();
        std::string uuid;
        db_->createEntry(group, &uuid);
        reindex();
        dirty_ = true;
        return uuid;
    }

    std::vector<GroupInfo> groups() const override
    {
        requireOpen();
        std::vector<XmlDatabase::GroupView> v = db_->groups();
        std::vector<GroupInfo> out;
        for (size_t i = 0; i < v.size(); ++i) {
            GroupInfo g;
            g.path = v[i].path;
            g.icon = v[i].icon;
            g.isBin = v[i].isBin;
            out.push_back(g);
        }
        return out;
    }

    void moveEntry(const EntryId &id, const std::string &group) override
    {
        Node *n = writableSlot(id).node;
        if (db_->moveEntry(n, group)) {
            reindex();
            dirty_ = true;
        }
    }

    void setIcon(const EntryId &id, const std::string &icon) override
    {
        Node *n = writableSlot(id).node;
        if (db_->setIcon(n, icon))
            dirty_ = true;
    }

    void deleteToBin(const EntryId &id) override
    {
        Node *n = writableSlot(id).node;
        db_->deleteToBin(n);
        reindex();
        dirty_ = true;
    }

    void restoreEntry(const EntryId &id) override
    {
        Node *n = writableSlot(id).node;
        db_->restoreEntry(n);
        reindex();
        dirty_ = true;
    }

    void deletePermanently(const EntryId &id) override
    {
        Node *n = writableSlot(id).node;
        db_->deletePermanently(n);
        reindex();
        dirty_ = true;
    }

    size_t emptyBin() override
    {
        requireOpen();
        const size_t n = db_->emptyBin();
        if (n) {
            reindex();
            dirty_ = true;
        }
        return n;
    }

    std::unique_ptr<Vault> reopen() const override
    {
        requireOpen();
        return std::unique_ptr<Vault>(new KeePassVault(id_, opener_, path_, key_));
    }

    bool matchesPassword(const Secret &password) const override
    {
        requireOpen();
        const Secret key = XmlDatabase::compositeKey(password);
        return constantTimeEqual(View(key.data(), key.size()), View(key_.data(), key_.size()));
    }

    bool isDirty() const override { return dirty_; }

    bool changedOnDisk() const override
    {
        try {
            return !sameStamp(stampOf(path_), stamp_);
        } catch (const Error &) {
            return true;
        }
    }

    void save() override
    {
        requireOpen();
        const Bytes data = db_->saveWithKey(key_);
        safeSave(path_, data, stamp_);
        db_->markSaved();
        stamp_ = stampOf(path_);
        dirty_ = false;
    }

    void lock() override
    {
        db_.reset();
        key_.clear();
        key_.shrink_to_fit();
        slots_.clear();
        order_.clear();
        locked_ = true;
    }

    bool isLocked() const override { return locked_; }

private:
    struct Slot {
        Node *node;
        std::string group, groupIcon;
        bool trash;
    };

    void requireOpen() const
    {
        if (locked_)
            throw Error(ErrLocked, "the vault is locked");
    }
    const Slot &slot(const EntryId &id) const
    {
        requireOpen();
        std::map<EntryId, Slot>::const_iterator it = slots_.find(id);
        if (it == slots_.end())
            throw Error(ErrNotFound, "no such entry");
        return it->second;
    }
    const Slot &writableSlot(const EntryId &id) const { return slot(id); }

    void reindex()
    {
        slots_.clear();
        order_.clear();
        indexEntries();
    }

    void indexEntries()
    {
        std::vector<EntryView> v = db_->entries();
        for (size_t i = 0; i < v.size(); ++i) {
            Slot s;
            s.node = v[i].node;
            s.group = v[i].groupPath;
            s.groupIcon = v[i].groupIcon;
            s.trash = v[i].inRecycleBin;
            slots_[v[i].uuid] = s;
            order_.push_back(v[i].uuid);
        }
    }

    const char *id_;
    Opener opener_;
    std::string path_;
    Secret key_;
    FileStamp stamp_;
    bool dirty_, locked_;
    std::unique_ptr<XmlDatabase> db_;
    std::map<EntryId, Slot> slots_;
    std::vector<EntryId> order_;
};}  // namespace

Capabilities keepassCapabilities()
{
    Capabilities c;
    c.writable = true;
    c.totp = c.url = c.notes = c.group = c.tags = c.icon = c.times = true;
    c.history = c.attachments = c.namedFields = c.recycleBin = true;
    return c;
}

std::unique_ptr<Vault> openVault(const char *backendId, Opener opener, const std::string &path,
                                 const Credentials &credentials)
{
    return std::unique_ptr<Vault>(new KeePassVault(backendId, opener, path, credentials));
}

}  // namespace kpxml
}  // namespace keeboard
