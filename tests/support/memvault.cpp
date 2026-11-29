// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "memvault.h"

#include "crypto.h"
#include "filesave.h"

#include <map>
#include <sstream>

using namespace keeboard::core;

namespace memvault {

namespace {

const char kMagic[] = "MEMVAULT1";

// Line breaks in a field value are written as the two characters backslash and n (values hold no
// backslash).
std::string escapeBreaks(const std::string &v)
{
    std::string out;
    for (size_t i = 0; i < v.size(); ++i) {
        if (v[i] == '\n')
            out += "\\n";
        else
            out += v[i];
    }
    return out;
}

std::string unescapeBreaks(const std::string &v)
{
    std::string out;
    for (size_t i = 0; i < v.size(); ++i) {
        if (v[i] == '\\' && i + 1 < v.size() && v[i + 1] == 'n') {
            out += '\n';
            ++i;
        } else {
            out += v[i];
        }
    }
    return out;
}

std::vector<std::string> splitTabs(const std::string &line)
{
    std::vector<std::string> out;
    std::string cur;
    for (size_t i = 0; i <= line.size(); ++i) {
        if (i == line.size() || line[i] == '\t') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur += line[i];
        }
    }
    return out;
}

std::string serialize(const std::string &key, const std::vector<Item> &items)
{
    std::ostringstream o;
    o << kMagic << '\t' << key << '\n';
    for (size_t i = 0; i < items.size(); ++i) {
        const Item &m = items[i];
        o << "E\t" << m.title << '\t' << m.username << '\t' << m.password << '\t' << m.url << '\t'
          << m.notes << '\t' << m.totp << '\t' << (m.trash ? 1 : 0) << '\n';
        for (size_t k = 0; k < m.fields.size(); ++k)
            o << "F\t" << m.fields[k].name << '\t' << escapeBreaks(m.fields[k].value) << '\t'
              << (m.fields[k].isProtected ? 1 : 0) << '\n';
    }
    return o.str();
}

class MemVault : public Vault {
public:
    MemVault(const std::string &path, const Credentials &cred) : path_(path), dirty_(false), locked_(false)
    {
        const Secret *pw = cred.find("password");
        if (!pw)
            throw Error(ErrUsage, "needs a password credential");
        stamp_ = stampOf(path);
        const Bytes raw = readFile(path);
        std::istringstream in(std::string(raw.begin(), raw.end()));
        std::string line;
        std::getline(in, line);
        std::vector<std::string> head = splitTabs(line);
        if (head.size() != 2 || head[0] != kMagic)
            throw Error(ErrFormat, "not a memvault file");
        if (head[1] != std::string(pw->begin(), pw->end()))
            throw Error(ErrWrongKey, "wrong password");
        key_ = head[1];
        while (std::getline(in, line)) {
            std::vector<std::string> f = splitTabs(line);
            if (f[0] == "E" && f.size() == 8) {
                Item m;
                m.title = f[1]; m.username = f[2]; m.password = f[3]; m.url = f[4];
                m.notes = f[5]; m.totp = f[6]; m.trash = f[7] == "1";
                items_.push_back(m);
            } else if (f[0] == "F" && f.size() == 4 && !items_.empty()) {
                Rec r;
                r.name = f[1]; r.value = unescapeBreaks(f[2]); r.isProtected = f[3] == "1";
                items_.back().fields.push_back(r);
            } else {
                throw Error(ErrFormat, "bad line");
            }
        }
    }

    std::string backendId() const override { return "memvault"; }
    Capabilities capabilities() const override { return caps(); }
    static Capabilities caps()
    {
        Capabilities c;
        c.writable = true;
        c.totp = c.url = c.notes = c.namedFields = c.recycleBin = true;
        return c;
    }

    std::vector<EntryId> list() const override
    {
        open();
        std::vector<EntryId> out;
        for (size_t i = 0; i < items_.size(); ++i)
            out.push_back(idOf(i));
        return out;
    }

    EntryInfo info(const EntryId &id) const override
    {
        const Item &m = items_[index(id)];
        EntryInfo e;
        e.id = id;
        e.title = m.title; e.username = m.username; e.url = m.url; e.notes = m.notes;
        e.hasTotp = !m.totp.empty();
        e.inTrash = m.trash;
        for (size_t k = 0; k < m.fields.size(); ++k) {
            Field f;
            f.name = m.fields[k].name;
            f.isProtected = m.fields[k].isProtected;
            if (!f.isProtected)
                f.value = m.fields[k].value;
            e.fields.push_back(f);
        }
        return e;
    }

    Secret password(const EntryId &id) const override
    {
        const std::string &p = items_[index(id)].password;
        return Secret(p.begin(), p.end());
    }

    bool totp(const EntryId &id, TotpParams &out) const override
    {
        const std::string &t = items_[index(id)].totp;
        if (t.empty())
            return false;
        out = parseOtpValue(t);
        return true;
    }

    Secret fieldValue(const EntryId &id, const std::string &name) const override
    {
        const Item &m = items_[index(id)];
        for (size_t k = 0; k < m.fields.size(); ++k)
            if (m.fields[k].name == name)
                return Secret(m.fields[k].value.begin(), m.fields[k].value.end());
        return Secret();
    }

    void setPart(const EntryId &id, Part part, const Secret &value) override
    {
        Item &m = items_[index(id)];
        const std::string v(value.begin(), value.end());
        switch (part) {
        case PartTitle: m.title = v; break;
        case PartUsername: m.username = v; break;
        case PartPassword: m.password = v; break;
        case PartUrl: m.url = v; break;
        case PartNotes: m.notes = v; break;
        case PartTotp: parseOtpValue(v); m.totp = v; break;
        default: throw Error(ErrUnsupported, "this backend has no such part");
        }
        dirty_ = true;
    }

    void setField(const EntryId &id, const std::string &name, const Secret &value, bool protect) override
    {
        Item &m = items_[index(id)];
        const std::string v(value.begin(), value.end());
        for (size_t k = 0; k < m.fields.size(); ++k)
            if (m.fields[k].name == name) {
                m.fields[k].value = v;
                dirty_ = true;
                return;
            }
        Rec r;
        r.name = name; r.value = v; r.isProtected = protect;
        m.fields.push_back(r);
        dirty_ = true;
    }

    void removeField(const EntryId &id, const std::string &name) override
    {
        Item &m = items_[index(id)];
        if (name.empty())
            throw Error(ErrUsage, "empty field name");
        for (size_t k = 0; k < m.fields.size(); ++k)
            if (m.fields[k].name == name) {
                m.fields.erase(m.fields.begin() + k);
                dirty_ = true;
                return;
            }
    }

    // The bin is the trash flag of an item; there are no groups and no icons in this format.
    void deleteToBin(const EntryId &id) override
    {
        Item &m = items_[index(id)];
        if (m.trash)
            throw Error(ErrUsage, "already in the bin");
        m.trash = true;
        dirty_ = true;
    }
    void restoreEntry(const EntryId &id) override
    {
        Item &m = items_[index(id)];
        if (!m.trash)
            throw Error(ErrUsage, "not in the bin");
        m.trash = false;
        dirty_ = true;
    }
    // Ids are positions, so a removed item would renumber the others: the item stays as an empty slot is not
    // possible in this format, hence permanent deletion keeps the list dense and the ids of later items shift.
    void deletePermanently(const EntryId &id) override
    {
        const size_t i = index(id);
        if (!items_[i].trash)
            throw Error(ErrUsage, "only an entry of the bin is deleted for good");
        items_.erase(items_.begin() + i);
        dirty_ = true;
    }
    size_t emptyBin() override
    {
        open();
        size_t n = 0;
        for (size_t i = items_.size(); i-- > 0;)
            if (items_[i].trash) {
                items_.erase(items_.begin() + i);
                ++n;
            }
        if (n)
            dirty_ = true;
        return n;
    }

    EntryId createEntry(const std::string &group) override
    {
        open();
        if (!group.empty())
            throw Error(ErrUsage, "this backend has no groups");
        items_.push_back(Item());
        dirty_ = true;
        return idOf(items_.size() - 1);
    }

    std::unique_ptr<Vault> reopen() const override
    {
        open();
        return std::unique_ptr<Vault>(new MemVault(path_, Credentials::password(key_)));
    }

    bool matchesPassword(const Secret &password) const override
    {
        open();
        return constantTimeEqual(View(password.data(), password.size()),
                                 View(reinterpret_cast<const uint8_t *>(key_.data()), key_.size()));
    }

    bool isDirty() const override { return dirty_; }
    bool changedOnDisk() const override
    {
        try { return !sameStamp(stampOf(path_), stamp_); } catch (const Error &) { return true; }
    }
    void save() override
    {
        open();
        const std::string s = serialize(key_, items_);
        safeSave(path_, Bytes(s.begin(), s.end()), stamp_);
        stamp_ = stampOf(path_);
        dirty_ = false;
    }
    void lock() override
    {
        items_.clear();
        key_.clear();
        locked_ = true;
    }
    bool isLocked() const override { return locked_; }

private:
    void open() const
    {
        if (locked_)
            throw Error(ErrLocked, "locked");
    }
    static std::string idOf(size_t i) { return "m" + std::to_string(i + 1); }
    size_t index(const EntryId &id) const
    {
        open();
        for (size_t i = 0; i < items_.size(); ++i)
            if (idOf(i) == id)
                return i;
        throw Error(ErrNotFound, "no such entry");
    }

    std::string path_, key_;
    FileStamp stamp_;
    std::vector<Item> items_;
    bool dirty_, locked_;
};

class MemBackend : public Backend {
public:
    std::string id() const override { return "memvault"; }
    std::string description() const override { return "test backend, no dependencies"; }
    Capabilities capabilities() const override { return MemVault::caps(); }
    bool probe(const Bytes &head) const override
    {
        return head.size() >= 9 && std::string(head.begin(), head.begin() + 9) == kMagic;
    }
    std::unique_ptr<Vault> open(const std::string &path, const Credentials &c) const override
    {
        return std::unique_ptr<Vault>(new MemVault(path, c));
    }
};

} // namespace

void writeFile(const std::string &path, const std::string &key, const std::vector<Item> &items)
{
    const std::string s = serialize(key, items);
    FILE *f = fopen(path.c_str(), "wb");
    if (!f)
        throw Error(ErrIo, "cannot write " + path);
    fwrite(s.data(), 1, s.size(), f);
    fclose(f);
}

std::unique_ptr<Backend> makeBackend()
{
    return std::unique_ptr<Backend>(new MemBackend());
}

} // namespace memvault
