// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Public header of the core library: the vault interface the daemon talks to (R-FMT-7). It includes
// no header of any file format.
#ifndef KEEBOARD_VAULT_H
#define KEEBOARD_VAULT_H

#include <memory>
#include <string>
#include <vector>
#include "model.h"
#include "totp.h"

namespace keeboard {
namespace core {

// Version of the package this library was built for, for example "0.1.0".
const char *version();

// An open vault. A backend keeps its own native data and answers from it, so that saving
// preserves what the model does not know (R-FMT-8). All methods throw Error; after lock() every
// call except lock(), isLocked() and the declarations throws ErrLocked.
class Vault {
public:
    virtual ~Vault() {}

    virtual std::string backendId() const = 0;
    virtual Capabilities capabilities() const = 0;
    virtual FormatInfo formatInfo() const { return FormatInfo(); }

    // Every entry, recycle bin included (EntryInfo::inTrash tells them apart).
    virtual std::vector<EntryId> list() const = 0;
    virtual EntryInfo info(const EntryId &id) const = 0;                // ErrNotFound for unknown ids

    // Encoded image of a custom icon (the id is the part after "custom:" in EntryInfo::icon), as
    // stored. Empty when the backend has no custom icons or the id is unknown.
    virtual Bytes customIcon(const std::string &id) const { (void)id; return Bytes(); }

    // Secrets, revealed one at a time into wiped buffers.
    virtual Secret password(const EntryId &id) const = 0;
    virtual bool totp(const EntryId &id, TotpParams &out) const = 0;   // false when the entry has none
    virtual Secret fieldValue(const EntryId &id, const std::string &name) const = 0;

    // Changes; each one keeps the previous state in the history where the backend has one.
    // The value of PartTotp is an otpauth link or a bare Base32 secret; PartTags is a list
    // separated by ";". ErrUnsupported when the backend lacks the part, ErrUsage when read-only.
    virtual void setPart(const EntryId &id, Part part, const Secret &value) = 0;
    virtual void setField(const EntryId &id, const std::string &name, const Secret &value,
                          bool protect) = 0;

    // Removes a free named field (capability `namedFields`; ErrUnsupported without it). A name the entry
    // has not changes nothing and keeps no history; the well-known parts cannot be removed (ErrUsage).
    virtual void removeField(const EntryId &id, const std::string &name)
    {
        (void)id;
        (void)name;
        throw Error(ErrUnsupported, "this backend cannot remove a field");
    }

    // The apps an entry is remembered for (R-SEL-9): command names, one per line of the plain field
    // kRememberedAppsField. Everything else of the entry is left as it is (R-FMT-2). Without the capability
    // `namedFields` the feature is off visibly: ErrUnsupported. A same-named protected field is not touched
    // (ErrUsage). Adding a name that is there, or removing one that is not, changes nothing and keeps no
    // history. Names are checked by the caller (core/appident.h); here only that a name is one non-empty line.
    std::vector<std::string> rememberedApps(const EntryId &id) const
    {
        requireNamedFields();
        const EntryInfo e = info(id);
        for (size_t i = 0; i < e.fields.size(); ++i)
            if (e.fields[i].name == kRememberedAppsField) {
                if (e.fields[i].isProtected)
                    throw Error(ErrUsage, "the apps field is protected");
                return splitAppLines(e.fields[i].value);
            }
        return std::vector<std::string>();
    }
    void addRememberedApp(const EntryId &id, const std::string &name)
    {
        checkAppLine(name);
        std::vector<std::string> apps = rememberedApps(id);
        for (size_t i = 0; i < apps.size(); ++i)
            if (apps[i] == name)
                return;
        apps.push_back(name);
        writeApps(id, apps);
    }
    void removeRememberedApp(const EntryId &id, const std::string &name)
    {
        std::vector<std::string> apps = rememberedApps(id), rest;
        for (size_t i = 0; i < apps.size(); ++i)
            if (apps[i] != name)
                rest.push_back(apps[i]);
        if (rest.size() == apps.size())
            return;
        if (rest.empty())
            removeField(id, kRememberedAppsField);
        else
            writeApps(id, rest);
    }

    // Adds an empty entry (empty title, user name and password) to the group at `group` (a path as in
    // EntryInfo::group; empty: the root group) and returns its new, unique id. ErrNotFound for an
    // unknown group, ErrUsage for the recycle bin or for a group in a backend that has none,
    // ErrUsage when read-only. The entry has no history until its first save: it has no earlier state.
    virtual EntryId createEntry(const std::string &group) = 0;

    // ---- structure and the recycle bin (T11) ----
    // Every group, the recycle bin included (GroupInfo::isBin). Empty for a backend without groups.
    virtual std::vector<GroupInfo> groups() const { return std::vector<GroupInfo>(); }
    // Moves an entry to the group at `group` (capability `group`; ErrUnsupported without it; ErrNotFound
    // for an unknown group or entry; ErrUsage for the recycle bin or for an entry that is in the bin). The id
    // stays. Moving to the group the entry is in changes nothing. KeePass keeps no history for a move.
    virtual void moveEntry(const EntryId &id, const std::string &group)
    {
        (void)id; (void)group;
        throw Error(ErrUnsupported, "this backend has no groups");
    }
    // Sets the icon of an entry: "builtin:<n>" (n in 0 to 68), "custom:<id>" of a custom icon the vault
    // holds, or empty for the default (capability `icon`; ErrUnsupported without it, ErrNotFound for an
    // unknown custom icon). Keeps a history copy where the backend has one; the same value changes nothing.
    virtual void setIcon(const EntryId &id, const std::string &icon)
    {
        (void)id; (void)icon;
        throw Error(ErrUnsupported, "this backend has no icons");
    }
    // The recycle bin (capability `recycleBin`; ErrUnsupported without it, so a backend without a bin
    // shows delete as off, R-FMT-11). deleteToBin moves the entry into the bin, creating the bin when the
    // file has none, and records where it came from; ErrUsage for an entry already in the bin.
    // restoreEntry puts an entry of the bin back to where it came from, or to the root group when that
    // group is gone; ErrUsage for an entry that is not in the bin. deletePermanently removes an entry of
    // the bin for good (ErrUsage for one outside it). emptyBin removes every entry of the bin and returns
    // how many it removed.
    virtual void deleteToBin(const EntryId &id) { (void)id; throw Error(ErrUnsupported, "this backend has no recycle bin"); }
    virtual void restoreEntry(const EntryId &id) { (void)id; throw Error(ErrUnsupported, "this backend has no recycle bin"); }
    virtual void deletePermanently(const EntryId &id) { (void)id; throw Error(ErrUnsupported, "this backend has no recycle bin"); }
    virtual size_t emptyBin() { throw Error(ErrUnsupported, "this backend has no recycle bin"); }

    // Tags (capability `tags`; ErrUnsupported without it). Adding a tag the entry has, or removing one
    // it has not, changes nothing and keeps no history. A tag is not empty and holds no ";" or ",".
    virtual void addTag(const EntryId &id, const std::string &tag)
    {
        std::vector<std::string> t = checkedTags(id, tag);
        for (size_t i = 0; i < t.size(); ++i)
            if (t[i] == tag)
                return;
        t.push_back(tag);
        setTags(id, t);
    }
    virtual void removeTag(const EntryId &id, const std::string &tag)
    {
        std::vector<std::string> t = checkedTags(id, tag), rest;
        for (size_t i = 0; i < t.size(); ++i)
            if (t[i] != tag)
                rest.push_back(t[i]);
        if (rest.size() != t.size())
            setTags(id, rest);
    }

    // A new, independent handle on the same file, opened with the key material this handle holds (not
    // the master password, which no handle keeps). What this handle has changed and not saved is not
    // carried over. Throws like open: ErrIo, ErrWrongKey (the key no longer opens the file), ErrFormat.
    // Used to pick up a change made to the file by somebody else.
    virtual std::unique_ptr<Vault> reopen() const = 0;

    // True when `password` is the master password of the open vault (R-SEC-11): it is turned into what the
    // vault holds and compared in constant time. The file is not read.
    virtual bool matchesPassword(const Secret &password) const = 0;

    // Persistence. save() writes atomically and keeps a backup; it throws ErrChanged when the file
    // changed on disk since it was opened or last saved.
    virtual bool isDirty() const = 0;
    virtual bool changedOnDisk() const = 0;
    virtual void save() = 0;

    // Wipes every secret and decrypted value (R-SEC-1, R-SEC-5).
    virtual void lock() = 0;
    virtual bool isLocked() const = 0;

private:
    void requireNamedFields() const
    {
        if (!capabilities().namedFields)
            throw Error(ErrUnsupported, "this backend has no named fields");
    }
    static void checkAppLine(const std::string &n)
    {
        if (n.empty() || n.find_first_of("\r\n") != std::string::npos)
            throw Error(ErrUsage, "bad app name");
    }
    static std::vector<std::string> splitAppLines(const std::string &v)
    {
        std::vector<std::string> out;
        size_t pos = 0;
        while (pos <= v.size()) {
            size_t eol = v.find('\n', pos);
            if (eol == std::string::npos)
                eol = v.size();
            std::string line = v.substr(pos, eol - pos);
            while (!line.empty() && (line[line.size() - 1] == '\r' || line[line.size() - 1] == ' '))
                line.erase(line.size() - 1);
            size_t b = 0;
            while (b < line.size() && line[b] == ' ')
                ++b;
            if (b < line.size())
                out.push_back(line.substr(b));
            pos = eol + 1;
        }
        return out;
    }
    void writeApps(const EntryId &id, const std::vector<std::string> &apps)
    {
        std::string joined;
        for (size_t i = 0; i < apps.size(); ++i)
            joined += (i ? "\n" : "") + apps[i];
        setField(id, kRememberedAppsField, Secret(joined.begin(), joined.end()), false);
    }
    std::vector<std::string> checkedTags(const EntryId &id, const std::string &tag) const
    {
        if (!capabilities().tags)
            throw Error(ErrUnsupported, "this backend has no tags");
        if (tag.empty() || tag.find_first_of(";,") != std::string::npos)
            throw Error(ErrUsage, "bad tag");
        return info(id).tags;
    }
    void setTags(const EntryId &id, const std::vector<std::string> &tags)
    {
        std::string joined;
        for (size_t i = 0; i < tags.size(); ++i)
            joined += (i ? ";" : "") + tags[i];
        setPart(id, PartTags, Secret(joined.begin(), joined.end()));
    }
};

}  // namespace core
}  // namespace keeboard

#endif
