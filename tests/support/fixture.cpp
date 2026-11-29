// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "fixture.h"

#include <stdlib.h>

#include "formats/kdbx3/kdbx3.h"
#include "formats/kdbx4/kdbx.h"
#include "model.h"

#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

namespace fixture {

const char *const kTitle = "Fixture Mail Account QZ47";
const char *const kEntryPassword = "fixture-entry-pw-81Kd";
const char *const kProtectedField = "fixture-pin-4417Xq";
const char *const kMarkerTitle = "mkTITLEqz81";
const char *const kMarkerUser = "mkUSERqz82";
const char *const kMarkerPassword = "mkPASSqz83";
const char *const kMarkerProtected = "mkPROTqz84";
const char *const kMarkerPlain = "mkPLAINqz85";
const char *const kMarkerNote = "mkNOTEqz86";
const char *const kMarkerSeed = "MKSEEDQZAAAAAAAA";
const char *const kMarkerAttachment = "mkATTACHqz87";

namespace {

bool g_kdbx3 = false;
keeboard::kdbx3::CreateOptions g_options3;

void writeFile(const std::string &path, const keeboard::core::Bytes &file);

void saveXml(const std::string &path, const std::string &masterPassword, const std::string &xml,
             const std::vector<keeboard::core::Bytes> &attachments = std::vector<keeboard::core::Bytes>())
{
    keeboard::core::Secret pw(masterPassword.begin(), masterPassword.end());
    if (g_kdbx3) {
        keeboard::kdbx3::Database db = keeboard::kdbx3::Database::create(xml, g_options3);
        writeFile(path, db.save(pw));
        return;
    }
    keeboard::kdbx4::CreateOptions o;
    o.kdf.kind = keeboard::kdbx4::KdfSettings::Argon2id;
    o.kdf.memoryBytes = 8ull << 20;
    // A test of the save worker needs saves that take about a second on a slow device: KEEBOARD_FIXTURE_KDF_MIB
    // raises the memory of the key derivation of the fixture (tests only).
    if (const char *mib = getenv("KEEBOARD_FIXTURE_KDF_MIB"))
        if (atoi(mib) >= 8 && atoi(mib) <= 512)
            o.kdf.memoryBytes = uint64_t(atoi(mib)) << 20;
    o.kdf.iterations = 2;
    o.kdf.lanes = 2;
    keeboard::kdbx4::Database db = keeboard::kdbx4::Database::create(xml, attachments, o);
    writeFile(path, db.save(pw));
}

void writeFile(const std::string &path, const keeboard::core::Bytes &file)
{
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        size_t done = 0;
        while (done < file.size()) {
            ssize_t n = ::write(fd, file.data() + done, file.size() - done);
            if (n <= 0)
                break;
            done += size_t(n);
        }
        close(fd);
    }
}

std::string entry(const char *uuid, const std::string &title, const std::string &user, const std::string &pw,
                  const std::string &pin)
{
    std::string x = "\t\t\t<Entry>\n\t\t\t\t<UUID>" + std::string(uuid) + "</UUID>\n";
    x += "\t\t\t\t<String><Key>Title</Key><Value>" + title + "</Value></String>\n";
    x += "\t\t\t\t<String><Key>UserName</Key><Value>" + user + "</Value></String>\n";
    x += "\t\t\t\t<String><Key>Password</Key><Value Protected=\"True\">" + pw + "</Value></String>\n";
    if (!pin.empty())
        x += "\t\t\t\t<String><Key>PIN</Key><Value Protected=\"True\">" + pin + "</Value></String>\n";
    x += "\t\t\t</Entry>\n";
    return x;
}

// Small valid PNG, 32 x 16 pixels.
const char *const kPngSmall =
    "iVBORw0KGgoAAAANSUhEUgAAACAAAAAQCAYAAAB3AH1ZAAACUElEQVR42hXOEaClAAAAsIeHYRiGYRiGYRiGYRiGYRiGYRiGYRiG"
    "YfZvwXy/36/7+0dASERMQkpGTkFJRU1DS0fPwMjEzMLKxs7BycXNw8vvFwgQEBIRk5CSkVNQUlHT0NLRMzAyMbOwsrFzcHJx8/AG"
    "XyASICAkIiYhJSOnoKSipqGlo2dgZGJmYWVj5+Dk4ubhjb5AIkBASERMQkpGTkFJRU1DS0fPwMjEzMLKxs7BycXNw5t8gUyAgJCI"
    "mISUjJyCkoqahpaOnoGRiZmFlY2dg5OLm4c3+wKFAAEhETEJKRk5BSUVNQ0tHT0DIxMzCysbOwcnFzcPb/EFKgECQiJiElIycgpK"
    "KmoaWjp6BkYmZhZWNnYOTi5uHt7qCzQCBIRExCSkZOQUlFTUNLR09AyMTMwsrGzsHJxc3Dy8zRfoBAgIiYhJSMnIKSipqGlo6egZ"
    "GJmYWVjZ2Dk4ubh5eLsvMAgQEBIRk5CSkVNQUlHT0NLRMzAyMbOwsrFzcHJx8/AOX2ASICAkIiYhJSOnoKSipqGlo2dgZGJmYWVj"
    "5+Dk4ubhnb7AIkBASERMQkpGTkFJRU1DS0fPwMjEzMLKxs7BycXNw7t8gU2AgJCImISUjJyCkoqahpaOnoGRiZmFlY2dg5OLm4d3"
    "+wKHAAEhETEJKRk5BSUVNQ0tHT0DIxMzCysbOwcnFzcP7/EFLgECQiJiElIycgpKKmoaWjp6BkYmZhZWNnYOTi5uHt7rCzwCBIRE"
    "xCSkZOQUlFTUNLR09AyMTMwsrGzsHJxc3Dy8/AfB3uY9tlWbQwAAAABJRU5ErkJggg==";
// 1100 x 1100 pixels: over the daemon's limit on a side, though only 1.3 kB encoded.
const char *const kPngHuge =
    "iVBORw0KGgoAAAANSUhEUgAABEwAAARMCAMAAAC03/aIAAAAA1BMVEXIMjIdYf/TAAAErElEQVR42u3BMQEAAADCoPVPbQZ/oAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAOAze+oAAXobS9UAAAAASUVORK5CYII=";
const char *const kNotAnImage = "bm90IGFuIGltYWdlLCBqdXN0IHNvbWUgYnl0ZXM=";

const char *const kIconA = "AAAAAAAAAAAAAAAAAAAAGg==";    // small PNG
const char *const kIconB = "AAAAAAAAAAAAAAAAAAAAGw==";    // not an image
const char *const kIconC = "AAAAAAAAAAAAAAAAAAAAHA==";    // too large
const char *const kIconD = "AAAAAAAAAAAAAAAAAAAAHg==";    // small PNG, for a group

std::string str(const std::string &key, const std::string &value, bool prot = false)
{
    return "\t\t\t\t<String><Key>" + key + "</Key><Value" + (prot ? " Protected=\"True\"" : "") + ">" + value +
           "</Value></String>\n";
}

std::string rich(const char *uuid, const std::string &icon, const std::string &title, const std::string &user,
                 const std::string &more = "")
{
    return "\t\t\t<Entry>\n\t\t\t\t<UUID>" + std::string(uuid) + "</UUID>\n" + icon + str("Title", title) +
           str("UserName", user) + str("Password", "fixture-rich-pw-" + std::string(uuid).substr(18, 4), true) + more +
           "\t\t\t</Entry>\n";
}

}  // namespace

void write(const std::string &path, const std::string &masterPassword)
{
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile>\n\t<Meta>\n"
        "\t\t<RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAQ==</RecycleBinUUID>\n\t</Meta>\n\t<Root>\n\t\t<Group>\n"
        "\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAACg==</UUID>\n\t\t\t<Name>Root</Name>\n";
    xml += entry("AAAAAAAAAAAAAAAAAAAAAg==", kTitle, "alex", kEntryPassword, kProtectedField);
    xml += entry("AAAAAAAAAAAAAAAAAAAAAw==", "Fixture Shop", "alex@example.org", "fixture-shop-pw-22Lm", "");
    xml += "\t\t\t<Group>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\n\t\t\t\t<Name>Recycle Bin</Name>\n";
    xml += entry("AAAAAAAAAAAAAAAAAAAABA==", "Fixture Old Thing", "alex", "fixture-old-pw-33Np", "");
    xml += "\t\t\t</Group>\n\t\t</Group>\n\t</Root>\n</KeePassFile>\n";
    saveXml(path, masterPassword, xml);
}

const char *const kRichMailId = "AAAAAAAAAAAAAAAAAAAAMQ==";
const char *const kRichShopId = "AAAAAAAAAAAAAAAAAAAAMg==";
const char *const kRichBrokenId = "AAAAAAAAAAAAAAAAAAAAMw==";
const char *const kRichHugeId = "AAAAAAAAAAAAAAAAAAAANA==";
const char *const kRichGroupedId = "AAAAAAAAAAAAAAAAAAAANQ==";
const char *const kRichPlainId = "AAAAAAAAAAAAAAAAAAAANg==";
const char *const kRichAccentId = "AAAAAAAAAAAAAAAAAAAANw==";
const char *const kRichFieldId = "AAAAAAAAAAAAAAAAAAAAOA==";
const char *const kRichTrashId = "AAAAAAAAAAAAAAAAAAAAOQ==";
const char *const kRichGroupIconId = "AAAAAAAAAAAAAAAAAAAAOg==";
const char *const kRichCustomIconUuid = kIconA;

void writeRich(const std::string &path, const std::string &masterPassword)
{
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile>\n\t<Meta>\n"
        "\t\t<RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAQ==</RecycleBinUUID>\n\t\t<CustomIcons>\n";
    const char *ids[] = {kIconA, kIconB, kIconC, kIconD};
    const char *data[] = {kPngSmall, kNotAnImage, kPngHuge, kPngSmall};
    for (int i = 0; i < 4; ++i)
        xml += std::string("\t\t\t<Icon><UUID>") + ids[i] + "</UUID><Data>" + data[i] + "</Data></Icon>\n";
    xml += "\t\t</CustomIcons>\n\t</Meta>\n\t<Root>\n\t\t<Group>\n"
           "\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAACg==</UUID>\n\t\t\t<Name>Root</Name>\n\t\t\t<IconID>48</IconID>\n";
    xml += rich(kRichMailId, "\t\t\t\t<IconID>19</IconID>\n", "Builtin Mail", "alex",
                str("URL", "https://mail.example.org") +
                    str(keeboard::core::kRememberedAppsField, "harbour-mail\nharbour-other"));
    xml += rich(kRichShopId,
                std::string("\t\t\t\t<IconID>0</IconID>\n\t\t\t\t<CustomIconUUID>") + kIconA + "</CustomIconUUID>\n",
                "Custom Shop", "alex@example.org");
    xml += rich(kRichBrokenId, std::string("\t\t\t\t<CustomIconUUID>") + kIconB + "</CustomIconUUID>\n", "Broken Icon",
                "alex");
    xml += rich(kRichHugeId, std::string("\t\t\t\t<CustomIconUUID>") + kIconC + "</CustomIconUUID>\n", "Huge Icon", "alex");
    xml += rich(kRichPlainId, "", "No Icon", "alex");
    xml += rich(kRichAccentId, "", "Caf\xc3\xa9 S\xc3\xa9" "curit\xc3\xa9 \xf0\x9f\x94\x91", "zo\xc3\xab");
    xml += rich(kRichFieldId, "", "Custom Field Holder", "alex",
                str("Account", "acct-7788") + str("PIN", "fixture-pin-9911", true) +
                    str("otp", "otpauth://totp/fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&amp;period=30&amp;digits=6", true));
    xml += "\t\t\t<Group>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAAOw==</UUID>\n\t\t\t\t<Name>Work</Name>\n"
           "\t\t\t\t<IconID>5</IconID>\n";
    xml += rich(kRichGroupedId, "", "Grouped Note", "alex", str("Notes", "contains the word zebrafruit"));
    xml += "\t\t\t</Group>\n";
    xml += std::string("\t\t\t<Group>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAAPA==</UUID>\n\t\t\t\t<Name>Special</Name>\n"
                       "\t\t\t\t<CustomIconUUID>") + kIconD + "</CustomIconUUID>\n";
    xml += rich(kRichGroupIconId, "", "Group Custom Icon", "alex");
    xml += "\t\t\t</Group>\n";
    xml += "\t\t\t<Group>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\n\t\t\t\t<Name>Recycle Bin</Name>\n";
    xml += rich(kRichTrashId, "", "Old Mail", "alex");
    xml += "\t\t\t</Group>\n\t\t</Group>\n\t</Root>\n</KeePassFile>\n";
    saveXml(path, masterPassword, xml);
}

void writeMarkers(const std::string &path, const std::string &masterPassword)
{
    // One entry whose every kind of value carries its own marker (kMarker*), so that a scan of a
    // process can tell which kind of value a copy came from.
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile>\n\t<Meta>\n"
        "\t\t<RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAQ==</RecycleBinUUID>\n\t</Meta>\n\t<Root>\n\t\t<Group>\n"
        "\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAACg==</UUID>\n\t\t\t<Name>Root</Name>\n";
    xml += "\t\t\t<Entry>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAAYQ==</UUID>\n";
    xml += std::string("\t\t\t\t<String><Key>Title</Key><Value>") + kMarkerTitle + "</Value></String>\n";
    xml += std::string("\t\t\t\t<String><Key>UserName</Key><Value>") + kMarkerUser + "</Value></String>\n";
    xml += std::string("\t\t\t\t<String><Key>Password</Key><Value Protected=\"True\">") + kMarkerPassword + "</Value></String>\n";
    xml += std::string("\t\t\t\t<String><Key>PIN</Key><Value Protected=\"True\">") + kMarkerProtected + "</Value></String>\n";
    xml += std::string("\t\t\t\t<String><Key>Account</Key><Value>") + kMarkerPlain + "</Value></String>\n";
    xml += std::string("\t\t\t\t<String><Key>Notes</Key><Value>contains ") + kMarkerNote + "</Value></String>\n";
    xml += std::string("\t\t\t\t<String><Key>otp</Key><Value Protected=\"True\">otpauth://totp/x?secret=") + kMarkerSeed +
           "&amp;period=30&amp;digits=6</Value></String>\n";
    xml += "\t\t\t</Entry>\n\t\t</Group>\n\t</Root>\n</KeePassFile>\n";
    // Repeated, so that a freed copy is still seen after the allocator has used the first bytes of its block.
    std::string body;
    for (int i = 0; i < 400; ++i)
        body += kMarkerAttachment;
    saveXml(path, masterPassword, xml,
            std::vector<keeboard::core::Bytes>(1, keeboard::core::Bytes(body.begin(), body.end())));
}

void writeLarge(const std::string &path, const std::string &masterPassword, int count)
{
    static const char *const words[] = {"alpha", "bravo", "cargo", "delta", "echo", "forest", "garden", "harbor",
                                        "island", "jungle", "kitchen", "lemon", "market", "nectar", "orchard", "pepper"};
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile>\n\t<Meta>\n"
        "\t\t<RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAQ==</RecycleBinUUID>\n\t</Meta>\n\t<Root>\n\t\t<Group>\n"
        "\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAACg==</UUID>\n\t\t\t<Name>Root</Name>\n";
    for (int i = 0; i < count; ++i) {
        char uuid[32];
        snprintf(uuid, sizeof uuid, "AAAAAAAAAAAAAAL%07dA==", i);
        const std::string w1 = words[i % 16], w2 = words[(i / 16) % 16];
        std::string more = str("URL", "https://" + w2 + ".example.org/" + w1);
        more += str("Notes", "note " + w1 + " " + w2);
        if (i % 50 == 0)
            more += str(keeboard::core::kRememberedAppsField, "harbour-mail");
        xml += rich(uuid, "\t\t\t\t<IconID>" + std::to_string(i % 69) + "</IconID>\n",
                    "Entry " + std::to_string(i) + " " + w1 + " " + w2, "user" + std::to_string(i % 40), more);
    }
    xml += "\t\t</Group>\n\t</Root>\n</KeePassFile>\n";
    saveXml(path, masterPassword, xml);
}

void useKdbx3(int minor, bool gzip, uint64_t rounds)
{
    g_kdbx3 = true;
    g_options3.minor = uint16_t(minor);
    g_options3.gzip = gzip;
    g_options3.rounds = rounds;
}

void useKdbx4()
{
    g_kdbx3 = false;
}

const char *const kFeatureId = "AAAAAAAAAAAAAAAAAAAAcQ==";

std::string featureXml()
{
    const std::string time = "2026-01-02T03:04:05Z";
    const std::string times = "<Times><CreationTime>" + time + "</CreationTime><LastModificationTime>" + time +
                              "</LastModificationTime><LastAccessTime>" + time + "</LastAccessTime><ExpiryTime>" + time +
                              "</ExpiryTime><Expires>False</Expires><UsageCount>3</UsageCount><LocationChanged>" + time +
                              "</LocationChanged></Times>";
    std::string x =
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<KeePassFile>\n\t<Meta>\n"
        "\t\t<Generator>FixtureWriter</Generator>\n\t\t<DatabaseName>Feature database</DatabaseName>\n"
        "\t\t<RecycleBinEnabled>True</RecycleBinEnabled>\n"
        "\t\t<RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAQ==</RecycleBinUUID>\n"
        "\t\t<HistoryMaxItems>10</HistoryMaxItems>\n"
        "\t\t<UnknownMeta keep=\"yes\">meta-unknown-value</UnknownMeta>\n\t\t<CustomIcons>\n";
    x += std::string("\t\t\t<Icon><UUID>") + kIconA + "</UUID><Data>" + kPngSmall + "</Data></Icon>\n";
    x += "\t\t</CustomIcons>\n\t\t<Binaries>\n"
         "\t\t\t<Binary ID=\"0\" Protected=\"True\">protected attachment body</Binary>\n"
         "\t\t\t<Binary ID=\"1\">cGxhaW4gYXR0YWNobWVudCBib2R5</Binary>\n"
         "\t\t</Binaries>\n\t\t<CustomData>\n"
         "\t\t\t<Item><Key>fixture-key</Key><Value>fixture-custom-value</Value></Item>\n"
         "\t\t</CustomData>\n\t</Meta>\n\t<Root>\n\t\t<Group>\n"
         "\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAACg==</UUID>\n\t\t\t<Name>Root</Name>\n\t\t\t<IconID>48</IconID>\n";
    x += std::string("\t\t\t<Entry>\n\t\t\t\t<UUID>") + kFeatureId + "</UUID>\n\t\t\t\t<IconID>0</IconID>\n"
         "\t\t\t\t<CustomIconUUID>" + kIconA + "</CustomIconUUID>\n\t\t\t\t<Tags>blue;web</Tags>\n\t\t\t\t" +
         times + "\n";
    x += str("Title", "Feature Entry") + str("UserName", "alex") + str("Password", "feature-pw-now", true) +
         str("URL", "https://feature.example.org") + str("Notes", "line one &amp; &lt;two&gt;") +
         str("Plain field", "plain-value") + str("PIN", "feature-pin-5521", true) +
         str("otp", "otpauth://totp/Feature:alex?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&amp;period=30&amp;digits=6", true);
    x += "\t\t\t\t<Binary><Key>secret.bin</Key><Value Ref=\"0\"/></Binary>\n"
         "\t\t\t\t<Binary><Key>plain.txt</Key><Value Ref=\"1\"/></Binary>\n"
         "\t\t\t\t<UnknownEntry attr='single &quot;q&quot;'><Inner/>entry-unknown-value</UnknownEntry>\n"
         "\t\t\t\t<History>\n";
    x += std::string("\t\t\t<Entry>\n\t\t\t\t<UUID>") + kFeatureId + "</UUID>\n\t\t\t\t" + times + "\n" +
         str("Title", "Feature Entry") + str("UserName", "alex-before") + str("Password", "feature-pw-old", true) +
         "\t\t\t</Entry>\n\t\t\t\t</History>\n\t\t\t</Entry>\n";
    x += rich("AAAAAAAAAAAAAAAAAAAAcg==", times, "Second Entry", "alex@example.org");
    x += "\t\t\t<Group>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAAOw==</UUID>\n\t\t\t\t<Name>Work</Name>\n";
    x += rich("AAAAAAAAAAAAAAAAAAAAcw==", times, "Work Entry", "alex");
    x += "\t\t\t</Group>\n\t\t\t<Group>\n\t\t\t\t<UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\n"
         "\t\t\t\t<Name>Recycle Bin</Name>\n";
    x += rich("AAAAAAAAAAAAAAAAAAAAdA==", times, "Binned Entry", "alex");
    x += "\t\t\t</Group>\n\t\t</Group>\n\t\t<DeletedObjects>\n\t\t\t<DeletedObject>"
         "<UUID>AAAAAAAAAAAAAAAAAAAAdQ==</UUID><DeletionTime>" + time + "</DeletionTime></DeletedObject>\n"
         "\t\t</DeletedObjects>\n\t</Root>\n</KeePassFile>\n";
    return x;
}

void writeFeatures(const std::string &path, const std::string &masterPassword)
{
    saveXml(path, masterPassword, featureXml());
}

}  // namespace fixture
