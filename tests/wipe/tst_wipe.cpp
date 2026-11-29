// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Memory hygiene (R-SEC-5): the wiping allocator overwrites on release, the string helpers
// overwrite short and long strings, the value types wipe their text when destroyed, and after the
// vault is locked and the index cleared no text of the database is left in this process's heap or
// anonymous memory (a scan of /proc/self/mem, the host version of the emulator scan).
#include "backend.h"
#include "fixture.h"
#include "mini.h"
#include "searchindex.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <new>
#include <string>
#include <vector>

using namespace keeboard::core;

namespace {

// Blocks seen by the spy: the bytes at the moment between the overwrite and the release.
std::vector<std::vector<unsigned char> > g_seen;
void spy(const void *p, size_t n)
{
    const unsigned char *c = static_cast<const unsigned char *>(p);
    g_seen.push_back(std::vector<unsigned char>(c, c + n));
}

bool allZero(const std::vector<unsigned char> &v)
{
    for (size_t i = 0; i < v.size(); ++i)
        if (v[i])
            return false;
    return true;
}

// Counts `needle` in the writable private memory of this process that is not a file mapping or the
// stack: the heap and anonymous mappings, where freed copies would sit.
size_t countInHeap(const char *needle)
{
    const size_t len = strlen(needle);
    size_t total = 0;
    FILE *maps = fopen("/proc/self/maps", "r");
    const int mem = open("/proc/self/mem", O_RDONLY);
    if (!maps || mem < 0)
        return 0;
    char line[1024];
    while (fgets(line, sizeof line, maps)) {
        unsigned long long lo, hi, inode;
        char perms[8] = "", path[900] = "";
        int off, d1, d2;
        if (sscanf(line, "%llx-%llx %7s %x %x:%x %llu %899[^\n]", &lo, &hi, perms, &off, &d1, &d2, &inode, path) < 7)
            continue;
        if (perms[0] != 'r' || perms[1] != 'w' || inode != 0 || strstr(path, "[stack") || strstr(path, "[vvar") ||
            strstr(path, "[vsyscall"))
            continue;
        std::vector<char> buf(1 << 20);
        for (unsigned long long pos = lo; pos < hi;) {
            const size_t want = hi - pos < buf.size() ? size_t(hi - pos) : buf.size();
            const ssize_t got = pread(mem, &buf[0], want, off_t(pos));
            if (got <= 0)
                break;
            for (ssize_t i = 0; i + ssize_t(len) <= got; ++i)
                if (memcmp(&buf[size_t(i)], needle, len) == 0)
                    ++total;
            pos += size_t(got);
        }
    }
    fclose(maps);
    close(mem);
    return total;
}

void testAllocator()
{
    wipeSpy() = spy;
    {
        std::vector<uint8_t, WipeAlloc<uint8_t> > small(100, 0xAB);
        g_seen.clear();
    }
    CHECK(g_seen.size() == 1 && g_seen[0].size() == 100 && allZero(g_seen[0]));
    // a block large enough for its own mapping
    g_seen.clear();
    {
        std::vector<uint8_t, WipeAlloc<uint8_t> > big(kMappedBlockBytes * 3, 0xCD);
        g_seen.clear();
    }
    CHECK(g_seen.size() == 1 && g_seen[0].size() == kMappedBlockBytes * 3 && allZero(g_seen[0]));
    // growth: the block that is left behind is wiped before it goes
    g_seen.clear();
    {
        std::vector<uint8_t, WipeAlloc<uint8_t> > grow;
        for (int i = 0; i < 5000; ++i)
            grow.push_back(0xEE);
        size_t freed = g_seen.size();
        CHECK(freed >= 5);
        for (size_t i = 0; i < g_seen.size(); ++i)
            CHECK(allZero(g_seen[i]));
    }
    wipeSpy() = 0;
}

void testStrings()
{
    // short string, kept inside the object
    alignas(std::string) unsigned char box[sizeof(std::string)];
    memset(box, 0, sizeof box);
    std::string *s = new (box) std::string("mkShort1");
    wipeString(*s);
    bool zero = true;
    for (size_t i = 0; i < sizeof box; ++i)
        if (i >= sizeof(void *) * 2 && box[i])      // after the pointer and the size
            zero = false;
    CHECK(zero && s->empty());
    s->~basic_string();
    // long string: the heap buffer is overwritten through its capacity
    std::string longer(200, 'q');
    const char *data = longer.data();
    const size_t cap = longer.capacity();
    wipeString(longer);
    bool heapZero = true;
    for (size_t i = 0; i < cap; ++i)
        if (data[i])
            heapZero = false;
    CHECK(heapZero && longer.empty());
}

void testEntryInfo()
{
    alignas(EntryInfo) unsigned char box[sizeof(EntryInfo)];
    EntryInfo *e = new (box) EntryInfo;
    e->title = "mkTitleX1";
    e->username = "mkUserX2";
    e->notes = "mkNoteX3";
    Field f;
    f.name = "mkFldName";
    f.value = "mkFldVal4";
    e->fields.push_back(f);
    e->~EntryInfo();
    const std::string raw(reinterpret_cast<const char *>(box), sizeof box);
    CHECK(raw.find("mkTitleX1") == std::string::npos && raw.find("mkUserX2") == std::string::npos &&
          raw.find("mkNoteX3") == std::string::npos);
}

void writeFixture(const std::string &path, const std::string &master, bool kdbx3)
{
    // A child process writes it, so this process's heap never holds the plain text.
    const pid_t pid = fork();
    if (pid == 0) {
        if (kdbx3)
            fixture::useKdbx3(1);
        fixture::writeMarkers(path, master);
        _exit(0);
    }
    int st = 0;
    waitpid(pid, &st, 0);
}

void testLockLeavesNothing(bool kdbx3, bool save)
{
    char dir[] = "/tmp/keeboard-wipe-XXXXXX";
    if (!mkdtemp(dir))
        return;
    const std::string path = std::string(dir) + "/m.kdbx";
    writeFixture(path, "fake-wipe-master-1", kdbx3);
    // Needles on the stack, so that they are not counted themselves.
    char title[32], user[32], plain[32], note[32], attached[32];
    snprintf(attached, sizeof attached, "%s", fixture::kMarkerAttachment);
    snprintf(title, sizeof title, "%s", fixture::kMarkerTitle);
    snprintf(user, sizeof user, "%s", fixture::kMarkerUser);
    snprintf(plain, sizeof plain, "%s", fixture::kMarkerPlain);
    snprintf(note, sizeof note, "%s", fixture::kMarkerNote);
    CHECK(countInHeap(title) == 0);

    Registry registry;
    registerBuiltinBackends(registry);
    std::unique_ptr<Vault> vault = registry.open(path, Credentials::password("fake-wipe-master-1"));
    std::unique_ptr<SearchIndex> index(new SearchIndex);
    index->build(*vault);
    // While open the copies exist: the scan can see them, so the zero below means something.
    CHECK(countInHeap(title) > 0 && countInHeap(user) > 0 && countInHeap(plain) > 0 && countInHeap(note) > 0);
    CHECK(index->size() == 1);
    CHECK(vault->backendId() == (kdbx3 ? "kdbx3" : "kdbx4"));
    if (save) {
        // A save in between: what it builds in memory is wiped with the rest.
        vault->setPart(vault->list()[0], PartUrl, Secret(note, note + strlen(note)));
        vault->save();
        index->build(*vault);
    }

    vault->lock();
    index.reset();
    vault.reset();
    printf("after lock: title=%zu user=%zu plain=%zu note=%zu\n", countInHeap(title), countInHeap(user),
           countInHeap(plain), countInHeap(note));
    CHECK(countInHeap(title) == 0);
    CHECK(countInHeap(user) == 0);
    CHECK(countInHeap(plain) == 0);
    CHECK(countInHeap(note) == 0);
    printf("after lock: attachment=%zu\n", countInHeap(attached));
    CHECK(countInHeap(attached) == 0);
    unlink(path.c_str());
    unlink((path + ".bak").c_str());
    rmdir(dir);
}

}  // namespace

int main()
{
    testAllocator();
    testStrings();
    testEntryInfo();
    testLockLeavesNothing(false, false);
    testLockLeavesNothing(true, false);
    // With a save in between: what the writer builds in memory is wiped with the rest.
    testLockLeavesNothing(true, true);
    testLockLeavesNothing(false, true);
    return mini::finish();
}
