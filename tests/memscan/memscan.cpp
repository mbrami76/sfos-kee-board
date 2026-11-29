// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// memscan <pid>: counts occurrences of fake test strings in the memory of a process, per kind of
// memory region. Run as root (root can read /proc/<pid>/mem of a process that is not dumpable).
// Standard input: one pattern per line as "label<TAB>text". Every text is searched as bytes
// (UTF-8) and as UTF-16LE, the two forms the daemon and the Qt D-Bus layer use for strings.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <map>
#include <string>
#include <vector>

struct Pattern {
    std::string label, utf8, utf16;
};

static std::string kindOf(const std::string &name, const std::string &perms)
{
    if (name == "[heap]") return "heap";
    if (name == "[stack]" || name.compare(0, 7, "[stack:") == 0) return "stack";
    if (name.empty()) return "anon";
    if (name[0] == '[') return "special";
    return perms.find('w') != std::string::npos ? "file-data" : "file-ro";
}

// Counts matches that end after `skipEnd`: the first bytes of a chunk repeat the end of the
// previous one, and a match that lies wholly inside them was counted already.
static size_t countIn(const std::vector<char> &buf, size_t n, const std::string &needle, size_t skipEnd)
{
    size_t c = 0;
    if (needle.empty() || n < needle.size())
        return 0;
    for (size_t i = 0; i + needle.size() <= n; ++i) {
        const void *p = memchr(&buf[i], needle[0], n - i - needle.size() + 1);
        if (!p)
            break;
        i = static_cast<const char *>(p) - &buf[0];
        if (memcmp(&buf[i], needle.data(), needle.size()) == 0 && i + needle.size() > skipEnd)
            ++c;
    }
    return c;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: memscan <pid>   (patterns on stdin)\n");
        return 2;
    }
    std::vector<Pattern> pats;
    char line[2048];
    while (fgets(line, sizeof line, stdin)) {
        std::string l = line;
        while (!l.empty() && (l[l.size() - 1] == '\n' || l[l.size() - 1] == '\r'))
            l.erase(l.size() - 1);
        size_t tab = l.find('\t');
        if (tab == std::string::npos || tab + 1 >= l.size())
            continue;
        Pattern p;
        p.label = l.substr(0, tab);
        p.utf8 = l.substr(tab + 1);
        for (size_t i = 0; i < p.utf8.size(); ++i) {
            p.utf16 += p.utf8[i];
            p.utf16 += '\0';
        }
        pats.push_back(p);
    }
    size_t maxLen = 0;
    for (size_t k = 0; k < pats.size(); ++k)
        if (pats[k].utf16.size() > maxLen)
            maxLen = pats[k].utf16.size();
    std::string pid = argv[1];
    FILE *maps = fopen(("/proc/" + pid + "/maps").c_str(), "r");
    int mem = open(("/proc/" + pid + "/mem").c_str(), O_RDONLY);
    if (!maps || mem < 0) {
        perror("open");
        return 1;
    }
    // counts[label][form][kind]
    std::map<std::string, std::map<std::string, std::map<std::string, size_t> > > counts;
    size_t scanned = 0;
    const size_t chunk = 1 << 20, overlap = 8192;   // overlap only sizes the buffer; patterns are shorter
    char ml[1024];
    while (fgets(ml, sizeof ml, maps)) {
        unsigned long long lo, hi;
        char perms[8] = "", path[900] = "";
        int off, dev1, dev2;
        unsigned long long inode;
        if (sscanf(ml, "%llx-%llx %7s %x %x:%x %llu %899[^\n]", &lo, &hi, perms, &off, &dev1, &dev2, &inode, path) < 7)
            continue;
        if (perms[0] != 'r')
            continue;
        std::string name = path;
        size_t b = name.find_first_not_of(' ');
        name = b == std::string::npos ? "" : name.substr(b);
        std::string kind = kindOf(name, perms);
        std::vector<char> buf(chunk + overlap);
        unsigned long long pos = lo;
        size_t carry = 0;
        while (pos < hi) {
            size_t want = hi - pos < chunk ? hi - pos : chunk;
            ssize_t got = pread(mem, &buf[carry], want, (off_t)pos);
            if (got <= 0)
                break;
            size_t total = carry + got;
            scanned += got;
            for (size_t k = 0; k < pats.size(); ++k) {
                counts[pats[k].label]["utf8"][kind] += countIn(buf, total, pats[k].utf8, carry);
                counts[pats[k].label]["utf16"][kind] += countIn(buf, total, pats[k].utf16, carry);
            }
            // keep the tail, so that a string cut by the chunk edge is found once
            carry = maxLen > 1 && maxLen - 1 < total ? maxLen - 1 : 0;
            if (carry)
                memmove(&buf[0], &buf[total - carry], carry);
            pos += got;
        }
    }
    printf("scanned_bytes=%zu\n", scanned);
    for (size_t k = 0; k < pats.size(); ++k) {
        size_t sum = 0;
        std::string detail;
        for (int f = 0; f < 2; ++f) {
            const char *form = f ? "utf16" : "utf8";
            std::map<std::string, size_t> &m = counts[pats[k].label][form];
            for (std::map<std::string, size_t>::iterator it = m.begin(); it != m.end(); ++it) {
                if (it->second) {
                    char b[96];
                    snprintf(b, sizeof b, " %s/%s=%zu", form, it->first.c_str(), it->second);
                    detail += b;
                    sum += it->second;
                }
            }
        }
        printf("%s total=%zu%s\n", pats[k].label.c_str(), sum, detail.c_str());
    }
    return 0;
}
