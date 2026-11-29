// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// R-ICN-2: the licence list of the built-in icon set names every shipped source file exactly once (64
// upstream files and five own drawings for the 69 indexes), with a licence from the allowed set; the
// files it points to exist and the original brand glyphs of the five own indexes are not shipped.
#include <stdio.h>
#include <stdlib.h>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

static int passed = 0;
static int failed = 0;

static void check(bool ok, const std::string &what)
{
    if (ok) {
        ++passed;
    } else {
        ++failed;
        printf("FAIL!  : %s\n", what.c_str());
    }
}

static std::string slurp(const std::string &path)
{
    std::ifstream f(path.c_str(), std::ios::binary);
    std::stringstream s;
    s << f.rdbuf();
    return s.str();
}

static bool exists(const std::string &path)
{
    std::ifstream f(path.c_str(), std::ios::binary);
    return f.good();
}

static std::vector<std::string> cells(const std::string &line)
{
    std::vector<std::string> out;
    size_t pos = 1;
    while (pos < line.size()) {
        size_t end = line.find('|', pos);
        if (end == std::string::npos)
            break;
        std::string c = line.substr(pos, end - pos);
        size_t a = c.find_first_not_of(' '), b = c.find_last_not_of(' ');
        out.push_back(a == std::string::npos ? std::string() : c.substr(a, b - a + 1));
        pos = end + 1;
    }
    return out;
}

int main()
{
    const std::string root = std::string(SRC_DIR) + "/data/icons";
    const std::string list = slurp(root + "/LICENSES.md");
    const std::string source = slurp(root + "/SOURCE.txt");
    check(!list.empty() && !source.empty(), "licence list and source list exist");

    std::map<std::string, int> seen;
    std::map<int, int> indexes;
    std::istringstream in(list);
    std::string line, section;
    int own = 0;
    std::vector<int> ownIndex;
    while (std::getline(in, line)) {
        if (line.compare(0, 3, "## ") == 0) {
            section = line;
            continue;
        }
        if (line.size() < 2 || line[0] != '|' || line[2] < '0' || line[2] > '9')
            continue;
        std::vector<std::string> c = cells(line);
        if (section == "## Files from KeePassXC") {
            check(c.size() == 7, "row has seven cells: " + line.substr(0, 30));
            if (c.size() != 7)
                continue;
            ++seen[c[1]];
            ++indexes[atoi(c[0].c_str())];
            check(c[3] == "MIT" || c[3] == "CC0-1.0" || c[3] == "GPL-2.0-or-later", "allowed licence: " + c[1]);
            check(!c[4].empty(), "holder column filled: " + c[1]);
            char want[8];
            snprintf(want, sizeof want, "C%02d_", atoi(c[0].c_str()));
            check(c[1].compare(0, 4, want) == 0, "file name matches index: " + c[1]);
            check(exists(root + "/source/" + c[1]), "source file exists: " + c[1]);
            check(source.find(c[5] + "  " + c[1]) != std::string::npos, "checksum matches the source list: " + c[1]);
            check(c[6] == "yes", "upstream row is shipped: " + c[1]);
        } else if (section == "## Own drawings") {
            ++own;
            ++indexes[atoi(c[0].c_str())];
            ownIndex.push_back(atoi(c[0].c_str()));
            check(c.size() == 4 && c[2] == "GPL-3.0-or-later", "own drawing licence: " + c[1]);
            check(exists(root + "/source/" + c[1]), "own drawing exists: " + c[1]);
        }
    }
    check(seen.size() == 64, "64 distinct upstream files in the list");
    check(own == 5, "five own drawings for indexes");
    // The brand originals must not be present, and their checksums must not be offered as sources.
    const char *removed[] = { "C38_Samba_Unmount.svg", "C62_Tux.svg", "C63_Feather.svg", "C64_Apple.svg", "C65_W.svg" };
    for (size_t i = 0; i < 5; ++i) {
        check(!exists(root + "/source/" + removed[i]), std::string("brand original removed: ") + removed[i]);
        check(source.find(std::string("  ") + removed[i]) == std::string::npos, std::string("not in source list: ") + removed[i]);
        check(list.find(removed[i]) == std::string::npos, std::string("not in licence list: ") + removed[i]);
    }
    // Every file in source/ is listed, so a file cannot ship without a licence row.
    {
        FILE *p = popen((std::string("ls ") + root + "/source").c_str(), "r");
        char buf[256];
        int n = 0;
        while (p && fgets(buf, sizeof buf, p)) {
            std::string f(buf);
            f.erase(f.find_last_not_of("\n") + 1);
            ++n;
            check(seen.count(f) == 1 || list.find("| " + f + " |") != std::string::npos, "source file is listed: " + f);
        }
        if (p)
            pclose(p);
        check(n == 69, "69 files in source/");
    }
    for (std::map<std::string, int>::const_iterator it = seen.begin(); it != seen.end(); ++it)
        check(it->second == 1, "listed exactly once: " + it->first);
    for (int i = 0; i < 69; ++i)
        check(indexes[i] == 1, "index listed once");
    check(own >= 1, "own drawings are listed");

    for (int i = 0; i < 69; ++i) {
        char p[32];
        snprintf(p, sizeof p, "/png/builtin/%d.png", i);
        check(exists(root + p), std::string("raster file exists: ") + p);
    }
    check(exists(root + "/png/default.png"), "default.png exists");
    check(exists(root + "/licenses/MIT/LICENSE") && exists(root + "/licenses/CC0-1.0/LICENSE")
              && exists(root + "/licenses/GPL-2.0-or-later/LICENSE"), "licence texts exist");

    printf("Totals: %d passed, %d failed, 0 skipped, 0 blacklisted\n", passed, failed);
    return failed ? 1 : 0;
}
