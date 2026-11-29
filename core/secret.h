// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Wiped containers for secrets and the error type shared by the whole core.
#ifndef KEEBOARD_SECRET_H
#define KEEBOARD_SECRET_H

#include <atomic>
#include <cstdint>
#include <cstring>
#include <new>
#include <stdexcept>
#include <string>
#include <vector>
#include <sys/mman.h>
#include <openssl/crypto.h>

namespace keeboard {
namespace core {

// Best-effort page locking of secret memory (R-SEC-5). The limit of locked memory can be small, so a
// failure is counted and ignored; allocations above 64 KiB are not locked. munlock works on whole
// pages, so it can release a page that a neighbouring secret still uses: a known limit, not a leak.
struct LockStats {
    std::atomic<size_t> locked, failed;
};
inline LockStats &lockStats() {
    static LockStats s;
    return s;
}
inline void lockPages(void *p, size_t n) {
    if (n == 0 || n > 65536)
        return;
    if (mlock(p, n) == 0)
        ++lockStats().locked;
    else
        ++lockStats().failed;
}

// Overwrites memory with a call the compiler cannot remove.
inline void wipeMem(void *p, size_t n)
{
    if (p && n)
        OPENSSL_cleanse(p, n);
}

// Overwrites the whole buffer of a string, the capacity and not only the characters in use, so that
// short strings (kept inside the object) and the unused tail of a grown buffer go too, then empties
// it. Best effort: a string that was copied before keeps the copy.
inline void wipeString(std::string &s)
{
    wipeMem(const_cast<char *>(s.data()), s.capacity());
    s.clear();
}
inline void wipeStrings(std::vector<std::string> &v)
{
    for (size_t i = 0; i < v.size(); ++i)
        wipeString(v[i]);
    v.clear();
}

// Test seam: called with the bytes of a block after they were overwritten and before the block is
// released, so a test can see what is left. Null in production.
typedef void (*WipeSpy)(const void *p, size_t n);
inline WipeSpy &wipeSpy()
{
    static WipeSpy spy = 0;
    return spy;
}

// Blocks from this size get their own mapping: wiped and unmapped at release, so the pages go back to
// the kernel and no allocator keeps a stale copy of a large buffer (decrypted payload, XML).
const size_t kMappedBlockBytes = 16384;

// Memory of secrets is wiped when it is released or reallocated.
template <class T>
struct WipeAlloc {
    typedef T value_type;
    WipeAlloc() {}
    template <class U> WipeAlloc(const WipeAlloc<U> &) {}
    T *allocate(size_t n)
    {
        const size_t bytes = n * sizeof(T);
        if (bytes >= kMappedBlockBytes) {
            void *m = mmap(0, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m == MAP_FAILED)
                throw std::bad_alloc();
            // Best effort, as for small blocks; a failure is counted and ignored.
            if (mlock(m, bytes) == 0)
                ++lockStats().locked;
            else
                ++lockStats().failed;
            return static_cast<T *>(m);
        }
        void *p = ::operator new(bytes);
        lockPages(p, bytes);
        return static_cast<T *>(p);
    }
    void deallocate(T *p, size_t n)
    {
        const size_t bytes = n * sizeof(T);
        wipeMem(p, bytes);
        if (wipeSpy())
            wipeSpy()(p, bytes);
        if (bytes >= kMappedBlockBytes) {
            munlock(p, bytes);
            munmap(p, bytes);
            return;
        }
        munlock(p, bytes);
        ::operator delete(p);
    }
    template <class U> bool operator==(const WipeAlloc<U> &) const { return true; }
    template <class U> bool operator!=(const WipeAlloc<U> &) const { return false; }
};

typedef std::vector<uint8_t> Bytes;
typedef std::vector<uint8_t, WipeAlloc<uint8_t> > Secret;

// Error categories.
enum ErrCode { ErrFormat = 10, ErrWrongKey = 11, ErrUnsupported = 12, ErrIo = 13,
               ErrChanged = 14, ErrNotFound = 15, ErrLocked = 16, ErrUsage = 2,
               // refusals that name their reason: a KeePass 1 file, a version of the format that is not
               // supported, more key derivation rounds than are accepted
               ErrKeePass1 = 17, ErrVersion = 18, ErrKdfRounds = 19 };

struct Error : std::runtime_error {
    int code;
    Error(int c, const std::string &m) : std::runtime_error(m), code(c) {}
};

// Read-only view of bytes from either container type.
struct View {
    const uint8_t *p;
    size_t n;
    View(const Bytes &b) : p(b.data()), n(b.size()) {}
    View(const Secret &b) : p(b.data()), n(b.size()) {}
    View(const uint8_t *q, size_t m) : p(q), n(m) {}
    View(const std::string &s) : p(reinterpret_cast<const uint8_t *>(s.data())), n(s.size()) {}
};


}  // namespace core
}  // namespace keeboard

#endif
