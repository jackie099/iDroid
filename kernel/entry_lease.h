// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cerrno>

namespace idroid::memobj {

enum class FileUse { kNone, kSome, kUnknown };

// Who opens a file while a lease on it stands waits until it is given back, and Linux tells the
// holder with a signal. That takes an entry that got a port again in just that moment. file_use
// has it sent to the thread that asks alone, which calls this once before and then never takes
// it: no handler of the guest's runs, and no call one of its threads waits in is interrupted.
inline void block_lease_signal() {
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGURG);
  pthread_sigmask(SIG_BLOCK, &set, nullptr);
}

// Whether any process has the file open or mapped. Linux gives a write lease only while the
// asking descriptor is the file's only one, and a mapping keeps the description it was made
// from: a few calls say what otherwise takes the maps of every process. The caller keeps its
// process from forking meanwhile (a child would inherit the descriptor), and has called
// block_lease_signal on this thread.
inline FileUse file_use(const char* path) {
  const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);  // not waiting for another's lease to end
  if (fd < 0) {
    return errno == ENOENT ? FileUse::kNone : errno == EWOULDBLOCK ? FileUse::kSome : FileUse::kUnknown;
  }
  FileUse use = FileUse::kUnknown;
  // The signal would be SIGIO to the whole process otherwise.
  f_owner_ex owner = {F_OWNER_TID, gettid()};
  if (fcntl(fd, F_SETOWN_EX, &owner) == 0 && fcntl(fd, F_SETSIG, SIGURG) == 0) {
    if (fcntl(fd, F_SETLEASE, F_WRLCK) == 0) {
      use = FileUse::kNone;
      fcntl(fd, F_SETLEASE, F_UNLCK);
    } else if (errno == EAGAIN) {
      use = FileUse::kSome;
    }
  }
  close(fd);
  return use;
}

// Whether file_use sees the mappings of files beside `path`, a name of the caller's to make a file
// of. It does not where the file system maps another file than the one opened (overlayfs), nor
// where the kernel or its policy refuses leases.
inline bool file_use_sees_mappings(const char* path) {
  constexpr size_t kLen = 4096;
  bool sees = true;
  for (const bool shared : {true, false}) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0 && ftruncate(fd, kLen) == 0 && !shared) {
      close(fd);
      fd = open(path, O_RDONLY | O_CLOEXEC);
    }
    void* p = fd < 0 ? MAP_FAILED
                     : mmap(nullptr, kLen, shared ? PROT_READ | PROT_WRITE : PROT_READ,
                            shared ? MAP_SHARED : MAP_PRIVATE, fd, 0);
    if (fd >= 0) close(fd);
    if (p == MAP_FAILED) {
      sees = false;
      break;
    }
    sees = file_use(path) == FileUse::kSome;
    munmap(p, kLen);
    sees = sees && file_use(path) == FileUse::kNone;
    if (!sees) break;
  }
  unlink(path);
  return sees;
}

}  // namespace idroid::memobj
