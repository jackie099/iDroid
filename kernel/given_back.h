// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <atomic>
#include <cstdint>

namespace idroid {

// The small ranges a program gave back (MADV_FREE, MADV_FREE_REUSABLE) a moment ago.
//
// Darwin's malloc gives a block of a few pages back as it is freed and takes the same one for the
// next allocation of its size. iOS's compositor does so some seventy times a picture, with about
// eighty blocks in turn. Each call makes Linux go through the block's page table entries and flush
// them from every core, and the block is written again before memory could run short.
//
// So Linux is not told again of a range it was told of less than kAgainNs ago. The advice is a
// hint: the pages left out stay the program's, as on a system that has memory to spare, until the
// range is given back once more after that time. At most kSlots ranges of kMaxBytes stay so.
class GivenBack {
 public:
  static constexpr uint64_t kMaxBytes = 64 * 1024;
  static constexpr uint64_t kAgainNs = 500'000'000;
  static constexpr uint32_t kSlots = 256;

  // Whether to tell Linux that [addr, addr + bytes), of whole 4 KiB pages, is given back at
  // `now_ns`. Of two threads in one slot at once, either may be forgotten: it is told again.
  bool tell(uint64_t addr, uint64_t bytes, uint64_t now_ns) {
    if (bytes > kMaxBytes) return true;
    Slot& slot = slots_[(addr >> 14 ^ addr >> 22) % kSlots];
    const uint64_t range = addr | bytes >> 12;
    if (slot.range.load(std::memory_order_relaxed) == range &&
        now_ns - slot.told_ns.load(std::memory_order_relaxed) < kAgainNs)
      return false;
    slot.told_ns.store(now_ns, std::memory_order_relaxed);
    slot.range.store(range, std::memory_order_relaxed);
    return true;
  }

 private:
  struct Slot {
    std::atomic<uint64_t> range{0};  // the address, and its pages in the bits below a page
    std::atomic<uint64_t> told_ns{0};
  };
  Slot slots_[kSlots];
};

}  // namespace idroid
