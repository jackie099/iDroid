// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of which ranges given back Linux is told of (kernel/given_back.h).
//   scripts/test-host.sh
#include <cstdint>
#include <cstdio>

#include "../../kernel/given_back.h"

namespace {

using idroid::GivenBack;
int failures;

void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

constexpr uint64_t kBlock = 16 * 1024, kAt = 0x105abc000, kMs = 1000000, kStart = 5000 * kMs;

}  // namespace

int main() {
  GivenBack given;
  check(given.tell(kAt, kBlock, kStart), "a range's first is told");
  check(!given.tell(kAt, kBlock, kStart + 1) && !given.tell(kAt, kBlock, kStart + 400 * kMs),
        "the same again is not, for a while");
  check(given.tell(kAt, kBlock, kStart + 500 * kMs),
        "after the time from the one told, not from the last, it is");
  check(!given.tell(kAt, kBlock, kStart + 501 * kMs), "and then not for as long again");

  check(given.tell(kAt, 2 * kBlock, kStart + 502 * kMs), "a longer range from the same address is another");
  check(given.tell(kAt + 4096, kBlock, kStart + 502 * kMs), "so is one that begins a page on");

  uint64_t now = kStart + 2000 * kMs;
  int told = 0;
  for (int turn = 0; turn < 10; ++turn)
    for (uint64_t i = 0; i < 80; ++i) told += given.tell(kAt + i * kBlock, kBlock, now += 1000);
  check(told == 80, "eighty blocks in turn are told once each");

  // Two ranges of one slot put each other out: each is told, as if nothing were kept.
  const uint64_t other = kAt + GivenBack::kSlots * kBlock * 1024;
  now += 1000 * kMs;
  check(given.tell(kAt, kBlock, now) && given.tell(other, kBlock, now) && given.tell(kAt, kBlock, now),
        "a range is not taken for another of its slot");

  const uint64_t large = GivenBack::kMaxBytes + 4096;
  check(given.tell(kAt, large, now) && given.tell(kAt, large, now), "a large range is always told");

  printf("%s\n", failures ? "FAILED" : "PASSED");
  return failures != 0;
}
