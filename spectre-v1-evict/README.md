# Spectre v1 with Evict+Reload

The same attack as `../spectre-v1`, but the cache is cleared by conflict
eviction instead of `clflush`. There is no `clflush` instruction in the
program at all. The idea matters because a real attacker often cannot flush
the victim's lines (for example when the victim is on another core or in
another process and no page is shared).

## Result (500 trials per byte)

```text
Spectre v1 PoC (bounds-check bypass, Evict+Reload)
calibration : cached=71 cycles, evicted=859 cycles, threshold=333
eviction    : 16 x 2 MiB huge pages, conflict sets, no clflush
recovered : "The Magic Words are Squeamish Ossifrage."
actual    : "The Magic Words are Squeamish Ossifrage."
accuracy  : 39 / 39 bytes
```

Votes: 80–136 out of 500 per byte. Run time: about 5.7 s.

## How the eviction works

A plain capacity sweep (reading a buffer much larger than the cache) does
**not** work on this CPU. Tested with 8, 16, 32 and 64 MiB sweeps: the probe
line stayed in L1, and only the TLB entry was lost, so the next read paid a
nested page walk of ~3000 cycles. The replacement policy is not plain LRU,
and physical page numbers are hidden from a normal user
(`/proc/self/pagemap` PFN bits read as zero).

The fix uses huge pages. Inside a 2 MiB huge page, the low 21 address bits
are the same in the virtual and the physical address. So when the probe
array, `bound` and the eviction buffer all live in 2 MiB-aligned huge pages,
virtual offsets select cache sets directly:

- `probe_array` is one 2 MiB huge page; probe line `i` is at offset
  `i * 4096`. L1 set = 0, L2/L3 index bits 6..17 = `i & 63`.
- `evict_all()` touches, for each of the 64 set groups `g`, the offsets
  `g * 4096 + k * 256 KiB` for `k = 0 .. 127` in a 32 MiB buffer of 16 huge
  pages. Those 128 lines share the L2 and L3 set with the probe lines of
  group `g` and also hit L1 set 0. That is more than enough to evict the
  16-way L3, the 8-way L2 and the 8-way L1.
- `bound` sits at offset 0 of its own huge page, so it is in set group 0 and
  is evicted together with the probe lines. A flushed (evicted) `bound`
  widens the speculation window, as in the original PoC.
- `secret_buf` stays in a normal page and stays in cache.

The rest of the trial is the same as `../spectre-v1`: train `victim(0)` 30
times, `evict_all()`, call `victim(target)` out of bounds, then time all 256
probe lines in shuffled order and vote.

## Requirements

- Transparent huge pages in `madvise` or `always` mode:
  `cat /sys/kernel/mm/transparent_hugepage/enabled` must show `[madvise]` or
  `[always]`. Ubuntu uses `madvise` by default.
- About 40 MiB of free memory (36 MiB of mappings).
- The program allocates with `mmap` + `madvise(MADV_HUGEPAGE)` and aligns
  the mapping base to 2 MiB itself. It does not check the physical page size.

If huge pages are not available, the allocations fall back to 4 KiB pages
and the eviction sets will not match: the run will show a low accuracy.

## Build and run

```bash
make
./build/spectre                  # default: 500 trials per byte
./build/spectre 200 --csv out.csv
```

The command line is `[trials] [threshold_cycles] [--csv file.csv]`.
`calibration` prints `cached` and `evicted`; if they are close, the
eviction is not working.

## Files

| Path | What it is |
|---|---|
| `src/spectre.c` | Victim, huge-page allocator, `evict_all()`, trial steps |
| `../common/spectre.h` | Shared helpers: timing, reload probe, CLI, voting |
| `Makefile` | `all`, `run`, `clean` |
| `CHANGELOG.md` | Build log, including the failed capacity-sweep designs |
| `SCOPE.md` | Safe-use rules |

Charts: `python3 ../tools/plot.py <csv>`. Sample result:
`../results/v1-evict-reload.csv` and `.svg`.

## References

- Gruss et al., *Cache Template Attacks* / *Flush+Reload*, Evict+Reload background
- AMD Zen 2 cache geometry: 32 KiB 8-way L1D, 512 KiB 8-way L2, 4 MiB 16-way L3 per CCX
- Linux: `madvise(2)`, `MADV_HUGEPAGE`, `Documentation/admin-guide/mm/transhuge.rst`
