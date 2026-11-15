# Spectre v1 PoC (bounds-check bypass)

A working Spectre variant 1 proof-of-concept in C. One user-space process
mistrains its own branch predictor, forces the CPU to speculatively read one
byte out of bounds, and recovers a secret string through the cache
(Flush+Reload). No other process, the kernel, or the network is touched.

Tested in WSL2 (Ubuntu 26.04, GCC 15.2) on an AMD Ryzen 7 4800H.

## Result

| Build | Trials per byte | Bytes recovered | Votes for the right byte |
|---|---|---|---|
| `build/spectre` | 2000 | **39 / 39** | 66–167 out of 2000 (noise: 0–2) |
| `build/spectre-mitigated` (`lfence`) | 500 | 1 / 39 | 1 / 39 (noise only) |

Calibration on the test machine: cached line ~72 cycles, flushed line ~330 cycles.

Real output (trimmed):

```text
Spectre v1 PoC (bounds-check bypass)
calibration : cached=72 cycles, flushed=329 cycles, threshold=157
attacking   : secret_buf[1..39], 2000 trials per byte

byte  1 : guess 'h' (0x68)  votes= 167/2000  actual 'h'  OK
byte  2 : guess 'e' (0x65)  votes= 105/2000  actual 'e'  OK
byte  3 : guess ' ' (0x20)  votes= 103/2000  actual ' '  OK
...
byte 39 : guess '.' (0x2e)  votes=  80/2000  actual '.'  OK

recovered : "The Magic Words are Squeamish Ossifrage."
actual    : "The Magic Words are Squeamish Ossifrage."
accuracy  : 39 / 39 bytes
```

With the mitigation built in:

```text
accuracy  : 1 / 39 bytes
```

## How it works

The victim is a normal bounds check:

```c
static void victim(size_t idx)
{
    if (idx < bound) {                                    // bound == 1
        sink = probe_array[(unsigned char)secret_buf[idx] * STRIDE];
    }
}
```

Each trial has five steps:

1. **Train** — call `victim(0)` 30 times. The branch is valid every time, so
   the predictor learns "in bounds".
2. **Flush** — `clflush` all 256 probe lines (one 4 KiB-spaced line per byte
   value) and the `bound` variable.
3. **Attack** — call `victim(k)` with `k` out of bounds. The predictor still
   says "in bounds". The CPU mispredicts and speculatively executes the body:
   it loads `secret_buf[k]`, then loads `probe_array[secret_byte * STRIDE]`.
   That line is now in cache. The misprediction is then detected and the work
   is thrown away, but the cache line stays.
4. **Probe** — time all 256 lines (Flush+Reload). The fastest line's index is
   the secret byte.
5. **Vote** — repeat 2000 times per byte and pick the most-voted value.

## What made it work

The first version leaked nothing. These details fixed it, in order:

| Symptom | Cause | Fix |
|---|---|---|
| Always guessed random bytes | GCC folded `idx < 1` into `idx == 0`, so the victim never read `secret_buf[idx]` | Made `bound` `volatile` so the check stays a runtime branch |
| Every line read fast (58 cycles) | Sequential 4 KiB-stride probing woke the hardware prefetcher, which refilled lines ahead of the probe | Probe the 256 lines in shuffled order (xorshift Fisher–Yates) |
| Only ~0.5% of trials leaked | On this CPU the branch resolved before the dependent probe load could issue | `clflush` `bound` before the attack; the check waits for DRAM, which widens the speculation window |
| Bytes 1–31 never leaked; 32–39 did | `bound` and `secret_buf[0..31]` shared a cache line, so flushing `bound` evicted the secret | Put `bound` and `secret_buf` on separate 4 KiB-aligned pages |
| Noise candidates passed the threshold | Fixed midpoint threshold | Runtime calibration: `hit + (miss - hit) / 3` |

## Build and run

Run inside WSL (or any x86-64 Linux with GCC; no kernel features needed):

```bash
make              # builds build/spectre
make mitigated    # builds build/spectre-mitigated (adds an lfence barrier)
./build/spectre              # default: 2000 trials per byte
./build/spectre 500          # trials per byte
./build/spectre 2000 160     # manual threshold in cycles
./build/spectre 2000 --csv results.csv   # also write per-byte results
```

Exit code is `0` when all bytes are recovered, `1` otherwise.

Requirements: x86-64 CPU with `rdtscp` and `clflush`, GCC, Linux/POSIX
(`sched_setaffinity`). Built with `-O2 -Wall -Wextra -march=native`.

## Results file and chart

`--csv <file>` writes one row per attacked byte:

```text
byte,guess_dec,guess_hex,votes,trials,actual_dec,ok
1,104,0x68,59,1000,104,1
...
```

`tools/plot.py` (repo root) turns any such file into an SVG bar chart: one
bar per byte, height = votes, green = correct guess, red = miss.

```bash
python3 ../tools/plot.py results.csv
```

Sample results and charts from this machine are in `../results/`.

## Mitigation

`make mitigated` compiles the same victim with one extra instruction after the
bounds check:

```c
if (idx < bound) {
    _mm_lfence();   // the probe load cannot issue until the check completes
    sink = probe_array[...];
}
```

Result: 0–1 of 39 bytes recovered (pure noise). Real defenses use the same
idea: a speculation barrier or an index mask on every bounds-checked array
access. In the Linux kernel this helper is `array_index_nospec()`. Compilers
Clang can also emit `lfence` automatically with
`-mspeculative-load-hardening`; GCC does not have that flag.

## Files

| Path | What it is |
|---|---|
| `src/spectre.c` | The victim, trial steps and main setup |
| `../common/spectre.h` | Shared helpers: timing, reload probe, calibration, CLI, voting |
| `Makefile` | `all`, `run`, `mitigated`, `clean` |
| `SCOPE.md` | Safe-use rules (lab-only, own hardware) |
| `CHANGELOG.md` | Build log and design decisions |
| `LICENSE` | MIT |
| `../tools/plot.py` | CSV to SVG bar chart (shared by all variants) |
| `../results/` | Sample CSV results and SVG charts |

## Scope

For learning and authorized research on hardware you own. See `SCOPE.md`.

## References

- Kocher et al., *Spectre Attacks: Exploiting Speculative Execution*, IEEE S&P 2019
- AMD, *Software Techniques for Managing Speculation on AMD Processors*
- Linux kernel: `Documentation/admin-guide/hw-vuln/spectre.rst`, `array_index_nospec()`
