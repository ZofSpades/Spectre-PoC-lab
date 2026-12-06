# Spectre PoC lab

Small, self-contained Spectre proof-of-concepts in C. Each variant is one
folder with its own source, Makefile and docs. Shared timing, probe and CLI
helpers live in `common/spectre.h`. Every PoC is a complete
user-space demo on the author's own machine: it touches only its own memory.
It does not attack other processes, the kernel, or the network.

Tested in WSL2 (Ubuntu 26.04, GCC 15.2) on an AMD Ryzen 7 4800H.

## Results on this machine

All leaking builds recover the same 39-byte secret:
`"The Magic Words are Squeamish Ossifrage."` Byte 0 is in bounds and is
copied directly; bytes 1..39 come from the side channel.

| Folder | What it shows | Trials per byte | Bytes recovered | Time |
|---|---|---|---|---|
| `spectre-v1/` | Spectre v1, Flush+Reload (`clflush`) | 2000 | 39 / 39 | 3.8 s |
| `spectre-v1-evict/` | Spectre v1, Evict+Reload (no `clflush`) | 500 | 39 / 39 | 5.7 s |
| `spectre-v2/` | Spectre v2, branch target injection (in-place) | 1000 | 39 / 39 | 1.8 s |
| `spectre-v4/` | Spectre v4, speculative store bypass | 1000 | 39 / 39 | 1.8 s |
| `spectre-v1-defenses/` → `none` | plain bounds check (baseline) | 500 | 39 / 39 | 1.0 s |
| `spectre-v1-defenses/` → `lfence` | `lfence` after the bounds check | 500 | 1 / 39 | 0.9 s |
| `spectre-v1-defenses/` → `mask` | index mask, `array_index_nospec()` style | 500 | 0 / 39 | 0.9 s |
| `spectre-v1-defenses/` → `select` | branchless select (`cmov`) | 500 | 0 / 39 | 0.9 s |

Sample CSV results and SVG charts from these runs are in `results/`.

## Layout

| Path | What it is |
|---|---|
| `spectre-v1/` | v1 PoC with Flush+Reload; `-DMITIGATE` lfence build |
| `spectre-v1-defenses/` | the same v1 victim built with four defenses |
| `spectre-v1-evict/` | v1 PoC with Evict+Reload on huge pages |
| `spectre-v2/` | Spectre v2 (branch target injection) PoC |
| `spectre-v4/` | Spectre v4 (speculative store bypass) PoC |
| `common/spectre.h` | shared helpers: timing, reload probe, calibration, CLI, voting |
| `tools/plot.py` | turns any `--csv` result file into an SVG bar chart |
| `results/` | sample CSV results and SVG charts |
| `SCOPE.md`, `LICENSE` | safe-use rules, MIT license |
| `CHANGELOG.md` | what was built and every change |

Each folder has its own `README.md` (what it does, how, results) and
`CHANGELOG.md` (bring-up log).

## Build and run

Every PoC uses the same command line:

```text
./build/spectre [trials] [threshold_cycles] [--csv file.csv]
```

Run inside WSL (or Linux x86-64 with GCC):

```bash
for d in spectre-v1 spectre-v1-defenses spectre-v1-evict spectre-v2 spectre-v4; do
    make -C "$d"
done

./spectre-v1/build/spectre 2000
./spectre-v1-evict/build/spectre 500
./spectre-v2/build/spectre 1000
./spectre-v4/build/spectre 1000
make -C spectre-v1-defenses compare      # runs all four defense builds
```

Exit code is `0` when every byte matches, `1` otherwise.
`make clean` removes `build/`.

Requirements: x86-64 CPU with `rdtscp` and `clflush`, GCC, Linux/POSIX
(`sched_setaffinity`). `spectre-v1-evict` also needs transparent huge pages
in `madvise` or `always` mode (the Ubuntu default) and about 40 MiB of free
memory. `tools/plot.py` needs Python 3 only, no packages.

## Results file and chart

`--csv results.csv` writes one row per byte:

```text
byte,guess_dec,guess_hex,votes,trials,actual_dec,ok
1,104,0x68,59,1000,104,1
...
```

`tools/plot.py` draws an SVG bar chart from it: one bar per byte, height =
votes, green = correct guess, red = miss.

```bash
python3 tools/plot.py results/v2-bti.csv
```

## Scope

For learning and authorized research on hardware you own. See `SCOPE.md`.

## References

- Kocher et al., *Spectre Attacks: Exploiting Speculative Execution*, IEEE S&P 2019
- Barberis et al., *Branch History Injection*, USENIX Security 2022 (Table 2: BTI/BHI status of AMD Zen 2)
- Intel, *Speculative Store Bypass* advisory and *Speculative Execution Side Channel Mitigations*
- Linux kernel: `Documentation/admin-guide/hw-vuln/spectre.rst`, `array_index_nospec()`
- AMD, *Software Techniques for Managing Speculation on AMD Processors*
