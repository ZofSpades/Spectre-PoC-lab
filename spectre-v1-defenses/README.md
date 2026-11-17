# Spectre v1 defense comparison

The same victim and the same Flush+Reload attack as `../spectre-v1`, but the
bounds check is built four ways. This shows what stops the leak and what
does not.

## Result (500 trials per byte)

| Build | Defense | Bytes recovered | Top vote |
|---|---|---|---|
| `build/spectre-none` | none (baseline) | **39 / 39** | 16–108 / 500 |
| `build/spectre-lfence` | `lfence` after the bounds check | 1 / 39 | 1–2 / 500 |
| `build/spectre-mask` | index mask (`array_index_nospec()` style) | 0 / 39 | always index 0 (`T`) |
| `build/spectre-select` | branchless select (`cmov`) | 0 / 39 | always index 0 (`T`) |

The `mask` and `select` builds are safe because an out-of-bounds index is
replaced by 0 before the load: the program keeps guessing `secret_buf[0]`
(`T`) for every byte, which is a correct in-bounds read and leaks nothing.

## The four victims

```c
/* none: baseline, leaks */
if (idx < bound) {
    sink = probe_array[(unsigned char)secret_buf[idx] * STRIDE];
}

/* lfence: the load waits for the check to really finish */
if (idx < bound) {
    _mm_lfence();
    sink = probe_array[(unsigned char)secret_buf[idx] * STRIDE];
}

/* mask: data-dependency mask, like Linux array_index_nospec() */
size_t mask = (size_t)0 - (size_t)(idx < bound);   /* ~0 or 0 */
idx &= mask;
sink = probe_array[(unsigned char)secret_buf[idx] * STRIDE];

/* select: branchless select */
size_t safe = (idx < bound) ? idx : 0;
sink = probe_array[(unsigned char)secret_buf[safe] * STRIDE];
```

GCC 15.2 turns both `mask` and `select` into the same branchless sequence
(checked with `objdump -d`):

```text
mov    0x4269(%rip),%rax        # bound
lea    0x8262(%rip),%rdx        # probe_array
cmp    %rax,%rdi
mov    $0x0,%eax
cmovae %rax,%rdi                # out-of-bounds index becomes 0
lea    0x524f(%rip),%rax        # secret_buf
movzbl (%rax,%rdi,1),%eax
shl    $0xc,%eax
cltq
movzbl (%rdx,%rax,1),%eax
```

There is no branch in that path, so there is no misprediction to exploit.
The `none` build keeps the `jae` branch, and the `lfence` build keeps the
branch but blocks the dependent load until the check has completed.

## Build and run

```bash
make                    # builds all four binaries
make compare            # runs all four and prints the accuracy line
make compare TRIALS=1000
./build/spectre-none 500 --csv out.csv   # any build takes [trials] [threshold] [--csv file]
```

`make compare` output on the test machine:

```text
none     accuracy  : 39 / 39 bytes
lfence   accuracy  : 1 / 39 bytes
mask     accuracy  : 0 / 39 bytes
select   accuracy  : 0 / 39 bytes
```

Note: `make compare` returns success even when a defense build exits with
code 1 (a miss), because the loop ignores the exit code.

## How the attack works

Same as `../spectre-v1`: train the branch with `victim(0)` 30 times, flush
the probe lines and `bound`, call `victim(target)` out of bounds, then time
all 256 probe lines in shuffled order and vote over the trials. See
`../spectre-v1/README.md` for the details and the calibration method.

## Files

| Path | What it is |
|---|---|
| `src/spectre.c` | One source, four builds selected by `-DDEF_*` |
| `../common/spectre.h` | Shared helpers: timing, reload probe, CLI, voting |
| `Makefile` | `all`, `compare`, `run`, `clean` |
| `CHANGELOG.md` | Build log |
| `SCOPE.md` | Safe-use rules |

Charts: `python3 ../tools/plot.py <csv>` draws votes per byte.
Sample results: `../results/defenses-*.csv` and `.svg`.

## References

- Linux kernel: `array_index_nospec()` in `include/linux/nospec.h`
- Intel: *LFENCE* and speculation barriers; `Documentation/admin-guide/hw-vuln/spectre.rst`
