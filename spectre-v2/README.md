# Spectre v2: branch target injection (in-place)

Spectre v1 mispredicts a conditional branch. Spectre v2 poisons the *target*
of an indirect branch. This PoC is the "in-place" (same-process, same call
site) form: the attacker trains the indirect call in the victim to go to a
leak gadget, then switches the table entry and calls the victim out of
bounds. It is the smallest form that shows the mechanism; the real-world v2
attack uses a different branch in another process or in the kernel.

## Result

```text
Spectre v2 PoC (branch target injection, in-place)
calibration : cached=70 cycles, flushed=335 cycles, threshold=158
attacking   : secret_buf[1..39], 1000 trials per byte
recovered : "The Magic Words are Squeamish Ossifrage."
actual    : "The Magic Words are Squeamish Ossifrage."
accuracy  : 39 / 39 bytes
```

Votes: 30–118 out of 1000 per byte. Run time: about 1.8 s.

## The victim

```c
typedef void (*fn_t)(size_t);

__attribute__((noinline)) static void leak_gadget(size_t idx)
{
    sink = probe_array[(unsigned char)secret_buf[idx] * STRIDE];
}
__attribute__((noinline)) static void benign(size_t idx) { sink = (uint8_t)idx; }

/* Volatile table: one logical entry (bound == 1), padded to 8 cache lines. */
static fn_t volatile fn_table[64] __attribute__((aligned(4096)))
    = { leak_gadget };

__attribute__((noinline)) static void victim(size_t idx)
{
    if (idx < bound) {
        fn_table[idx](idx);
    }
}
```

GCC 15.2 compiles the body to a tail call, so `idx` stays in the first
argument register (`rdi`) and the call is a real indirect jump:

```text
mov    0x4279(%rip),%rax        # bound
cmp    %rax,%rdi
jae    1da0 <victim+0x20>       # bounds check
lea    0x536d(%rip),%rax        # fn_table
jmp    *(%rax,%rdi,8)           # indirect jump
```

## One trial

1. **Train** — `fn_table[0] = leak_gadget`; call `victim(0)` 30 times. Every
   call trains the conditional branch (taken) and the BTB entry of the
   indirect jump at this call site (target = `leak_gadget`).
2. **Switch and flush** — `fn_table[0] = benign`; `clflush` all probe lines,
   the 8 lines of `fn_table`, and `bound`; `mfence`. The table load would
   now give `benign` (or 0 past the end). Only a stale BTB prediction can
   still send speculation to the gadget.
3. **Attack** — `victim(target)` with `target` out of bounds. The check is
   predicted taken, the indirect jump is predicted to go to `leak_gadget`,
   and the CPU speculatively calls `leak_gadget(target)` with `target` in
   `rdi`. The gadget caches `probe_array[secret_buf[target]]`.
4. **Reload** — time all 256 probe lines in shuffled order (Flush+Reload),
   vote over the trials, pick the most-voted byte. Same as `../spectre-v1`.

## Bring-up fix

The first version recovered 32 / 39 at 1000 trials: bytes 1–7 got 1–2 votes
(noise), bytes 8–39 leaked with 5–30 votes. Cause: for `target = 1..7`,
`fn_table[target]` lands in the same cached line as `fn_table[0]`, so the
speculative table load returns at once. The CPU then detects the bad
indirect jump early and squashes the gadget before its probe load completes.

Fix: pad the table to 8 cache lines on its own page and flush all 8 lines
before the attack. The table load now waits for DRAM, the misprediction
stays alive long enough, and the gadget finishes. Result: 39 / 39 at 300
trials, votes 11–22. Default is 1000 trials.

## Notes

- AMD Zen 2 is listed as vulnerable to BTI and not to BHI (Barberis et al.,
  USENIX Security 2022, Table 2). This demo stays inside one process and does
  not use the kernel.
- Kernel mitigations (`retpolines`, `IBRS`) protect kernel indirect branches;
  this user-space function is compiled normally, as on any desktop system.
- The bounds-check misprediction itself is still a Spectre v1-style
  ingredient; the v2-specific part is the poisoned target of the indirect
  jump.

## Build and run

```bash
make
./build/spectre                      # default: 1000 trials per byte
./build/spectre 300 --csv out.csv
```

The command line is `[trials] [threshold_cycles] [--csv file.csv]`.

## Files

| Path | What it is |
|---|---|
| `src/spectre.c` | Gadget, harmless target, table, victim, trial steps |
| `../common/spectre.h` | Shared helpers: timing, reload probe, CLI, voting |
| `Makefile` | `all`, `run`, `clean` |
| `CHANGELOG.md` | Build log |
| `SCOPE.md` | Safe-use rules |

Charts: `python3 ../tools/plot.py <csv>`. Sample result:
`../results/v2-bti.csv` and `.svg`.

## References

- Kocher et al., *Spectre Attacks: Exploiting Speculative Execution*, IEEE S&P 2019
- Barberis et al., *Branch History Injection*, USENIX Security 2022
- Intel, *Branch Target Injection* advisory (CVE-2017-5715)
