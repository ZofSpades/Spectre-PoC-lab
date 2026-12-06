#!/usr/bin/env python3
"""plot.py - draw an SVG bar chart from a Spectre PoC results CSV file.

Usage:
    python3 tools/plot.py results.csv [out.svg]

The PoC writes the CSV with its --csv option. One row per attacked byte:

    byte,guess_dec,guess_hex,votes,trials,actual_dec,ok

Each bar is one byte. Bar height = votes for the guessed byte, out of
`trials`. Green = the guess matched the actual byte, red = miss.
No third-party packages are needed.
"""

import csv
import sys


def nice_top(value):
    """Smallest 1/2/4/8 * 5^k number that is >= value."""
    step = 1
    while step * 5 < value:
        step *= 2
    return step * 5


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2

    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else src.rsplit(".", 1)[0] + ".svg"

    rows = []
    with open(src, newline="") as f:
        for r in csv.DictReader(f):
            rows.append(
                {
                    "byte": int(r["byte"]),
                    "hex": r.get("guess_hex", ""),
                    "votes": int(r["votes"]),
                    "trials": int(r["trials"]),
                    "ok": r["ok"].strip() in ("1", "true", "yes", "OK"),
                }
            )
    if not rows:
        print("no rows in", src)
        return 1

    n = len(rows)
    max_votes = max(r["votes"] for r in rows)
    trials = max(r["trials"] for r in rows)
    ymax = nice_top(max(max_votes, 1))

    left, right, top_m, bottom = 56, 16, 48, 46
    bar_w, gap = 14, 6
    plot_w = max(n * (bar_w + gap) - gap, 200)
    plot_h = 260
    width = left + plot_w + right
    height = top_m + plot_h + bottom

    def y_of(v):
        return top_m + plot_h - (v / ymax) * plot_h

    out = []
    out.append(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="monospace" font-size="11">'
    )
    out.append(f'<rect width="{width}" height="{height}" fill="#ffffff"/>')
    out.append(
        f'<text x="{left}" y="20" font-size="14" font-weight="bold" fill="#111">'
        f"Spectre leak: votes per byte ({src})</text>"
    )
    out.append(
        f'<text x="{left}" y="37" fill="#555">'
        f"{n} bytes, {trials} trials per byte, top vote {max_votes}. "
        f"Green = guess is correct, red = miss.</text>"
    )

    # Grid lines and y-axis labels.
    for i in range(6):
        v = ymax * i / 5.0
        y = y_of(v)
        out.append(
            f'<line x1="{left}" y1="{y:.1f}" x2="{left + plot_w}" y2="{y:.1f}" '
            f'stroke="#e2e2e2" stroke-width="1"/>'
        )
        out.append(
            f'<text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end" fill="#555">{v:.0f}</text>'
        )
    out.append(
        f'<line x1="{left}" y1="{top_m}" x2="{left}" y2="{top_m + plot_h}" stroke="#333"/>'
    )
    out.append(
        f'<line x1="{left}" y1="{top_m + plot_h}" x2="{left + plot_w}" '
        f'y2="{top_m + plot_h}" stroke="#333"/>'
    )

    # Bars.
    for i, r in enumerate(rows):
        x = left + i * (bar_w + gap)
        y = y_of(r["votes"])
        h = max(top_m + plot_h - y, 0.5)
        color = "#2e8b57" if r["ok"] else "#c0392b"
        out.append(
            f'<rect x="{x}" y="{y:.1f}" width="{bar_w}" height="{h:.1f}" fill="{color}">'
            f'<title>byte {r["byte"]}: votes={r["votes"]}/{r["trials"]} '
            f'guess={r["hex"]} {"OK" if r["ok"] else "MISS"}</title></rect>'
        )
        if i % 5 == 0 or i == n - 1:
            out.append(
                f'<text x="{x + bar_w / 2:.1f}" y="{top_m + plot_h + 16}" '
                f'text-anchor="middle" fill="#555">{r["byte"]}</text>'
            )
    out.append(
        f'<text x="{left + plot_w / 2:.1f}" y="{height - 8}" text-anchor="middle" '
        f'fill="#555">byte index</text>'
    )
    out.append("</svg>")

    with open(dst, "w") as f:
        f.write("\n".join(out) + "\n")

    ok = sum(1 for r in rows if r["ok"])
    print(f"wrote {dst}: {ok}/{n} bytes correct, top vote {max_votes}/{trials}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
