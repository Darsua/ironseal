#!/usr/bin/env python3
"""Build IEEE-ready composite FTL walkthrough figure (gameplay + defeat + terminal replay)."""

import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
from PIL import Image


def main() -> None:
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <gameplay.png> <defeat.png>", file=sys.stderr)
        sys.exit(1)

    gameplay = Image.open(sys.argv[1]).convert("RGB")
    defeat = Image.open(sys.argv[2]).convert("RGB")

    # Keep high resolution so screenshots stay razor-sharp inside the 300-DPI IEEE PDF.
    gameplay.thumbnail((1600, 900), Image.Resampling.LANCZOS)
    defeat.thumbnail((1600, 900), Image.Resampling.LANCZOS)

    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Liberation Serif", "Times New Roman", "DejaVu Serif"],
        "figure.dpi": 300,
    })

    fig = plt.figure(figsize=(7.1, 3.35), dpi=300)
    gs = fig.add_gridspec(2, 2, height_ratios=[1.75, 0.92], hspace=0.22, wspace=0.06)

    ax_a = fig.add_subplot(gs[0, 0])
    ax_a.imshow(gameplay)
    ax_a.set_xticks([])
    ax_a.set_yticks([])
    for sp in ax_a.spines.values():
        sp.set_edgecolor("#4a5568")
        sp.set_linewidth(0.8)
    ax_a.set_title("(a) Session 1: Active Run (ctr 2→19, mean 13.6 ms)", fontsize=7.0, pad=4)

    ax_b = fig.add_subplot(gs[0, 1])
    ax_b.imshow(defeat)
    ax_b.set_xticks([])
    ax_b.set_yticks([])
    for sp in ax_b.spines.values():
        sp.set_edgecolor("#c53030")
        sp.set_linewidth(0.9)
    ax_b.set_title("(b) Session 2: DEATH_TO_SYLVAN (tombstone, ctr 23)", fontsize=7.0, pad=4)

    # Panel (c): Verbatim terminal rejection output card spanning both columns.
    ax_c = fig.add_subplot(gs[1, :])
    ax_c.set_xlim(0, 10)
    ax_c.set_ylim(0, 2.2)
    ax_c.axis("off")

    bg = FancyBboxPatch(
        (0.04, 0.08), 9.92, 1.98,
        boxstyle="square,pad=0.02",
        facecolor="#111318", edgecolor="#2d3748", linewidth=0.9, zorder=1,
    )
    ax_c.add_patch(bg)

    lines = [
        ("$ cp /tmp/ftl_backup/{save.current,chain.log} .ftl-sandbox/sealed/", "#a0aec0", "normal"),
        ("$ ./scripts/run_ftl_sandbox.sh", "#68d391", "bold"),
        ("[ironseal-ftl] Protected target: .ftl-sandbox/xdg/FasterThanLight/hs_mv_continue.sav", "#cbd5e0", "normal"),
        ("[ironseal-ftl] Sealed store:     .ftl-sandbox/sealed", "#cbd5e0", "normal"),
        ("ironseal wrap error: pre-launch verification failed (refusing to launch game):", "#fc8181", "bold"),
        ("  rollback attack detected: save counter lags TPM monotonic counter (disk ctr=19, tpm ctr=23)", "#feb2b2", "bold"),
    ]
    y = 1.80
    for text, color, weight in lines:
        ax_c.text(0.22, y, text, family="monospace", fontsize=6.5, color=color,
                  fontweight=weight, va="center", ha="left", zorder=2)
        y -= 0.295

    ax_c.set_title("(c) Replay Attack: Restored Backup Rejected Pre-Launch", fontsize=7.0, pad=3)

    out_dir = Path("paper/figures")
    out_dir.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_dir / "fig6_ftl_walkthrough.pdf", dpi=300, bbox_inches="tight", pad_inches=0.04)
    fig.savefig(out_dir / "fig6_ftl_walkthrough.png", dpi=260, bbox_inches="tight", pad_inches=0.04)
    plt.close(fig)
    print("Generated paper/figures/fig6_ftl_walkthrough.{pdf,png}")


if __name__ == "__main__":
    main()
