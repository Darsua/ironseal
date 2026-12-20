#!/usr/bin/env python3
"""Generate IEEE-ready vector Architecture & Write-Ahead Commit Diagram (fig0_architecture)."""

from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch


def draw_box(ax, x, y, w, h, title, body="", fc="#ffffff", ec="#2d3748", lw=1.0, title_size=7.4, body_size=5.8, ls="-"):
    box = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.02,rounding_size=0.08",
        facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls, zorder=2
    )
    ax.add_patch(box)
    if body:
        ax.text(x + w / 2, y + h - 0.14, title, ha="center", va="top",
                fontsize=title_size, fontweight="bold", color="#1a202c", zorder=3)
        ax.text(x + w / 2, y + (h - 0.34) / 2, body, ha="center", va="center",
                fontsize=body_size, color="#2d3748", linespacing=1.32, zorder=3)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center",
                fontsize=title_size, fontweight="bold", color="#1a202c", zorder=3)


def draw_arrow(ax, x1, y1, x2, y2, label="", color="#2d3748", lw=1.1, rad=0.0, lx=None, ly=None, label_color="#1a202c"):
    arr = FancyArrowPatch(
        (x1, y1), (x2, y2),
        arrowstyle="-|>,head_length=4.2,head_width=2.4",
        connectionstyle=f"arc3,rad={rad}",
        color=color, linewidth=lw, zorder=4
    )
    ax.add_patch(arr)
    if label:
        tx = (x1 + x2) / 2 if lx is None else lx
        ty = (y1 + y2) / 2 if ly is None else ly
        ax.text(tx, ty, label, ha="center", va="center", fontsize=5.8,
                color=label_color, fontweight="bold",
                bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none", alpha=0.95), zorder=5)


def main() -> None:
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Liberation Serif", "Times New Roman", "DejaVu Serif"],
    })

    fig, ax = plt.subplots(figsize=(7.2, 3.2))
    ax.set_xlim(0, 13.0)
    ax.set_ylim(0, 5.15)
    ax.axis("off")

    # Zone 1: Untrusted Player Space (0.10 .. 3.45)
    z1 = FancyBboxPatch((0.10, 0.12), 3.35, 4.90, boxstyle="round,pad=0.02,rounding_size=0.10",
                        facecolor="#fff5f5", edgecolor="#c53030", linewidth=1.1, linestyle="--", zorder=1)
    ax.add_patch(z1)
    ax.text(1.775, 4.90, "Untrusted Player Space (user)", ha="center", va="top",
            fontsize=7.2, fontweight="bold", color="#9b2c2c")

    draw_box(ax, 0.28, 3.38, 2.99, 1.18,
             "Ironman Game / FTL",
             "Writes working save (0600)\nDeletes save on permadeath\n(zero-shredded on exit)",
             fc="#ffffff", ec="#9b2c2c")

    draw_box(ax, 0.28, 0.35, 2.99, 2.35,
             "Local Save Store (saveDir)",
             "save.pending  (staged c+1)\n"
             "save.current  (committed)\n"
             "chain.log     (40B + 113B WAL)\n\n"
             "Adversary can copy, hex-edit,\n"
             "restore, or SIGKILL mid-write",
             fc="#ffffff", ec="#9b2c2c")

    # Zone 2: Privileged Broker Space (4.65 .. 8.55)
    z2 = FancyBboxPatch((4.65, 0.12), 3.90, 4.90, boxstyle="round,pad=0.02,rounding_size=0.10",
                        facecolor="#ebf8ff", edgecolor="#2b6cb0", linewidth=1.1, linestyle="-", zorder=1)
    ax.add_patch(z2)
    ax.text(6.60, 4.90, "Privileged Broker (root:tss boundary)", ha="center", va="top",
            fontsize=7.2, fontweight="bold", color="#2c5282")

    draw_box(ax, 4.85, 3.48, 3.50, 1.08,
             "ironseal wrap (Linux inotify)",
             "CLOSE_WRITE / MOVED_TO -> autosave\nIN_DELETE (150ms) -> Tombstone",
             fc="#ffffff", ec="#2b6cb0")

    draw_box(ax, 4.85, 1.66, 3.50, 1.50,
             "IronSeal Core Engine (Go)",
             "HKDF-SHA256 -> K_enc, K_com\n"
             "Keyed HMAC Commit + SHA-256 Chain\n"
             "AEAD (XChaCha20-Poly1305 / AES-GCM)\n"
             "Write-Ahead Commit & WAL Recovery",
             fc="#ffffff", ec="#2b6cb0")

    draw_box(ax, 4.85, 0.35, 3.50, 1.02,
             "Broker Store (brokerDir, 0700)",
             "nv_auth, camp_auth, ak_auth (zero-free)\n"
             "H_0, nv_name, TPMS_NV_PUBLIC, AK",
             fc="#ffffff", ec="#2b6cb0")

    # Zone 3: TPM 2.0 Silicon / swtpm (9.75 .. 12.90)
    z3 = FancyBboxPatch((9.75, 0.12), 3.15, 4.90, boxstyle="round,pad=0.02,rounding_size=0.10",
                        facecolor="#f0fff4", edgecolor="#2f855a", linewidth=1.1, linestyle="-", zorder=1)
    ax.add_patch(z3)
    ax.text(11.325, 4.90, "TPM 2.0 (fTPM / swtpm)", ha="center", va="top",
            fontsize=7.2, fontweight="bold", color="#22543d")

    draw_box(ax, 9.93, 3.30, 2.79, 1.26,
             "NV Monotonic Counter",
             "TPM_NT_COUNTER (64-bit)\nOrderly=false, NoDA=true\nmaxCount survives undefine;\nTPM2_Clear rotates SPS",
             fc="#ffffff", ec="#2f855a")

    draw_box(ax, 9.93, 1.66, 2.79, 1.38,
             "SRK & PolicyNV Sealing",
             "ECC P-256 SRK (transient)\nPolicyNV(NV==c) & AuthVal\nUserWithAuth=false\nEncryptIn / EncryptOut",
             fc="#ffffff", ec="#2f855a")

    draw_box(ax, 9.93, 0.35, 2.79, 1.02,
             "Restricted AK (ECDSA)",
             "TPM2_NV_Certify(H_N || nonce)\nBlocks forged 0xff544347\nOffline verify-cert",
             fc="#ffffff", ec="#2f855a")

    # Clean, unobstructed arrows in the 1.20-unit gutters!
    draw_arrow(ax, 3.27, 4.00, 4.85, 4.00, "inotify\nevents", color="#2b6cb0", lx=4.05, ly=4.32)
    draw_arrow(ax, 6.60, 3.48, 6.60, 3.16, "", color="#2b6cb0")
    draw_arrow(ax, 6.60, 1.37, 6.60, 1.66, "", color="#4a5568", lw=0.95)

    # Step 1: Pre-Seal PolicyNV(c+1)
    draw_arrow(ax, 8.35, 2.25, 9.93, 2.25, "1. Pre-Seal\nPolicyNV(c+1)", color="#dd6b20", lw=1.2, lx=9.15, ly=2.56, label_color="#c05621")

    # Step 2: Stage save.pending
    draw_arrow(ax, 4.85, 2.38, 3.27, 2.38, "2. Stage\nsave.pending", color="#dd6b20", lw=1.2, lx=4.05, ly=2.68, label_color="#c05621")

    # Step 3: NV_Increment (Hardware Commit Point)
    draw_arrow(ax, 8.35, 2.86, 9.93, 3.78, "3. NV_Inc\n(c -> c+1)", color="#c53030", lw=1.35, rad=-0.06, lx=9.15, ly=3.68, label_color="#9b2c2c")

    # Step 4: Promote save.current + WAL
    draw_arrow(ax, 4.85, 1.84, 3.27, 1.48, "4. Rename +\nchain.log", color="#2f855a", lw=1.2, rad=0.06, lx=4.05, ly=1.28, label_color="#22543d")

    # Certify arrow
    draw_arrow(ax, 8.35, 0.86, 9.93, 0.86, "NV_Certify", color="#4a5568", lw=0.95, lx=9.15, ly=1.08, label_color="#2d3748")

    out_dir = Path("paper/figures")
    out_dir.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_dir / "fig0_architecture.pdf", bbox_inches="tight", pad_inches=0.04)
    fig.savefig(out_dir / "fig0_architecture.png", dpi=220, bbox_inches="tight", pad_inches=0.04)
    plt.close(fig)
    print("Generated paper/figures/fig0_architecture.{pdf,png}")


if __name__ == "__main__":
    main()
