#!/usr/bin/env python3
"""Generate IEEE-ready vector PDF & PNG figures from IronSeal benchmark JSON."""

import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def configure_ieee_style() -> None:
    plt.rcParams.update({
        "font.family": "serif",
        "font.serif": ["Liberation Serif", "Times New Roman", "DejaVu Serif"],
        "font.size": 8.5,
        "axes.titlesize": 9,
        "axes.labelsize": 8.5,
        "xtick.labelsize": 7.5,
        "ytick.labelsize": 7.5,
        "legend.fontsize": 7.5,
        "axes.grid": True,
        "grid.alpha": 0.28,
        "grid.linestyle": "--",
        "axes.spines.top": False,
        "axes.spines.right": False,
        "figure.dpi": 300,
        "savefig.bbox": "tight",
        "savefig.pad_inches": 0.04,
    })


def save_fig(fig: plt.Figure, out_dir: Path, name: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_dir / f"{name}.pdf")
    fig.savefig(out_dir / f"{name}.png", dpi=220)
    plt.close(fig)


def plot_e2_breakdown(e2: list[dict], out_dir: Path) -> None:
    rows = [r for r in e2 if r["mode"] == "policynv"]
    if not rows:
        return

    sizes_label = ["4 KiB", "64 KiB", "512 KiB", "1 MiB", "4 MiB"]
    algs = ["xchacha20-poly1305", "aes-256-gcm"]
    alg_titles = {"xchacha20-poly1305": "XChaCha20-Poly1305", "aes-256-gcm": "AES-256-GCM"}

    fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.55), sharey=True)
    colors = {
        "crypto": "#2b6cb0",
        "tpm_seal": "#dd6b20",
        "tpm_inc": "#c53030",
        "disk": "#4a5568",
    }

    for ax, alg in zip(axes, algs):
        sub = [r for r in rows if r["alg"] == alg]
        sub.sort(key=lambda r: r["payload_bytes"])
        x = np.arange(len(sub))

        crypto_ms = np.array([
            r["save_key_derive"]["mean_ms"] + r["save_commit_chain"]["mean_ms"] + r["save_aead"]["mean_ms"]
            for r in sub
        ])
        seal_ms = np.array([r["save_tpm_seal"]["mean_ms"] for r in sub])
        inc_ms = np.array([r["save_tpm_increment"]["mean_ms"] for r in sub])
        disk_ms = np.array([r["save_disk_sync"]["mean_ms"] for r in sub])

        ax.bar(x, crypto_ms, width=0.58, label="HKDF + HMAC + AEAD", color=colors["crypto"])
        ax.bar(x, seal_ms, width=0.58, bottom=crypto_ms, label="TPM2_Create (PolicyNV)", color=colors["tpm_seal"])
        ax.bar(x, inc_ms, width=0.58, bottom=crypto_ms + seal_ms, label="TPM2_NV_Increment", color=colors["tpm_inc"])
        ax.bar(x, disk_ms, width=0.58, bottom=crypto_ms + seal_ms + inc_ms, label="Atomic Disk + fsync", color=colors["disk"])

        ax.set_title(alg_titles[alg])
        ax.set_xticks(x)
        ax.set_xticklabels(sizes_label[: len(sub)])
        ax.set_xlabel("Save Payload Size")

    axes[0].set_ylabel("Mean Save Latency (ms)")
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=4, frameon=False, bbox_to_anchor=(0.5, 1.07))
    fig.tight_layout()
    save_fig(fig, out_dir, "fig1_payload_breakdown")


def plot_e3_tpm(e3: list[dict], out_dir: Path) -> None:
    if not e3:
        return
    ops = [
        ("nv_read", "NV_Read"),
        ("nv_increment", "NV_Increment"),
        ("seal_policynv", "Seal\n(PolicyNV)"),
        ("unseal_policynv", "Unseal\n(PolicyNV)"),
        ("nv_certify", "NV_Certify"),
    ]
    x = np.arange(len(ops))
    width = 0.36 if len(e3) > 1 else 0.48
    palette = {"swtpm": "#3182ce", "hw-tpm": "#c53030"}
    labels_map = {"swtpm": "swtpm 0.10.2 (Emulator)", "hw-tpm": "Hardware fTPM (/dev/tpmrm0)"}

    fig, ax = plt.subplots(figsize=(3.65, 2.7))
    for i, row in enumerate(e3):
        name = row["backend"]
        p50 = [row[k]["p50_ms"] for k, _ in ops]
        p95 = [row[k]["p95_ms"] for k, _ in ops]
        yerr = [np.zeros(len(ops)), np.maximum(0, np.array(p95) - np.array(p50))]
        offset = (i - (len(e3) - 1) / 2.0) * width
        bars = ax.bar(
            x + offset,
            p50,
            width=width,
            label=labels_map.get(name, name),
            color=palette.get(name, "#718096"),
            yerr=yerr,
            capsize=2.5,
            error_kw={"lw": 0.9, "color": "#1a202c"},
        )
        for b, val, hi in zip(bars, p50, p95):
            top = max(val, hi, 0.08) * 1.22
            lbl = f"{val:.2f}" if val < 1.0 else f"{val:.1f}"
            ax.text(
                b.get_x() + b.get_width() / 2.0,
                top,
                lbl,
                ha="center",
                va="bottom",
                fontsize=6.2,
            )

    ax.set_yscale("log")
    ax.set_ylim(0.08, 700)
    ax.set_ylabel("Latency (ms, log scale; bar=p50, cap=p95)")
    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in ops])
    ax.legend(frameon=False, loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.15), fontsize=7.0)
    fig.tight_layout()
    save_fig(fig, out_dir, "fig2_tpm_comparison")


def plot_e4_epoch(e4: list[dict], out_dir: Path) -> None:
    pol = sorted([r for r in e4 if r["mode"] == "policynv"], key=lambda r: r["epoch_k"])
    sw = sorted([r for r in e4 if r["mode"] == "software"], key=lambda r: r["epoch_k"])
    if not pol:
        return

    ks = [r["epoch_k"] for r in pol]
    x = np.arange(len(ks))

    fig, ax1 = plt.subplots(figsize=(3.55, 2.45))
    l1 = ax1.plot(x, [r["cumulative_save_ms"] for r in pol], "o-", color="#c53030", lw=1.6, label="Mode B (PolicyNV) Time")
    lines = list(l1)
    if sw:
        l2 = ax1.plot(x, [r["cumulative_save_ms"] for r in sw], "s--", color="#2b6cb0", lw=1.4, label="Mode A (SW-Checked) Time")
        lines += list(l2)
    ax1.set_xlabel("Epoch Cadence K (Saves per TPM Increment)")
    ax1.set_ylabel("200-Turn Cumulative Save Time (ms)")
    ax1.set_xticks(x)
    ax1.set_xticklabels([f"K={k}\n(≤{k-1} rb)" for k in ks])

    ax2 = ax1.twinx()
    ax2.spines["top"].set_visible(False)
    ax2.grid(False)
    bars = ax2.bar(x, [r["nv_writes_used"] for r in pol], width=0.35, alpha=0.22, color="#718096", label="TPM NV Writes")
    ax2.set_ylabel("TPM NV Write Cycles (200 Turns)")

    all_handles = lines + [bars]
    all_labels = [h.get_label() for h in all_handles]
    ax1.legend(all_handles, all_labels, loc="upper right", frameon=False, fontsize=7)
    fig.tight_layout()
    save_fig(fig, out_dir, "fig3_epoch_tradeoff")


def plot_e5_baselines(e5: list[dict], out_dir: Path) -> None:
    if not e5:
        return
    name_map = {
        "plaintext": "Plain",
        "aead_only": "AEAD\nOnly",
        "aead_chain_disk": "AEAD+\nChain",
        "ironseal_mode_a_k1": "Mode A\n(K=1)",
        "ironseal_mode_b_k1": "Mode B\n(K=1)",
        "ironseal_mode_b_k10": "Mode B\n(K=10)",
    }
    labels = [name_map.get(r["config"], r["config"]) for r in e5]
    save_p50 = [r["save_latency"]["p50_ms"] for r in e5]
    load_p50 = [r["load_latency"]["p50_ms"] for r in e5]

    x = np.arange(len(e5))
    w = 0.36
    fig, ax = plt.subplots(figsize=(3.65, 2.35))
    ax.bar(x - w / 2, save_p50, width=w, color="#2b6cb0", label="Save p50")
    ax.bar(x + w / 2, load_p50, width=w, color="#dd6b20", label="Cold Load p50")
    ax.set_ylabel("Median Latency (ms, 64 KiB)")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=7.0)
    ax.legend(frameon=False, loc="upper left", fontsize=7.2)
    fig.tight_layout()
    save_fig(fig, out_dir, "fig4_baselines")


def parse_trailing_json(path: Path) -> dict:
    raw = path.read_text()
    idx = raw.rfind("\n{")
    if idx == -1:
        idx = raw.find("{")
    return json.loads(raw[idx:])


def plot_ftl_trace(results_dir: Path, out_dir: Path) -> None:
    s1_path = results_dir / "ftl_session_1.json"
    s2_path = results_dir / "ftl_session_2.json"
    if not s1_path.exists() or not s2_path.exists():
        return

    s1 = [e for e in parse_trailing_json(s1_path)["events"] if e["kind"] != "init"]
    s2 = parse_trailing_json(s2_path)["events"]
    events = s1 + s2

    ctrs = [e["ctr"] for e in events]
    lat = [e["save_latency_ms"] for e in events]
    kib = [e["payload_bytes"] / 1024.0 for e in events]

    s1_max_ctr = max(e["ctr"] for e in s1)
    colors = []
    for e in events:
        if e["kind"] == "tombstone":
            colors.append("#c53030")
        elif e["ctr"] <= s1_max_ctr:
            colors.append("#2b6cb0")
        else:
            colors.append("#2f855a")

    fig, ax1 = plt.subplots(figsize=(7.0, 2.30))
    ax1.bar(ctrs, lat, width=0.62, color=colors, alpha=0.88, zorder=2)

    from matplotlib.patches import Patch
    legend_handles = [
        Patch(facecolor="#2b6cb0", alpha=0.88, label=f"Session 1 Autosave (ctr 2–{s1_max_ctr})"),
        Patch(facecolor="#c53030", alpha=0.88, label="IN_DELETE Tombstone (ctr 20, 23)"),
        Patch(facecolor="#2f855a", alpha=0.88, label="Session 2 Autosave (ctr 21–22)"),
    ]

    ax1.axvline(s1_max_ctr + 0.5, color="#718096", linestyle=":", linewidth=1.0, zorder=1)
    ax1.text(s1_max_ctr + 0.30, 23.4, "Save & Quit\n(Backup)", ha="right", va="top", fontsize=6.2, color="#4a5568")

    # Annotate tombstones cleanly without colliding with Save & Quit
    ax1.annotate(
        "Tombstone #1\n(0 B, 12.4 ms)",
        xy=(20, 12.6),
        xytext=(14.4, 21.6),
        ha="center",
        fontsize=6.1,
        fontweight="bold",
        color="#9b2c2c",
        arrowprops=dict(arrowstyle="->", color="#c53030", lw=0.85),
        bbox=dict(boxstyle="round,pad=0.18", fc="#fff5f5", ec="#c53030", lw=0.7),
    )
    ax1.annotate(
        "DEATH_TO_SYLVAN\nTombstone #2 (13.1 ms)",
        xy=(23, 13.4),
        xytext=(23.1, 20.6),
        ha="center",
        fontsize=6.2,
        fontweight="bold",
        color="#9b2c2c",
        arrowprops=dict(arrowstyle="->", color="#c53030", lw=0.85),
        bbox=dict(boxstyle="round,pad=0.18", fc="#fff5f5", ec="#c53030", lw=0.7),
    )

    # Blocked replay marker cleanly to the right of ctr=23
    ax1.scatter([25.2], [1.1], marker="X", s=68, color="#c53030", zorder=4)
    ax1.annotate(
        "Replay ctr=19\nBlocked pre-launch\n(ErrRollbackDetected)",
        xy=(25.2, 2.0),
        xytext=(25.6, 9.6),
        ha="center",
        fontsize=6.1,
        fontweight="bold",
        color="#9b2c2c",
        arrowprops=dict(arrowstyle="->", color="#c53030", lw=0.85),
        bbox=dict(boxstyle="round,pad=0.18", fc="#fff5f5", ec="#c53030", lw=0.7),
    )

    ax1.set_xlim(1.2, 27.6)
    ax1.set_ylim(0, 24.5)
    ax1.set_xticks(list(range(2, 24, 2)) + [23, 25.2])
    ax1.set_xticklabels([str(c) for c in range(2, 24, 2)] + ["23", "Replay"])
    ax1.set_xlabel("TPM Monotonic Counter Value (ctr) / Attack Phase")
    ax1.set_ylabel("Sealing Latency (ms)")

    ax2 = ax1.twinx()
    ax2.spines["top"].set_visible(False)
    ax2.grid(False)
    l_size = ax2.plot(ctrs, kib, "o--", color="#2d3748", markersize=3.0, lw=1.0, label="Save Size (KiB)", zorder=3)
    ax2.set_ylim(0, 28)
    ax2.set_ylabel("Plaintext Save Size (KiB)")

    ax1.legend(handles=legend_handles + l_size, loc="upper center", ncol=4,
               frameon=False, bbox_to_anchor=(0.5, 1.16), fontsize=6.6)
    fig.tight_layout()
    save_fig(fig, out_dir, "fig5_ftl_trace")


def main() -> None:
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <benchmarks.json> [extra_e3_hw.json]", file=sys.stderr)
        sys.exit(1)

    configure_ieee_style()
    data = json.loads(Path(sys.argv[1]).read_text())

    # Optionally merge hardware E3 JSON if passed as second argument.
    if len(sys.argv) >= 3 and Path(sys.argv[2]).exists():
        hw_data = json.loads(Path(sys.argv[2]).read_text())
        existing = {r["backend"]: r for r in data.get("e3_tpm_comparison", [])}
        for r in hw_data.get("e3_tpm_comparison", []):
            existing[r["backend"]] = r
        data["e3_tpm_comparison"] = list(existing.values())

    out_dir = Path("paper/figures")
    plot_e2_breakdown(data.get("e2_payload_breakdown", []), out_dir)
    plot_e3_tpm(data.get("e3_tpm_comparison", []), out_dir)
    plot_e4_epoch(data.get("e4_epoch_tradeoff", []), out_dir)
    plot_e5_baselines(data.get("e5_baselines", []), out_dir)
    plot_ftl_trace(Path(sys.argv[1]).parent, out_dir)
    print(f"Generated figures in {out_dir}")


if __name__ == "__main__":
    main()
