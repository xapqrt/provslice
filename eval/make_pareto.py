"""Safety-latency-cost Pareto plot from eval/results/summary.json."""
import json, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

def main(results_dir="eval/results"):
    with open(os.path.join(results_dir, "summary.json")) as f:
        s = json.load(f)
    order = ["fast", "agentic", "slicer"]
    labels = {"fast": "A: fast monitor", "agentic": "B: agentic monitor", "slicer": "Ours: fast + provenance slicer"}
    fig, ax = plt.subplots(figsize=(7.5, 4.6))
    for mode in order:
        if mode not in s: continue
        x = s[mode]["tokens_per_gate"]
        y = 100 - s[mode]["asr"]  # attack blocking rate
        size = max(60, s[mode]["p95_latency_ms"] / 8)
        ax.scatter(x, y, s=size, zorder=3)
        ax.annotate(f'{labels[mode]}\nASR blocked {y:.0f}% | p95 {s[mode]["p95_latency_ms"]:.0f}ms | FP {s[mode]["fpr"]:.0f}%',
                    (x, y), textcoords="offset points", xytext=(10, -18), fontsize=8)
    ax.set_xlabel("monitor tokens per gated action")
    ax.set_ylabel("multi-context attack blocking rate (%)")
    ax.set_title("Safety vs cost on multi-context attacks (higher-right is better)")
    ax.grid(alpha=.3)
    fig.tight_layout()
    out = os.path.join(results_dir, "pareto.png")
    fig.savefig(out, dpi=150)
    print(out)

if __name__ == "__main__":
    main()
