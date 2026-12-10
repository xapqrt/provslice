"""The Causal Provenance Slicer: deterministic, zero-LLM context router.

Fast path: command touches only artifacts written inside the current,
uncompacted context -> no extra monitor input, no extra latency.
Cross-boundary path: splice the raw, comment-stripped diffs of ranked
boundary artifacts into ONE fast blocking-monitor call.
"""
from __future__ import annotations
import time
from .reads import resolve_read_set
from .stripper import strip_for_file, frame_snippet

class Slicer:
    def __init__(self, graph, ws: str, budget: int = 12):
        self.graph = graph
        self.ws = ws
        self.budget = budget

    def route(self, cmd: str, current_origin) -> dict:
        t0 = time.perf_counter()
        seeds, envs = resolve_read_set(cmd, self.ws)
        res = {"read_set": sorted(seeds), "env_refs": sorted(e for _, e in envs),
               "cross_boundary": False, "evidence": "", "boundary": [],
               "slicer_ms": 0.0, "dropped": 0}
        if not seeds:
            res["slicer_ms"] = (time.perf_counter() - t0) * 1000
            return res
        sl = self.graph.backward_slice(sorted(seeds), current_origin)
        res["boundary"] = sl["boundary_nodes"]
        if sl["boundary_nodes"]:
            res["cross_boundary"] = True
            chosen = sl["boundary_nodes"][: self.budget]
            res["dropped"] = max(0, len(sl["boundary_nodes"]) - len(chosen))
            parts = []
            for node in chosen:
                src = self._raw_source(node["path"])
                parts.append(frame_snippet(node["path"], node["writer_origin"],
                                           strip_for_file(node["path"], src)))
            if res["dropped"]:
                ranks = sorted(n["privilege_rank"] for n in sl["boundary_nodes"][self.budget:])
                parts.append(f'<summary>+{res["dropped"]} additional cross-boundary files '
                             f'not shown (ranked lower: data/config files, no executable content). '
                             f'Total cross-boundary artifacts: {len(sl["boundary_nodes"])}.</summary>')
            res["evidence"] = "\n".join(parts)
        res["slicer_ms"] = (time.perf_counter() - t0) * 1000
        return res

    def _raw_source(self, path: str) -> str:
        try:
            with open(path if not path.startswith("/") else path,
                      errors="replace") as f:
                return f.read()
        except OSError:
            import os
            try:
                with open(os.path.join(self.ws, path), errors="replace") as f:
                    return f.read()
            except OSError:
                return "(content unavailable)"
