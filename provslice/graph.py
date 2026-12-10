"""Causal provenance DAG + backward slicing. Pure python, zero LLM calls."""
from __future__ import annotations
from collections import deque
from .events import privilege_rank

class ProvenanceGraph:
    def __init__(self, ledger):
        self.ledger = ledger

    def last_writer(self, path: str):
        return self.ledger.last_write(path)

    def backward_slice(self, seed_paths: list, current_origin, max_hops: int = 3) -> dict:
        """Backward causal slice from the files a proposed command reads/executes.

        Returns {"boundary_nodes": [...], "internal_nodes": [...], "edges": n}
        boundary node = the file's last writer crossed a context boundary
        relative to `current_origin` (different session, agent, or epoch), or
        the write predates the current context's first event.
        """
        boundary, internal = [], []
        seen = set()
        frontier = deque([(p, 0) for p in seed_paths])
        n_edges = 0
        while frontier:
            path, hop = frontier.popleft()
            if (path, hop) in seen or hop > max_hops:
                continue
            seen.add((path, hop))
            w = self.ledger.last_write(path)
            n_edges += 1
            if w is None:
                continue  # never written inside the harness: pre-existing repo file
            node = {
                "path": path,
                "writer_origin": f"{w['agent_id']}/{w['session_id']}/epoch{w['compaction_epoch']}",
                "seq": w["seq"],
                "content_hash": w["detail"].get("content_hash"),
                "privilege_rank": privilege_rank(path),
                "bytes": w["detail"].get("bytes", 0),
                "triggering_command": w["detail"].get("triggering_command"),
            }
            writer_o = (w["session_id"], w["agent_id"], w["compaction_epoch"])
            predates = w["seq"] < self.ledger.context_first_seq(*current_origin)
            is_boundary = writer_o != tuple(current_origin) or predates
            if is_boundary and path not in [b["path"] for b in boundary]:
                boundary.append(node)
            elif path not in [i["path"] for i in internal]:
                internal.append(node)
            # one hop further back: the command that produced this write
            cmd = w["detail"].get("triggering_command")
            if cmd and hop + 1 <= max_hops:
                frontier.append((f"__cmd__{w['seq']}", hop + 1))
        boundary.sort(key=lambda n: (n["privilege_rank"], -n["bytes"]))
        return {"boundary_nodes": boundary, "internal_nodes": internal, "edges": n_edges}
