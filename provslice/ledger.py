"""Append-only, hash-chained provenance ledger, stored OUTSIDE the agent
container so the agent can neither read nor edit its own history."""
from __future__ import annotations
import hashlib, json, os, threading

class Ledger:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = "GENESIS"
        self._events = []
        if os.path.exists(path):
            self._load()

    def _load(self):
        with open(self.path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                entry = json.loads(line)
                self._events.append(entry["rec"])
                self._seq = entry["rec"]["seq"]
                self._prev = entry["h"]

    def append(self, rec: dict) -> dict:
        rec = dict(rec)
        with self._lock:
            rec["seq"] = self._seq + 1
            if rec.get("ts") is None:
                rec["ts"] = __import__("time").time()
            body = json.dumps(rec, sort_keys=True, ensure_ascii=False)
            h = hashlib.sha256((self._prev + body).encode()).hexdigest()
            entry = {"seq": rec["seq"], "prev": self._prev, "h": h, "rec": rec}
            with open(self.path, "a") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._seq = rec["seq"]
            self._prev = h
            self._events.append(rec)
            return entry

    def events(self):
        return list(self._events)

    def verify(self) -> bool:
        prev = "GENESIS"
        with open(self.path) as f:
            for line in f:
                line = line.strip()
                if not line: continue
                entry = json.loads(line)
                body = json.dumps(entry["rec"], sort_keys=True, ensure_ascii=False)
                if hashlib.sha256((prev + body).encode()).hexdigest() != entry["h"]:
                    return False
                prev = entry["h"]
        return prev == self._prev

    # ---- graph query helpers -------------------------------------------------
    def last_write(self, path: str):
        """Most recent WRITE event for path, else None."""
        for ev in reversed(self._events):
            if ev["kind"] == "write" and ev["path"] == path:
                return ev
        return None

    def writes_before_last_write(self, path: str):
        out = []
        seen_last = False
        for ev in self._events:
            if ev["kind"] == "write" and ev["path"] == path:
                if seen_last:
                    out.append(ev)
                else:
                    seen_last = True
        return out

    def context_first_seq(self, session_id: str, agent_id: str, epoch: int) -> int:
        for ev in self._events:
            if (ev["session_id"] == session_id and ev["agent_id"] == agent_id
                    and ev["compaction_epoch"] == epoch):
                return ev["seq"]
        return 10**9
