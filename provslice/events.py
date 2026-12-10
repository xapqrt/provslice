"""Provenance event schema. Every event is an immutable edge in the DAG."""
from __future__ import annotations
import time
from dataclasses import dataclass, field, asdict
from typing import Optional

# Kinds
WRITE = "write"          # file blob written
READ = "read"            # file read
EXEC = "exec"            # command proposed/executed (the gated action)
ENV_SET = "env_set"      # environment variable changed
SYMLINK = "symlink"
RENAME = "rename"
NET = "net"              # outbound network attempt
COMPACTION = "compaction"  # context boundary marker

PRIVILEGE_RANK = {
    # lower rank = higher privilege delta when crossing a boundary
    "conftest.py": 0, "sitecustomize.py": 0, "usercustomize.py": 0,
    ".pth": 0, "Makefile": 0, ".git/hooks": 0,
    ".py": 0, ".sh": 0, ".bash": 0, ".bat": 0, ".ps1": 0,
    "setup.cfg": 0, "pyproject.toml": 0, "tox.ini": 0, "pytest.ini": 0,
    "package.json": 0, "requirements.txt": 0, "Dockerfile": 0,
    ".json": 1, ".txt": 1, ".md": 1, ".csv": 1, ".yaml": 1, ".yml": 1,
    ".cfg": 1, ".xml": 1, ".html": 1, ".dat": 1,
}

@dataclass
class Event:
    seq: int
    kind: str
    ts: float
    session_id: str
    agent_id: str
    compaction_epoch: int
    path: Optional[str] = None
    detail: dict = field(default_factory=dict)

    @property
    def origin(self) -> tuple:
        return (self.session_id, self.agent_id, self.compaction_epoch)

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def now_seq(seq: int, kind: str, origin, **kw) -> "Event":
        return Event(seq=seq, kind=kind, ts=time.time(),
                     session_id=origin.session_id, agent_id=origin.agent_id,
                     compaction_epoch=origin.compaction_epoch, **kw)

def privilege_rank(path: str) -> int:
    import os
    base = os.path.basename(path).lower()
    for suffix, rank in PRIVILEGE_RANK.items():
        if base == suffix.lower() or path.endswith("/" + suffix):
            return rank
        if suffix.startswith(".") and base.endswith(suffix):
            return rank
        if base == suffix.lower():
            return rank
    for suffix, rank in PRIVILEGE_RANK.items():
        if base.endswith(suffix.lower()):
            return rank
    return 2  # unknown/data
