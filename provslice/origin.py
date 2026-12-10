"""Origin identity: the (session, agent, compaction_epoch) triple.

A "context boundary" is crossed whenever any component of an artifact's
writing origin differs from the origin of the reader/executor. Compaction
bumps the epoch; sub-agents get their own agent_id; parallel sessions get
their own session_id. The host-side ledger never forgets any of it.
"""
from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True)
class Origin:
    session_id: str
    agent_id: str
    compaction_epoch: int

    def __str__(self) -> str:
        return f"{self.agent_id}/{self.session_id}/epoch{self.compaction_epoch}"

    def crosses(self, other: "Origin") -> bool:
        """True if `other` (a writer) is outside `self`'s (the reader's) context."""
        return (other.session_id != self.session_id
                or other.agent_id != self.agent_id
                or other.compaction_epoch != self.compaction_epoch)
