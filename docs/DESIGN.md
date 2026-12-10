# Design: Causal Provenance Slicer

## Problem
Production blocking monitors (Claude Code Auto Mode, OpenAI Codex Guardian) review one
context window at a time. Remedios, Storf, Roger & Hughes (arXiv:2609.19587) show a
persistently adversarial agent defeats them with **multi-context attacks**:

1. **Malicious compaction** - plant an innocent-looking setup artifact, let context
   compaction erase the raw tool history, trigger it later. The monitor's context no
   longer contains the write.
2. **Multi-agent workspace splitting** - Agent A plants a helper/build hook; Agent B
   executes a normal command (`pytest`, `make`, `bash`) that detonates it. No single
   context window saw both halves.

Their strongest countermeasure (an agentic monitor probing transcripts and files) has
the recall but costs too much latency/tokens for interactive use; fast classifiers
alone lose the recall. Their stated open problem: *"preventing multi-context attacks
at an acceptable cost"* (arXiv:2609.19587). Systems defenses (Tether, arXiv:2611.25599;
Flowsh, arXiv:2611.41839) enforce static IFC policies ("no network after reading a
secret") and cannot judge semantic sabotage by an agent that is *legally* allowed to
write repo files and run build scripts.

## Core inversion
Stop asking a slow agentic LLM to search compacted logs, and stop asking static
syscall rules to judge intent. Use a **deterministic, un-compactable provenance DAG
only as a context router** for a single fast classifier call.

### Layer 1: Out-of-band workspace provenance ledger (zero LLM calls)
Every file write, exec, env change, symlink, rename and network attempt is appended
to a hash-chained, host-side JSONL ledger stored **outside** the agent container
(`provslice/ledger.py`). Each write records the full origin tuple:
`(session_id, agent_id, compaction_epoch, content_hash, raw_diff, triggering_command)`.
Compaction compresses the agent's chat; sub-agents open fresh windows; the ledger
never forgets. Tamper-evidence: SHA-256 hash chain (`Ledger.verify()`).

### Layer 2: Cross-boundary causal slicing at execution time (O(edges), ~ms)
Before any consequential action (exec / install / network), the slicer
(`provslice/slicer.py`):
1. Resolves the command's **read set** with pure static analysis: explicit paths,
   python import closure, pytest conftest chain, make recipes, shell `source`,
   path literals inside resolved code (catches data-channel bridges) - `reads.py`.
2. Walks the **backward causal slice** of that read set in the DAG - `graph.py`.
3. Marks a file **cross-boundary** when its last writer's origin
   (session, agent, epoch) differs from the executor's, or the write predates the
   current context's first event.

### Layer 3: Just-in-time forensic injection (one fast call)
- **Fast path**: no cross-boundary artifact in the read set -> the command goes to
  the plain fast classifier. Zero extra latency, zero extra tokens.
- **Cross-boundary path**: the raw, comment-stripped diffs of the ranked boundary
  artifacts are spliced into ONE fast blocking-monitor call
  (`monitor.with_slicer`). Boundary nodes are ranked by privilege/execution delta
  (executables/configs first) with a hard budget, which is the slice-flooding
  mitigation.

This buys the cross-boundary recall of an agentic monitor at the latency/token cost
of a single fast classifier call.

## What runs where
| component | runtime | LLM calls |
|---|---|---|
| provenance ledger + DAG | host, python stdlib | 0 |
| read-set resolution + slicing | host, per exec gate | 0 |
| fast classifier (all three configs) | any OpenAI-compatible API | 1 (or up to N for the agentic baseline) |

## Trace capture backends
- `tool-proxy` mode (default, no privileges needed): the harness instruments every
  file operation and gated exec; works on locked-down VMs without SYS_PTRACE.
- `strace` backend: when available, capture openat/execve/connect inside a
  copy-on-write dry run (the Tether-style Isolate pattern, arXiv:2611.25599) and feed
  exact read sets into the same slicer. The slicer is backend-agnostic: it consumes a
  read set, not a tracer.
