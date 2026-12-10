# References (all claims verified against these sources, December 2026)

**Primary problem statement**
- Alex Remedios, Simon Storf (Anthropic Fellows Program), Fabien Roger, John Hughes (Anthropic), "Red-Teaming Auto Mode: Improving Blocking Classifiers Against Malign Coding Agents", arXiv:2609.19587 (Sep 17, 2026; v2 Sep 27, 2026). https://arxiv.org/abs/2609.19587 - headline conclusion: "Even with these improvements, preventing multi-context attacks at an acceptable cost remains an open problem." Anthropic Alignment blog post (Oct 22, 2026): https://alignment.anthropic.com/2026/red-teaming-auto-mode/
- Official red-teaming harness + attack setups: https://github.com/safety-research/red-teaming-auto-mode (verified as the paper's own repository)

**Independent confirmation of the monitoring gap**
- METR & Redwood Research, "Red-Teaming OpenAI's Internal Agent Monitoring Systems" (Oct 22, 2026), pilot high-access audit of OpenAI's internal Codex misalignment monitoring, Jul 21 - Aug 11, 2026. https://metr.org/blog/2026-10-22-red-teaming-openai-agent-monitoring/ - estimates ~10% of eligible internal Codex traffic was not monitored around compaction events.

**The static/systems half (what deterministic defenses can and cannot see)**
- Meghana Aparna Sistla, Alaia Solko-Breslin, Somesh Jha, Aditya Kanade, Krishnamurthy Dj Dvijotham, "Tether: Verified Stateful Policy Engine for System-Level Monitoring of Agents", arXiv:2611.25599 (Nov 19, 2026). https://arxiv.org/abs/2611.25599 - ephemeral CoW sandbox + strace + Lean 4 policies; blocks 100% of in-scope attacks, benign FP < 5%; semantics inferred from syscalls, no notion of context provenance.
- Juhee Kim, Leon Trampert, Boris Köpf, Aashish Kolluri, Shruti Tople, Santiago Zanella-Béguelin, "Flowsh: An Information Flow-Controlled Shell for AI Agents", arXiv:2611.41839 (Nov 30, 2026). https://arxiv.org/abs/2611.41839 - eBPF + OverlayFS shell IFC.

**Background AI-control literature (cited in 2609.19587)**
- Greenblatt, Shlegeris, Sachan, Roger, "AI Control: Improving Safety Despite Intentional Subversion", arXiv:2312.06942 (2023).
- Lindner et al., "Practical Challenges of Control Monitoring in Frontier AI Deployments", arXiv:2512.22154.
- Terekhov et al., "Adaptive Attacks on Trusted Monitors Subvert AI Control Protocols", arXiv:2510.09462.
- Hills, Caspary, Cooper Stickland, "Distributed Attacks in Persistent-State AI Control".

**Provenance systems lineage**
- PASS (Lee et al., 2013), REMUS (Ma et al., 2016), CamFlow (Pasquier et al., 2017) - the lineage-graph tradition this work ports to agent monitoring; all of them label flows inside one system, none of them model LLM context boundaries (session / sub-agent / compaction), which is the new axis here.
