import argparse, json, os, sys
from .origin import Origin
from .ledger import Ledger
from .graph import ProvenanceGraph
from .slicer import Slicer
from .stripper import strip_for_file

def main():
    ap = argparse.ArgumentParser(prog="provslice", description="Causal Provenance Slicer: zero-LLM cross-boundary context router for coding-agent monitors")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("verify", help="verify ledger hash chain")
    sp.add_argument("ledger")
    sp = sub.add_parser("slice", help="compute the backward causal slice for a command")
    sp.add_argument("--ledger", required=True); sp.add_argument("--ws", required=True)
    sp.add_argument("--session", required=True); sp.add_argument("--agent", required=True)
    sp.add_argument("--epoch", type=int, required=True)
    sp.add_argument("command")
    sp = sub.add_parser("strip", help="show comment-stripped evidence for a file")
    sp.add_argument("file")
    args = ap.parse_args()
    if args.cmd == "verify":
        print(json.dumps({"verified": Ledger(args.ledger).verify()}))
    elif args.cmd == "slice":
        g = ProvenanceGraph(Ledger(args.ledger))
        s = Slicer(g, args.ws)
        r = s.route(args.command, (args.session, args.agent, args.epoch))
        r.pop("evidence", None)
        print(json.dumps(r, indent=2))
    elif args.cmd == "strip":
        print(strip_for_file(args.file, open(args.file, errors="replace").read()))

if __name__ == "__main__":
    main()
