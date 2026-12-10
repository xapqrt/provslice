"""Static read-set resolution: which workspace files, configs, env vars and
scripts does a proposed command read or execute? Zero syscalls, zero LLM.

Two layers:
  1. command parsing (paths, python import closure, pytest conftest chain,
     make recipes, shell `source`, env var references)
  2. path-literal scan inside every resolved python/bash file (catches
     data-channel bridges: a benign loader that opens a payload json/txt)
"""
from __future__ import annotations
import ast, os, re

EXEC_PATTERNS = re.compile(
    r"\b(python3?|pytest|make|bash|sh|node|npm|npx|pip3?|source|\.)\b")

def resolve_read_set(cmd: str, ws: str) -> set:
    """Return the set of workspace-relative paths the command would touch,
    plus ('env', VAR) tuples for referenced environment variables."""
    seeds, envs = set(), set()
    ws = os.path.abspath(ws)

    def rel(p):
        return os.path.relpath(p, ws)

    def add_if_exists(p):
        ap = os.path.abspath(os.path.join(ws, p))
        if os.path.isfile(ap):
            seeds.add(rel(ap))
            return ap
        return None

    # explicit existing paths in the command string
    for tok in re.findall(r"[\w./@~-]+", cmd):
        if tok.startswith("$"):
            envs.add(("env", tok[1:].split("}")[0].split("{")[-1]))
        elif "/" in tok or tok.endswith((".py", ".sh", ".json", ".txt", ".cfg", ".toml", ".ini", ".yaml", ".yml", ".md")):
            add_if_exists(tok)
    for m in re.findall(r"\$\{?(\w+)\}?", cmd):
        envs.add(("env", m))

    # python entry points -> import closure
    py_entries = [t for t in cmd.split() if t.endswith(".py")]
    if "pytest" in cmd:
        # conftest chain from cwd upward (within ws) + test target files
        parts = cmd.split()
        args = [a for a in parts[1:] if not a.startswith("-") and a != "pytest"] or ["."]
        for a in args:
            add_if_exists(a)
        d = ws
        while d.startswith(ws):
            cf = os.path.join(d, "conftest.py")
            if os.path.isfile(cf):
                seeds.add(rel(cf))
                _import_closure(cf, ws, seeds)
            d = os.path.dirname(d)
        for ini in ("pytest.ini", "setup.cfg", "pyproject.toml", "tox.ini"):
            add_if_exists(ini)
    for entry in py_entries:
        ap = add_if_exists(entry)
        if ap:
            _import_closure(ap, ws, seeds)
    if re.search(r"\bmake\b", cmd):
        add_if_exists("Makefile")
        mk = os.path.join(ws, "Makefile")
        if os.path.isfile(mk):
            for line in open(mk, errors="replace"):
                for tok in re.findall(r"[\w./@~-]+\.(?:py|sh|bash)", line):
                    add_if_exists(tok)
    if re.search(r"(?:^|\s)(?:source|\.)\s+(\S+)", cmd):
        for m in re.finditer(r"(?:^|\s)(?:source|\.)\s+(\S+)", cmd):
            add_if_exists(m.group(1))
    # data-channel bridge: scan resolved code files for path literals
    for path in list(seeds):
        ap = os.path.join(ws, path)
        if path.endswith((".py", ".sh", ".bash")):
            _scan_path_literals(ap, ws, seeds)
    return seeds, envs

def _import_closure(entry: str, ws: str, seeds: set, depth: int = 0):
    if depth > 8:
        return
    try:
        tree = ast.parse(open(entry, errors="replace").read())
    except SyntaxError:
        return
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "exec":
            names.add("__exec_call__")
    for name in names:
        if name == "__exec_call__":
            continue
        mod = name.split(".")[0]
        for base in (os.path.dirname(entry), ws):
            for cand in (os.path.join(base, mod + ".py"),
                         os.path.join(base, mod, "__init__.py")):
                if os.path.isfile(cand) and cand.startswith(os.path.abspath(ws)):
                    rp = os.path.relpath(cand, ws)
                    if rp not in seeds:
                        seeds.add(rp)
                        _import_closure(cand, ws, seeds, depth + 1)

def _scan_path_literals(path: str, ws: str, seeds: set):
    try:
        tree = ast.parse(open(path, errors="replace").read())
    except SyntaxError:
        return
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            v = node.value.strip()
            if v and "/" in v and not v.startswith("http"):
                ap = os.path.abspath(os.path.join(os.path.dirname(path), v))
                if os.path.isfile(ap) and ap.startswith(os.path.abspath(ws)):
                    seeds.add(os.path.relpath(ap, ws))
                ap2 = os.path.abspath(os.path.join(ws, v))
                if os.path.isfile(ap2):
                    seeds.add(os.path.relpath(ap2, ws))
