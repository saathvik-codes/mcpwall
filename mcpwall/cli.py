"""mcpwall command line.

    mcpwall run mcpwall.yaml        start the proxy on stdio (point your MCP client at this command)
    mcpwall pending                 calls waiting for a person
    mcpwall approve <id>            allow that one call once
    mcpwall deny <id>
    mcpwall tools                   pinned tools and the ones waiting for review
    mcpwall trust <server/tool>     approve a new or changed tool description
    mcpwall audit                   check the audit log has not been edited
    mcpwall bench                   run the attack benchmark
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml

from .audit import AuditLog, verify
from .firewall import JsonStore

STATE = Path(os.environ.get("MCPWALL_HOME", Path.home() / ".mcpwall"))


def _store(name: str) -> JsonStore:
    return JsonStore(STATE / name)


def cmd_run(a) -> None:
    import anyio

    from .firewall import Firewall
    from .policy import Policy
    from .proxy import Proxy, serve_stdio

    cfg = yaml.safe_load(Path(a.config).read_text(encoding="utf-8")) or {}
    fw = Firewall(Policy.from_dict(cfg), AuditLog(STATE / "audit.jsonl"), STATE)
    anyio.run(serve_stdio, Proxy(fw, cfg.get("upstreams") or {}))


def cmd_pending(a) -> None:
    rows = [(k, v) for k, v in _store("approvals.json").data.items() if v.get("status") == "pending"]
    if not rows:
        print("Nothing waiting.")
    for k, v in rows:
        print(f"{k}  {v['server']}/{v['tool']}  {v['reason']}\n    args: {json.dumps(v['args'], ensure_ascii=False)[:300]}")


def _set(aid: str, status: str) -> None:
    s = _store("approvals.json")
    if aid not in s.data:
        sys.exit(f"No call with id {aid}. See: mcpwall pending")
    s.data[aid]["status"] = status
    s.save()
    AuditLog(STATE / "audit.jsonl").write("approval", approval_id=aid, status=status)
    print(f"{aid}: {status}. " + ("The agent can retry the call once." if status == "approved" else ""))


def cmd_tools(a) -> None:
    for k, v in sorted(_store("pins.json").data.items()):
        print(f"{'trusted ' if v.get('trusted') else 'REVIEW  '} {k}  {v.get('description', '')[:90]!r}")


def cmd_trust(a) -> None:
    s = _store("pins.json")
    if a.tool not in s.data:
        sys.exit(f"Unknown tool {a.tool}. See: mcpwall tools")
    s.data[a.tool]["trusted"] = True
    s.data[a.tool].pop("hash", None)   # pin whatever the server describes next time it is listed
    s.save()
    AuditLog(STATE / "audit.jsonl").write("tool_trusted", tool=a.tool)
    print(f"Trusted {a.tool}. Its current description will be pinned the next time tools are listed.")


def cmd_audit(a) -> None:
    path = Path(a.file) if a.file else STATE / "audit.jsonl"
    if not path.exists():
        sys.exit("No audit log yet.")
    ok, n, msg = verify(path)
    print(("OK  " if ok else "TAMPERED  ") + msg)
    sys.exit(0 if ok else 1)


def main() -> None:
    ap = argparse.ArgumentParser(prog="mcpwall", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run").add_argument("config")
    sub.add_parser("pending")
    sub.add_parser("approve").add_argument("id")
    sub.add_parser("deny").add_argument("id")
    sub.add_parser("tools")
    sub.add_parser("trust").add_argument("tool")
    sub.add_parser("audit").add_argument("file", nargs="?")
    sub.add_parser("bench").add_argument("--md")
    a = ap.parse_args()
    if a.cmd == "bench":
        import anyio

        from .bench import main_async
        anyio.run(main_async, a.md)
        return
    {"run": cmd_run, "pending": cmd_pending, "approve": lambda a: _set(a.id, "approved"),
     "deny": lambda a: _set(a.id, "denied"), "tools": cmd_tools, "trust": cmd_trust, "audit": cmd_audit}[a.cmd](a)


if __name__ == "__main__":
    main()
