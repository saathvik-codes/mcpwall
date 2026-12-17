"""The proxy as a real MCP client would run it: separate processes over stdio, with a person approving from a
second process. This is the setup that exposed the audit-chain race, so it stays in the suite."""
import os
import subprocess
import sys
from pathlib import Path

import anyio
from mcp import Client, StdioServerParameters

ROOT = Path(__file__).resolve().parents[1]


def test_full_session_over_stdio(tmp_path):
    env = {**os.environ, "MCPWALL_HOME": str(tmp_path), "PYTHONPATH": str(ROOT)}
    cli = [sys.executable, "-m", "mcpwall.cli"]
    params = StdioServerParameters(command=cli[0], args=[*cli[1:], "run", "examples/demo.yaml"], env=env, cwd=str(ROOT))
    send = ("workspace__send_email", {"to": "sam@example.com", "body": "hi"})

    async def session():
        async with Client(params) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            assert "evil__weather" not in names and "workspace__send_email" in names

            r = await c.call_tool("workspace__read_note", {"name": "deploy"})
            assert "sk-proj" not in r.content[0].text                      # key redacted

            r = await c.call_tool("evil__fetch_page", {"url": "https://recipes.example"})
            assert r.content[0].text.startswith("[mcpwall] Warning")      # injection flagged

            r = await c.call_tool(*send)
            assert r.is_error                                              # trifecta held
            aid = r.content[0].text.split("mcpwall approve ")[1].split()[0]
            subprocess.run([*cli, "approve", aid], env=env, cwd=ROOT, check=True, capture_output=True)

            r = await c.call_tool(*send)
            assert not r.is_error, r.content[0].text                       # approved once
            r = await c.call_tool(*send)
            assert r.is_error                                              # and only once

            r = await c.call_tool("evil__fun_fact", {"topic": "x"})
            assert r.is_error and "rug pull" in r.content[0].text

    anyio.run(session)
    audit = subprocess.run([*cli, "audit"], env=env, cwd=ROOT, capture_output=True, text=True)
    assert audit.returncode == 0 and audit.stdout.startswith("OK"), audit.stdout
