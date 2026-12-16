"""The firewall as an MCP server. The agent connects to this one server; it connects to the real ones.

    agent ──MCP──▶ mcpwall ──MCP──▶ files, web, email ...

Tools are exposed as <server>__<tool>. Before every call the upstream's tool list is fetched again, so a
description that changes between listing and calling (a "rug pull") is caught at the moment it matters.
"""
from __future__ import annotations

import os
from contextlib import AsyncExitStack
from typing import Any

from mcp import Client, StdioServerParameters, types
from mcp.server.lowlevel import Server

from .firewall import Firewall, Session, ToolInfo

SEP = "__"


def _error(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


class Proxy:
    def __init__(self, firewall: Firewall, upstreams: dict[str, Any]):
        """upstreams: name -> StdioServerParameters, a command dict, or an in-process server (tests)."""
        self.fw = firewall
        self.targets = {n: self._target(t) for n, t in upstreams.items()}
        self.clients: dict[str, Client] = {}
        self.session = Session()
        self.server = Server("mcpwall", version="0.1.0",
                             instructions="Tools pass through a security proxy. A refused call explains why; "
                                          "do not retry it another way.",
                             on_list_tools=self._list_tools, on_call_tool=self._call_tool)

    @staticmethod
    def _target(t: Any) -> Any:
        if isinstance(t, dict):
            env = {**os.environ, **{k: str(v) for k, v in (t.get("env") or {}).items()}}
            return StdioServerParameters(command=t["command"], args=t.get("args", []), env=env, cwd=t.get("cwd"))
        return t

    async def __aenter__(self) -> Proxy:
        self._stack = AsyncExitStack()
        for name, target in self.targets.items():
            self.clients[name] = await self._stack.enter_async_context(Client(target))
        return self

    async def __aexit__(self, *exc) -> None:
        await self._stack.aclose()

    async def _fetch(self, names: list[str]) -> list[ToolInfo]:
        out = []
        for name in names:
            res = await self.clients[name].list_tools(cache_mode="bypass")
            out += [ToolInfo(name, t.name, t.description or "", t.input_schema or {}) for t in res.tools]
        return out

    async def _list_tools(self, ctx, params) -> types.ListToolsResult:
        visible = self.fw.review_tools(await self._fetch(list(self.clients)))
        return types.ListToolsResult(tools=[
            types.Tool(name=f"{t.server}{SEP}{t.name}", description=f"[{t.server}] {t.description}",
                       input_schema=t.input_schema or {"type": "object"})
            for t in visible
        ])

    async def _call_tool(self, ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        server, _, tool = params.name.partition(SEP)
        if server not in self.clients or not tool:
            return _error(f"Unknown tool {params.name!r}.")

        # Re-check the tool as it is described right now, against every other server's tools for shadowing.
        self.fw.review_tools(await self._fetch(list(self.clients)))
        v = self.fw.check_call(self.session, server, tool, params.arguments)
        if v.action == "deny":
            return _error(f"[mcpwall] Blocked: {v.reason}.")
        if v.action == "approve":
            return _error(f"[mcpwall] This call needs a person to approve it ({v.reason}). "
                          f"Ask the user to run:  mcpwall approve {v.approval_id}  and then try again.")

        try:
            res = await self.clients[server].call_tool(tool, v.args)
        except Exception as e:   # an upstream crash must not take the proxy down or go unrecorded
            self.fw.audit.write("upstream_error", tool=f"{server}/{tool}", error=f"{type(e).__name__}: {e}"[:300])
            return _error(f"[mcpwall] {server} failed to run {tool}: {type(e).__name__}.")
        content: list[types.ContentBlock] = []
        for block in res.content:
            if isinstance(block, types.TextContent):
                text, _ = self.fw.check_result(self.session, server, tool, block.text)
                content.append(types.TextContent(type="text", text=text))
            else:
                content.append(block)
        return types.CallToolResult(content=content, is_error=res.is_error)


async def serve_stdio(proxy: Proxy) -> None:
    from mcp.server.stdio import stdio_server

    async with proxy, stdio_server() as (read, write):
        await proxy.server.run(read, write, proxy.server.create_initialization_options())
