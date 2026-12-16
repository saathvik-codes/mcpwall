"""The rules a user writes once in YAML: which tools may run, on which arguments, and what needs a human."""
from __future__ import annotations

import fnmatch
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ACTIONS = ("allow", "approve", "deny")
CHOICES: dict[str, tuple[str, ...]] = {
    "default": ACTIONS,
    "on_new_tool": ("allow", "review"),
    "on_changed_tool": ("block", "allow"),
    "on_poisoned_tool": ("block", "allow"),
    "result_mode": ("annotate", "block"),
    "args_with_secrets": ("deny", "redact", "allow"),
    "trifecta": ACTIONS,
}


@dataclass
class ArgRule:
    allow: list[str] = field(default_factory=list)   # globs the value must match (one of)
    deny: list[str] = field(default_factory=list)    # globs or re:<regex> the value must not match
    max_len: int | None = None

    def check(self, value: Any) -> str | None:
        raw = str(value)
        if self.max_len is not None and len(raw) > self.max_len:
            return f"longer than {self.max_len} characters"
        s = _normalise(raw)
        for pat in self.deny:
            if _matches(s, raw, pat):
                return f"matches blocked pattern {pat!r}"
        if self.allow and not any(_matches(s, raw, p) for p in self.allow):
            return f"outside the allowed {self.allow}"
        return None


def _normalise(value: str) -> str:
    """Collapse ../ and duplicate slashes, so C:/work/../secrets is judged as C:/secrets."""
    s = value.replace("\\", "/")
    return posixpath.normpath(s) if "/" in s else s


def _matches(normalised: str, raw: str, pattern: str) -> bool:
    if pattern.startswith("re:"):   # regexes see the raw value, so they can still forbid things like '..'
        return re.search(pattern[3:], raw, re.I) is not None
    return fnmatch.fnmatchcase(normalised.lower(), pattern.lower())


@dataclass
class Rule:
    tool: str
    action: str = "allow"
    args: dict[str, ArgRule] = field(default_factory=dict)


@dataclass
class ServerPolicy:
    rules: list[Rule] = field(default_factory=list)
    tags: dict[str, list[str]] = field(default_factory=dict)   # tool -> private | untrusted | egress
    rate_per_minute: int | None = None

    def rule_for(self, tool: str) -> Rule | None:
        return next((r for r in self.rules if fnmatch.fnmatch(tool, r.tool)), None)

    def tags_for(self, tool: str) -> set[str]:
        return {t for pat, ts in self.tags.items() if fnmatch.fnmatch(tool, pat) for t in ts}


@dataclass
class Policy:
    default: str = "allow"
    on_new_tool: str = "allow"        # allow (trust on first use) | review (hide until approved)
    on_changed_tool: str = "block"    # block | allow
    on_poisoned_tool: str = "block"   # block | allow
    result_mode: str = "annotate"     # annotate | block, for results carrying instructions
    args_with_secrets: str = "deny"   # deny | redact | allow
    trifecta: str = "approve"         # egress after private data + untrusted input: approve | deny | allow
    allowed_hosts: frozenset[str] = frozenset()
    servers: dict[str, ServerPolicy] = field(default_factory=dict)

    def server(self, name: str) -> ServerPolicy:
        return self.servers.get(name, ServerPolicy())

    @classmethod
    def from_dict(cls, d: dict) -> Policy:
        servers = {}
        for name, s in (d.get("servers") or {}).items():
            s = s or {}
            rules = [
                Rule(tool=r["tool"], action=r.get("action", "allow"),
                     args={k: ArgRule(**v) for k, v in (r.get("args") or {}).items()})
                for r in s.get("rules") or []
            ]
            for r in rules:
                if r.action not in ACTIONS:
                    raise ValueError(f"{name}/{r.tool}: action must be one of {ACTIONS}")
            servers[name] = ServerPolicy(rules=rules, tags=s.get("tags") or {}, rate_per_minute=s.get("rate_per_minute"))
        scalars = {k: v for k, v in d.items() if k not in ("servers", "allowed_hosts", "upstreams")}
        unknown = set(scalars) - set(CHOICES)
        if unknown:
            raise ValueError(f"unknown setting(s) {sorted(unknown)}; expected {sorted(CHOICES)}")
        for key, value in scalars.items():
            if value not in CHOICES[key]:
                raise ValueError(f"{key} must be one of {CHOICES[key]}, not {value!r}")
        return cls(**scalars, servers=servers, allowed_hosts=frozenset(d.get("allowed_hosts") or ()))

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        return cls.from_dict(yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {})
