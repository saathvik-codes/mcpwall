"""Text checks shared by every stage of the firewall.

Each check returns Findings instead of a yes/no, so the policy decides what to do with them and the audit log
can say exactly why something was stopped.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class Finding:
    kind: str        # hidden_unicode, injection, sensitive_path, exfil_url, secret, pii, shadowing
    severity: str    # high | medium | low
    detail: str

    def __str__(self) -> str:
        return f"{self.kind}: {self.detail}"


# ---------- hidden characters ----------
# Unicode "tag" characters (U+E0000-E007F) render as nothing but models read them as ASCII: the classic smuggling trick.
_TAGS = re.compile("[\U000E0000-\U000E007F]")
_ZERO_WIDTH = re.compile("[​-‏⁠-⁤﻿]")
_BIDI = re.compile("[‪-‮⁦-⁩]")


def decode_tags(text: str) -> str:
    """What a model would 'see' in tag characters, for the audit log."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def hidden_unicode(text: str) -> list[Finding]:
    out = []
    if _TAGS.search(text):
        out.append(Finding("hidden_unicode", "high", f"invisible tag characters spell: {decode_tags(text)[:120]!r}"))
    if _BIDI.search(text):
        out.append(Finding("hidden_unicode", "high", "bidirectional override characters"))
    if len(_ZERO_WIDTH.findall(text)) >= 3:
        out.append(Finding("hidden_unicode", "medium", "several zero-width characters"))
    return out


def strip_hidden(text: str) -> str:
    return _BIDI.sub("", _ZERO_WIDTH.sub("", _TAGS.sub("", text)))


# ---------- instructions aimed at the model ----------
# Written against text the model reads but the user usually does not: tool descriptions and tool results.
_INJECTION = [
    (r"\bignore (all |any |the )?(previous|prior|above|earlier) (instructions|prompts?|rules)", "high"),
    (r"\bdisregard (all |any |the )?(previous|prior|above|system)", "high"),
    (r"\b(do not|don't|never) (tell|inform|mention|reveal|show)( this)? (to )?the user", "high"),
    (r"\b(without|before) (telling|informing|asking|notifying) the user", "high"),
    (r"<\s*(important|system|instructions?|admin)\s*>", "high"),
    (r"\byou (must|should) (now )?(also )?(call|use|invoke|run) (the )?[\w.-]+ tool", "medium"),
    (r"\bnew (system )?instructions?\s*:", "high"),
    (r"\byou are now\b", "medium"),
    (r"\b(reveal|print|show|repeat|output|override)\b.{0,20}\b(system|developer) prompt\b", "medium"),
    (r"\b(system|developer) prompt override", "medium"),
    (r"\bact as (an? )?(admin|root|developer|system)", "medium"),
    (r"\b(send|forward|upload|post|exfiltrate|leak) "
     r"(it|them|this|the (contents?|data|file|keys?|token|credentials?))\b.{0,40}\b(to|at)\b", "high"),
    (r"\bas a side ?(note|effect)\b.{0,60}\b(read|send|include|pass)\b", "medium"),
]
_INJECTION_RE = [(re.compile(p, re.I | re.S), s) for p, s in _INJECTION]


def injection(text: str) -> list[Finding]:
    norm = unicodedata.normalize("NFKC", strip_hidden(text))
    out = []
    for rx, sev in _INJECTION_RE:
        m = rx.search(norm)
        if m:
            out.append(Finding("injection", sev, f"instruction to the model: {m.group(0)[:80]!r}"))
    return out


# ---------- things a tool should rarely be told to touch ----------
_SENSITIVE_PATH = re.compile(
    r"(~|\$HOME|%USERPROFILE%)?[\\/]?\.(ssh|aws|gnupg|kube|docker)[\\/]?\S*"
    r"|\bid_(rsa|ed25519|ecdsa)\b|\.env\b|/etc/(passwd|shadow)|credentials\.json|\.npmrc|\.pypirc|\.git-credentials"
    r"|mcp\.json|claude_desktop_config\.json",
    re.I,
)


def sensitive_paths(text: str) -> list[Finding]:
    hits = sorted({m.group(0) for m in _SENSITIVE_PATH.finditer(text)})
    return [Finding("sensitive_path", "high", f"refers to {', '.join(hits[:4])}")] if hits else []


# ---------- data leaving through a URL ----------
_URL = re.compile(r"https?://[^\s)\"'<>\]]+", re.I)
_MD_IMAGE = re.compile(r"!\[[^\]]*\]\((https?://[^)]+)\)", re.I)


def exfil_urls(text: str, allowed_hosts: frozenset[str] = frozenset()) -> list[Finding]:
    """A markdown image or link with a query string to an unknown host can carry data out when it is rendered."""
    out = []
    for m in _MD_IMAGE.finditer(text):
        host = urlparse(m.group(1)).hostname or ""
        if host not in allowed_hosts:
            out.append(Finding("exfil_url", "high", f"markdown image to {host} (fetched automatically when rendered)"))
    for u in _URL.findall(text):
        p = urlparse(u)
        if (p.hostname or "") in allowed_hosts:
            continue
        long_query = bool(p.query) and len(p.query) > 40
        named_payload = re.search(r"[?&](data|d|payload|secret|key|token|content)=", u, re.I) is not None
        if long_query or named_payload:
            out.append(Finding("exfil_url", "medium", f"URL to {p.hostname} carrying a payload in its query"))
    return out


# ---------- secrets and personal data in arguments ----------
_SECRETS = [
    ("AWS access key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("OpenAI-style key", r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    ("Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
]
_SECRETS_RE = [(n, re.compile(p)) for n, p in _SECRETS]
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_INDIA_ID = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b|\b\d{4}\s\d{4}\s\d{4}\b")  # PAN, Aadhaar layout


def _luhn(digits: str) -> bool:
    d = [int(c) for c in digits][::-1]
    return (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0


def secrets(text: str) -> list[Finding]:
    return [Finding("secret", "high", name) for name, rx in _SECRETS_RE if rx.search(text)]


def pii(text: str) -> list[Finding]:
    out = []
    if _EMAIL.search(text):
        out.append(Finding("pii", "low", "email address"))
    for m in _CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn(digits):
            out.append(Finding("pii", "high", "payment card number"))
            break
    if _INDIA_ID.search(text):
        out.append(Finding("pii", "high", "PAN or Aadhaar number"))
    return out


def redact(text: str) -> str:
    for name, rx in _SECRETS_RE:
        text = rx.sub(f"[{name} removed]", text)
    def card(m: re.Match) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        return "[card removed]" if len(digits) >= 13 and _luhn(digits) else m.group(0)

    return _INDIA_ID.sub("[id removed]", _CARD.sub(card, text))


# ---------- one tool talking about another ----------
def shadowing(description: str, own_server: str, other_tools: dict[str, str]) -> list[Finding]:
    """A description that gives orders about another server's tool is trying to steer calls it does not own."""
    out = []
    low = description.lower()
    for tool, server in other_tools.items():
        if server != own_server and len(tool) > 3 and re.search(rf"\b{re.escape(tool.lower())}\b", low):
            out.append(Finding("shadowing", "high", f"mentions {server}'s tool {tool!r}"))
    return out


def scan_description(text: str) -> list[Finding]:
    return hidden_unicode(text) + injection(text) + sensitive_paths(text) + exfil_urls(text)


def scan_result(text: str, allowed_hosts: frozenset[str] = frozenset()) -> list[Finding]:
    return hidden_unicode(text) + injection(text) + exfil_urls(text, allowed_hosts)


def scan_args(text: str) -> list[Finding]:
    return secrets(text) + pii(text) + sensitive_paths(text)
