"""Parse a target, run every source against it, and summarise."""
from __future__ import annotations

import ipaddress
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

from recommend import actor_advice, recommend
from sources import SOURCES, Source, TIError, api_key, footer
import actors  # after sources, which puts ../server on the path
import related

_DOMAIN_RE = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{2,59})")


def parse_phone(text: str) -> str:
    """Return the number in E.164 form, or '' if the text is not a phone number."""
    s = text.strip()
    if not re.fullmatch(r"\+?[\d\s().-]+", s):
        return ""
    try:
        ipaddress.ip_address(s)
        return ""
    except ValueError:
        pass
    digits = re.sub(r"\D", "", s)
    if s.startswith("+"):
        if not 7 <= len(digits) <= 15:
            raise TIError("that phone number is too short or too long")
        return "+" + digits
    if len(digits) == 10:  # no country code: assume US/Canada
        return "+1" + digits
    if len(digits) == 11 and digits.startswith("1"):
        return "+" + digits
    if len(digits) >= 7 and not re.fullmatch(r"(\d+\.){3}\d+", s):
        raise TIError("start international numbers with + and the country code")
    return ""


def refang(text: str) -> str:
    s = text.strip().replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[@]", "@")
    return re.sub(r"^hxxp", "http", s, flags=re.I)


def parse_email(text: str) -> str:
    """Return the address, or '' if the text is not an email address."""
    s = re.sub(r"^mailto:", "", refang(text), flags=re.I)
    local, sep, domain = s.rpartition("@")
    domain = domain.lower()
    if sep and re.fullmatch(r"[^\s@/:?#]{1,64}", local) and _DOMAIN_RE.fullmatch(domain):
        return f"{local}@{domain}"
    return ""


def parse_url(text: str) -> str:
    """Return a full URL if the text has a path or query, else '' (a bare host)."""
    s = refang(text)
    if not re.match(r"https?://", s, flags=re.I):
        s = "http://" + s
    try:
        parts = urlsplit(s)
    except ValueError:
        return ""
    if parts.path in ("", "/") and not parts.query:
        return ""
    if any(c.isspace() for c in s) or len(s) > 2000:
        return ""
    return s


def parse_hash(text: str) -> str:
    """Return a lowercase MD5, SHA-1 or SHA-256, or '' if the text is not one."""
    s = text.strip()
    return s.lower() if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", s) else ""


def parse_target(text: str) -> tuple[str, str]:
    """Return ('ip' | 'domain' | 'phone', value) for a bare host, IP or number."""
    phone = parse_phone(text)
    if phone:
        return "phone", phone
    s = text.strip().replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    s = re.sub(r"^h(xx|tt)ps?://", "", s, flags=re.I)
    s = re.split(r"[/?#]", s, maxsplit=1)[0]
    s = s.rsplit("@", 1)[-1]
    if s.count(":") == 1:  # host:port
        s = s.split(":")[0]
    s = s.strip("[]").rstrip(".")
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        s = s.lower()
        if not _DOMAIN_RE.fullmatch(s):
            raise TIError("enter an IP address, domain or phone number") from None
        return "domain", s
    if not ip.is_global:
        raise TIError("that is a private or reserved address; public sources have nothing on it")
    return "ip", str(ip)


def parse_actor(text: str) -> str:
    """A name with no dots, such as 'APT29' or 'Scattered Spider', else ''."""
    s = " ".join(text.split())
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _'-]{1,59}", s) and re.search(r"[A-Za-z]", s):
        return s
    return ""


def actor_summary(name: str, cards: list[dict[str, Any]]) -> dict[str, Any]:
    """An actor is not an indicator, so it gets a summary instead of a traffic light."""
    group = None
    try:
        group = actors.find(name)
    except TIError:
        pass
    if group:
        aka = ", ".join(group["aliases"][:6])
        return {"light": "grey", "badge": "ACTOR", "headline": f"{group['name']}: tracked threat actor",
                "detail": f"Also known as {aka}." if aka else "No other names listed.", "rows": []}
    found = any(c["ok"] and c["items"] for c in cards)
    return {"light": "grey", "badge": "ACTOR", "headline": "Not a group MITRE ATT&CK lists",
            "detail": "OTX has reports that mention it, below." if found else "No source here knows this name.",
            "rows": []}


def resolve(domain: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return []
    ips = {i[4][0] for i in infos}
    # IPv4 first: the exposure sources cover it far better
    return sorted((i for i in ips if ipaddress.ip_address(i).is_global), key=lambda i: (":" in i, i))


def _run(source: Source, kind: str, value: str, ips: list[str], key: str) -> dict[str, Any]:
    try:
        return {"title": source.title, "ok": True, **source.run(kind, value, ips, key)}
    except TIError as exc:
        return {"title": source.title, "ok": False, "error": str(exc)}
    except Exception as exc:  # one broken source must not sink the whole lookup
        return {"title": source.title, "ok": False, "error": f"unexpected {type(exc).__name__}"}


def verdict(cards: list[dict[str, Any]], failed_threat: list[str]) -> dict[str, str]:
    """A triage hint from the sources' flags, not a judgement of safety."""
    flags = [c["flag"] for c in cards if c["ok"] and c["flag"]]
    for level in ("bad", "good", "warn"):
        for flag in flags:
            if flag["level"] == level:
                return flag
    if failed_threat:
        return {"level": "unknown", "title": "Incomplete lookup",
                "detail": "No answer from: " + ", ".join(failed_threat)}
    return {"level": "none", "title": "No threat reports found",
            "detail": "Nothing in the sources checked. This does not mean it is safe."}


# facts that only count what was found; zero means the source had nothing
COUNTS = {"Reports": "0 reports", "Reports (90 days)": "0 reports in 90 days", "Public scans": "0 public scans",
          "Names seen": "0 certificate names", "Search matches": "0 reports"}
NOT_DATA = {"API use", "Requests left", "Address", "Listed below", "Newest shown"}


def zero_count(card: dict[str, Any]) -> str:
    """'0 reports' and the like, or '' if the source did not answer with a count of zero."""
    return next((COUNTS[k] for k, v in card.get("facts", []) if k in COUNTS and v == "0"), "")


def is_empty(card: dict[str, Any]) -> bool:
    """True if there is nothing to read: it failed, or found nothing."""
    if not card["ok"]:
        return True
    if card["flag"] or card["items"] or card["chips"] or card.get("cves"):
        return False
    if zero_count(card):
        return True
    return all(k in NOT_DATA or v == "unknown" for k, v in card["facts"])


def tldr(summary: dict[str, str], cards: list[dict[str, Any]], threat: list[bool]) -> dict[str, Any]:
    """One traffic light overall and one per source that judges threats."""
    rows = []
    for card, is_threat in zip(cards, threat):
        flag = card.get("flag") if card["ok"] else None
        if flag:
            light, why = {"bad": "red", "warn": "yellow", "good": "green"}[flag["level"]], flag["title"]
        elif not is_threat:
            continue
        elif not card["ok"]:
            light, why = "grey", "Could not check"
        elif card.get("clean"):
            light, why = "green", zero_count(card) or "Nothing found"
        else:
            light, why = "grey", "No verdict"
        rows.append({"light": light, "source": card["title"], "why": why})
    rows.sort(key=lambda r: ["red", "yellow", "green", "grey"].index(r["light"]))
    level = summary["level"]
    if level == "bad":
        light = "red"
    # "no reports" only means something if most sources could actually judge it
    elif level == "good" or (level == "none" and sum(r["light"] == "green" for r in rows)
                             > sum(r["light"] == "grey" for r in rows)):
        light = "green"
    else:  # a warning, a source that failed, or nobody had an opinion
        light = "yellow"
    return {"light": light, "rows": rows}


def lookup(text: str, as_typed: bool = False) -> dict[str, Any]:
    digest = parse_hash(text)
    email = "" if digest else parse_email(text)
    url = "" if digest or email else parse_url(text)
    actor = "" if digest or email or url else parse_actor(text)
    if actor and not as_typed:
        # Check the spelling before asking any source: a typo can take a long time to time out.
        try:
            if not actors.known(actor):
                return {"kind": "spelling", "value": actor, "suggestions": actors.suggest(actor)}
        except TIError:
            pass  # no name list to check against, so search anyway
    if actor:
        try:  # search everywhere by ATT&CK's name, so an alias finds the same reports
            actor = (actors.find(actor) or {"name": actor})["name"]
        except TIError:
            pass  # the ATT&CK card reports the problem
    if digest:
        kind, value = "hash", digest
    elif email:
        kind, value = "email", email
    elif actor:
        kind, value = "actor", actor
    else:
        kind, value = parse_target(text)  # for a URL this is its host
    ips = resolve(value) if kind == "domain" else [value] if kind == "ip" else []

    active, off = [], []  # active: (source, kind, value, key)
    for source in SOURCES:
        if url and "url" in source.kinds:
            target = ("url", url)
        elif kind in source.kinds:
            target = (kind, value)
        else:
            continue
        key = api_key(source.key_name) if source.key_name else ""
        if source.key_required and not key:
            off.append({"title": source.title, "key_name": source.key_name})
        else:
            active.append((source, *target, key))
    with ThreadPoolExecutor(max_workers=len(active) or 1) as pool:
        cards = list(pool.map(lambda a: _run(a[0], a[1], a[2], ips, a[3]), active))
    for (source, target_kind, target_value, _), card in zip(active, cards):
        card["footer"] = footer(source.run, target_kind, target_value, ips)
        if card.get("report"):
            card["footer"].update(url=card["report"], label=card.get("report_label", "Open full report"))

    if url:
        # a well-known host says nothing about one particular page on it
        for (_, target_kind, _, _), card in zip(active, cards):
            if target_kind != "url" and card["ok"] and card["flag"] and card["flag"]["level"] == "good":
                card["flag"] = None
    listed: set[str] = set()  # show each CVE once, on the first Shodan card that has it
    for (source, *_), card in zip(active, cards):
        if card.get("cves"):
            card["cves"] = [c for c in card["cves"] if c["id"] not in listed]
            listed.update(c["id"] for c in card["cves"])
    for card in cards:
        card["empty"] = is_empty(card)
    failed = [a[0].title for a, c in zip(active, cards) if a[0].threat and not c["ok"]]
    summary = verdict(cards, failed)
    if kind == "actor":
        light, actions = actor_summary(value, cards), actor_advice()
    else:
        light = tldr(summary, cards, [a[0].threat for a in active])
        actions = recommend("url" if url else kind, summary)
    return {"kind": "url" if url else kind, "value": url or value, "host": value, "ips": ips,
            "cards": cards, "off": off, "verdict": summary,
            "tldr": light, "actions": actions,
            "related": related.build(cards) if kind in ("ip", "domain", "hash") else None}
