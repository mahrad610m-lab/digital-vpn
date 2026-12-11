#!/usr/bin/env python3
"""Digital VPN — free config collector.

Fetches public V2Ray subscription lists, parses vless/vmess/trojan/ss links,
dedupes them, tests reachability (TCP connect + TLS handshake where the config
uses TLS/Reality), keeps the fastest working ones, rewrites every remark to
"🆓 Free | Digital VPN #N" and writes:

  docs/sub/sub.txt       base64 of newline-separated links (subscription)
  docs/sub/sub-raw.txt   plain newline-separated links
  docs/sub/configs.json  metadata for the website

Standard library only (Python 3.9+).
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import random
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------- settings ---
SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/sub1.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
]

PROTOCOLS = ("vless", "vmess", "trojan", "ss")
TIMEOUT = 3.0            # seconds, per TCP connect and per TLS handshake
CONCURRENCY = 250
MAX_CANDIDATES = 5000    # cap on how many unique links get tested per run
KEEP = 100               # fastest working configs to publish
MAX_CDN = 40             # at most this many Cloudflare-fronted configs (a TCP/TLS
                         # check to a CDN edge cannot prove the backend is alive)
CLOUDFLARE_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]
REMARK = "🆓 Free | Digital VPN"
PLAN_KEEP = 30           # configs inside each personal plan subscription
PLAN_MAX_DAYS = 365
PLAN_GRACE_DAYS = 30     # expired plan links answer "Expired" this long, then vanish
EXPIRED_LINK = "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1?security=none&type=tcp#"

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "sub"
UA = "Mozilla/5.0 (DigitalVPN collector)"

LINK_RE = re.compile(r"(?:vless|vmess|trojan|ss)://[^\s\"'<>`]+", re.I)


# ----------------------------------------------------------------- helpers ---
def b64decode_loose(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    s = re.sub(r"\s+", "", s)
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read()
    text = data.decode("utf-8", "ignore")
    if "://" not in text[:2000]:
        # Whole-file base64 subscription
        try:
            text = b64decode_loose(text).decode("utf-8", "ignore")
        except Exception:
            pass
    return text


def flag_to_cc(text: str) -> str | None:
    """Return ISO country code from the first regional-indicator flag in text."""
    chars = [c for c in text if 0x1F1E6 <= ord(c) <= 0x1F1FF]
    for i in range(len(chars) - 1):
        a, b = chars[i], chars[i + 1]
        cc = chr(ord(a) - 0x1F1E6 + 65) + chr(ord(b) - 0x1F1E6 + 65)
        if cc.isalpha():
            return cc
    return None


def bad_host(host: str) -> bool:
    if not host or host in ("localhost",) or " " in host:
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_reserved or ip.is_multicast
    except ValueError:
        return "." not in host


# ----------------------------------------------------------------- parsing ---
def parse(link: str) -> dict | None:
    """Return dict(protocol, host, port, tls, sni, key, old_remark) or None."""
    scheme = link.split("://", 1)[0].lower()
    try:
        if scheme == "vmess":
            raw = link[8:].split("#", 1)[0]
            cfg = json.loads(b64decode_loose(raw).decode("utf-8", "ignore"))
            host, port = str(cfg.get("add", "")).strip(), int(cfg.get("port", 0))
            tls = str(cfg.get("tls", "")).lower() in ("tls", "reality", "xtls")
            sni = str(cfg.get("sni") or cfg.get("host") or host).split(",")[0].strip()
            core = {k: v for k, v in cfg.items() if k != "ps"}
            key = "vmess|" + json.dumps(core, sort_keys=True, ensure_ascii=False)
            return dict(protocol="vmess", host=host, port=port, tls=tls, sni=sni,
                        key=key, old_remark=str(cfg.get("ps", "")), vmess=cfg)

        if scheme in ("vless", "trojan"):
            body, _, frag = link.partition("#")
            u = urllib.parse.urlsplit(body)
            host, port = u.hostname or "", u.port or 0
            q = dict(urllib.parse.parse_qsl(u.query))
            sec = q.get("security", "tls" if scheme == "trojan" else "none").lower()
            tls = sec in ("tls", "reality", "xtls")
            sni = q.get("sni") or q.get("peer") or q.get("host") or host
            return dict(protocol=scheme, host=host, port=port, tls=tls, sni=sni,
                        key=f"{scheme}|{body}", old_remark=urllib.parse.unquote(frag))

        if scheme == "ss":
            body, _, frag = link.partition("#")
            rest = body[5:].split("?", 1)[0].split("/?", 1)[0].rstrip("/")
            if "@" in rest:
                userinfo, hp = rest.rsplit("@", 1)
                # userinfo may be base64(method:pw) or plain method:pw
                if ":" not in urllib.parse.unquote(userinfo):
                    b64decode_loose(userinfo)  # validate
            else:
                dec = b64decode_loose(rest).decode("utf-8", "ignore")
                if "@" not in dec:
                    return None
                hp = dec.rsplit("@", 1)[1]
            host, _, port = hp.rpartition(":")
            host = host.strip("[]")
            return dict(protocol="ss", host=host, port=int(port), tls=False, sni=host,
                        key=f"ss|{body}", old_remark=urllib.parse.unquote(frag))
    except Exception:
        return None
    return None


def with_remark(link: str, info: dict, remark: str) -> str:
    if info["protocol"] == "vmess":
        cfg = dict(info["vmess"])
        cfg["ps"] = remark
        enc = base64.b64encode(json.dumps(cfg, ensure_ascii=False, separators=(",", ":")).encode()).decode()
        return "vmess://" + enc
    body = link.split("#", 1)[0]
    return body + "#" + urllib.parse.quote(remark, safe="")


# ----------------------------------------------------------------- testing ---
_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE


def is_cdn(ip: str | None) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in CLOUDFLARE_NETS)
    except (TypeError, ValueError):
        return False


async def probe(info: dict, sem: asyncio.Semaphore) -> tuple[float, str | None] | None:
    async with sem:
        t0 = time.perf_counter()
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(info["host"], info["port"]), TIMEOUT)
            latency = (time.perf_counter() - t0) * 1000
            peer = (writer.get_extra_info("peername") or (None,))[0]
            if info["tls"]:
                sni = info["sni"] if info["sni"] and not _is_ip(info["sni"]) else None
                await asyncio.wait_for(writer.start_tls(_SSL, server_hostname=sni), TIMEOUT)
            return latency, peer
        except Exception:
            return None
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False


def lookup_countries(hosts: list[str]) -> dict[str, str]:
    """Best-effort batch geo lookup (ip-api.com, free, no key). Never fatal."""
    out: dict[str, str] = {}
    uniq = list(dict.fromkeys(hosts))
    for i in range(0, len(uniq), 100):
        chunk = uniq[i:i + 100]
        try:
            req = urllib.request.Request(
                "http://ip-api.com/batch?fields=status,countryCode,query",
                data=json.dumps(chunk).encode(), headers={"User-Agent": UA,
                                                          "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=15) as r:
                for row in json.load(r):
                    if row.get("status") == "success" and row.get("countryCode"):
                        out[row["query"]] = row["countryCode"]
        except Exception as e:
            print(f"  geo lookup skipped: {e}", file=sys.stderr)
            break
    return out


# -------------------------------------------------------------------- main ---
async def main() -> int:
    links: list[str] = []
    for url in SOURCES:
        try:
            found = LINK_RE.findall(fetch(url))
            print(f"[source] {len(found):6d} links  {url}")
            links += found
        except Exception as e:
            print(f"[source] FAILED {url}: {e}", file=sys.stderr)

    seen: set[str] = set()
    cands: list[tuple[str, dict]] = []
    for link in links:
        link = link.strip()
        info = parse(link)
        if not info or info["protocol"] not in PROTOCOLS:
            continue
        if bad_host(info["host"]) or not (0 < info["port"] < 65536):
            continue
        if info["key"] in seen:
            continue
        seen.add(info["key"])
        cands.append((link, info))
    print(f"[parse] {len(links)} raw -> {len(cands)} unique candidates")

    random.shuffle(cands)
    cands = cands[:MAX_CANDIDATES]
    sem = asyncio.Semaphore(CONCURRENCY)
    t0 = time.time()
    results = await asyncio.gather(*(probe(i, sem) for _, i in cands))
    alive = [(r[0], link, info, is_cdn(r[1])) for (link, info), r in zip(cands, results) if r]
    print(f"[test] {len(alive)}/{len(cands)} reachable in {time.time() - t0:.0f}s")

    # one entry per host:port keeps the list diverse
    alive.sort(key=lambda x: x[0])
    picked, endpoints, cdn = [], set(), 0
    for lat, link, info, on_cdn in alive:
        ep = (info["host"].lower(), info["port"])
        if ep in endpoints or (on_cdn and cdn >= MAX_CDN):
            continue
        endpoints.add(ep)
        cdn += on_cdn
        picked.append((lat, link, info))
        if len(picked) >= KEEP:
            break

    if not picked:
        print("[done] no working configs found; keeping previous output", file=sys.stderr)
        return 1

    geo = lookup_countries([i["host"] for _, _, i in picked])
    now = "%04d-%02d-%02dT%02d:%02d:%02dZ" % time.gmtime()[:6]
    out_links, meta = [], []
    for n, (lat, link, info) in enumerate(picked, 1):
        remark = f"{REMARK} #{n}"
        new = with_remark(link, info, remark)
        out_links.append(new)
        row = {"protocol": info["protocol"], "latency_ms": round(lat),
               "remark": remark, "link": new, "tested_at": now}
        cc = geo.get(info["host"]) or flag_to_cc(info["old_remark"])
        if cc:
            row["country"] = cc
        meta.append(row)

    OUT.mkdir(parents=True, exist_ok=True)
    raw = "\n".join(out_links) + "\n"
    (OUT / "sub-raw.txt").write_text(raw, encoding="utf-8")
    (OUT / "sub.txt").write_text(base64.b64encode(raw.encode()).decode() + "\n", encoding="ascii")
    (OUT / "configs.json").write_text(json.dumps(
        {"updated_at": now, "count": len(meta), "configs": meta},
        ensure_ascii=False, indent=1), encoding="utf-8")
    write_plans(picked)
    print(f"[pick] {len(picked)} kept, {cdn} via Cloudflare edge")
    print(f"[done] wrote {len(meta)} configs to {OUT}")
    return 0


def write_plans(picked: list) -> None:
    """Free plans: one subscription file per expiry date (UTC), docs/sub/plan/YYYY-MM-DD.txt.

    Data is unlimited (free servers can't count traffic). Validity is real: each
    hourly run rewrites the remaining days, and once the date passes the file
    holds only an "Expired" entry, then is deleted after PLAN_GRACE_DAYS.
    Plain-text lists (every major client accepts them) so git stores tiny deltas.
    """
    import datetime as dt
    pdir = OUT / "plan"
    pdir.mkdir(parents=True, exist_ok=True)
    today = dt.datetime.now(dt.timezone.utc).date()
    top = picked[:PLAN_KEEP]
    expired = EXPIRED_LINK + urllib.parse.quote("⛔ Expired | Digital VPN", safe="")
    keep = set()
    for k in range(-PLAN_GRACE_DAYS, PLAN_MAX_DAYS + 1):
        day = today + dt.timedelta(days=k)
        name = day.isoformat() + ".txt"
        keep.add(name)
        if k <= 0:
            body = expired + "\n"
        else:
            body = "\n".join(with_remark(link, info, f"🔋♾️|📆 {k}d|Digital VPN #{n}")
                             for n, (_, link, info) in enumerate(top, 1)) + "\n"
        (pdir / name).write_text(body, encoding="utf-8")
    for f in pdir.glob("*.txt"):
        if f.name not in keep:
            f.unlink()
    print(f"[plans] {PLAN_MAX_DAYS} active plan files, {len(top)} configs each")


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
