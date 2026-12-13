#!/usr/bin/env python3
"""Digital VPN — free config collector (Iran-first).

Why configs used to time out in Iran: earlier runs picked servers by how they
behaved from GitHub's US runner (lowest US latency, plain TLS on any IP/port).
Iran blocks most foreign server IPs, odd ports and many Cloudflare addresses,
especially on mobile data (MCI, Irancell, Rightel), so "fast from the US" said
nothing about "reachable from Iran".

This collector now keeps ONLY configs that fit what is known to get through on
Iranian networks, and ranks configs with evidence of being reached from inside
Iran first:

  cdn      TLS + ws/grpc/xhttp/httpupgrade behind Cloudflare on a Cloudflare TLS
           port. The address is replaced by a Cloudflare IP that Iranian mobile
           operators currently let through (SNI/host/path stay the same).
  reality  VLESS Reality on port 443 with a common, whitelisted-style SNI.
  tls443   direct TLS on 443 with a real domain, only with Iran evidence.
  ir       servers located in Iran (domestic, so the filter does not apply).

Iran evidence comes from OpenRay probes on Iranian subscriber networks
(MCI AS197207, Rightel AS57218, TCI AS58224, Irancell AS44244).

Every published config passes the full Xray real-traffic test twice
(YouTube, TikTok, WhatsApp web, Instagram, >= 3 Mbps), a minute apart.
Iran-located servers only need TCP + TLS (they cannot be tested from the US).

Outputs: docs/sub/sub.txt (base64), docs/sub/sub-raw.txt, docs/sub/configs.json
Standard library only.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))

# ---------------------------------------------------------------- settings ---
OR = "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/"
IRAN_SOURCES = [   # lists whose endpoints were reached from Iranian networks
    OR + "output_iran/iran_top100_checked.txt",
    OR + "output/site_access/aistudio_iran_verified.txt",
]
SOURCES = IRAN_SOURCES + [
    OR + "output/all_valid_proxies.txt",
] + [OR + f"output/country/{c}.txt" for c in (
    "HK", "GB", "CA", "IR", "BG", "BY", "PL", "VN", "ES", "SA", "AU", "IN", "LV", "RO",
    "FI", "FR", "KR", "CH", "TR", "IT", "SE", "AT", "EE", "SG", "JP", "AE", "BR", "MX",
    "CZ", "HU", "PT", "IE", "NO", "DK", "LT", "MD", "AM", "GE", "KZ", "TW", "TH", "MY", "ID")] + [
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/reality.txt",
    "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/tls.txt",
    "https://raw.githubusercontent.com/Farid-Karimi/Config-Collector/main/mixed_iran.txt",
    "https://raw.githubusercontent.com/Mohammadgb0078/IRV2ray/main/vless.txt",
    "https://raw.githubusercontent.com/Mohammadgb0078/IRV2ray/main/vmess.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/config.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix",
]
# public Telegram channels (web preview) that post fresh configs, often labelled
# with the Iranian operator they were tested on (همراه اول = MCI, ایرانسل = Irancell)
TG_CHANNELS = ["configpluse", "v2ray1_ng", "v2ray_swhil", "Outline_Vpn", "FreeV2rays",
               "Free_Internet_Iran", "v2ray_configs_pool", "ConfigsHUB", "VmessProtocol",
               "prrofile_purple", "vless_vmess", "DirectVPN", "PrivateVPNs", "v2rayngvpn", "vpnod"]
OP_PATTERNS = (("MCI", re.compile(r"همراه|\bMCI\b|hamrah", re.I)),
               ("Irancell", re.compile(r"ایرانسل|irancell|\bMTN\b", re.I)))
EVIDENCE_URL = OR + "output/site_access/aistudio_iran_evidence.json"
EVIDENCE_DAYS = 3
MOBILE_ASNS = {"AS197207": "MCI", "AS44244": "Irancell", "AS57218": "Rightel"}

# Cloudflare addresses Iranian mobile operators currently let through
# (PremierVPN KB, Oct 2026). One is written into every CDN config.
CLEAN_IPS = ["188.114.97.6", "188.114.97.1", "188.114.97.3"]
CF_TLS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}
CDN_NETS = {"ws", "grpc", "xhttp", "splithttp", "httpupgrade"}
REALITY_NETS = {"tcp", "raw", "xhttp", "grpc"}
# SNIs of big sites that stay open in Iran; Reality configs must borrow one
WHITE_SNI = ("apple.com", "icloud.com", "microsoft.com", "bing.com", "live.com",
             "office.com", "msn.com", "xbox.com", "speedtest.net", "cloudflare.com",
             "yahoo.com", "amazon.com", "amazonaws.com", "samsung.com", "nvidia.com",
             "amd.com", "intel.com", "oracle.com", "cisco.com", "mozilla.org",
             "debian.org", "ubuntu.com", "github.com", "githubusercontent.com",
             "jsdelivr.net", "unpkg.com", "vercel.com", "zoom.us", "dl.google.com",
             "gstatic.com", "googleapis.com", "hp.com", "dell.com", "lenovo.com",
             "asus.com", "tesla.com", "sony.com", "visa.com", "mastercard.com",
             "wikipedia.org", "w3.org", "python.org", "nginx.org", "docker.com",
             "fastly.com", "akamai.com", "digicert.com", "letsencrypt.org", ".ir")

PROTOCOLS = ("vless", "vmess", "trojan")
TIMEOUT = 3.0
CONCURRENCY = 400
REAL_TEST_MAX = int(os.environ.get("DV_TEST_MAX", 3000))    # candidates sent to the Xray test (pass 1)
PASS2_DELAY = int(os.environ.get("DV_PASS2_DELAY", 60))        # seconds between pass 1 and pass 2
SORT_LATENCY_MS = 200    # US latency is only a sort aid now, never a filter
KEEP = 160               # configs to publish
PER_COUNTRY_MAX = 14     # keeps the list diverse
MAX_PER_TEST_COUNTRY = 400   # pass-1 slots per guessed country
REMARK = "🆓 Free | Digital VPN"
CLOUDFLARE_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]
NAMES = {"US": "United States", "GB": "United Kingdom", "HK": "Hong Kong", "IR": "Iran",
         "DE": "Germany", "NL": "Netherlands", "FR": "France", "CA": "Canada", "TR": "Turkey",
         "RU": "Russia", "KR": "South Korea", "JP": "Japan", "SG": "Singapore", "AE": "United Arab Emirates",
         "FI": "Finland", "SE": "Sweden", "PL": "Poland", "CH": "Switzerland", "AT": "Austria",
         "IT": "Italy", "ES": "Spain", "BR": "Brazil", "IN": "India", "TW": "Taiwan", "AU": "Australia",
         "EE": "Estonia", "LT": "Lithuania", "LV": "Latvia", "CZ": "Czechia", "RO": "Romania",
         "BG": "Bulgaria", "UA": "Ukraine", "AM": "Armenia", "GE": "Georgia", "IL": "Israel",
         "SA": "Saudi Arabia", "QA": "Qatar", "BH": "Bahrain", "KZ": "Kazakhstan", "VN": "Vietnam",
         "TH": "Thailand", "MY": "Malaysia", "ID": "Indonesia", "PH": "Philippines", "MX": "Mexico",
         "AR": "Argentina", "CL": "Chile", "ZA": "South Africa", "IE": "Ireland", "BE": "Belgium",
         "DK": "Denmark", "NO": "Norway", "PT": "Portugal", "GR": "Greece", "HU": "Hungary",
         "CY": "Cyprus", "LU": "Luxembourg", "MD": "Moldova", "RS": "Serbia", "IS": "Iceland",
         "AZ": "Azerbaijan", "OM": "Oman", "KW": "Kuwait", "IQ": "Iraq", "CN": "China", "MO": "Macao",
         "NZ": "New Zealand", "SK": "Slovakia", "SI": "Slovenia", "HR": "Croatia", "AL": "Albania",
         "MK": "North Macedonia", "BA": "Bosnia and Herzegovina", "BY": "Belarus", "PK": "Pakistan",
         "BD": "Bangladesh", "EG": "Egypt", "NG": "Nigeria", "KE": "Kenya", "CO": "Colombia", "PE": "Peru"}

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(os.environ.get("DV_OUT") or ROOT / "docs" / "sub")
UA = "Mozilla/5.0 (DigitalVPN collector)"
LINK_RE = re.compile(r"(?:vless|vmess|trojan)://[^\s\"'<>`]+", re.I)


# ----------------------------------------------------------------- helpers ---
def b64decode_loose(s: str) -> bytes:
    s = re.sub(r"\s+", "", s.strip()).replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=40) as r:
        text = r.read().decode("utf-8", "ignore")
    if "://" not in text[:2000]:
        try:
            text = b64decode_loose(text).decode("utf-8", "ignore")
        except Exception:
            pass
    return text


def flag_to_cc(text: str) -> str | None:
    chars = [c for c in text if 0x1F1E6 <= ord(c) <= 0x1F1FF]
    if len(chars) >= 2:
        return chr(ord(chars[0]) - 0x1F1E6 + 65) + chr(ord(chars[1]) - 0x1F1E6 + 65)
    return None


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip("[]"))
        return True
    except ValueError:
        return False


def is_cf(ip: str | None) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in CLOUDFLARE_NETS)
    except (TypeError, ValueError):
        return False


def bad_host(host: str) -> bool:
    if not host or host == "localhost" or " " in host:
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_reserved or ip.is_multicast
    except ValueError:
        return "." not in host


def white_sni(sni: str) -> bool:
    s = sni.lower().strip(".")
    return any(s == w.lstrip(".") or s.endswith("." + w.lstrip(".")) or (w.startswith(".") and s.endswith(w))
               for w in WHITE_SNI)


# ----------------------------------------------------------------- parsing ---
def parse(link: str) -> dict | None:
    scheme = link.split("://", 1)[0].lower()
    try:
        if scheme == "vmess":
            cfg = json.loads(b64decode_loose(link[8:].split("#", 1)[0]).decode("utf-8", "ignore"))
            host, port = str(cfg.get("add", "")).strip(), int(cfg.get("port", 0))
            sec = str(cfg.get("tls", "")).lower()
            net = str(cfg.get("net") or "tcp").lower()
            hh = str(cfg.get("host") or "").split(",")[0].strip()
            sni = str(cfg.get("sni") or hh or "").strip()
            core = {k: v for k, v in cfg.items() if k != "ps"}
            return dict(protocol="vmess", host=host, port=port, sec=sec, net=net, sni=sni, hh=hh,
                        insecure=str(cfg.get("allowInsecure", cfg.get("skip-cert-verify", ""))).lower() in ("1", "true"),
                        key="vmess|" + json.dumps(core, sort_keys=True, ensure_ascii=False),
                        old_remark=str(cfg.get("ps", "")), vmess=cfg)
        if scheme in ("vless", "trojan"):
            body, _, frag = link.partition("#")
            u = urllib.parse.urlsplit(body)
            host, port = u.hostname or "", u.port or 0
            q = dict(urllib.parse.parse_qsl(u.query))
            sec = q.get("security", "tls" if scheme == "trojan" else "none").lower()
            net = (q.get("type") or "tcp").lower()
            hh = q.get("host", "").split(",")[0].strip()
            sni = q.get("sni") or q.get("peer") or ""
            return dict(protocol=scheme, host=host, port=port, sec=sec, net=net, sni=sni, hh=hh,
                        insecure=q.get("allowInsecure", q.get("insecure", "0")) in ("1", "true"),
                        key=f"{scheme}|{body}", old_remark=urllib.parse.unquote(frag))
    except Exception:
        return None
    return None


def rewrite_address(link: str, info: dict, ip: str) -> str:
    """Point a CDN config at a clean Cloudflare IP, keeping SNI/host/path."""
    dom = info["sni"] or info["hh"] or info["host"]
    if info["protocol"] == "vmess":
        cfg = dict(info["vmess"])
        cfg["add"] = ip
        if not cfg.get("sni"):
            cfg["sni"] = dom
        if not cfg.get("host") and info["net"] in ("ws", "httpupgrade", "xhttp", "splithttp"):
            cfg["host"] = dom
        info["vmess"] = cfg
        enc = base64.b64encode(json.dumps(cfg, ensure_ascii=False, separators=(",", ":")).encode()).decode()
        return "vmess://" + enc
    body, _, frag = link.partition("#")
    u = urllib.parse.urlsplit(body)
    pairs = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
    keys = {k for k, _ in pairs}
    extra = []
    if not (dict(pairs).get("sni") or dict(pairs).get("peer")):
        pairs = [(k, v) for k, v in pairs if k != "sni"]
        extra.append(("sni", dom))
    if "host" not in keys and info["net"] in ("ws", "httpupgrade", "xhttp", "splithttp"):
        extra.append(("host", dom))
    query = u.query
    if extra:   # append only what was missing; every existing param stays byte-identical
        add = urllib.parse.urlencode(extra, quote_via=urllib.parse.quote)
        query = (query + "&" + add) if query else add
    userinfo = body.split("://", 1)[1].split("@", 1)[0]
    new = f"{info['protocol']}://{userinfo}@{ip}:{info['port']}{u.path}"
    if query:
        new += "?" + query
    return new + ("#" + frag if frag else "")


def with_remark(link: str, info: dict, remark: str) -> str:
    if info["protocol"] == "vmess":
        cfg = dict(info["vmess"])
        cfg["ps"] = remark
        return "vmess://" + base64.b64encode(json.dumps(cfg, ensure_ascii=False, separators=(",", ":")).encode()).decode()
    return link.split("#", 1)[0] + "#" + urllib.parse.quote(remark, safe="")


# ----------------------------------------------------------------- testing ---
_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE


async def resolve(host: str, sem) -> str | None:
    if is_ip(host):
        return host.strip("[]")
    async with sem:
        try:
            r = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host, None, family=socket.AF_INET), 4)
            return r[0][4][0]
        except Exception:
            return None


async def probe(host: str, port: int, sni: str, sem) -> float | None:
    async with sem:
        t0 = time.perf_counter()
        writer = None
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), TIMEOUT)
            lat = (time.perf_counter() - t0) * 1000
            await asyncio.wait_for(writer.start_tls(_SSL, server_hostname=sni if sni and not is_ip(sni) else None), TIMEOUT)
            return lat
        except Exception:
            return None
        finally:
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass


GEO_DB = ["https://cdn.jsdelivr.net/npm/@ip-location-db/geo-whois-asn-country/geo-whois-asn-country-ipv4-num.csv",
          "https://raw.githubusercontent.com/sapics/ip-location-db/main/geo-whois-asn-country/geo-whois-asn-country-ipv4-num.csv"]


def lookup_countries(ips: list[str]) -> dict[str, str]:
    """Country per IPv4 from a free offline IP-country table (fast, no rate limit)."""
    import bisect
    starts, ends, ccs = [], [], []
    for url in GEO_DB:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=60) as r:
                for line in r.read().decode().splitlines():
                    p = line.split(",")
                    if len(p) == 3 and p[0].isdigit():
                        starts.append(int(p[0])); ends.append(int(p[1])); ccs.append(p[2])
            if starts:
                break
        except Exception as e:
            print(f"  geo db failed {url}: {e}", file=sys.stderr)
    out: dict[str, str] = {}
    for ip in dict.fromkeys(i for i in ips if i):
        try:
            n = int(ipaddress.IPv4Address(ip))
        except ValueError:
            continue
        k = bisect.bisect_right(starts, n) - 1
        if k >= 0 and n <= ends[k]:
            out[ip] = ccs[k]
    print(f"[geo] {len(out)}/{len(set(ips))} IPs located")
    return out


def load_evidence() -> dict[str, dict]:
    """ip:port -> {'mobile': 'MCI'|..., } for endpoints reached from Iran recently."""
    try:
        req = urllib.request.Request(EVIDENCE_URL, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=40) as r:
            data = json.loads(r.read().decode("utf-8", "ignore")).get("endpoints", {})
    except Exception as e:
        print(f"[evidence] FAILED: {e}", file=sys.stderr)
        return {}
    cut = datetime.now(timezone.utc) - timedelta(days=EVIDENCE_DAYS)
    out = {}
    for ep, v in data.items():
        try:
            r = datetime.fromisoformat(str(v.get("reached", "")).replace("Z", "+00:00"))
        except ValueError:
            continue
        m = v.get("missed")
        try:
            if m and datetime.fromisoformat(m.replace("Z", "+00:00")) > r:
                continue
        except ValueError:
            pass
        if r >= cut:
            out[ep] = {"mobile": MOBILE_ASNS.get(v.get("asn", ""))}
    print(f"[evidence] {len(out)} endpoints reached from Iran in the last {EVIDENCE_DAYS} days")
    return out


# -------------------------------------------------------------------- main ---
# MCI heuristic (2026-12-13): the one config Mahrad confirmed on MCI is Reality+vision on 443 with
# its own obscure SNI. Big-brand decoy SNIs (apple, cloudflare, yahoo...) on unrelated IPs seem to be
# caught by MCI's SNI/IP checks, so rank those lower. Heuristic, not a proof.
BIG_SNI = re.compile(r"(^|\.)(apple|icloud|cloudflare|google|gstatic|youtube|microsoft|bing|yahoo|amazon|aws|speedtest|"
                     r"discord|zula|samsung|nvidia|intel|oracle|cisco|github|mozilla|vk|yandex|tgju|digikala|"
                     r"udemy|foxsports|nytimes|stackoverflow|wikipedia|whatsapp|instagram|facebook|telegram|refersion|"
                     r"tradingview|spotify|dl\.google|cdn77|akamai|fastly|ea|steam|sony|lovelive|hp)\.[a-z.]+$", re.I)

def mci_likely(x):
    l = x["link"]
    if x["info"].get("mobile") == "MCI":
        return True
    if x["info"]["port"] != 443 or "security=reality" not in l or "flow=xtls-rprx-vision" not in l:
        return False
    m = re.search(r"[?&]sni=([^&#]+)", l)
    return bool(m) and not BIG_SNI.search(urllib.parse.unquote(m.group(1)).lower())


async def main() -> int:
    links, iran_links = [], set()
    for url in SOURCES:
        try:
            found = LINK_RE.findall(fetch(url))
            print(f"[source] {len(found):6d}  {url}")
            links += found
            if url in IRAN_SOURCES:
                iran_links.update(l.strip() for l in found)
        except Exception as e:
            print(f"[source] FAILED {url}: {e}", file=sys.stderr)
    tg_links, tg_ops = set(), {}
    # configs Mahrad confirmed on MCI 4G: always candidates, ranked first
    try:
        mv = [l.strip() for l in (Path(__file__).resolve().parent.parent / "docs/sub/mci_verified.txt").read_text().splitlines()
              if LINK_RE.fullmatch(l.strip())]
    except Exception:
        mv = []
    print(f"[mci] {len(mv)} user-verified MCI configs")
    links = mv + links
    for l in mv:
        tg_ops[l] = "MCI"
    iran_links.update(mv)
    for ch in TG_CHANNELS:
        try:
            import html as _html
            raw = fetch(f"https://t.me/s/{ch}")
            found = []
            # one post at a time, so an operator named in the post text labels its links
            for post in raw.split('tgme_widget_message_text')[1:]:
                text = _html.unescape(re.sub(r"<br\s*/?>", "\n", post.split('tgme_widget_message_footer')[0]))
                text = re.sub(r"<[^>]+>", " ", text)
                for line in text.splitlines():
                    for l in LINK_RE.findall(line):
                        l = l.strip()
                        found.append(l)
                        for op, pat in OP_PATTERNS:
                            if pat.search(line.split(l)[0]) or (pat.search(text) and len(LINK_RE.findall(text)) <= 3):
                                tg_ops[l] = op
                                break
            print(f"[telegram] {len(found):4d}  {ch}  ({sum(1 for l in found if l in tg_ops)} operator-labelled)")
            links += found
            tg_links.update(found)
        except Exception as e:
            print(f"[telegram] FAILED {ch}: {e}", file=sys.stderr)
    evidence = load_evidence()

    seen, cands = set(), []
    for link in links:
        link = link.strip()
        info = parse(link)
        if not info or info["protocol"] not in PROTOCOLS or bad_host(info["host"]):
            continue
        if not (0 < info["port"] < 65536) or info["sec"] not in ("tls", "reality"):
            continue
        if info["key"] in seen:
            continue
        seen.add(info["key"])
        info["listed_iran"] = link in iran_links
        info["op"] = tg_ops.get(link)
        rk = urllib.parse.unquote(info.get("old_remark") or "")
        for op, pat in OP_PATTERNS:
            if not info["op"] and pat.search(rk):
                info["op"] = op
                break
        if info["op"]:
            info["listed_iran"] = True
        cands.append((link, info))
    print(f"[parse] {len(links)} raw -> {len(cands)} unique TLS/Reality candidates")

    # resolve hosts so we can spot Cloudflare and match Iran evidence by ip:port
    dsem = asyncio.Semaphore(200)
    hosts = list({i["host"] for _, i in cands})
    ips = dict(zip(hosts, await asyncio.gather(*(resolve(h, dsem) for h in hosts))))

    # classify: keep only Iran-friendly, mobile-friendly shapes
    kept, why = [], defaultdict(int)
    for link, info in cands:
        ip = ips.get(info["host"])
        if not ip:
            why["no_dns"] += 1
            continue
        info["ip"] = ip
        ev = evidence.get(f"{ip}:{info['port']}")
        info["iran"] = bool(ev) or info["listed_iran"]
        info["mobile"] = info.get("op") or (ev or {}).get("mobile")
        net, sec = info["net"], info["sec"]
        dom = info["sni"] or info["hh"] or ("" if is_ip(info["host"]) else info["host"])
        if info.get("op"):
            # posted as tested on an Iranian operator: keep exactly as published
            info["cls"] = "reality" if sec == "reality" else "tls443"
        elif sec == "tls" and net in CDN_NETS and info["port"] in CF_TLS_PORTS and is_cf(ip) \
                and dom and not is_ip(dom) and not dom.endswith(".workers.dev") and not dom.endswith(".pages.dev"):
            info["cls"] = "cdn"
        elif sec == "reality" and net in REALITY_NETS and info["sni"] and not is_ip(info["sni"]) \
                and (info["port"] == 443 or info["iran"]) and (white_sni(info["sni"]) or info["iran"]
                     or (info["port"] == 443 and "flow=xtls-rprx-vision" in link)):  # MCI type: own-domain SNI
            info["cls"] = "reality"
        elif sec == "tls" and info["iran"] and info["port"] in CF_TLS_PORTS and dom and not is_ip(dom):
            info["cls"] = "tls443"
        else:
            info["cls"] = "maybe_ir"   # allowed only if the server sits in Iran (checked after geo)
        why[info["cls"]] += 1
        kept.append((link, info))
    print(f"[classify] {dict(why)}")

    # Cloudflare configs: dial the clean IP Iranian operators allow, same SNI/host/path
    work = []
    for link, info in kept:
        if info["cls"] == "cdn":
            ip = CLEAN_IPS[0]
            link = rewrite_address(link, info, ip)
            info = dict(info, dial=ip, ep=(info["sni"] or info["hh"] or info["host"]).lower() + f":{info['port']}:{info['net']}")
        else:
            info = dict(info, dial=info["ip"], ep=f"{info['ip']}:{info['port']}")
        work.append((link, info))
    # one config per endpoint before testing (prefer Iran-evidenced copies)
    work.sort(key=lambda x: not x[1]["iran"])
    uniq, eps = [], set()
    for link, info in work:
        if info["ep"] in eps:
            continue
        eps.add(info["ep"])
        uniq.append((link, info))
    print(f"[dedupe] {len(uniq)} endpoints")

    # geo for non-CDN endpoints (decides Iran-located servers and balances countries)
    geo = lookup_countries([i["ip"] for _, i in uniq if i["cls"] != "cdn"])
    stage = []
    for link, info in uniq:
        g = geo.get(info["ip"]) if info["cls"] != "cdn" else None
        info["geo"] = g or flag_to_cc(info["old_remark"]) or ""
        if info["cls"] == "maybe_ir":
            if g != "IR":
                continue
            info["cls"] = "ir"
        elif g == "IR":
            info["cls"] = "ir"
        stage.append((link, info))
    print(f"[geo] {len(stage)} candidates; " +
          str(dict(sorted(defaultdict(int, {c: sum(1 for _, i in stage if i['cls'] == c) for c in ('cdn', 'reality', 'tls443', 'ir')}).items()))))

    sem = asyncio.Semaphore(CONCURRENCY)
    t0 = time.time()
    lat = await asyncio.gather(*(probe(i["dial"], i["port"], i["sni"] or i["hh"], sem) for _, i in stage))
    alive = [(l, link, info) for (link, info), l in zip(stage, lat) if l is not None]
    print(f"[tcp+tls] {len(alive)}/{len(stage)} reachable in {time.time() - t0:.0f}s")

    # all countries again (Mahrad 2026-12-13 17:00); MCI-type tested and ranked first
    print(f"[mci] {sum(1 for a in alive if mci_likely({'link': a[1], 'info': a[2]}))} MCI-type candidates reachable")
    # pick pass-1 set: Iran-evidenced first, then round-robin by guessed country
    by_cc = defaultdict(list)
    for a in sorted(alive, key=lambda a: (not a[2].get("op"), not mci_likely({"link": a[1], "info": a[2]}), not a[2]["iran"], a[2]["cls"] != "cdn", a[0] > SORT_LATENCY_MS, a[0])):
        by_cc["CDN" if a[2]["cls"] == "cdn" else (a[2]["geo"] or "?")].append(a)
    test, r = [], 0
    # countries that had fewer than 3 configs last run get extra test slots
    try:
        prev = json.load(open(Path(__file__).resolve().parent.parent / "docs/sub/configs.json"))
        prev_n = defaultdict(int)
        for x in prev.get("configs", []):
            prev_n[(x.get("country") or "").upper()] += 1
    except Exception:
        prev_n = defaultdict(int)
    thin = {c for c in by_cc if c not in ("CDN", "?") and prev_n[c] < 3}
    print(f"[thin] extra slots for {sorted(thin)}")
    order = sorted(by_cc, key=lambda c: (c not in thin and c != "HK", c))
    while len(test) < REAL_TEST_MAX and r < MAX_PER_TEST_COUNTRY:
        added = False
        for cc in order:
            # Cloudflare configs exit in many countries, so they get more slots; Mahrad asked for more Hong Kong
            k = 6 if cc == "CDN" else 4 if cc in thin else 2 if cc == "HK" else 1
            chunk = by_cc[cc][r * k:(r + 1) * k]
            test += chunk
            added = added or bool(chunk)
        if not added:
            break
        r += 1
    test = test[:REAL_TEST_MAX]
    print(f"[pass1] testing {len(test)} through Xray")

    from xraytest import test_links
    res1 = await test_links([l for _, l, _ in test])
    ok1 = [(a, r) for a, r in zip(test, res1) if r is not None]
    ir_hold = [a for a, r in zip(test, res1) if r is None and a[2]["cls"] == "ir"]
    print(f"[pass1] {len(ok1)} passed; {len(ir_hold)} Iran-located servers kept on TCP+TLS only")
    await asyncio.sleep(PASS2_DELAY)
    res2 = await test_links([a[1] for a, _ in ok1])
    final = []
    for (a, r1), r2 in zip(ok1, res2):
        if r2 is not None:
            final.append((a, min(r1[1], r2[1]), r2[2] or r1[2]))
    # Iran-located servers: re-check TCP+TLS a minute later
    ir_lat = await asyncio.gather(*(probe(a[2]["dial"], a[2]["port"], a[2]["sni"] or a[2]["hh"], sem) for a in ir_hold))
    final += [(a, 0.0, "IR") for a, l in zip(ir_hold, ir_lat) if l is not None]
    print(f"[pass2] {len(final)} passed twice")

    # country = where traffic exits (from Cloudflare trace through the config)
    rows = []
    for (lat_ms, link, info), mbps, exit_cc in final:
        cc = (exit_cc or ("IR" if info["cls"] == "ir" else info["geo"]) or "").upper()
        if info["cls"] == "ir" or (info["geo"] == "IR" and not exit_cc):
            cc = "IR"
        if not re.fullmatch(r"[A-Z]{2}", cc) or cc in ("XX", "T1"):
            continue
        rows.append(dict(lat=lat_ms, link=link, info=info, mbps=mbps, cc=cc))
    # speed floor 5 Mbps (Mahrad wants them fast); user-verified MCI configs always stay
    # ...but keep the 2 fastest per country so no country disappears (Mahrad wants every country)
    best = defaultdict(list)
    for x in sorted(rows, key=lambda x: -x["mbps"]):
        best[x["cc"]].append(x)
    keep_ids = {id(v) for lst in best.values() for v in lst[:2]}
    rows = [x for x in rows if x["mbps"] >= 5 or x["info"].get("mobile") == "MCI" or id(x) in keep_ids]
    rows.sort(key=lambda x: (x["info"]["mobile"] != "MCI", not mci_likely(x), not x["info"]["iran"], x["info"]["mobile"] is None, -x["mbps"]))

    # round-robin by country so every location gets configs
    by = defaultdict(list)
    for x in rows:
        by[x["cc"]].append(x)
    picked, r = [], 0
    while len(picked) < KEEP and r < PER_COUNTRY_MAX and any(len(v) > r for v in by.values()):
        for cc in sorted(by, key=lambda c: (-len(by[c]), c)):
            if r < len(by[cc]) and len(picked) < KEEP:
                picked.append(by[cc][r])
        r += 1
    picked.sort(key=lambda x: (x["info"]["mobile"] != "MCI", not mci_likely(x), not x["info"]["iran"], x["info"]["mobile"] is None, x["cc"], -x["mbps"]))

    if not picked:
        print("[done] nothing passed; keeping previous output", file=sys.stderr)
        return 1

    now = "%04d-%02d-%02dT%02d:%02d:%02dZ" % time.gmtime()[:6]
    out_links, meta = [], []
    for n, x in enumerate(picked, 1):
        info = x["info"]
        remark = f"{REMARK} #{n}"
        new = with_remark(x["link"], info, remark)
        out_links.append(new)
        row = {"protocol": info["protocol"], "transport": info["net"], "security": info["sec"],
               "kind": info["cls"], "latency_ms": round(x["lat"]), "remark": remark, "link": new,
               "country": x["cc"], "country_name": NAMES.get(x["cc"], x["cc"]),
               "mbps": round(x["mbps"], 1), "tested_at": now, "tested_twice": info["cls"] != "ir" or x["mbps"] > 0}
        if info["iran"]:
            row["iran_checked"] = True
        if info["mobile"]:
            row["iran_mobile"] = info["mobile"]
        if mci_likely(x):
            row["mci_likely"] = True
        meta.append(row)

    counts = defaultdict(int)
    for m in meta:
        counts[m["country"]] += 1
    OUT.mkdir(parents=True, exist_ok=True)
    raw = "\n".join(out_links) + "\n"
    (OUT / "sub-raw.txt").write_text(raw, encoding="utf-8")
    (OUT / "sub.txt").write_text(base64.b64encode(raw.encode()).decode() + "\n", encoding="ascii")
    mraw = "\n".join(m["link"] for m in meta if m.get("mci_likely")) + "\n"
    (OUT / "sub-mci-raw.txt").write_text(mraw, encoding="utf-8")
    (OUT / "sub-mci.txt").write_text(base64.b64encode(mraw.encode()).decode() + "\n", encoding="ascii")
    (OUT / "configs.json").write_text(json.dumps(
        {"updated_at": now, "count": len(meta), "countries": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
         "clean_ip": CLEAN_IPS[0], "configs": meta}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[done] {len(meta)} configs: {dict(counts)}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
