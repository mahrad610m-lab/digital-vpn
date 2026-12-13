"""Digital VPN own configs: VLESS + WebSocket + TLS through our Cloudflare Worker.
Builds variants (domain / clean Cloudflare IPs x Cloudflare TLS ports x fingerprints),
tests each with real traffic through Xray on the GitHub runner, keeps only the ones that pass.
Outputs the same files as collect.py so the site and plan maker keep working."""
import asyncio, base64, json, os, sys, time, urllib.parse
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import xraytest
from xraytest import test_links
# Workers cannot open sockets to Cloudflare IPs, so test with non-Cloudflare hosts
xraytest.SPEED_URL = "https://proof.ovh.net/files/10Mb.dat"
xraytest.TRACE_URLS = ["http://ip-api.com/line/?fields=countryCode"]

UUID = os.environ.get("DVPN_UUID", "dc9caf72-e856-4813-859f-fd3c6713dae0")
HOSTS = ["digitalvpn.dpdns.org", "edge.digitalvpn.dpdns.org", "c.digitalvpn.dpdns.org"]
ADDRS = [None, "188.114.97.6", "188.114.96.3", "104.16.0.1", "162.159.0.1"]  # None = the domain itself
PORTS = [443, 8443, 2053, 2083, 2087, 2096]
FPS = ["chrome", "firefox", "safari", "randomized"]
REMARK = "🆓 Free | Digital VPN"
OUT = Path(__file__).resolve().parent.parent / "docs/sub"


def link(host, addr, port, fp):
    q = {"encryption": "none", "security": "tls", "sni": host, "fp": fp, "alpn": "http/1.1",
         "type": "ws", "host": host, "path": "/?ed=2048"}
    return f"vless://{UUID}@{addr or host}:{port}?{urllib.parse.urlencode(q)}"


def variants():
    seen, out = set(), []
    i = 0
    for port in PORTS:
        for addr in ADDRS:
            for h in HOSTS:
                fp = FPS[i % len(FPS)]; i += 1
                l = link(h, addr, port, fp)
                if l not in seen:
                    seen.add(l); out.append((l, h, addr, port, fp))
    return out


async def main():
    vs = variants()
    print(f"[own] {len(vs)} variants")
    res = await test_links([v[0] for v in vs])
    bad = await test_links([vs[0][0].replace(UUID, "11111111-2222-3333-4444-555555555555")])
    if bad[0] is not None:
        print("[own] WARNING: wrong UUID also passed; results not trustworthy", file=sys.stderr)
        return 1
    ok = [(v, r) for v, r in zip(vs, res) if r]
    print(f"[own] {len(ok)}/{len(vs)} passed")
    if not ok:
        print("[own] nothing passed; keeping previous output", file=sys.stderr)
        return 1
    # domain-addressed first, then clean IPs; port 443 first; fastest first
    ok.sort(key=lambda x: (x[0][2] is not None, x[0][3] != 443, -x[1][1]))
    now = "%04d-%02d-%02dT%02d:%02d:%02dZ" % time.gmtime()[:6]
    meta, links = [], []
    for n, ((l, h, addr, port, fp), (lat, mbps, cc)) in enumerate(ok, 1):
        remark = f"{REMARK} #{n}"
        full = l + "#" + urllib.parse.quote(remark, safe="")
        links.append(full)
        meta.append({"protocol": "vless", "transport": "ws", "security": "tls", "kind": "own",
                     "latency_ms": round(lat), "remark": remark, "link": full,
                     "country": "GL", "country_name": "Global", "exit_seen_from_runner": cc,
                     "address": addr or h, "port": port, "sni": h, "fp": fp,
                     "mbps": round(mbps, 1), "tested_at": now, "own": True, "mci_likely": True})
    raw = "\n".join(links) + "\n"
    OUT.mkdir(parents=True, exist_ok=True)
    for name in ("sub", "sub-mci"):
        (OUT / f"{name}-raw.txt").write_text(raw, encoding="utf-8")
        (OUT / f"{name}.txt").write_text(base64.b64encode(raw.encode()).decode() + "\n", encoding="ascii")
    (OUT / "configs.json").write_text(json.dumps(
        {"updated_at": now, "count": len(meta), "countries": {"GL": len(meta)}, "own": True,
         "clean_ip": "188.114.97.6", "configs": meta}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[own] wrote {len(meta)} configs")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
