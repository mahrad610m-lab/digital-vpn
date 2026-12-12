#!/usr/bin/env python3
"""Real traffic test: route an HTTPS request through each config with Xray core.

A config passes only if a request to TEST_URL through it returns 204, which
proves the server is alive and the config's keys/UUID/transport are correct.
(It cannot prove the server is reachable from inside Iran.)
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import tempfile
import time
import urllib.parse
from pathlib import Path

TEST_URL = "https://www.youtube.com/generate_204"   # must reach YouTube
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=3000000"
SPEED_TIMEOUT = 15
MIN_MBPS = 3.0
SOCIAL_URLS = [  # every one must answer through the config
    "https://www.tiktok.com/",
    "https://web.whatsapp.com/",
    "https://www.instagram.com/",
]
SOCIAL_TIMEOUT = 10
TRACE_URLS = ["https://www.cloudflare.com/cdn-cgi/trace", "http://ip-api.com/line/?fields=countryCode"]
REQ_TIMEOUT = 10          # seconds per proxied request
BATCH = 40                # outbounds per Xray process
PARALLEL_BATCHES = 8
INNER = 20                # parallel speed/social checks per Xray process
BASE_PORT = 21000


def _b64(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _alpn(v):
    return [a for a in str(v).split(",") if a] if v else None


def _stream(net, sec, q, host_hdr, path, sni):
    net = (net or "tcp").lower()
    if net in ("splithttp",):
        net = "xhttp"
    if net == "h2":
        net = "http"
    st = {"network": net}
    if net == "ws":
        ws = {"path": path or "/"}
        if host_hdr:
            ws["host"] = host_hdr
        st["wsSettings"] = ws
    elif net == "grpc":
        st["grpcSettings"] = {"serviceName": q.get("serviceName", path or ""),
                              "multiMode": q.get("mode") == "multi"}
    elif net == "httpupgrade":
        st["httpupgradeSettings"] = {"path": path or "/", "host": host_hdr or ""}
    elif net == "xhttp":
        x = {"path": path or "/", "mode": q.get("mode", "auto")}
        if host_hdr:
            x["host"] = host_hdr
        st["xhttpSettings"] = x
    elif net == "http":
        st["httpSettings"] = {"path": path or "/", "host": [host_hdr] if host_hdr else []}
    elif net == "tcp" and q.get("headerType") == "http":
        st["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": [path or "/"], "headers": {"Host": [host_hdr]} if host_hdr else {}}}}
    sec = (sec or "none").lower()
    if sec == "tls":
        # test exactly what the phone will do: skip certificate checks only if the link says so
        t = {"serverName": sni or "", "allowInsecure": bool(q.get("_insecure"))}
        if q.get("fp"):
            t["fingerprint"] = q["fp"]
        if _alpn(q.get("alpn")):
            t["alpn"] = _alpn(q["alpn"])
        st["security"] = "tls"
        st["tlsSettings"] = t
    elif sec == "reality":
        st["security"] = "reality"
        st["realitySettings"] = {"serverName": sni or "", "fingerprint": q.get("fp") or "chrome",
                                 "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""),
                                 "spiderX": q.get("spx", "")}
    return st


def outbound(link: str, tag: str) -> dict | None:
    """Convert a share link to an Xray outbound. None if unsupported."""
    scheme = link.split("://", 1)[0].lower()
    try:
        if scheme == "vmess":
            c = json.loads(_b64(link[8:].split("#", 1)[0]).decode("utf-8", "ignore"))
            q = {"fp": c.get("fp", ""), "alpn": c.get("alpn", ""), "headerType": c.get("type", ""),
                 "serviceName": c.get("path", ""), "mode": c.get("mode", ""),
                 "_insecure": str(c.get("allowInsecure", c.get("skip-cert-verify", ""))).lower() in ("1", "true")}
            sec = "tls" if str(c.get("tls", "")).lower() == "tls" else "none"
            st = _stream(c.get("net"), sec, q, c.get("host", ""), c.get("path", ""),
                         c.get("sni") or c.get("host") or "")
            return {"tag": tag, "protocol": "vmess", "streamSettings": st, "settings": {"vnext": [{
                "address": c["add"], "port": int(c["port"]), "users": [{
                    "id": c["id"], "alterId": int(c.get("aid", 0) or 0),
                    "security": c.get("scy") or "auto"}]}]}}
        if scheme in ("vless", "trojan"):
            u = urllib.parse.urlsplit(link.split("#", 1)[0])
            q = dict(urllib.parse.parse_qsl(u.query))
            q["_insecure"] = q.get("allowInsecure", q.get("insecure", "0")) in ("1", "true")
            user = urllib.parse.unquote(u.username or "")
            sec = q.get("security", "tls" if scheme == "trojan" else "none")
            sni = q.get("sni") or q.get("peer") or ""
            st = _stream(q.get("type"), sec, q, q.get("host", ""),
                         urllib.parse.unquote(q.get("path", "")), sni)
            if scheme == "vless":
                usr = {"id": user, "encryption": q.get("encryption", "none") or "none"}
                if q.get("flow"):
                    usr["flow"] = q["flow"]
                s = {"vnext": [{"address": u.hostname, "port": u.port, "users": [usr]}]}
            else:
                s = {"servers": [{"address": u.hostname, "port": u.port, "password": user}]}
            return {"tag": tag, "protocol": scheme, "settings": s, "streamSettings": st}
    except Exception:
        return None
    return None


def _config(obs: list[dict], base: int) -> dict:
    inb, rules = [], []
    for i, ob in enumerate(obs):
        it = f"in{i}"
        inb.append({"tag": it, "listen": "127.0.0.1", "port": base + i, "protocol": "socks",
                    "settings": {"udp": False}})
        rules.append({"type": "field", "inboundTag": [it], "outboundTag": ob["tag"]})
    return {"log": {"loglevel": "none"}, "inbounds": inb, "outbounds": obs,
            "routing": {"rules": rules}}


async def _valid(xray: str, ob: dict, sem) -> bool:
    async with sem:
        d = tempfile.mkdtemp()
        p = Path(d) / "c.json"
        p.write_text(json.dumps(_config([ob], 1)))
        try:
            pr = await asyncio.create_subprocess_exec(xray, "run", "-test", "-c", str(p),
                                                      stdout=asyncio.subprocess.DEVNULL,
                                                      stderr=asyncio.subprocess.DEVNULL)
            return await asyncio.wait_for(pr.wait(), 20) == 0
        except Exception:
            return False
        finally:
            shutil.rmtree(d, ignore_errors=True)


async def _curl(port: int) -> float | None:
    pr = await asyncio.create_subprocess_exec(
        "curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{time_total}",
        "-m", str(REQ_TIMEOUT), "--socks5-hostname", f"127.0.0.1:{port}", TEST_URL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await pr.communicate()
    try:
        code, t = out.decode().split()
        return float(t) * 1000 if code == "204" else None
    except Exception:
        return None


async def _speed(port: int, sem) -> float:
    async with sem:
        pr = await asyncio.create_subprocess_exec(
            "curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{speed_download}",
            "-m", str(SPEED_TIMEOUT), "--socks5-hostname", f"127.0.0.1:{port}", SPEED_URL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await pr.communicate()
        try:
            code, bps = out.decode().split()
            return float(bps) * 8 / 1e6 if code == "200" else 0.0
        except Exception:
            return 0.0


async def _social(port: int, sem) -> bool:
    async def one(url):
        pr = await asyncio.create_subprocess_exec(
            "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-A", "Mozilla/5.0",
            "-m", str(SOCIAL_TIMEOUT), "--socks5-hostname", f"127.0.0.1:{port}", url,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await pr.communicate()
        code = out.decode().strip()
        return code.isdigit() and 200 <= int(code) < 500
    async with sem:
        return all(await asyncio.gather(*(one(u) for u in SOCIAL_URLS)))


async def _trace(port: int, sem) -> str:
    """Country the traffic exits from, as the internet sees it."""
    async with sem:
        for url in TRACE_URLS:
            pr = await asyncio.create_subprocess_exec(
                "curl", "-s", "-m", "8", "--socks5-hostname", f"127.0.0.1:{port}", url,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            out, _ = await pr.communicate()
            t = out.decode("utf-8", "ignore")
            for line in t.splitlines():
                line = line.strip()
                if line.startswith("loc="):
                    return line[4:].upper()
                if len(line) == 2 and line.isalpha():
                    return line.upper()
        return ""


async def _batch(xray: str, obs: list[dict], base: int, slot) -> list:
    async with slot:
        d = tempfile.mkdtemp()
        p = Path(d) / "c.json"
        p.write_text(json.dumps(_config(obs, base)))
        pr = await asyncio.create_subprocess_exec(xray, "run", "-c", str(p),
                                                  stdout=asyncio.subprocess.DEVNULL,
                                                  stderr=asyncio.subprocess.DEVNULL)
        try:
            await asyncio.sleep(1.5)
            if pr.returncode is not None:
                return [None] * len(obs)
            lat = await asyncio.gather(*(_curl(base + i) for i in range(len(obs))))
            sem = asyncio.Semaphore(INNER)
            spd = await asyncio.gather(*((_speed(base + i, sem) if l is not None else asyncio.sleep(0, 0.0))
                                         for i, l in enumerate(lat)))
            ok = [l is not None and sp >= MIN_MBPS for l, sp in zip(lat, spd)]
            soc = await asyncio.gather(*((_social(base + i, sem) if o else asyncio.sleep(0, False))
                                         for i, o in enumerate(ok)))
            cc = await asyncio.gather(*((_trace(base + i, sem) if o and so else asyncio.sleep(0, ""))
                                        for i, (o, so) in enumerate(zip(ok, soc))))
            return [(l, sp, c) if o and so else None for l, sp, o, so, c in zip(lat, spd, ok, soc, cc)]
        finally:
            if pr.returncode is None:
                pr.kill()
                await pr.wait()
            shutil.rmtree(d, ignore_errors=True)


async def test_links(links: list[str], xray: str | None = None) -> list:
    """Per link: (request ms, download Mbps, exit country) if it reached YouTube and was fast enough, else None."""
    xray = xray or os.environ.get("XRAY") or shutil.which("xray")
    if not xray:
        raise RuntimeError("xray binary not found (set XRAY)")
    obs = [outbound(l, f"o{i}") for i, l in enumerate(links)]
    vsem = asyncio.Semaphore(16)
    ok = await asyncio.gather(*((_valid(xray, o, vsem) if o else asyncio.sleep(0, False)) for o in obs))
    idx = [i for i, v in enumerate(ok) if v]
    print(f"[xray] {len(idx)}/{len(links)} configs parse in Xray")
    res: list = [None] * len(links)
    slot = asyncio.Semaphore(PARALLEL_BATCHES)
    t0 = time.time()
    chunks = [idx[i:i + BATCH] for i in range(0, len(idx), BATCH)]
    outs = await asyncio.gather(*(_batch(xray, [obs[j] for j in ch], BASE_PORT + k * 100, slot)
                                  for k, ch in enumerate(chunks)))
    for ch, out in zip(chunks, outs):
        for j, r in zip(ch, out):
            res[j] = r
    print(f"[xray] {sum(r is not None for r in res)} passed YouTube, TikTok, WhatsApp, Instagram + speed test in {time.time() - t0:.0f}s")
    return res
