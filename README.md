# Digital VPN

Free V2Ray configs (VLESS, VMess, Trojan, Shadowsocks), tested every hour, served as a static GitHub Pages site.

## How it works

- `scripts/collect.py` pulls public subscription lists (see `SOURCES` at the top), dedupes the links, checks each server with a TCP connect plus a TLS handshake where the config uses TLS/Reality (3 s timeout, run concurrently), keeps the 100 fastest and renames them `🆓 Free | Digital VPN #N`.
- Output goes to `docs/sub/`:
  - `sub.txt` — base64 subscription (paste this URL into your app)
  - `sub-raw.txt` — plain links, one per line
  - `configs.json` — data for the website
- `.github/workflows/update.yml` runs the collector every hour (and on demand) and commits changes to `docs/sub/`.
- `docs/index.html` is the site: free configs with copy buttons and a QR code, a plan builder preview (plans coming soon), and setup guides. No trackers, no external scripts.

## Setup

1. Push this repo to GitHub.
2. Settings → Pages → Deploy from branch → `main` / `docs`.
3. Settings → Actions → General → Workflow permissions → Read and write.
4. Actions → "Update free configs" → Run workflow.

Subscription link: `https://<user>.github.io/<repo>/sub/sub.txt`

Run locally: `python3 scripts/collect.py` (Python 3.9+, standard library only).

## Note

A reachability check proves the server answers, not that the proxy fully works. Free servers are run by third parties; don't trust them with sensitive data.
