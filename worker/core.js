import { connect } from 'cloudflare:sockets';

export default {
  async fetch(request, env) {
    const uuid = (env.UUID || '').toLowerCase();
    const url = new URL(request.url);
    if (request.headers.get('Upgrade') !== 'websocket') {
      if (url.pathname === '/health') return new Response('ok');
      return new Response('ok', { status: 200 });
    }
    const pair = new WebSocketPair();
    const [client, ws] = Object.values(pair);
    ws.accept();
    handle(ws, uuid, request.headers.get('sec-websocket-protocol') || '', env.PROXYIP || '');
    return new Response(null, { status: 101, webSocket: client });
  },
};

function b64ToBuf(s) {
  if (!s) return null;
  try { s = s.replace(/-/g, '+').replace(/_/g, '/'); const b = atob(s); const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; } catch { return null; }
}
function hex(b) { return [...b].map(x => x.toString(16).padStart(2, '0')).join(''); }
function fmtUuid(b) { const h = hex(b); return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`; }

function handle(ws, uuid, early, proxyIP) {
  let writer = null, remote = null, first = true, udp = null;
  let chain = Promise.resolve();
  const early0 = b64ToBuf(early);
  const process = async (data) => {
    const buf = new Uint8Array(data);
    if (!first) { if (udp) await udp(buf); else if (writer) await writer.write(buf); return; }
    first = false;
    if (buf.length < 24 || fmtUuid(buf.slice(1, 17)) !== uuid) { ws.close(1008, 'auth'); return; }
    const optLen = buf[17];
    let p = 18 + optLen;
    const cmd = buf[p++];
    const isUdp = cmd === 2;
    if (cmd !== 1 && !isUdp) { ws.close(1003, 'cmd'); return; }
    const port = (buf[p] << 8) | buf[p + 1]; p += 2;
    const atype = buf[p++];
    let host = '';
    if (atype === 1) { host = buf.slice(p, p + 4).join('.'); p += 4; }
    else if (atype === 2) { const l = buf[p++]; host = new TextDecoder().decode(buf.slice(p, p + l)); p += l; }
    else if (atype === 3) { const parts = []; for (let i = 0; i < 8; i++) parts.push(((buf[p + i*2] << 8) | buf[p + i*2 + 1]).toString(16)); host = `[${parts.join(':')}]`; p += 16; }
    else { ws.close(1003, 'atype'); return; }
    const payload = buf.slice(p);
    const header = new Uint8Array([buf[0], 0]);
    if (isUdp) {
      if (port !== 53) { ws.close(1003, 'udp53 only'); return; }
      udp = makeDns(ws, header);
      if (payload.length) await udp(payload);
      return;
    }
    try { remote = connect({ hostname: host, port }); await remote.opened; }
    catch (e) { if (!proxyIP) { ws.close(1011, 'connect'); return; } remote = connect({ hostname: proxyIP, port }); }
    writer = remote.writable.getWriter();
    if (payload.length) await writer.write(payload);
    let sentHeader = false;
    remote.readable.pipeTo(new WritableStream({
      write(chunk) {
        if (!sentHeader) { const c = new Uint8Array(header.length + chunk.length); c.set(header); c.set(chunk, header.length); ws.send(c); sentHeader = true; }
        else ws.send(chunk);
      },
      close() { try { ws.close(); } catch {} },
    })).catch(() => { try { ws.close(); } catch {} });
  };
  const onData = (d) => { chain = chain.then(() => process(d)).catch(() => { try { ws.close(); } catch {} }); };
  if (early0 && early0.length) onData(early0.buffer);
  ws.addEventListener('message', e => onData(e.data));
  ws.addEventListener('close', () => { try { remote && remote.close(); } catch {} });
  ws.addEventListener('error', () => { try { remote && remote.close(); } catch {} });
}

// DNS over UDP (VLESS cmd 2, port 53) answered via DNS-over-HTTPS
function makeDns(ws, header) {
  let sentHeader = false, pending = new Uint8Array(0);
  return async (chunk) => {
    const b = new Uint8Array(pending.length + chunk.length); b.set(pending); b.set(chunk, pending.length);
    let i = 0;
    while (i + 2 <= b.length) {
      const len = (b[i] << 8) | b[i + 1];
      if (i + 2 + len > b.length) break;
      const q = b.slice(i + 2, i + 2 + len); i += 2 + len;
      try {
        const r = await fetch('https://1.1.1.1/dns-query', { method: 'POST', headers: { 'content-type': 'application/dns-message', accept: 'application/dns-message' }, body: q });
        const a = new Uint8Array(await r.arrayBuffer());
        const pre = sentHeader ? 0 : header.length;
        const out = new Uint8Array(pre + 2 + a.length);
        if (!sentHeader) { out.set(header); sentHeader = true; }
        out[pre] = a.length >> 8; out[pre + 1] = a.length & 255; out.set(a, pre + 2);
        if (ws.readyState === 1) ws.send(out);
      } catch (e) {}
    }
    pending = b.slice(i);
  };
}
