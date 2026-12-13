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
  let remote = null, first = true;
  const queue = [];
  const early0 = b64ToBuf(early);
  const onData = async (data) => {
    const buf = new Uint8Array(data);
    if (!first) { if (remote) { const w = remote.writable.getWriter(); await w.write(buf); w.releaseLock(); } else queue.push(buf); return; }
    first = false;
    if (buf.length < 24 || fmtUuid(buf.slice(1, 17)) !== uuid) { ws.close(1008, 'auth'); return; }
    const optLen = buf[17];
    let p = 18 + optLen;
    const cmd = buf[p++];
    if (cmd !== 1) { ws.close(1003, 'tcp only'); return; }
    const port = (buf[p] << 8) | buf[p + 1]; p += 2;
    const atype = buf[p++];
    let host = '';
    if (atype === 1) { host = buf.slice(p, p + 4).join('.'); p += 4; }
    else if (atype === 2) { const l = buf[p++]; host = new TextDecoder().decode(buf.slice(p, p + l)); p += l; }
    else if (atype === 3) { const parts = []; for (let i = 0; i < 8; i++) parts.push(((buf[p + i*2] << 8) | buf[p + i*2 + 1]).toString(16)); host = `[${parts.join(':')}]`; p += 16; }
    else { ws.close(1003, 'atype'); return; }
    const payload = buf.slice(p);
    const header = new Uint8Array([buf[0], 0]);
    const open = async (h) => {
      const s = connect({ hostname: h, port });
      const w = s.writable.getWriter();
      if (payload.length) await w.write(payload);
      for (const q of queue) await w.write(q);
      queue.length = 0;
      w.releaseLock();
      return s;
    };
    try { remote = await open(host); } catch (e) { if (proxyIP) remote = await open(proxyIP); else { ws.close(1011, 'connect'); return; } }
    let sentHeader = false, got = false;
    remote.readable.pipeTo(new WritableStream({
      write(chunk) {
        got = true;
        if (!sentHeader) { const c = new Uint8Array(header.length + chunk.length); c.set(header); c.set(chunk, header.length); ws.send(c); sentHeader = true; }
        else ws.send(chunk);
      },
      close() { try { ws.close(); } catch {} },
    })).catch(() => { try { ws.close(); } catch {} });
  };
  if (early0) onData(early0.buffer);
  ws.addEventListener('message', e => onData(e.data));
  ws.addEventListener('close', () => { try { remote && remote.close(); } catch {} });
  ws.addEventListener('error', () => { try { remote && remote.close(); } catch {} });
}
