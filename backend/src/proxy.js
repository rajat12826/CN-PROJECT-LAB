/**
 * HTTP/HTTPS Proxy Gateway
 * - HTTP: transparent, full request + response body captured
 * - HTTPS: MITM (if MITM enabled) or passthrough tunnel
 */

import http from 'http';
import net  from 'net';
import zlib from 'zlib';
import { bus }  from './bus.js';
import { scan } from './threat.js';

let uid = 0;
function nextId() { return `p_${(++uid).toString(36)}`; }

const MAX_BODY = 64 * 1024;
const TEXT_TYPES = ['text/', 'application/json', 'application/xml',
  'application/javascript', '+json', '+xml', 'application/x-www-form-urlencoded'];

function isText(ct = '') { return TEXT_TYPES.some(t => ct.includes(t)); }

function safeHeaders(h = {}) {
  const r = { ...h };
  if (r.authorization)          r.authorization          = '[REDACTED]';
  if (r['proxy-authorization']) r['proxy-authorization'] = '[REDACTED]';
  if (r.cookie)                 r.cookie                 = `[${((r.cookie.match(/=/g))||[]).length+1} cookie(s)]`;
  if (r['set-cookie'])          r['set-cookie']          = '[REDACTED]';
  return r;
}

function decodeBody(buf, enc = '') {
  if (!buf || !buf.length) return '';
  const b = buf.slice(0, MAX_BODY);
  try {
    if (enc === 'gzip')    return zlib.gunzipSync(b).toString('utf8');
    if (enc === 'deflate') return zlib.inflateSync(b).toString('utf8');
    if (enc === 'br')      return zlib.brotliDecompressSync(b).toString('utf8');
    return b.toString('utf8');
  } catch { return `[binary/decode-error – ${buf.length} B]`; }
}

// ── HTTP ──────────────────────────────────────────────────────────
function handleHttp(clientReq, clientRes) {
  if (clientReq.method === 'CONNECT') return;
  const { method, url, headers } = clientReq;

  const start = Date.now();

  let target;
  try   { target = new URL(url); }
  catch { target = new URL(url, `http://${headers.host || 'unknown'}`); }

  const host   = target.hostname || 'unknown';
  const path   = (target.pathname || '/') + (target.search || '');
  const threat = scan(host, path);

  const reqChunks = [];
  clientReq.on('data', c => reqChunks.push(c));
  clientReq.on('error', () => {});

  clientReq.on('end', () => {
    const reqBuf  = Buffer.concat(reqChunks);
    const reqCT   = headers['content-type'] || '';
    const reqBody = isText(reqCT) ? decodeBody(reqBuf, headers['content-encoding'] || '') : (reqBuf.length ? `[binary ${reqBuf.length} B]` : '');

    bus.emit('packet', {
      id: nextId(), ts: new Date().toISOString(),
      proto: 'HTTP', dir: 'REQUEST', method, host, path,
      status: null, size: reqBuf.length, duration: null,
      headers: safeHeaders(headers),
      body: reqBody.slice(0, 8000), bodyTrunc: reqBody.length > 8000, threat,
    });

    const opts = {
      hostname: host, port: Number(target.port) || 80,
      path, method, headers, timeout: 20_000,
    };

    const proxyReq = http.request(opts, proxyRes => {
      clientRes.writeHead(proxyRes.statusCode, proxyRes.headers);

      const resChunks = [];
      proxyRes.on('data', c => { resChunks.push(c); clientRes.write(c); });
      proxyRes.on('end', () => {
        clientRes.end();
        const resBuf  = Buffer.concat(resChunks);
        const resCT   = proxyRes.headers['content-type'] || '';
        const resEnc  = proxyRes.headers['content-encoding'] || '';
        const resBody = isText(resCT) ? decodeBody(resBuf, resEnc) : (resBuf.length ? `[binary ${resBuf.length} B]` : '');

        bus.emit('packet', {
          id: nextId(), ts: new Date().toISOString(),
          proto: 'HTTP', dir: 'RESPONSE', method, host, path,
          status: proxyRes.statusCode, size: resBuf.length, duration: Date.now() - start,
          headers: safeHeaders(proxyRes.headers),
          body: resBody.slice(0, 8000), bodyTrunc: resBody.length > 8000, threat,
        });
      });
      proxyRes.on('error', () => {});
    });

    proxyReq.on('error', err => {
      if (!clientRes.headersSent) { clientRes.writeHead(502); clientRes.end('Proxy error: ' + err.message); }
      bus.emit('packet', {
        id: nextId(), ts: new Date().toISOString(),
        proto: 'HTTP', dir: 'ERROR', method, host, path,
        status: 502, size: 0, duration: Date.now() - start,
        headers: {}, body: err.message, threat,
      });
    });

    if (reqBuf.length) proxyReq.write(reqBuf);
    proxyReq.end();
  });
}

// ── HTTPS (Transparent passthrough) ───────────────────────────────
function handleConnectTransparent(req, clientSocket, head) {
  const [host, portStr] = (req.url || '').split(':');
  const port = parseInt(portStr) || 443;
  const start = Date.now();
  const threat = scan(host);

  // Emit TUNNEL OPEN
  const pktId = nextId();
  bus.emit('packet', {
    id: pktId, ts: new Date().toISOString(),
    proto: 'HTTPS', dir: 'TUNNEL', method: 'CONNECT', host, path: '[transparent tunnel opened]',
    status: 200, size: 0, duration: 0,
    headers: { 'x-tunnel': 'Transparent passthrough (no decryption)' },
    body: '', threat,
  });

  const originSocket = net.connect(port, host, () => {
    clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-Agent: ProxyGateway/1.0\r\n\r\n');
    if (head && head.length) originSocket.write(head);
    clientSocket.pipe(originSocket);
    originSocket.pipe(clientSocket);
  });

  let bytesIn = 0, bytesOut = 0;
  clientSocket.on('data', c => { bytesIn += c.length; });
  originSocket.on('data', c => { bytesOut += c.length; });

  const cleanup = () => {
    const duration = Date.now() - start;
    if (bytesIn + bytesOut > 0) {
      bus.emit('packet', {
        id: nextId(), ts: new Date().toISOString(),
        proto: 'HTTPS', dir: 'CLOSE', method: 'CONNECT', host, path: '[tunnel closed]',
        status: 200, size: bytesIn + bytesOut, duration,
        headers: { 'bytes-in': bytesIn, 'bytes-out': bytesOut },
        body: `Total transfer: ${(bytesIn + bytesOut).toLocaleString()} B`, threat,
      });
    }
    try { clientSocket.destroy(); } catch {}
    try { originSocket.destroy(); } catch {}
  };

  originSocket.on('error', err => {
    bus.emit('packet', {
      id: nextId(), ts: new Date().toISOString(),
      proto: 'HTTPS', dir: 'ERROR', method: 'CONNECT', host, path: '[tunnel error]',
      status: 502, size: 0, duration: Date.now() - start,
      headers: {}, body: err.message, threat,
    });
    cleanup();
  });

  clientSocket.on('error', cleanup);
  clientSocket.on('end', cleanup);
  originSocket.on('end', cleanup);
}

// ── Export ────────────────────────────────────────────────────────
export function startProxy(port) {
  const server = http.createServer(handleHttp);
  server.on('connect', handleConnectTransparent);
  server.listen(port, '0.0.0.0', () => console.log(`[proxy] Transparent proxy listening on 0.0.0.0:${port}`));
  server.on('error', err => console.error('[proxy]', err.message));
  return server;
}

