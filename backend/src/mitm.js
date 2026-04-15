/**
 * HTTPS MITM proxy module.
 *
 * Flow:
 *  1. Client sends  CONNECT hostname:443  to our proxy
 *  2. We reply  200 Connection Established
 *  3. We pipe the raw client socket into a local HTTPS server bound to 127.0.0.1
 *  4. That internal HTTPS server (SNI-aware) terminates TLS using our fake cert
 *  5. We get a normal plaintext HTTP request + response → log headers + body
 *  6. We re-encrypt and forward to the real origin server
 *
 * The user must install /ca.crt (served by the dashboard) to trust our certs.
 */

import https from 'https';
import http  from 'http';
import net   from 'net';
import tls   from 'tls';
import zlib  from 'zlib';
import { getSecureContext, getCert, getCACertPem } from './ca.js';
import { bus } from './bus.js';
import { scan } from './threat.js';

let uid = 1000;
function nextId() { return `m_${(++uid).toString(36)}`; }

// Limits for body capture
const MAX_BODY_BYTES = 64 * 1024; // 64 KB

const TEXT_TYPES = [
  'text/', 'application/json', 'application/xml', 'application/javascript',
  'application/x-www-form-urlencoded', '+json', '+xml',
];

function isTextContent(ct = '') {
  return TEXT_TYPES.some(t => ct.includes(t));
}

function safeHeaders(raw = {}) {
  const h = { ...raw };
  if (h.authorization)          h.authorization          = '[REDACTED]';
  if (h['proxy-authorization']) h['proxy-authorization'] = '[REDACTED]';
  if (h.cookie)                 h.cookie                 = `[${((h.cookie.match(/=/g)) || []).length + 1} cookie(s)]`;
  if (h['set-cookie'])          h['set-cookie']          = '[REDACTED]';
  return h;
}

async function decodeBody(buffer, encoding = '') {
  if (!buffer || buffer.length === 0) return '';
  const buf = buffer.slice(0, MAX_BODY_BYTES);
  try {
    if (encoding === 'gzip')    return zlib.gunzipSync(buf).toString('utf8');
    if (encoding === 'deflate') return zlib.inflateSync(buf).toString('utf8');
    if (encoding === 'br')      return zlib.brotliDecompressSync(buf).toString('utf8');
    return buf.toString('utf8');
  } catch {
    return `[binary / decode error – ${buffer.length} bytes]`;
  }
}

// ── Internal HTTPS interception server ────────────────────────────
let mitmPort = null;
let mitmServer = null;

export function initMitm() {
  if (mitmServer) return;

  mitmServer = https.createServer(
    {
      SNICallback: (servername, cb) => {
        cb(null, getSecureContext(servername));
      },
      // Now safe because initMitm() is called after initCA() in index.js
      ...getCert('localhost'),
    },
    handleDecryptedRequest,
  );

  mitmServer.listen(0, '127.0.0.1', () => {
    mitmPort = mitmServer.address().port;
    console.log(`[mitm] Internal TLS interception server on 127.0.0.1:${mitmPort}`);
  });

  mitmServer.on('error', err => console.error('[mitm] server error:', err.message));
}


// ── Handle decrypted HTTPS request ────────────────────────────────
async function handleDecryptedRequest(req, res) {
  const hostname = req.socket.servername || req.headers.host?.split(':')[0] || 'unknown';
  const path     = req.url || '/';
  const method   = req.method;
  const startedAt = Date.now();
  const threat   = scan(hostname, path);

  // Capture request body
  const reqChunks = [];
  req.on('data', c => reqChunks.push(c));
  await new Promise(r => req.on('end', r));
  const reqBodyBuf = Buffer.concat(reqChunks);
  const reqCT      = req.headers['content-type'] || '';
  const reqBodyStr = isTextContent(reqCT)
    ? await decodeBody(reqBodyBuf, req.headers['content-encoding'] || '')
    : reqBodyBuf.length ? `[binary ${reqBodyBuf.length} bytes]` : '';

  // Emit REQUEST packet
  bus.emit('packet', {
    id:          nextId(),
    ts:          new Date().toISOString(),
    proto:       'HTTPS',
    dir:         'REQUEST',
    method,
    host:        hostname,
    path,
    status:      null,
    size:        reqBodyBuf.length,
    duration:    null,
    headers:     safeHeaders(req.headers),
    body:        reqBodyStr.slice(0, 8000),
    bodyTrunc:   reqBodyStr.length > 8000,
    threat,
  });

  // Forward to real origin over HTTPS
  const options = {
    hostname,
    port: 443,
    path,
    method,
    headers: { ...req.headers, host: hostname },
    timeout: 20_000,
    rejectUnauthorized: false, // because origin may have valid cert but ahead of us
  };

  // Remove proxy-specific headers
  delete options.headers['proxy-connection'];

  const proxyReq = https.request(options, async proxyRes => {
    const resChunks = [];
    proxyRes.on('data', c => resChunks.push(c));
    proxyRes.on('end', async () => {
      const resBodyBuf = Buffer.concat(resChunks);
      const resCT      = proxyRes.headers['content-type'] || '';
      const resEnc     = proxyRes.headers['content-encoding'] || '';
      const resBodyStr = isTextContent(resCT)
        ? await decodeBody(resBodyBuf, resEnc)
        : resBodyBuf.length ? `[binary ${resBodyBuf.length} bytes]` : '';

      // Forward response back to client (strip content-encoding since we decoded)
      const outHeaders = { ...proxyRes.headers };
      if (resBodyStr && !resBodyStr.startsWith('[binary')) {
        delete outHeaders['content-encoding'];
        outHeaders['content-length'] = Buffer.byteLength(resBodyStr);
        res.writeHead(proxyRes.statusCode, outHeaders);
        res.end(resBodyStr);
      } else {
        res.writeHead(proxyRes.statusCode, outHeaders);
        res.end(resBodyBuf);
      }

      // Emit RESPONSE packet
      bus.emit('packet', {
        id:          nextId(),
        ts:          new Date().toISOString(),
        proto:       'HTTPS',
        dir:         'RESPONSE',
        method,
        host:        hostname,
        path,
        status:      proxyRes.statusCode,
        size:        resBodyBuf.length,
        duration:    Date.now() - startedAt,
        headers:     safeHeaders(proxyRes.headers),
        body:        resBodyStr.slice(0, 8000),
        bodyTrunc:   resBodyStr.length > 8000,
        threat,
      });
    });
    proxyRes.on('error', () => {});
  });

  proxyReq.on('error', err => {
    if (!res.headersSent) res.writeHead(502).end('Bad Gateway: ' + err.message);
    bus.emit('packet', {
      id: nextId(), ts: new Date().toISOString(),
      proto: 'HTTPS', dir: 'ERROR', method, host: hostname, path,
      status: 502, size: 0, duration: Date.now() - startedAt,
      headers: {}, body: err.message, threat,
    });
  });

  if (reqBodyBuf.length) proxyReq.write(reqBodyBuf);
  proxyReq.end();
}

// ── Export: called by proxy.js for CONNECT requests ───────────────
export function handleConnectMitm(req, clientSocket, head) {
  const [hostname] = (req.url || 'unknown:443').split(':');
  const threat = scan(hostname);

  // Emit TUNNEL OPEN event
  bus.emit('packet', {
    id: nextId(), ts: new Date().toISOString(),
    proto: 'HTTPS', dir: 'TUNNEL', method: 'CONNECT',
    host: hostname, path: '[opening MITM tunnel…]',
    status: 200, size: 0, duration: 0,
    headers: { 'x-mitm': 'TLS will be decrypted and inspected' },
    body: '', threat,
  });

  // Tell the client the tunnel is up – it will now start TLS handshake
  clientSocket.write('HTTP/1.1 200 Connection Established\r\nProxy-Agent: ProxyGateway-MITM/1.0\r\n\r\n');

  if (!mitmPort) {
    clientSocket.destroy();
    return;
  }

  // Connect to our internal interception HTTPS server
  const internalConn = net.connect(mitmPort, '127.0.0.1', () => {
    if (head && head.length) internalConn.write(head);
    clientSocket.pipe(internalConn);
    internalConn.pipe(clientSocket);
  });

  internalConn.on('error', () => { try { clientSocket.destroy(); } catch {} });
  clientSocket.on('error', () => { try { internalConn.destroy(); } catch {} });
}
