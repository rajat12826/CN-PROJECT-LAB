import 'dotenv/config';
import express      from 'express';
import cors         from 'cors';
import { createServer } from 'http';
import { Server }   from 'socket.io';
import { bus }      from './bus.js';
import { startProxy } from './proxy.js';
import { createStats } from './stats.js';

// ── Boot sequence ────────────────────────────────────────────────
console.log('[boot] Initialising Proxy Gateway…');



const app = express();
app.use(cors({ origin: '*' }));
app.use(express.json());

const httpServer = createServer(app);
const io = new Server(httpServer, {
  cors: { origin: '*', methods: ['GET', 'POST'] },
  pingInterval: 5000, pingTimeout: 10000,
});

const stats = createStats();

bus.on('packet', (pkt) => {
  stats.ingest(pkt);
  io.emit('packet', pkt);
  io.emit('stats:update', stats.snapshot());
});

io.on('connection', (socket) => {
  console.log(`[ws] dashboard ↔ ${socket.id}`);
  socket.emit('stats:snapshot', stats.snapshot());
  socket.on('disconnect', () => console.log(`[ws] left ← ${socket.id}`));
});

// ── REST ──────────────────────────────────────────────────────────
app.get('/api/health', (_q, r) => r.json({ ok: true, uptime: process.uptime() }));
app.get('/api/stats',  (_q, r) => r.json(stats.snapshot()));

// ── CA certificate download (user must install to trust MITM) ────
app.get('/api/ca-status', (_q, r) => r.json({
  enabled: false,
  message: 'HTTPS MITM Decryption is disabled. Using transparent tunneling.'
}));


// ── Start servers ─────────────────────────────────────────────────
const PROXY_PORT = Number(process.env.PROXY_PORT) || 8080;
const DASH_PORT  = Number(process.env.PORT)       || 3001;

startProxy(PROXY_PORT);

httpServer.listen(DASH_PORT, () => {
  console.log(`\n[dash]  ✅ http://localhost:${DASH_PORT}`);
  console.log(`[proxy] ✅ http://localhost:${PROXY_PORT}  (HTTPS MITM enabled)`);
  console.log(`[ca]    📜 http://localhost:${DASH_PORT}/ca.crt  ← install this cert\n`);
});
