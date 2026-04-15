/**
 * Shared cumulative stats store.
 * Lives in memory on the backend – survives the frontend's 100-packet cap.
 */
export function createStats() {
  const data = {
    total: 0,
    bytes: 0,
    http: 0,
    https: 0,
    safe: 0,
    suspicious: 0,
    malicious: 0,
    activeConnections: 0,
    startedAt: Date.now(),
  };

  return {
    ingest(packet) {
      data.total++;
      data.bytes += packet.size || 0;
      if (packet.proto === 'HTTPS') data.https++;
      else data.http++;
      if (packet.threat === 'malicious') data.malicious++;
      else if (packet.threat === 'suspicious') data.suspicious++;
      else data.safe++;
    },
    setActive(n) { data.activeConnections = n; },
    snapshot() {
      return { ...data, uptime: Math.floor((Date.now() - data.startedAt) / 1000) };
    },
  };
}
