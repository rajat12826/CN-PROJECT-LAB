import React from 'react';
import { fmtBytes, fmtUptime } from '../utils.js';

function StatBox({ label, value, cls }) {
  return (
    <div className="stat-box">
      <div className="stat-box-label">{label}</div>
      <div className={`stat-box-value ${cls || ''}`}>{value}</div>
    </div>
  );
}

function ThreatBar({ label, value, total, color }) {
  const pct = total > 0 ? Math.round((value / total) * 100) : 0;
  return (
    <div className="threat-bar">
      <div className="threat-bar-label">
        <span>{label}</span>
        <span>{value.toLocaleString()} ({pct}%)</span>
      </div>
      <div className="threat-bar-track">
        <div className="threat-bar-fill" style={{ width: `${pct}%`, background: color }} />
      </div>
    </div>
  );
}

// Mini sparkline using SVG
function Sparkline({ data }) {
  if (!data || data.length < 2) return null;
  const W = 190, H = 40;
  const max = Math.max(...data.map(d => d.bytes), 1);
  const pts = data.map((d, i) => {
    const x = (i / (data.length - 1)) * W;
    const y = H - (d.bytes / max) * H;
    return `${x},${y}`;
  }).join(' ');
  const area = `0,${H} ${pts} ${W},${H}`;

  return (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} style={{ display: 'block' }}>
      <defs>
        <linearGradient id="sparkGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#6366f1" stopOpacity="0.5" />
          <stop offset="100%" stopColor="#6366f1" stopOpacity="0" />
        </linearGradient>
      </defs>
      <polygon points={area} fill="url(#sparkGrad)" />
      <polyline
        points={pts}
        fill="none"
        stroke="#818cf8"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function Sidebar({ stats, throughput, connected }) {
  const total = stats.total || 0;

  return (
    <div className="sidebar">

      {/* Connection status */}
      <div className="sidebar-label">Connection</div>
      <div className="conn-item" style={{ marginBottom: 8 }}>
        <div className={`live-dot ${connected ? '' : 'offline'}`} />
        <span className="conn-host" style={{ color: connected ? 'var(--green)' : 'var(--red)', fontWeight: 600 }}>
          {connected ? 'Dashboard Connected' : 'Disconnected'}
        </span>
      </div>
      <div className="conn-item" style={{ marginBottom: 8 }}>
        <span style={{ fontSize: 10, color: 'var(--text3)' }}>Proxy Gateway</span>
        <span style={{ fontSize: 10, fontFamily: 'var(--font-mono)', color: 'var(--cyan)' }}>:8080</span>
      </div>

      <div className="sidebar-divider" />
      <div className="sidebar-label">Live Stats</div>

      <div className="stats-grid">
        <StatBox label="Requests"  value={total.toLocaleString()}        cls="accent" />
        <StatBox label="Data"      value={fmtBytes(stats.bytes)}         cls="cyan"   />
        <StatBox label="HTTP"      value={stats.http.toLocaleString()}   cls=""       />
        <StatBox label="HTTPS"     value={stats.https.toLocaleString()}  cls="green"  />
        <StatBox label="Active"    value={stats.activeConnections || 0}  cls="yellow" />
        <StatBox label="Uptime"    value={fmtUptime(stats.uptime || 0)}  cls=""       />
      </div>

      <div className="sidebar-divider" />
      <div className="sidebar-label">Threat Analysis</div>

      <ThreatBar label="✅ Safe"       value={stats.safe || 0}       total={total} color="var(--green)"  />
      <ThreatBar label="⚠️ Suspicious" value={stats.suspicious || 0} total={total} color="var(--yellow)" />
      <ThreatBar label="💀 Malicious"  value={stats.malicious || 0}  total={total} color="var(--red)"    />

      <div className="sidebar-divider" />
      <div className="sidebar-label">Bandwidth (last 60s)</div>
      <Sparkline data={throughput} />
      {throughput.length > 0 && (
        <div style={{ fontSize: 10, color: 'var(--text3)', marginTop: 4, fontFamily: 'var(--font-mono)' }}>
          Peak: {fmtBytes(Math.max(...throughput.map(d => d.bytes)))}/s
        </div>
      )}

      <div className="sidebar-divider" />
      <div className="sidebar-label">Setup Quick-Ref</div>

      <div style={{ padding: '4px 8px' }}>
        <div style={{ fontSize: 10, color: 'var(--text3)', marginBottom: 4 }}>Browser (Chrome/Edge):</div>
        <div className="setup-cmd" style={{ fontSize: 10 }}>--proxy-server=http://localhost:8080</div>
        <div style={{ fontSize: 10, color: 'var(--text3)', marginTop: 8, marginBottom: 4 }}>System Proxy:</div>
        <div className="setup-cmd" style={{ fontSize: 10 }}>127.0.0.1 : 8080</div>
      </div>

    </div>
  );
}
