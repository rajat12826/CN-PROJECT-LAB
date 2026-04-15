import React from 'react';
import { fmtBytes, fmtUptime } from '../utils.js';

// Mini SVG sparkline
function Sparkline({ data }) {
  if (!data || data.length < 2) return <div style={{ height: 28, color: 'var(--text3)', fontSize: 11, display:'flex', alignItems:'center' }}>no data</div>;
  const W = 160, H = 28;
  const max = Math.max(...data.map(d => d.bytes), 1);
  const pts = data.map((d, i) => `${(i / (data.length-1)) * W},${H - (d.bytes/max) * H}`).join(' ');
  const area = `0,${H} ${pts} ${W},${H}`;
  return (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} style={{ display:'block' }}>
      <defs>
        <linearGradient id="sg" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#58a6ff" stopOpacity=".4"/>
          <stop offset="100%" stopColor="#58a6ff" stopOpacity="0"/>
        </linearGradient>
      </defs>
      <polygon points={area} fill="url(#sg)"/>
      <polyline points={pts} fill="none" stroke="#58a6ff" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
    </svg>
  );
}

export function StatsBar({ stats, throughput, connected }) {
  const threats = (stats.malicious||0) + (stats.suspicious||0);

  return (
    <div className="statsbar">
      <div className="scard">
        <div className="scard-label">Requests</div>
        <div className="scard-val c-text">{(stats.total||0).toLocaleString()}</div>
      </div>
      <div className="scard">
        <div className="scard-label">Bandwidth</div>
        <div className="scard-val c-cyan">{fmtBytes(stats.bytes)}</div>
      </div>
      <div className="scard">
        <div className="scard-label">HTTP</div>
        <div className="scard-val c-yellow">{(stats.http||0).toLocaleString()}</div>
      </div>
      <div className="scard">
        <div className="scard-label">HTTPS</div>
        <div className="scard-val c-green">{(stats.https||0).toLocaleString()}</div>
      </div>
      <div className="scard">
        <div className="scard-label">Threats</div>
        <div className={`scard-val ${threats > 0 ? 'c-red' : 'c-text'}`}>{threats.toLocaleString()}</div>
      </div>
      <div className="scard">
        <div className="scard-label">Suspicious</div>
        <div className={`scard-val ${stats.suspicious > 0 ? 'c-yellow' : 'c-text'}`}>{(stats.suspicious||0).toLocaleString()}</div>
      </div>
      <div className="scard">
        <div className="scard-label">Uptime</div>
        <div className="scard-val c-accent">{fmtUptime(stats.uptime)}</div>
      </div>
      <div className="spark-wrap">
        <div style={{ fontSize: 9, color: 'var(--text3)', marginBottom: 2, textTransform:'uppercase', letterSpacing:'.06em' }}>
          Bandwidth / sec
        </div>
        <Sparkline data={throughput} />
        {throughput.length > 0 && (
          <div style={{ fontSize: 9, color: 'var(--text3)', fontFamily: 'var(--mono)', marginTop: 2 }}>
            peak {fmtBytes(Math.max(...throughput.map(d=>d.bytes)))}/s
          </div>
        )}
      </div>
    </div>
  );
}
