import React, { useState } from 'react';
import { useSocket }      from './hooks/useSocket.js';
import { StatsBar }       from './components/StatsBar.jsx';
import { RequestList }    from './components/RequestList.jsx';
import { RequestDetail }  from './components/RequestDetail.jsx';

const API = import.meta.env.VITE_API_URL || 'http://localhost:3001';

export default function App() {
  const { connected, packets, stats, throughput, flashIds } = useSocket();
  const [selected,   setSelected]   = useState(null);
  const [showSetup,  setShowSetup]  = useState(false);

  return (
    <div className="app">

      {/* ── Nav ── */}
      <nav className="nav">
        <div className="nav-brand">
          <span className="nav-icon">🔭</span>
          ProxyGateway
          <span className="nav-sep">/</span>
          <span className="nav-sub">network inspector</span>
        </div>

        <div className="nav-mid">
          <div className="live-pill">
            <div className={`live-dot ${connected ? '' : 'off'}`} />
            {connected ? 'LIVE' : 'OFFLINE'}
          </div>
          <div className="nav-stat">Proxy <strong>:8080</strong></div>
          <div className="nav-stat">Dashboard <strong>:3001</strong></div>
          {stats.malicious > 0 && (
            <div className="nav-stat" style={{ color:'var(--red)', borderColor:'rgba(248,81,73,.3)' }}>
              💀 <strong>{stats.malicious}</strong> malicious
            </div>
          )}
        </div>

        <div className="nav-right">
          <a href={`${API}/ca.crt`} className="btn btn-yellow" target="_blank" rel="noreferrer">
            📜 Install CA Cert
          </a>
          <button className="btn btn-ghost" onClick={() => setShowSetup(s => !s)}>
            {showSetup ? '✕ Close' : '⚙ Setup'}
          </button>
          {selected && (
            <button className="btn btn-ghost" onClick={() => setSelected(null)}>
              ✕ Close Detail
            </button>
          )}
        </div>
      </nav>

      {/* ── Stats bar ── */}
      <StatsBar stats={stats} throughput={throughput} connected={connected} />

      {/* ── Main workspace ── */}
      <div className="workspace">

        {/* MITM banner */}
        <div className="mitm-banner">
          <span>🔒 <strong>HTTPS MITM</strong> is enabled.</span>
          <span>To decrypt HTTPS traffic, download and trust the CA cert:</span>
          <a href={`${API}/ca.crt`} target="_blank" rel="noreferrer">↓ Download CA Certificate</a>
          <span style={{ color:'var(--text3)' }}>→ then install as trusted root in your browser/OS</span>
          <a href={`${API}/ca-info`} target="_blank" rel="noreferrer" style={{ marginLeft:'auto' }}>install instructions</a>
        </div>

        {/* Setup panel */}
        {showSetup && (
          <div style={{ background:'var(--surf2)', borderBottom:'1px solid var(--border)', padding:'16px 20px', fontSize:12, flexShrink:0 }}>
            <div style={{ fontWeight:700, marginBottom:12, fontSize:14 }}>⚙️ Setup — Route traffic through proxy on :8080</div>
            <div style={{ display:'grid', gridTemplateColumns:'repeat(2,1fr)', gap:12 }}>
              {[
                { t:'🌐 Sandboxed Chrome', c:`google-chrome --user-data-dir=/tmp/pg --proxy-server="http://localhost:8080"` },
                { t:'🦊 Firefox', c:`Settings → Network → Manual proxy: 127.0.0.1 : 8080` },
                { t:'🖥 OS System Proxy', c:`Network Settings → Manual → HTTP: 127.0.0.1, Port: 8080` },
                { t:'💻 curl / API clients', c:`curl -x http://localhost:8080 https://example.com` },
              ].map(({t,c}) => (
                <div key={t} style={{ background:'var(--surf1)', border:'1px solid var(--border)', borderRadius:6, padding:10 }}>
                  <div style={{ fontWeight:600, marginBottom:6, color:'var(--text2)' }}>{t}</div>
                  <code style={{ fontFamily:'var(--mono)', fontSize:11, color:'var(--cyan)', wordBreak:'break-all' }}>{c}</code>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Split pane */}
        <div className={`split ${selected ? '' : 'no-detail'}`} style={{ flex:1, overflow:'hidden' }}>
          <div style={{ display:'flex', flexDirection:'column', overflow:'hidden' }}>
            <RequestList
              packets={packets}
              selected={selected}
              onSelect={setSelected}
              flashIds={flashIds}
            />
          </div>

          <div className="pane-detail">
            <RequestDetail pkt={selected} onClose={() => setSelected(null)} />
          </div>
        </div>
      </div>
    </div>
  );
}
