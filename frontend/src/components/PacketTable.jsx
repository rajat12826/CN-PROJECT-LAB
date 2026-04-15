import React, { useState } from 'react';
import { fmtBytes, fmtTime, statusClass, threatIcon, methodColor } from '../utils.js';

// ── Detail drawer ────────────────────────────────────────────────────────────
function DetailDrawer({ pkt }) {
  return (
    <tr className="detail-row">
      <td colSpan={9}>
        <div className="detail-box">
          <div className="detail-inner">
            {/* Left: packet metadata */}
            <div className="detail-section">
              <div className="detail-title">📦 Packet Info</div>
              <div className="kv-row"><span className="kv-key">id</span><span className="kv-val">{pkt.id}</span></div>
              <div className="kv-row"><span className="kv-key">timestamp</span><span className="kv-val">{pkt.ts}</span></div>
              <div className="kv-row"><span className="kv-key">protocol</span><span className="kv-val">{pkt.proto}</span></div>
              <div className="kv-row"><span className="kv-key">direction</span><span className="kv-val">{pkt.dir}</span></div>
              <div className="kv-row"><span className="kv-key">method</span><span className="kv-val" style={{ color: methodColor(pkt.method) }}>{pkt.method}</span></div>
              <div className="kv-row"><span className="kv-key">host</span><span className="kv-val">{pkt.host}</span></div>
              <div className="kv-row"><span className="kv-key">path</span><span className="kv-val" style={{ wordBreak: 'break-all', whiteSpace: 'pre-wrap' }}>{pkt.path || '/'}</span></div>
              <div className="kv-row"><span className="kv-key">status</span><span className={`kv-val ${statusClass(pkt.status)}`}>{pkt.status ?? 'pending'}</span></div>
              <div className="kv-row"><span className="kv-key">payload size</span><span className="kv-val">{fmtBytes(pkt.size)}</span></div>
              <div className="kv-row"><span className="kv-key">duration</span><span className="kv-val">{pkt.duration != null ? pkt.duration + 'ms' : '—'}</span></div>
              <div className="kv-row"><span className="kv-key">threat</span><span className="kv-val" style={{ color: pkt.threat === 'malicious' ? 'var(--red)' : pkt.threat === 'suspicious' ? 'var(--yellow)' : 'var(--green)' }}>{pkt.threat} {threatIcon(pkt.threat)}</span></div>
              {pkt.error && <div className="kv-row"><span className="kv-key">error</span><span className="kv-val" style={{ color: 'var(--red)' }}>{pkt.error}</span></div>}
            </div>

            {/* Right: headers */}
            <div className="detail-section">
              <div className="detail-title">📋 Headers <span style={{ fontSize: 10, fontWeight: 400, color: 'var(--text3)' }}>({Object.keys(pkt.headers || {}).length})</span></div>
              {Object.keys(pkt.headers || {}).length === 0 ? (
                <div style={{ color: 'var(--text3)', fontSize: 11 }}>No headers captured</div>
              ) : (
                <div className="headers-list">
                  {Object.entries(pkt.headers).map(([k, v]) => (
                    <div key={k} className="header-row">
                      <span className="header-key">{k}</span>
                      <span className="header-val">{Array.isArray(v) ? v.join(', ') : String(v)}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </td>
    </tr>
  );
}

// ── Single row ───────────────────────────────────────────────────────────────
function PacketRow({ pkt, isNew }) {
  const [open, setOpen] = useState(false);
  const threat = pkt.threat || 'safe';

  const rowClass = [
    isNew && !open ? 'row-new' : '',
    open ? 'expanded' : '',
    threat === 'suspicious' ? 'threat-suspicious' : '',
    threat === 'malicious'  ? 'threat-malicious'  : '',
  ].filter(Boolean).join(' ');

  const dirClass = {
    REQUEST:  'dir-request',
    RESPONSE: 'dir-response',
    TUNNEL:   'dir-tunnel',
    UPLOAD:   'dir-upload',
    DOWNLOAD: 'dir-download',
    ERROR:    'dir-error',
  }[pkt.dir] || 'dir-tunnel';

  return (
    <>
      <tr className={rowClass} onClick={() => setOpen(o => !o)}>
        {/* expand arrow */}
        <td style={{ width: 28, paddingLeft: 10, color: 'var(--text3)', fontSize: 10 }}>
          {open ? '▼' : '▶'}
        </td>
        {/* Time */}
        <td className="cell-time">{fmtTime(pkt.ts)}</td>
        {/* Proto */}
        <td className="cell-proto">
          <span className={`proto-badge ${pkt.proto === 'HTTPS' ? 'proto-https' : 'proto-http'}`}>
            {pkt.proto}
          </span>
        </td>
        {/* Direction */}
        <td className="cell-dir">
          <span className={`dir-badge ${dirClass}`}>{pkt.dir}</span>
        </td>
        {/* Method */}
        <td className="cell-method" style={{ color: methodColor(pkt.method) }}>{pkt.method}</td>
        {/* Host */}
        <td className="cell-host" title={pkt.host}>{pkt.host}</td>
        {/* Path */}
        <td className="cell-path" title={pkt.path}>{pkt.path || '/'}</td>
        {/* Size */}
        <td className="cell-size">{fmtBytes(pkt.size)}</td>
        {/* Status */}
        <td className={`cell-status ${statusClass(pkt.status)}`}>
          {pkt.status ?? '—'}
        </td>
        {/* Duration */}
        <td className="cell-dur">{pkt.duration != null ? pkt.duration + 'ms' : '—'}</td>
        {/* Threat */}
        <td className="cell-threat">{threatIcon(threat)}</td>
      </tr>
      {open && <DetailDrawer pkt={pkt} />}
    </>
  );
}

// ── Packet Table ─────────────────────────────────────────────────────────────
export function PacketTable({ packets, newIds }) {
  const [search, setSearch]   = useState('');
  const [filter, setFilter]   = useState('ALL');
  const [paused, setPaused]   = useState(false);
  const [visible, setVisible] = useState(packets);

  // When not paused, keep visible in sync
  React.useEffect(() => {
    if (!paused) setVisible(packets);
  }, [packets, paused]);

  const displayed = visible.filter(p => {
    if (filter === 'HTTP'  && p.proto !== 'HTTP')  return false;
    if (filter === 'HTTPS' && p.proto !== 'HTTPS') return false;
    if (filter === 'THREATS' && p.threat === 'safe') return false;
    if (search) {
      const q = search.toLowerCase();
      return (
        (p.host  || '').toLowerCase().includes(q) ||
        (p.path  || '').toLowerCase().includes(q) ||
        (p.method || '').toLowerCase().includes(q) ||
        (p.dir   || '').toLowerCase().includes(q) ||
        String(p.status || '').includes(q)
      );
    }
    return true;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      {/* Toolbar */}
      <div className="toolbar">
        <input
          className="search-box"
          placeholder="Filter: host, path, method, status…"
          value={search}
          onChange={e => setSearch(e.target.value)}
        />
        {['ALL','HTTP','HTTPS','THREATS'].map(f => (
          <button
            key={f} className={`filter-btn ${filter === f ? 'active' : ''}`}
            onClick={() => setFilter(f)}
          >{f}</button>
        ))}
        <button
          className={`filter-btn ${paused ? 'active' : ''}`}
          onClick={() => setPaused(p => !p)}
          title="Pause/Resume live feed"
        >
          {paused ? '▶ Resume' : '⏸ Pause'}
        </button>
        <span className="toolbar-count">
          {displayed.length} / {packets.length} packets
        </span>
      </div>

      {/* Table */}
      <div className="table-wrap">
        {displayed.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">📡</div>
            <div className="empty-title">Waiting for traffic…</div>
            <div className="empty-desc">
              Configure your browser or OS to use the proxy, then browse any site.
              All requests will appear here in real-time.
            </div>
            <div className="empty-cmd">google-chrome --proxy-server="http://localhost:8080"</div>
          </div>
        ) : (
          <table className="packet-table">
            <thead>
              <tr>
                <th style={{ width: 28 }}></th>
                <th>Time</th>
                <th>Proto</th>
                <th>Direction</th>
                <th>Method</th>
                <th>Host</th>
                <th>Path</th>
                <th>Size</th>
                <th>Status</th>
                <th>Duration</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {displayed.map(pkt => (
                <PacketRow
                  key={pkt.id}
                  pkt={pkt}
                  isNew={newIds.current.has(pkt.id)}
                />
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
