import React, { useState, memo } from 'react';
import { fmtBytes, fmtTime, statusCls, dirCls, methColor, threatEmoji } from '../utils.js';

// ── Row ───────────────────────────────────────────────────────────────────────
const Row = memo(function Row({ pkt, selected, onClick, isFlash }) {
  const threat = pkt.threat || 'safe';
  const cls = [
    selected ? 'selected' : '',
    threat === 'suspicious' ? 't-sus' : threat === 'malicious' ? 't-mal' : '',
    isFlash ? 'flash' : '',
  ].filter(Boolean).join(' ');

  return (
    <tr className={cls} onClick={onClick}>
      <td style={{ width: 30, paddingLeft: 8, color: 'var(--text3)', fontSize: 10 }}>
        {threatEmoji(threat) || '·'}
      </td>
      <td className="proto-col">
        <span className={`proto-b ${pkt.proto === 'HTTPS' ? 'phs' : 'ph'}`}>{pkt.proto}</span>
      </td>
      <td>
        <span className={`dir-b ${dirCls(pkt.dir)}`}>{pkt.dir}</span>
      </td>
      <td className="meth" style={{ color: methColor(pkt.method), fontSize: 11 }}>{pkt.method}</td>
      <td className="host-cell" title={pkt.host}>{pkt.host}</td>
      <td className="path-cell" title={pkt.path}>{pkt.path}</td>
      <td className={`size-cell ${statusCls(null)}`}>{fmtBytes(pkt.size)}</td>
      <td className={`size-cell ${statusCls(pkt.status)}`}>{pkt.status ?? '—'}</td>
      <td className="dur-cell" style={{ color: pkt.duration > 1000 ? 'var(--yellow)' : 'var(--text3)' }}>
        {pkt.duration != null ? pkt.duration + 'ms' : '—'}
      </td>
      <td style={{ fontSize: 10, color: 'var(--text3)', fontFamily: 'var(--mono)' }}>
        {fmtTime(pkt.ts).split('.')[1]}
      </td>
    </tr>
  );
});

// ── Table ─────────────────────────────────────────────────────────────────────
export function RequestList({ packets, selected, onSelect, flashIds }) {
  const [search,  setSearch]  = useState('');
  const [filter,  setFilter]  = useState('ALL');
  const [paused,  setPaused]  = useState(false);
  const [frozen,  setFrozen]  = useState([]);

  React.useEffect(() => {
    if (!paused) setFrozen(packets);
  }, [packets, paused]);

  const shown = (paused ? frozen : packets).filter(p => {
    if (filter === 'HTTP'  && p.proto !== 'HTTP')  return false;
    if (filter === 'HTTPS' && p.proto !== 'HTTPS') return false;
    if (filter === 'REQ'   && p.dir !== 'REQUEST') return false;
    if (filter === 'RES'   && p.dir !== 'RESPONSE') return false;
    if (filter === 'THREATS' && p.threat === 'safe') return false;
    if (search) {
      const q = search.toLowerCase();
      return (p.host||'').toLowerCase().includes(q)
          || (p.path||'').toLowerCase().includes(q)
          || (p.method||'').toLowerCase().includes(q)
          || String(p.status||'').includes(q);
    }
    return true;
  });

  return (
    <>
      {/* Toolbar */}
      <div className="toolbar">
        <input
          className="search"
          placeholder="🔍  host · path · method · status"
          value={search}
          onChange={e => setSearch(e.target.value)}
        />
        {[
          { id:'ALL',     label:'All' },
          { id:'HTTP',    label:'HTTP' },
          { id:'HTTPS',   label:'HTTPS' },
          { id:'REQ',     label:'Requests' },
          { id:'RES',     label:'Responses' },
          { id:'THREATS', label:'⚠ Threats', cls:'on-red' },
        ].map(f => (
          <button
            key={f.id}
            className={`fpill ${filter===f.id ? (f.cls||'on') : ''}`}
            onClick={() => setFilter(f.id)}
          >{f.label}</button>
        ))}
        <button
          className={`fpill ${paused ? 'on-yellow' : ''}`}
          onClick={() => setPaused(p => !p)}
        >{paused ? '▶ Resume' : '⏸ Pause'}</button>
        <span className="count">{shown.length} / {packets.length}</span>
      </div>

      {/* Table */}
      <div className="pane-list">
        {shown.length === 0 ? (
          <div className="empty" style={{ height: '60vh' }}>
            <div className="empty-icon">📡</div>
            <div className="empty-title">No traffic yet</div>
            <div className="empty-desc">
              Proxy is listening on <strong>:8080</strong>.
              Point your browser or system proxy there and traffic will appear here instantly.
            </div>
            <div className="empty-code">google-chrome --proxy-server="http://localhost:8080"</div>
          </div>
        ) : (
          <table className="rtable">
            <thead>
              <tr>
                <th style={{ width: 30 }}></th>
                <th>Proto</th>
                <th>Dir</th>
                <th>Method</th>
                <th>Host</th>
                <th>Path</th>
                <th>Size</th>
                <th>Status</th>
                <th>Time</th>
                <th>ms</th>
              </tr>
            </thead>
            <tbody>
              {shown.map(pkt => (
                <Row
                  key={pkt.id}
                  pkt={pkt}
                  selected={selected?.id === pkt.id}
                  onClick={() => onSelect(pkt)}
                  isFlash={flashIds.current.has(pkt.id)}
                />
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
