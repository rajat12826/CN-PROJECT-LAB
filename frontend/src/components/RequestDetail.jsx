import React, { useState } from 'react';
import { fmtBytes, fmtTime, statusCls, methColor, threatEmoji, dirCls } from '../utils.js';

// ── JSON pretty-printer ───────────────────────────────────────────────────────
function PrettyBody({ body }) {
  if (!body) return <span className="body-empty">— empty —</span>;
  if (body.startsWith('[binary') || body.startsWith('[decode')) {
    return <span className="body-empty">{body}</span>;
  }
  // try JSON pretty
  try {
    return <>{JSON.stringify(JSON.parse(body), null, 2)}</>;
  } catch {
    return <>{body}</>;
  }
}

// ── KV Headers table ──────────────────────────────────────────────────────────
function Headers({ data }) {
  if (!data || !Object.keys(data).length) {
    return <div style={{ color: 'var(--text3)', fontSize: 12 }}>No headers captured</div>;
  }
  return (
    <table className="kv">
      <tbody>
        {Object.entries(data).map(([k, v]) => (
          <tr key={k}>
            <td className="k">{k}</td>
            <td className="v">{Array.isArray(v) ? v.join(', ') : String(v)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// ── Copy button ───────────────────────────────────────────────────────────────
function CopyBtn({ text }) {
  const [done, setDone] = useState(false);
  const copy = () => {
    navigator.clipboard.writeText(text).then(() => {
      setDone(true);
      setTimeout(() => setDone(false), 1500);
    });
  };
  return (
    <button className="btn btn-ghost" onClick={copy} style={{ fontSize: 11, padding: '3px 8px' }}>
      {done ? '✓ Copied' : '⎘ Copy'}
    </button>
  );
}

// ── Curl generator ────────────────────────────────────────────────────────────
function buildCurl(pkt) {
  const scheme = pkt.proto === 'HTTPS' ? 'https' : 'http';
  const url    = `${scheme}://${pkt.host}${pkt.path}`;
  const hdrs   = Object.entries(pkt.headers || {})
    .filter(([k]) => !['proxy-connection','host'].includes(k))
    .map(([k, v]) => `  -H '${k}: ${v}'`)
    .join(' \\\n');
  const body   = pkt.body && !pkt.body.startsWith('[') ? `\\\n  --data '${pkt.body.slice(0,200)}'` : '';
  return `curl -x http://localhost:8080 \\\n  -X ${pkt.method} '${url}' \\\n${hdrs}${body}`;
}

// ── Summary grid ──────────────────────────────────────────────────────────────
function SummaryBox({ label, value, cls }) {
  return (
    <div className="s-box">
      <div className="s-box-label">{label}</div>
      <div className={`s-box-val ${cls || 'c-text'}`}>{value}</div>
    </div>
  );
}

// ── Threat badge ──────────────────────────────────────────────────────────────
function ThreatRow({ pkt }) {
  if (pkt.threat === 'safe') return null;
  const col = pkt.threat === 'malicious' ? 'var(--red)' : 'var(--yellow)';
  return (
    <div style={{ padding:'8px 12px 0', fontSize:11, color:col, display:'flex', gap:6, alignItems:'center' }}>
      {threatEmoji(pkt.threat)} <strong>{pkt.threat.toUpperCase()}</strong>
    </div>
  );
}

// ── Main detail panel ─────────────────────────────────────────────────────────
export function RequestDetail({ pkt, onClose }) {
  const [tab, setTab] = useState('summary');

  if (!pkt) {
    return (
      <div className="empty">
        <div className="empty-icon">🔍</div>
        <div className="empty-title">Select a request</div>
        <div className="empty-desc">Click any row in the list to inspect its headers, body, and timing.</div>
      </div>
    );
  }

  const isMitmDecrypted = pkt.proto === 'HTTPS' && (pkt.dir === 'REQUEST' || pkt.dir === 'RESPONSE');
  const isTunnel        = pkt.dir === 'TUNNEL' || pkt.dir === 'UPLOAD' || pkt.dir === 'DOWNLOAD';

  return (
    <div style={{ display:'flex', flexDirection:'column', height:'100%' }}>

      {/* Header strip */}
      <div className="detail-header">
        <div style={{ flex:1, minWidth:0 }}>
          <div className="detail-host">
            <span className={`dir-b ${dirCls(pkt.dir)}`} style={{ marginRight:6 }}>{pkt.dir}</span>
            <span style={{ color: methColor(pkt.method), fontFamily:'var(--mono)', marginRight:6 }}>{pkt.method}</span>
            {pkt.host}
          </div>
          <div className="detail-path">{pkt.path}</div>
        </div>
        <button className="btn btn-ghost" onClick={onClose} style={{ flexShrink:0 }}>✕</button>
      </div>

      <ThreatRow pkt={pkt} />

      {/* Tabs */}
      <div className="tabs">
        {[
          { id: 'summary',  label: 'Summary' },
          { id: 'reqhdr',  label: 'Req Headers' },
          { id: 'resbdr',  label: 'Res Headers', hide: pkt.dir !== 'RESPONSE' },
          { id: 'reqbody', label: 'Request Body' },
          { id: 'resbody', label: `Response Body${isMitmDecrypted ? ' 🔓' : ''}` },
          { id: 'curl',    label: '⎘ cURL' },
        ].filter(t => !t.hide).map(t => (
          <div key={t.id} className={`tab ${tab===t.id?'on':''}`} onClick={() => setTab(t.id)}>{t.label}</div>
        ))}
      </div>

      {/* Tab body */}
      <div className="tab-body">

        {tab === 'summary' && (
          <>
            <div className="summary-grid">
              <SummaryBox label="Protocol"  value={pkt.proto}  cls={pkt.proto==='HTTPS'?'c-green':'c-yellow'} />
              <SummaryBox label="Direction" value={pkt.dir} />
              <SummaryBox label="Status"    value={pkt.status ?? '—'} cls={statusCls(pkt.status)} />
              <SummaryBox label="Duration"  value={pkt.duration != null ? pkt.duration + 'ms' : '—'}
                cls={pkt.duration>1000?'c-yellow':pkt.duration?'c-green':''} />
              <SummaryBox label="Payload"   value={fmtBytes(pkt.size)} />
              <SummaryBox label="Threat"    value={`${threatEmoji(pkt.threat)} ${pkt.threat || 'safe'}`}
                cls={pkt.threat==='malicious'?'c-red':pkt.threat==='suspicious'?'c-yellow':'c-green'} />
            </div>
            <table className="kv">
              <tbody>
                <tr><td className="k">id</td>          <td className="v">{pkt.id}</td></tr>
                <tr><td className="k">timestamp</td>   <td className="v">{fmtTime(pkt.ts)}</td></tr>
                <tr><td className="k">host</td>        <td className="v">{pkt.host}</td></tr>
                <tr><td className="k">path</td>        <td className="v" style={{wordBreak:'break-all'}}>{pkt.path}</td></tr>
                <tr><td className="k">method</td>      <td className="v" style={{color:methColor(pkt.method)}}>{pkt.method}</td></tr>
                {pkt.error && <tr><td className="k" style={{color:'var(--red)'}}>error</td><td className="v" style={{color:'var(--red)'}}>{pkt.error}</td></tr>}
                {pkt.bodyTrunc && <tr><td className="k">note</td><td className="v" style={{color:'var(--yellow)'}}>Body truncated at 8 KB (response larger)</td></tr>}
              </tbody>
            </table>

            {isTunnel && (
              <div style={{ marginTop:12, padding:'10px 12px', background:'rgba(163,113,247,.08)', border:'1px solid rgba(163,113,247,.2)', borderRadius:6, fontSize:12, color:'var(--text2)' }}>
                <strong style={{color:'var(--purple)'}}>🔒 TLS Tunnel</strong><br/>
                This is an encrypted CONNECT tunnel. To see decrypted headers &amp; body,{' '}
                <strong>install the CA certificate</strong> from{' '}
                <a href="http://localhost:3001/ca.crt" target="_blank" rel="noreferrer" style={{ color:'var(--accent)' }}>
                  localhost:3001/ca.crt
                </a>{' '}and trust it in your OS/browser.
                After installing, HTTPS traffic will show as decrypted REQUEST/RESPONSE pairs.
              </div>
            )}
          </>
        )}

        {tab === 'reqhdr' && <Headers data={pkt.headers} />}

        {tab === 'resbdr' && <Headers data={pkt.headers} />}

        {tab === 'reqbody' && (
          <>
            <div className="body-label">
              Request Body {pkt.headers?.['content-type'] ? `(${pkt.headers['content-type'].split(';')[0]})` : ''}
            </div>
            {isTunnel ? (
              <div style={{ color:'var(--text3)', fontSize:12 }}>TLS encrypted — install CA cert to decrypt</div>
            ) : (
              <div className="body-box"><PrettyBody body={pkt.body} /></div>
            )}
          </>
        )}

        {tab === 'resbody' && (
          <>
            <div className="body-label" style={{ display:'flex', alignItems:'center', gap:8 }}>
              Response Body
              {isMitmDecrypted && <span style={{ color:'var(--green)', fontSize:10 }}>🔓 MITM Decrypted</span>}
              {pkt.body && <CopyBtn text={pkt.body} />}
            </div>
            {isTunnel ? (
              <div style={{ color:'var(--text3)', fontSize:12 }}>TLS encrypted — install CA cert to decrypt</div>
            ) : pkt.dir !== 'RESPONSE' ? (
              <div style={{ color:'var(--text3)', fontSize:12 }}>Response body only available on RESPONSE packets</div>
            ) : (
              <div className="body-box"><PrettyBody body={pkt.body} /></div>
            )}
          </>
        )}

        {tab === 'curl' && (
          <>
            <div className="body-label" style={{ display:'flex', alignItems:'center', gap:8 }}>
              cURL equivalent <CopyBtn text={buildCurl(pkt)} />
            </div>
            <div className="body-box">{buildCurl(pkt)}</div>
          </>
        )}
      </div>
    </div>
  );
}
