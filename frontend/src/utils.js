export const fmtBytes = n => {
  if (!n) return '0 B';
  if (n < 1024)       return n + ' B';
  if (n < 1_048_576)  return (n/1024).toFixed(1) + ' KB';
  if (n < 1_073_741_824) return (n/1_048_576).toFixed(2) + ' MB';
  return (n/1_073_741_824).toFixed(2) + ' GB';
};

export const fmtTime = iso => {
  if (!iso) return '—';
  const d = new Date(iso);
  const ms = String(d.getMilliseconds()).padStart(3,'0');
  return d.toLocaleTimeString([], { hour12: false }) + '.' + ms;
};

export const fmtUptime = s => {
  if (!s) return '0s';
  if (s < 60)    return s + 's';
  if (s < 3600)  return Math.floor(s/60)+'m '+s%60+'s';
  return Math.floor(s/3600)+'h '+Math.floor((s%3600)/60)+'m';
};

export const statusCls = code => {
  if (!code) return 'snull';
  if (code < 300) return 's2xx';
  if (code < 400) return 's3xx';
  if (code < 500) return 's4xx';
  return 's5xx';
};

export const dirCls = dir => ({
  REQUEST: 'dreq', RESPONSE: 'dres', TUNNEL: 'dtun',
  UPLOAD:  'dup',  DOWNLOAD: 'ddown', ERROR: 'derr',
}[dir] || 'dtun');

export const methColor = m => ({
  GET: '#3fb950', POST: '#58a6ff', PUT: '#d29922',
  PATCH: '#db6d28', DELETE: '#f85149', CONNECT: '#484f58',
  HEAD: '#39c5cf', OPTIONS: '#a371f7',
}[m?.toUpperCase()] || '#8b949e');

export const threatEmoji = l => l==='malicious' ? '💀' : l==='suspicious' ? '⚠️' : '';
