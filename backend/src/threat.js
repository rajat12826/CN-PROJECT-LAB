/**
 * Threat scanner – checks URLs and hostnames against known patterns.
 */

const MALICIOUS = [
  /\.env($|[?/#])/i,
  /wp-admin/i,
  /UNION\s+SELECT/i,
  /<script>/i,
  /\/etc\/passwd/i,
  /\.php\?cmd=/i,
  /eval\(/i,
  /\.exe($|[?#])/i,
  /\.\.(\/|\\)/,
];

const SUSPICIOUS = [
  /google-analytics\.com/i,
  /doubleclick\.net/i,
  /facebook\.com\/tr\//i,
  /telemetry/i,
  /\btrack(ing)?\b/i,
  /analytics/i,
  /\bpixel\b/i,
  /metrics/i,
  /hotjar\.com/i,
  /segment\.io/i,
];

/**
 * @returns {'safe'|'suspicious'|'malicious'}
 */
export function scan(host = '', path = '') {
  const target = `${host}${path}`;
  for (const p of MALICIOUS)   if (p.test(target)) return 'malicious';
  for (const p of SUSPICIOUS)  if (p.test(target)) return 'suspicious';
  return 'safe';
}
