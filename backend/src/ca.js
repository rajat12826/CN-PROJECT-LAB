/**
 * Certificate Authority for HTTPS MITM interception.
 *
 * Strategy: Generate CA key+cert ONCE at startup.
 * Generate ONE leaf key pair (reused for all sites – much faster).
 * Per-hostname: only create a new certificate (cheap), signed by CA.
 * Cache certs so each host only pays the cost once.
 *
 * User must install the CA cert to avoid browser warnings:
 *   GET /ca.crt  →  download the root CA certificate
 */

import forge from 'node-forge';
import tls from 'tls';
import fs from 'fs';
import path from 'path';

// ── Key / cert stores ─────────────────────────────────────────────
let CA_CERT, CA_KEY;
let LEAF_KEY_PAIR;     // reused for all site certs
let CA_CERT_PEM = '';
let LEAF_KEY_PEM = '';

const certCache = new Map(); // hostname → { cert, key } pem strings

const DATA_DIR      = path.join(process.cwd(), 'data');
const CA_KEY_PATH   = path.join(DATA_DIR, 'ca-key.pem');
const CA_CERT_PATH  = path.join(DATA_DIR, 'ca-cert.pem');
const LEAF_KEY_PATH = path.join(DATA_DIR, 'leaf-key.pem');

// ── Init – called once at startup ─────────────────────────────────
export function initCA() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }

  if (fs.existsSync(CA_KEY_PATH) && fs.existsSync(CA_CERT_PATH) && fs.existsSync(LEAF_KEY_PATH)) {
    console.log('[ca] Loading existing Root CA and keys from disk…');
    const caKeyPem   = fs.readFileSync(CA_KEY_PATH, 'utf8');
    const caCertPem  = fs.readFileSync(CA_CERT_PATH, 'utf8');
    const leafKeyPem = fs.readFileSync(LEAF_KEY_PATH, 'utf8');

    try {
      CA_KEY = forge.pki.privateKeyFromPem(caKeyPem);
      CA_CERT = forge.pki.certificateFromPem(caCertPem);
      CA_CERT_PEM = caCertPem;

      const leafPriv = forge.pki.privateKeyFromPem(leafKeyPem);
      LEAF_KEY_PAIR = {
        privateKey: leafPriv,
        publicKey:  forge.pki.setRsaPublicKey(leafPriv.n, leafPriv.e),
      };
      LEAF_KEY_PEM = leafKeyPem;

      console.log('[ca] Ready (Restored from disk).');
      return CA_CERT_PEM;
    } catch (err) {
      console.error('[ca] Error loading persistent CA, regenerating…', err.message);
    }
  }

  console.log('[ca] Generating root CA key pair…');


  // CA key pair
  const caKP = forge.pki.rsa.generateKeyPair(2048);
  CA_KEY = caKP.privateKey;

  const caCert = forge.pki.createCertificate();
  caCert.publicKey = caKP.publicKey;
  caCert.serialNumber = '01';

  const now = new Date();
  caCert.validity.notBefore = now;
  caCert.validity.notAfter  = new Date(now.getFullYear() + 10, now.getMonth(), now.getDate());

  const attrs = [
    { name: 'commonName',       value: 'ProxyGateway MITM CA' },
    { name: 'organizationName', value: 'ProxyGateway' },
    { name: 'countryName',      value: 'US' },
  ];
  caCert.setSubject(attrs);
  caCert.setIssuer(attrs);
  caCert.setExtensions([
    { name: 'basicConstraints', cA: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true, digitalSignature: true },
    { name: 'subjectKeyIdentifier' },
  ]);
  caCert.sign(CA_KEY, forge.md.sha256.create());
  CA_CERT = caCert;
  CA_CERT_PEM = forge.pki.certificateToPem(caCert);

  // Leaf key pair (reused for all site certs)
  console.log('[ca] Generating reusable leaf key pair…');
  LEAF_KEY_PAIR = forge.pki.rsa.generateKeyPair(2048);
  LEAF_KEY_PEM  = forge.pki.privateKeyToPem(LEAF_KEY_PAIR.privateKey);

  console.log('[ca] Ready. Saving CA to disk…');
  fs.writeFileSync(CA_KEY_PATH,   forge.pki.privateKeyToPem(CA_KEY));
  fs.writeFileSync(CA_CERT_PATH,  CA_CERT_PEM);
  fs.writeFileSync(LEAF_KEY_PATH, LEAF_KEY_PEM);

  return CA_CERT_PEM;
}


// ── Get or create site cert ───────────────────────────────────────
export function getCert(hostname) {
  if (certCache.has(hostname)) return certCache.get(hostname);

  const siteCert = forge.pki.createCertificate();
  siteCert.publicKey = LEAF_KEY_PAIR.publicKey;
  siteCert.serialNumber = Date.now().toString(16);

  const now = new Date();
  siteCert.validity.notBefore = now;
  siteCert.validity.notAfter  = new Date(now.getFullYear() + 1, now.getMonth(), now.getDate());

  siteCert.setSubject([{ name: 'commonName', value: hostname }]);
  siteCert.setIssuer(CA_CERT.subject.attributes);
  siteCert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
    { name: 'extKeyUsage', serverAuth: true },
    {
      name: 'subjectAltName',
      altNames: [{ type: 2 /* dNSName */, value: hostname }],
    },
    { name: 'subjectKeyIdentifier' },
    {
      name: 'authorityKeyIdentifier',
      keyIdentifier: CA_CERT.generateSubjectKeyIdentifier().getBytes(),
    },
  ]);
  siteCert.sign(CA_KEY, forge.md.sha256.create());


  const result = {
    cert: forge.pki.certificateToPem(siteCert),
    key:  LEAF_KEY_PEM,
  };
  certCache.set(hostname, result);
  return result;
}

// ── TLS SecureContext cache ────────────────────────────────────────
const ctxCache = new Map();
export function getSecureContext(hostname) {
  if (ctxCache.has(hostname)) return ctxCache.get(hostname);
  const { cert, key } = getCert(hostname);
  const ctx = tls.createSecureContext({ cert, key, ca: CA_CERT_PEM });
  ctxCache.set(hostname, ctx);
  return ctx;
}

export function getCACertPem() { return CA_CERT_PEM; }
