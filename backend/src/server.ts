import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import multer from 'multer';
import dns from 'dns/promises';
import tls from 'tls';
import whois from 'whois-json';
import exifr from 'exifr';
import ffmpeg from 'fluent-ffmpeg';
import fs from 'fs';
import crypto from 'crypto';
import net from 'net';
import { PDFParse } from 'pdf-parse';

dotenv.config();

const app = express();
const port = process.env.PORT || 3001;

// Parse allowed origins from ALLOWED_ORIGINS env var (comma-separated)
// Falls back to * in development so local devs don't need to configure anything
const allowedOriginsEnv = process.env.ALLOWED_ORIGINS;
const allowedOrigins = allowedOriginsEnv
  ? allowedOriginsEnv.split(',').map(o => o.trim()).filter(Boolean)
  : [];

app.use(cors({
  origin: allowedOrigins.length > 0
    ? (origin, callback) => {
        // Allow requests with no origin (curl, Render health checks, Postman)
        if (!origin) return callback(null, true);
        if (allowedOrigins.includes(origin)) return callback(null, true);
        const err = new Error(`CORS: Origin ${origin} not allowed`) as Error & { status?: number };
        err.status = 403;
        callback(err);
      }
    : '*', // No ALLOWED_ORIGINS set -> allow everything (local dev mode)
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'x-apikey', 'Authorization', 'Access-Control-Allow-Private-Network'],
}));

// Support Private Network Access (Chrome CORS requirement for public -> localhost)
app.use((req, res, next) => {
  if (req.headers['access-control-request-private-network']) {
    res.setHeader('Access-Control-Allow-Private-Network', 'true');
  }
  next();
});

app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));

const upload = multer({
  dest: 'uploads/',
  limits: { fileSize: 32 * 1024 * 1024 }, // 32 MB limit
});

// ── Helper Utilities ───────────────────────────────────────────────────────────

function safeUnlink(filePath?: string): void {
  if (!filePath) return;
  try {
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch {
    // ignore cleanup failures
  }
}

async function safeReadJson(response: globalThis.Response): Promise<any> {
  const text = await response.text();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    return { raw: text.slice(0, 2000), error: `Non-JSON response (HTTP ${response.status})` };
  }
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && parts[2] === 2) return true; // TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && parts[2] === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && parts[2] === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast / reserved
  return false;
}

function isPrivateIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const version = net.isIP(normalized);
  if (version === 4) return isPrivateIpv4(normalized);
  if (version === 6) {
    if (normalized === '::' || normalized === '::1') return true;
    if (normalized.startsWith('::ffff:')) {
      const mapped = normalized.slice(7);
      if (net.isIPv4(mapped)) return isPrivateIpv4(mapped);
      const hexParts = mapped.split(':');
      if (hexParts.length === 2) {
        const hi = parseInt(hexParts[0], 16);
        const lo = parseInt(hexParts[1], 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateIpv4(ipv4);
        }
      }
      return true;
    }
    const firstHex = parseInt(normalized.split(':')[0] || '0', 16);
    if ((firstHex & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((firstHex & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((firstHex & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    return false;
  }
  return true;
}

class UnsafeTargetError extends Error {
  status: number;
  constructor(message: string, status = 403) {
    super(message);
    this.status = status;
  }
}

function extractCleanHost(rawHost: string): string {
  const trimmed = rawHost.trim();
  if (!trimmed) throw new UnsafeTargetError('Host required', 400);
  let hostname = trimmed;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    const parsed = new URL(trimmed);
    hostname = parsed.hostname;
  } else {
    hostname = trimmed.split('/')[0].split('?')[0];
    if (!hostname.startsWith('[')) {
      const colonCount = (hostname.match(/:/g) || []).length;
      if (colonCount === 1) hostname = hostname.split(':')[0];
    } else {
      hostname = hostname.replace(/^\[|\](:\d+)?$/g, '');
    }
  }
  hostname = hostname.trim().toLowerCase();
  if (!hostname) throw new UnsafeTargetError('Invalid hostname', 400);
  return hostname;
}

async function assertSafeHost(rawHost: string): Promise<string> {
  const hostname = extractCleanHost(rawHost);

  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    throw new UnsafeTargetError('Blocked private or local hostname');
  }

  if (net.isIP(hostname) !== 0) {
    if (isPrivateIp(hostname)) {
      throw new UnsafeTargetError('Blocked private, loopback, or link-local IP address');
    }
    return hostname;
  }

  try {
    const records = await dns.lookup(hostname, { all: true });
    if (!records.length || records.some(r => isPrivateIp(r.address))) {
      throw new UnsafeTargetError('Target resolved to a private or restricted IP address');
    }
  } catch (err) {
    if (err instanceof UnsafeTargetError) throw err;
    // Allow DNS errors to fail naturally at the actual network call if hostname doesn't resolve
  }

  return hostname;
}

async function assertSafeHttpUrl(rawUrl: string): Promise<URL> {
  const trimmed = rawUrl.trim();
  if (!trimmed) throw new UnsafeTargetError('URL required', 400);

  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new UnsafeTargetError('Invalid URL format', 400);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new UnsafeTargetError('Only HTTP and HTTPS protocols are permitted', 400);
  }
  if (parsed.username || parsed.password) {
    throw new UnsafeTargetError('Credentials in URL are not permitted', 400);
  }

  await assertSafeHost(parsed.hostname);
  return parsed;
}

function sendTargetError(res: express.Response, error: any, fallbackMsg: string): void {
  if (error instanceof UnsafeTargetError) {
    res.status(error.status).json({ error: error.message });
    return;
  }
  res.status(500).json({ error: fallbackMsg, details: error?.message || 'Unknown error' });
}

// --- ROOT ROUTE (Friendly landing) ---
app.get('/', (_req, res) => {
  res.json({
    name: 'ThreatAtlas Backend Engine',
    version: '2.0',
    status: 'online',
    docs: '/api/status',
    ping: '/api/ping',
  });
});

// --- HEALTH CHECK ---
app.get('/api/ping', (_req, res) => {
  res.json({ status: 'ok', message: 'ThreatAtlas Backend Engine V2.0 Active' });
});

// --- DIAGNOSTIC STATUS (shows what backend sees) ---
app.get('/api/status', (req, res) => {
  res.json({
    status: 'ok',
    version: '2.0',
    origin: req.headers.origin || 'none',
    cors: allowedOrigins.length > 0 ? 'restricted' : 'unrestricted',
    vtKeyConfigured: Boolean(process.env.VT_API_KEY || process.env.VITE_VT_API_KEY),
    atlasKeyConfigured: Boolean(process.env.ATLAS_API_KEY),
    timestamp: new Date().toISOString(),
  });
});

// --- WEBFOX ENGINE ---
app.get('/api/webfox/dns', async (req, res) => {
  const { domain } = req.query;
  if (!domain || typeof domain !== 'string') return res.status(400).json({ error: 'Domain required' });

  try {
    const cleanHost = await assertSafeHost(domain);
    const results: Record<string, Array<{ value: string; ttl?: number }>> = {};
    const recordTypes = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'SOA'];

    await Promise.allSettled(
      recordTypes.map(async (type) => {
        const response = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(cleanHost)}&type=${type}`, {
          signal: AbortSignal.timeout(6000),
        });
        if (response.ok) {
          const data = await safeReadJson(response);
          if (data.Status === 0 && Array.isArray(data.Answer)) {
            results[type] = data.Answer.map((ans: any) => ({
              value: String(ans.data || ''),
              ttl: typeof ans.TTL === 'number' ? ans.TTL : undefined,
            }));
          }
        }
      })
    );

    res.json(results);
  } catch (error: any) {
    sendTargetError(res, error, 'DNS resolution failed');
  }
});

app.get('/api/webfox/whois', async (req, res) => {
  const { query } = req.query;
  if (!query || typeof query !== 'string') return res.status(400).json({ error: 'Query required' });

  try {
    const cleanHost = await assertSafeHost(query);
    const timeoutPromise = new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error('WHOIS lookup timed out')), 10000)
    );
    const rawResults = await Promise.race([whois(cleanHost), timeoutPromise]);
    const normalized = Array.isArray(rawResults) ? (rawResults[0] || {}) : (rawResults || {});
    res.json(normalized);
  } catch (error: any) {
    sendTargetError(res, error, 'WHOIS lookup failed');
  }
});

app.get('/api/webfox/tls', async (req, res) => {
  const { host } = req.query;
  if (!host || typeof host !== 'string') return res.status(400).json({ error: 'Host required' });

  let cleanHost: string;
  try {
    cleanHost = await assertSafeHost(host);
  } catch (error: any) {
    return sendTargetError(res, error, 'TLS validation failed');
  }

  let responded = false;
  const socket = tls.connect(443, cleanHost, { servername: cleanHost, rejectUnauthorized: false }, () => {
    if (responded) return;
    responded = true;
    const cert = socket.getPeerCertificate(true);
    socket.end();
    if (!cert || Object.keys(cert).length === 0) {
      return res.status(404).json({ error: 'No certificate found' });
    }
    res.json({
      subject: cert.subject,
      issuer: cert.issuer,
      valid_from: cert.valid_from,
      valid_to: cert.valid_to,
      fingerprint: cert.fingerprint,
      fingerprint256: cert.fingerprint256,
      serialNumber: cert.serialNumber,
    });
  });

  socket.setTimeout(6000, () => {
    if (responded) return;
    responded = true;
    socket.destroy();
    res.status(504).json({ error: 'TLS scan timed out' });
  });

  socket.on('error', (error) => {
    if (responded) return;
    responded = true;
    res.status(500).json({ error: 'TLS scan failed', details: error.message });
  });
});

app.get('/api/ipgeo', async (req, res) => {
  const { query } = req.query;
  if (!query || typeof query !== 'string') return res.status(400).json({ error: 'Query required' });

  try {
    const cleanHost = extractCleanHost(query);
    const targetUrl = `http://ip-api.com/json/${encodeURIComponent(cleanHost)}?fields=status,message,country,countryCode,region,regionName,city,isp,org,as,query`;
    const response = await fetch(targetUrl, { signal: AbortSignal.timeout(8000) });
    const data = await safeReadJson(response);
    res.status(response.ok ? 200 : response.status).json(data);
  } catch (error: any) {
    sendTargetError(res, error, 'Geolocation failed');
  }
});

// --- WEBFOX LIVE DIAGNOSTIC MODULES ---

app.get('/api/webfox/liveness', async (req, res) => {
  const { url } = req.query;
  if (!url || typeof url !== 'string') return res.status(400).json({ error: 'URL required' });

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 6000);
  try {
    const target = await assertSafeHttpUrl(url);
    const start = Date.now();
    const response = await fetch(target.toString(), { signal: controller.signal, redirect: 'follow' });

    if (response.url) {
      await assertSafeHttpUrl(response.url);
    }

    const headers: Record<string, string> = {};
    response.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });

    res.json({
      isAlive: true,
      statusCode: response.status,
      statusText: response.statusText,
      responseTimeMs: Date.now() - start,
      finalUrl: response.url,
      headers,
    });
  } catch (error: any) {
    if (error instanceof UnsafeTargetError) {
      return res.status(error.status).json({ isAlive: false, error: error.message });
    }
    res.json({ isAlive: false, error: error.message });
  } finally {
    clearTimeout(timeout);
  }
});

app.get('/api/webfox/fingerprint', async (req, res) => {
  const { url } = req.query;
  if (!url || typeof url !== 'string') return res.status(400).json({ error: 'URL required' });

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 6000);
  try {
    const target = await assertSafeHttpUrl(url);
    const response = await fetch(target.toString(), { signal: controller.signal, redirect: 'follow' });
    if (response.url) {
      await assertSafeHttpUrl(response.url);
    }

    const html = await response.text();

    const technologies: string[] = [];
    if (html.includes('content="WordPress') || html.includes('/wp-content/')) technologies.push('WordPress');
    if (html.includes('id="__NEXT_DATA__"')) technologies.push('Next.js');
    if (html.includes('data-reactroot') || html.includes('react-dom')) technologies.push('React');
    if (html.includes('vue.js') || html.includes('data-v-')) technologies.push('Vue.js');
    if (html.includes('Shopify.shop')) technologies.push('Shopify');
    if (html.includes('angular.js') || html.includes('ng-version')) technologies.push('Angular');
    if (response.headers.get('server')?.toLowerCase().includes('cloudflare')) technologies.push('Cloudflare');
    if (response.headers.get('server')?.toLowerCase().includes('nginx')) technologies.push('Nginx');
    if (response.headers.get('server')?.toLowerCase().includes('apache')) technologies.push('Apache');
    if (response.headers.get('x-powered-by')?.toLowerCase().includes('express')) technologies.push('Express');
    if (response.headers.get('x-powered-by')?.toLowerCase().includes('php')) technologies.push('PHP');

    const titleMatch = html.match(/<title[^>]*>([^<]+)<\/title>/i);
    const descMatch =
      html.match(/<meta[^>]*name=["']description["'][^>]*content=["']([^"']+)["'][^>]*>/i) ||
      html.match(/<meta[^>]*content=["']([^"']+)["'][^>]*name=["']description["'][^>]*>/i);
    const ogImageMatch = html.match(/<meta[^>]*property=["']og:image["'][^>]*content=["']([^"']+)["'][^>]*>/i);

    res.json({
      technologies,
      metadata: {
        title: titleMatch ? titleMatch[1].trim() : null,
        description: descMatch ? descMatch[1].trim() : null,
        ogImage: ogImageMatch ? ogImageMatch[1].trim() : null,
      },
    });
  } catch (error: any) {
    sendTargetError(res, error, 'Fingerprint failed');
  } finally {
    clearTimeout(timeout);
  }
});

app.get('/api/webfox/ports', async (req, res) => {
  const { host } = req.query;
  if (!host || typeof host !== 'string') return res.status(400).json({ error: 'Host required' });

  let cleanHost: string;
  try {
    cleanHost = await assertSafeHost(host);
  } catch (error: any) {
    return sendTargetError(res, error, 'Port scan failed');
  }

  const portsToScan = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080, 8443];
  const results: Record<number, 'open' | 'closed' | 'timeout'> = {};

  const checkPort = (targetPort: number): Promise<void> => {
    return new Promise((resolve) => {
      const socket = new net.Socket();
      socket.setTimeout(2000);

      socket.on('connect', () => {
        results[targetPort] = 'open';
        socket.destroy();
        resolve();
      });

      socket.on('timeout', () => {
        results[targetPort] = 'timeout';
        socket.destroy();
        resolve();
      });

      socket.on('error', () => {
        results[targetPort] = 'closed';
        socket.destroy();
        resolve();
      });

      socket.connect(targetPort, cleanHost);
    });
  };

  try {
    await Promise.all(portsToScan.map(p => checkPort(p)));
    res.json({ ports: results });
  } catch (error: any) {
    res.status(500).json({ error: 'Port scan failed', details: error.message });
  }
});

// --- GENERIC CORS PROXY (WITH SSRF & HEADER HYGIENE) ---
app.all('/api/proxy', async (req, res) => {
  const { url } = req.query;
  if (!url || typeof url !== 'string') return res.status(400).json({ error: 'URL required' });

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 12000);
  try {
    const target = await assertSafeHttpUrl(url);

    const forwardHeaders: Record<string, string> = {};
    const contentType = req.headers['content-type'];
    if (typeof contentType === 'string' && contentType) {
      forwardHeaders['Content-Type'] = contentType;
    }
    const accept = req.headers['accept'];
    if (typeof accept === 'string' && accept) {
      forwardHeaders['Accept'] = accept;
    }
    forwardHeaders['User-Agent'] = 'ThreatAtlas-Engine/2.0';

    const fetchOptions: RequestInit = {
      method: req.method,
      signal: controller.signal,
      headers: forwardHeaders,
      redirect: 'follow',
    };

    if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
      if (req.is('application/json') && req.body !== undefined) {
        fetchOptions.body = JSON.stringify(req.body);
      } else if (req.is('application/x-www-form-urlencoded') && req.body && typeof req.body === 'object') {
        fetchOptions.body = new URLSearchParams(req.body as Record<string, string>).toString();
      } else if (typeof req.body === 'string') {
        fetchOptions.body = req.body;
      }
    }

    const response = await fetch(target.toString(), fetchOptions);
    if (response.url) {
      await assertSafeHttpUrl(response.url);
    }

    const resHeaders: Record<string, string> = {};
    response.headers.forEach((v, k) => { resHeaders[k.toLowerCase()] = v; });

    const bodyText = await response.text().catch(() => '');

    res.status(response.ok ? 200 : response.status).json({
      status: response.status,
      headers: resHeaders,
      body: bodyText.slice(0, 250000),
    });
  } catch (error: any) {
    sendTargetError(res, error, 'Proxy fetch failed');
  } finally {
    clearTimeout(timeout);
  }
});

// WebFox GET proxy
app.get('/api/webfox/proxy', async (req, res) => {
  const { url } = req.query;
  if (!url || typeof url !== 'string') return res.status(400).json({ error: 'URL required' });

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  try {
    const target = await assertSafeHttpUrl(url);
    const response = await fetch(target.toString(), {
      signal: controller.signal,
      headers: { 'User-Agent': 'ThreatAtlas-WebFox/2.0' },
      redirect: 'follow',
    });
    if (response.url) {
      await assertSafeHttpUrl(response.url);
    }

    const headers: Record<string, string> = {};
    response.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });

    const bodyText = await response.text().catch(() => '');

    res.status(response.ok ? 200 : response.status).json({
      status: response.status,
      headers,
      body: bodyText.slice(0, 250000),
    });
  } catch (error: any) {
    sendTargetError(res, error, 'Fetch failed');
  } finally {
    clearTimeout(timeout);
  }
});

// --- VIRUSTOTAL PROXIES ---

app.post('/api/vt/files', upload.single('file'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const apiKey = (req.headers['x-apikey'] as string) || process.env.VT_API_KEY || '';

  if (!apiKey) {
    safeUnlink(req.file.path);
    return res.status(401).json({ error: 'VirusTotal API key not configured. Set VT_API_KEY in backend .env file.' });
  }

  try {
    const buffer = fs.readFileSync(req.file.path);
    const blob = new Blob([buffer], { type: req.file.mimetype || 'application/octet-stream' });
    const formData = new FormData();
    formData.append('file', blob, req.file.originalname || 'upload.bin');

    const response = await fetch('https://www.virustotal.com/api/v3/files', {
      method: 'POST',
      headers: { 'x-apikey': apiKey },
      body: formData,
      signal: AbortSignal.timeout(45000),
    });

    const data = await safeReadJson(response);
    return res.status(response.status).json(data);
  } catch (error: any) {
    return res.status(500).json({ error: 'VT proxy failed', details: error.message });
  } finally {
    safeUnlink(req.file.path);
  }
});

app.post('/api/vt/urls', async (req, res) => {
  const apiKey = (req.headers['x-apikey'] as string) || process.env.VT_API_KEY || '';
  if (!apiKey) {
    return res.status(401).json({ error: 'VirusTotal API key not configured. Set VT_API_KEY in backend .env file.' });
  }

  const { url } = req.body;
  if (!url || typeof url !== 'string') {
    return res.status(400).json({ error: 'URL required in request body' });
  }

  try {
    const formData = new URLSearchParams();
    formData.append('url', url);

    const response = await fetch('https://www.virustotal.com/api/v3/urls', {
      method: 'POST',
      headers: {
        'x-apikey': apiKey,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: formData.toString(),
      signal: AbortSignal.timeout(15000),
    });

    const data = await safeReadJson(response);
    return res.status(response.status).json(data);
  } catch (error: any) {
    return res.status(500).json({ error: 'VT URL proxy failed', details: error.message });
  }
});

const ALLOWED_VT_PREFIXES = ['/files', '/urls', '/domains', '/ip_addresses', '/analyses', '/comments'];

app.get('/api/vt/proxy', async (req, res) => {
  const { path: vtPath } = req.query;
  if (!vtPath || typeof vtPath !== 'string') {
    return res.status(400).json({ error: 'path query param required (e.g. /files/abc123)' });
  }

  if (
    !vtPath.startsWith('/') ||
    vtPath.includes('..') ||
    vtPath.includes('\\') ||
    vtPath.includes('://') ||
    !ALLOWED_VT_PREFIXES.some(prefix => vtPath === prefix || vtPath.startsWith(`${prefix}/`) || vtPath.startsWith(`${prefix}?`))
  ) {
    return res.status(400).json({ error: 'Invalid VirusTotal API path' });
  }

  const apiKey = (req.headers['x-apikey'] as string) || process.env.VT_API_KEY || '';
  if (!apiKey) {
    return res.status(401).json({ error: 'VirusTotal API key not configured. Set VT_API_KEY in backend .env file.' });
  }

  try {
    const vtUrl = `https://www.virustotal.com/api/v3${vtPath}`;
    console.log(`[VT Proxy] GET ${vtPath}`);
    const response = await fetch(vtUrl, {
      headers: { 'x-apikey': apiKey },
      signal: AbortSignal.timeout(15000),
    });
    const data = await safeReadJson(response);
    return res.status(response.status).json(data);
  } catch (error: any) {
    console.error('[VT Proxy] Error:', error.message);
    return res.status(500).json({ error: 'VT proxy failed', details: error.message });
  }
});

// --- ATLAS AI PROXY ---
let resolvedAtlasModel: string | null = null;
const PREFERRED_GROQ_MODELS = [
  'openai/gpt-oss-20b',
  'openai/gpt-oss-120b',
  'llama-3.3-70b-versatile',
  'llama-3.1-8b-instant',
];
const EXCLUDED_GROQ_MODEL_RE = /whisper|guard|tts|orpheus|playai|embed|rerank|vision-preview/i;

function isModelUnavailableError(status: number, data: any): boolean {
  if (status !== 404 && status !== 400) return false;
  const code = String(data?.error?.code || data?.code || '').toLowerCase();
  const msg = String(data?.error?.message || data?.error || '').toLowerCase();
  return (
    code === 'model_not_found' ||
    code === 'model_decommissioned' ||
    msg.includes('does not exist') ||
    msg.includes('decommissioned') ||
    msg.includes('not found')
  );
}

async function callGroqChat(
  atlasKey: string,
  model: string,
  messages: Array<{ role: string; content: string }>,
  maxTokens: number,
  temperature: number
) {
  const response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${atlasKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      model,
      messages,
      max_tokens: maxTokens,
      temperature,
    }),
    signal: AbortSignal.timeout(25000),
  });
  const data = await safeReadJson(response);
  return { response, data };
}

async function discoverWorkingGroqModel(atlasKey: string, excludeModel: string): Promise<string | null> {
  try {
    const modelsRes = await fetch('https://api.groq.com/openai/v1/models', {
      headers: { 'Authorization': `Bearer ${atlasKey}` },
      signal: AbortSignal.timeout(10000),
    });
    if (!modelsRes.ok) return null;
    const modelsJson = await safeReadJson(modelsRes);
    const list: string[] = Array.isArray(modelsJson?.data)
      ? modelsJson.data
          .filter((m: any) => m?.id && m?.active !== false && !EXCLUDED_GROQ_MODEL_RE.test(String(m.id)))
          .map((m: any) => String(m.id))
      : [];
    if (list.length === 0) return null;

    for (const preferred of PREFERRED_GROQ_MODELS) {
      if (preferred !== excludeModel && list.includes(preferred)) {
        return preferred;
      }
    }
    const candidate = list.find(id => id !== excludeModel);
    return candidate || null;
  } catch {
    return null;
  }
}

app.post('/api/atlas/chat', async (req, res) => {
  const atlasKey = process.env.ATLAS_API_KEY || process.env.GROQ_API_KEY || '';
  if (!atlasKey) {
    return res.status(401).json({ error: 'ATLAS_API_KEY not configured. Set it in backend environment variables.' });
  }

  const { messages, max_tokens = 800, temperature = 0.7 } = req.body || {};
  if (!messages || !Array.isArray(messages) || messages.length === 0) {
    return res.status(400).json({ error: 'messages array required' });
  }

  const cleanMessages = messages
    .filter((m: any) => m && typeof m.role === 'string' && typeof m.content === 'string')
    .map((m: any) => ({ role: m.role, content: m.content }));

  if (cleanMessages.length === 0) {
    return res.status(400).json({ error: 'At least one valid message with role and content is required' });
  }

  const safeMaxTokens = Math.min(Math.max(Number(max_tokens) || 800, 64), 2048);
  const rawTemp = Number(temperature);
  const safeTemp = Number.isFinite(rawTemp) ? Math.min(Math.max(rawTemp, 0), 2) : 0.7;

  const envModel = (process.env.ATLAS_MODEL || '').trim();
  const primaryModel = envModel || resolvedAtlasModel || 'openai/gpt-oss-20b';

  try {
    console.log(`[Atlas Proxy] Chat request -> ${cleanMessages.length} messages (model: ${primaryModel})`);
    let { response, data } = await callGroqChat(atlasKey, primaryModel, cleanMessages, safeMaxTokens, safeTemp);

    if (!response.ok && isModelUnavailableError(response.status, data)) {
      const fallbackModel = await discoverWorkingGroqModel(atlasKey, primaryModel);
      if (fallbackModel) {
        console.warn(`[Atlas Proxy] Model "${primaryModel}" unavailable (${response.status}); falling back to "${fallbackModel}"`);
        resolvedAtlasModel = fallbackModel;
        ({ response, data } = await callGroqChat(atlasKey, fallbackModel, cleanMessages, safeMaxTokens, safeTemp));
      }
    }

    if (!response.ok) {
      console.error('[Atlas Proxy] Error:', response.status, data);
      return res.status(response.status).json(data);
    }
    return res.json(data);
  } catch (error: any) {
    console.error('[Atlas Proxy] Failed:', error.message);
    return res.status(500).json({ error: 'Atlas proxy failed', details: error.message });
  }
});

// --- FORENSICS ENGINE ---
app.post('/api/forensics/image/exif', upload.single('file'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

  try {
    const exifData = await exifr.parse(req.file.path, true);
    return res.json(exifData || { message: 'No EXIF metadata found' });
  } catch (error: any) {
    return res.status(500).json({ error: 'Image parsing failed', details: error.message });
  } finally {
    safeUnlink(req.file.path);
  }
});

app.post('/api/forensics/media/metadata', upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const filePath = req.file.path;

  ffmpeg.ffprobe(filePath, (err, metadata) => {
    safeUnlink(filePath);
    if (err) {
      return res.status(500).json({ error: 'FFprobe failed', details: err.message });
    }
    return res.json(metadata);
  });
});

app.post('/api/forensics/file/analyze', upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

  try {
    const buffer = fs.readFileSync(req.file.path);
    const md5 = crypto.createHash('md5').update(buffer).digest('hex');
    const sha1 = crypto.createHash('sha1').update(buffer).digest('hex');
    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    const magic = buffer.toString('hex', 0, 8);

    return res.json({
      size: buffer.length,
      md5,
      sha1,
      sha256,
      magic,
    });
  } catch (error: any) {
    return res.status(500).json({ error: 'File analysis failed', details: error.message });
  } finally {
    safeUnlink(req.file.path);
  }
});

app.post('/api/forensics/pdf/analyze', upload.single('file'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

  let parser: PDFParse | null = null;
  try {
    const buffer = fs.readFileSync(req.file.path);
    parser = new PDFParse({ data: new Uint8Array(buffer) });

    const infoResult = await parser.getInfo();
    const textResult = await parser.getText();

    const bufferStr = buffer.toString('binary');
    const anomalies: string[] = [];
    if (bufferStr.includes('/JavaScript') || bufferStr.includes('/JS')) anomalies.push('Embedded JavaScript detected');
    if (bufferStr.includes('/OpenAction') || bufferStr.includes('/AA')) anomalies.push('Auto-launch action (OpenAction/AA) detected');
    if (bufferStr.includes('/Launch')) anomalies.push('Launch action detected');
    if (bufferStr.includes('/SubmitForm')) anomalies.push('SubmitForm action detected');
    if (bufferStr.includes('/ObjStm')) anomalies.push('Object streams detected (potentially obfuscated)');

    const md5 = crypto.createHash('md5').update(buffer).digest('hex');
    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');

    return res.json({
      pageCount: infoResult.total || textResult.total || 0,
      info: infoResult.info || {},
      metadata: infoResult.metadata || null,
      textPreview: (textResult.text || '').substring(0, 1000).trim(),
      anomalies,
      md5,
      sha256,
      size: buffer.length,
    });
  } catch (error: any) {
    return res.status(500).json({ error: 'PDF parsing failed', details: error.message });
  } finally {
    if (parser) {
      try {
        await parser.destroy();
      } catch {
        // ignore parser destroy errors
      }
    }
    safeUnlink(req.file.path);
  }
});

// --- PHISHGUARD LIVE INTEL ---
let openPhishCache: Set<string> | null = null;
let lastOpenPhishFetch = 0;

app.get('/api/phishguard/intel', async (req, res) => {
  const url = req.query.url;
  if (!url || typeof url !== 'string') return res.status(400).json({ error: 'URL required' });

  try {
    if (!openPhishCache || Date.now() - lastOpenPhishFetch > 3600000) {
      const response = await fetch('https://openphish.com/feed.txt', {
        signal: AbortSignal.timeout(10000),
      });
      if (response.ok) {
        const text = await response.text();
        openPhishCache = new Set(text.split('\n').map(line => line.trim()).filter(Boolean));
        lastOpenPhishFetch = Date.now();
      }
    }

    let isOpenPhishBlacklisted = false;
    if (openPhishCache) {
      try {
        const parsedUrl = new URL(url.startsWith('http') ? url : `https://${url}`);
        if (
          openPhishCache.has(url) ||
          openPhishCache.has(parsedUrl.hostname) ||
          openPhishCache.has(parsedUrl.hostname + parsedUrl.pathname)
        ) {
          isOpenPhishBlacklisted = true;
        }
      } catch {
        if (openPhishCache.has(url)) isOpenPhishBlacklisted = true;
      }
    }

    return res.json({ isOpenPhishBlacklisted });
  } catch (error: any) {
    return res.status(500).json({ error: 'Intel fetch failed', details: error.message });
  }
});

// --- CONTACT / SUPPORT TICKET ENDPOINT ---
app.post('/api/contact', (req, res) => {
  const { name, email, category = 'general', subject = '', message } = req.body || {};

  if (!name || typeof name !== 'string' || !name.trim()) {
    return res.status(400).json({ error: 'Name is required' });
  }
  if (!email || typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    return res.status(400).json({ error: 'Valid email address is required' });
  }
  if (!message || typeof message !== 'string' || !message.trim()) {
    return res.status(400).json({ error: 'Message is required' });
  }

  const ticketId = `TA-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
  const timestamp = new Date().toISOString();

  console.log(
    `[Contact] Ticket ${ticketId} received (${String(category).slice(0, 32)}) — subject="${String(subject).slice(0, 80)}"`
  );

  return res.status(201).json({
    ok: true,
    ticketId,
    timestamp,
    message: 'Inquiry logged successfully.',
  });
});

app.use((err: any, _req: express.Request, res: express.Response, next: express.NextFunction) => {
  if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'File too large. Maximum size is 32 MB.' });
  }
  if (err) {
    const status = typeof err.status === 'number' ? err.status : 500;
    return res.status(status).json({ error: status === 403 ? 'Forbidden' : 'Server error', details: err.message });
  }
  next();
});

app.listen(port, () => {
  console.log(`[ThreatAtlas] Backend engine listening on port ${port}`);
});
