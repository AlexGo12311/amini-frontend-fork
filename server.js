'use strict';

const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');
const path = require('path');
const tls = require('tls');

const host = process.env.FRONTEND_HOST || '127.0.0.1';
const port = Number(process.env.FRONTEND_PORT || 5173);
const backend = new URL(process.env.BACKEND_URL || 'http://127.0.0.1:8000');
const tlsKeyFile = process.env.TLS_KEY_FILE;
const tlsCertFile = process.env.TLS_CERT_FILE;
const useTls = Boolean(tlsKeyFile || tlsCertFile);
if (useTls && (!tlsKeyFile || !tlsCertFile)) throw new Error('TLS_KEY_FILE and TLS_CERT_FILE must be set together');
const root = __dirname;

const contentTypes = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.webmanifest': 'application/manifest+json'
};

function isApiPath(pathname) {
  return pathname === '/register' ||
    pathname === '/login' ||
    pathname === '/logout' ||
    pathname.startsWith('/history') ||
    pathname === '/sync' ||
    pathname === '/ws' ||
    pathname === '/healthz' ||
    pathname === '/readyz' ||
    pathname === '/metrics' ||
    pathname.startsWith('/auth/') ||
    pathname.startsWith('/users') ||
    pathname.startsWith('/devices') ||
    pathname.startsWith('/groups') ||
    pathname.startsWith('/chats') ||
    pathname.startsWith('/files') ||
    pathname.startsWith('/push/') ||
    pathname.startsWith('/me') ||
    pathname.startsWith('/admin/') ||
    pathname.startsWith('/audit');
}

function backendPath(requestUrl) {
  const basePath = backend.pathname.replace(/\/+$/, '');
  return `${basePath}${requestUrl}`;
}

function websocketOrigin() {
  const url = new URL(backend.origin);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  return url.origin;
}

function contentSecurityPolicy() {
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data: blob:",
    `connect-src 'self' ${backend.origin} ${websocketOrigin()}`,
    "worker-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'"
  ].join('; ');
}

function securityHeaders() {
  return {
    'content-security-policy': contentSecurityPolicy(),
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-resource-policy': 'same-origin',
    ...(useTls ? { 'strict-transport-security': 'max-age=31536000; includeSubDomains' } : {})
  };
}

function rewriteProxyHeaders(headers) {
  const rewritten = { ...headers };
  if (rewritten['set-cookie']) {
    rewritten['set-cookie'] = rewritten['set-cookie'].map(cookie => cookie.replace(/;\s*domain=[^;]*/i, ''));
  }
  return rewritten;
}

function proxyHttp(req, res) {
  const secure = backend.protocol === 'https:';
  const transport = secure ? https : http;
  const proxyReq = transport.request({
    protocol: backend.protocol,
    hostname: backend.hostname,
    port: backend.port || (secure ? 443 : 80),
    method: req.method,
    path: backendPath(req.url),
    headers: { ...req.headers, host: backend.host }
  }, proxyRes => {
    res.writeHead(proxyRes.statusCode || 502, {
      ...rewriteProxyHeaders(proxyRes.headers),
      ...securityHeaders()
    });
    proxyRes.pipe(res);
  });

  proxyReq.setTimeout(30000, () => {
    proxyReq.destroy(new Error('Backend request timeout'));
  });
  proxyReq.on('error', () => {
    if (!res.headersSent) res.writeHead(502, { ...securityHeaders(), 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: { code: 'SERVICE_UNAVAILABLE', message: 'Backend is unavailable' } }));
  });
  req.pipe(proxyReq);
}

function serveStatic(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, securityHeaders());
    res.end('Method not allowed');
    return;
  }

  let pathname;
  try {
    pathname = decodeURIComponent(new URL(req.url, 'http://frontend.local').pathname);
  } catch {
    res.writeHead(400, securityHeaders());
    res.end('Bad request');
    return;
  }
  if (pathname === '/') pathname = '/index.html';
  const file = path.resolve(root, `.${pathname}`);
  if (!file.startsWith(`${root}${path.sep}`)) {
    res.writeHead(403, securityHeaders());
    res.end('Forbidden');
    return;
  }

  fs.stat(file, (statError, stat) => {
    if (statError || !stat.isFile()) {
      res.writeHead(404, securityHeaders());
      res.end('Not found');
      return;
    }
    res.writeHead(200, {
      ...securityHeaders(),
      'content-type': contentTypes[path.extname(file).toLowerCase()] || 'application/octet-stream',
      'content-length': stat.size,
      'cache-control': 'no-store'
    });
    if (req.method === 'HEAD') res.end();
    else fs.createReadStream(file).pipe(res);
  });
}

function requestHandler(req, res) {
  const pathname = new URL(req.url, 'http://frontend.local').pathname;
  if (isApiPath(pathname)) proxyHttp(req, res);
  else serveStatic(req, res);
}

const server = useTls
  ? https.createServer({ key: fs.readFileSync(tlsKeyFile), cert: fs.readFileSync(tlsCertFile) }, requestHandler)
  : http.createServer(requestHandler);

server.on('upgrade', (req, socket, head) => {
  const pathname = new URL(req.url, 'http://frontend.local').pathname;
  if (pathname !== '/ws') {
    socket.destroy();
    return;
  }

  const secure = backend.protocol === 'https:';
  const connect = secure ? tls.connect : net.connect;
  const upstream = connect({
    host: backend.hostname,
    port: backend.port || (secure ? 443 : 80),
    servername: secure ? backend.hostname : undefined
  }, () => {
    upstream.write(`GET ${backendPath(req.url)} HTTP/1.1\r\n`);
    upstream.write(`Host: ${backend.host}\r\n`);
    for (let index = 0; index + 1 < req.rawHeaders.length; index += 2) {
      const name = req.rawHeaders[index];
      const value = req.rawHeaders[index + 1];
      if (name.toLowerCase() === 'host') continue;
      upstream.write(`${name}: ${value}\r\n`);
    }
    upstream.write('\r\n');
    if (head?.length) upstream.write(head);
    upstream.pipe(socket);
    socket.pipe(upstream);
  });

  upstream.on('error', () => socket.destroy());
  socket.on('error', () => upstream.destroy());
});

server.listen(port, host, () => {
  console.log(`frontend: ${useTls ? 'https' : 'http'}://${host}:${port}`);
  console.log(`backend proxy: ${backend.origin}`);
});
