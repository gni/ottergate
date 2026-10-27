const https = require('https');
const http = require('http');
const fs = require('fs');

const REQUIRED_FILES = [
  '/app/config/server.key',
  '/app/config/server.crt',
  '/app/config/ca.crt'
];

function handleRequest(req, res, protocol, mtlsOpts = {}) {
  const chunks = [];
  req.on('data', chunk => chunks.push(chunk));
  req.on('end', () => {
    const rawBody = Buffer.concat(chunks).toString('utf-8');
    let parsedBody = rawBody;
    try {
      if (rawBody && req.headers['content-type'] && req.headers['content-type'].includes('application/json')) {
        parsedBody = JSON.parse(rawBody);
      }
    } catch (_) {}

    // Simulated status code routing (/status/201, /status/404, etc.)
    let statusCode = 200;
    const statusMatch = req.url.match(/\/status\/(\d{3})/);
    if (statusMatch) {
      statusCode = parseInt(statusMatch[1], 10);
    }

    if (req.method === 'HEAD') {
      res.writeHead(statusCode, {
        'Content-Type': 'application/json',
        'X-Mock-Server': 'ottergate-mock',
        'X-Mock-Protocol': protocol
      });
      res.end();
      return;
    }

    if (req.method === 'OPTIONS') {
      res.writeHead(200, {
        'Allow': 'GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS',
        'Content-Type': 'application/json',
        'X-Mock-Server': 'ottergate-mock'
      });
      res.end(JSON.stringify({ allowed: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'] }));
      return;
    }

    const payload = {
      protocol: protocol,
      method: req.method,
      url: req.url,
      headers: req.headers,
      body: parsedBody,
      bodyLength: rawBody.length,
      mtls: mtlsOpts.isAuthorized || false,
      clientSubject: mtlsOpts.clientSubject || null,
      tls: protocol === 'https'
    };

    res.writeHead(statusCode, {
      'Content-Type': 'application/json',
      'X-Mock-Server': 'ottergate-mock',
      'X-Mock-Protocol': protocol
    });
    res.end(JSON.stringify(payload, null, 2));
  });
}

function waitForCertsAndStart() {
  for (const file of REQUIRED_FILES) {
    if (!fs.existsSync(file)) {
      console.log(`Waiting for certificate file: ${file}...`);
      setTimeout(waitForCertsAndStart, 1000);
      return;
    }
  }

  console.log('All certificates found. Starting mock HTTPS/HTTP servers...');

  const certOptions = {
    key: fs.readFileSync('/app/config/server.key'),
    cert: fs.readFileSync('/app/config/server.crt'),
    ca: fs.readFileSync('/app/config/ca.crt'),
    requestCert: true,
    rejectUnauthorized: false
  };

  // 1. Port 1234: HTTPS with mTLS support
  https.createServer(certOptions, (req, res) => {
    const isAuthorized = req.client.authorized || false;
    const peerCert = req.socket.getPeerCertificate();
    handleRequest(req, res, 'https', {
      isAuthorized,
      clientSubject: peerCert ? peerCert.subject : null
    });
  }).listen(1234, '0.0.0.0', () => {
    console.log('Mock HTTPS server with mTLS active on port 1234');
  });

  // 2. Port 1235: Standard HTTPS (TLS only)
  https.createServer({
    key: fs.readFileSync('/app/config/server.key'),
    cert: fs.readFileSync('/app/config/server.crt')
  }, (req, res) => {
    handleRequest(req, res, 'https');
  }).listen(1235, '0.0.0.0', () => {
    console.log('Mock HTTPS server active on port 1235');
  });

  // 3. Port 1236: Plain HTTP server (for direct L7 routing tests)
  http.createServer((req, res) => {
    handleRequest(req, res, 'http');
  }).listen(1236, '0.0.0.0', () => {
    console.log('Mock HTTP server active on port 1236');
  });
}

waitForCertsAndStart();
