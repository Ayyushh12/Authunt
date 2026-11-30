const http = require('http');
http.createServer((req, res) => {
    const url = req.url;
    console.log('[Mock] Received request:', req.method, url, JSON.stringify(req.headers));
    
    // Header bypass
    if (url === '/admin') {
        // Method bypass
        if (req.method === 'TRACE') {
            res.writeHead(200, {'Content-Type': 'text/plain'});
            return res.end('Bypassed Method');
        }

        if (req.headers['x-forwarded-for'] === '127.0.0.1') {
            res.writeHead(200, {'Content-Type': 'text/plain'});
            return res.end('Bypassed Headers');
        }
        res.writeHead(403, {'Content-Type': 'text/plain'});
        return res.end('Forbidden 403 Page content here this should be 403 exactly!');
    }
    
    // Normalization bypass (will only hit if client doesn't normalize)
    if (url === '/admin/..;/') {
        res.writeHead(200, {'Content-Type': 'text/plain'});
        return res.end('Bypassed Path Normanlization');
    }

    // Encoded bypass
    if (url === '/admin/%2e%2e/') {
        res.writeHead(200, {'Content-Type': 'text/plain'});
        return res.end('Bypassed encoding');
    }
    
    res.writeHead(403, {'Content-Type': 'text/plain'});
    return res.end('Forbidden 403 Page content here this should be 403 exactly!');
}).listen(8888, () => console.log('Mock Server listening on 8888'));
