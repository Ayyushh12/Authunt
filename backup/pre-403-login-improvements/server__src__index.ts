import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import fs from 'fs';
import path from 'path';
import { fileURLToPath, pathToFileURL } from 'url';

// ── Robust .env loading ──────────────────────────────────────────
// The server runs from server/ dir via "cd server && npx tsx src/index.ts"
// but the .env file lives in the project root (parent of server/)
// We try multiple locations to guarantee the key is loaded.

const __filename2 = typeof __filename !== 'undefined' ? __filename : fileURLToPath(import.meta.url);
const __dirname2 = path.dirname(__filename2);

// Try project root first (../../ from server/src/)
const rootEnv = path.resolve(__dirname2, '../../.env');
// Try server root (../ from server/src/)
const serverEnv = path.resolve(__dirname2, '../.env');
// Try CWD
const cwdEnv = path.resolve(process.cwd(), '.env');
// Try CWD parent (if CWD is server/)
const cwdParentEnv = path.resolve(process.cwd(), '../.env');

for (const envPath of [rootEnv, serverEnv, cwdEnv, cwdParentEnv]) {
    if (fs.existsSync(envPath)) {
        dotenv.config({ path: envPath });
        console.log(`[dotenv] Loaded: ${envPath}`);
    }
}

// Validate and trim AI provider API keys
const keyNames = ['GEMINI_API_KEY', 'GROQ_API_KEY', 'NVIDIA_API_KEY'] as const;
for (const keyName of keyNames) {
    const val = process.env[keyName];
    if (val) {
        process.env[keyName] = val.trim().replace(/\\n/g, '').replace(/\n/g, '');
        console.log(`[dotenv] ${keyName}: SET (${process.env[keyName]!.slice(0, 15)}...)`);
    } else {
        console.warn(`[dotenv] ${keyName}: NOT SET`);
    }
}

// ── Express Server Setup ─────────────────────────────────────────
const app = express();
app.use(cors({ origin: '*' }));
app.use(express.json({ limit: '50mb' }));

// Express to Web Request polyfill
const createWebRequest = (req: express.Request) => {
    const url = `http://${req.headers.host}${req.originalUrl}`;
    const init: RequestInit = {
        method: req.method,
        headers: new Headers(req.headers as any),
    };
    if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
        init.body = JSON.stringify(req.body);
    }
    return new Request(url, init);
};

// ── Dynamic Route Loading ────────────────────────────────────────
const functionsDir = path.join(__dirname2, 'functions');

(async () => {
    const files = fs.readdirSync(functionsDir);
    for (const file of files) {
        if (file.endsWith('.ts')) {
            const routeName = file.replace('.ts', '').trim();
            const modulePath = path.join(functionsDir, file);
            try {
                const module = await import(pathToFileURL(modulePath).href);
                app.all(`/functions/v1/${routeName}`, async (req, res) => {
                    try {
                        const webReq = createWebRequest(req);
                        const webRes = await module.handler(webReq);
                        res.status(webRes.status);
                        webRes.headers.forEach((value: string, key: string) => {
                            if (key.toLowerCase() !== 'transfer-encoding') {
                                res.setHeader(key, value);
                            }
                        });

                        // Support streaming ReadableStream bodies (for advanced-engine + bypass-403 SSE)
                        const contentType = webRes.headers.get('content-type') || '';
                        if (webRes.body && typeof webRes.body.getReader === 'function' &&
                            (contentType.includes('text/plain') || contentType.includes('text/event-stream'))) {
                            // For SSE streams, set proper headers for real-time delivery
                            if (contentType.includes('text/event-stream')) {
                                res.setHeader('X-Accel-Buffering', 'no');
                                res.setHeader('Cache-Control', 'no-cache');
                                res.setHeader('Connection', 'keep-alive');
                            } else {
                                res.setHeader('Transfer-Encoding', 'chunked');
                            }
                            const reader = webRes.body.getReader();
                            const pump = async () => {
                                while (true) {
                                    const { done, value } = await reader.read();
                                    if (done) { res.end(); return; }
                                    res.write(Buffer.from(value));
                                    // Flush immediately for real-time delivery
                                    if (typeof (res as any).flush === 'function') {
                                        (res as any).flush();
                                    }
                                }
                            };
                            await pump();
                        } else {
                            const text = await webRes.text();
                            res.send(text);
                        }
                    } catch (error: any) {
                        console.error(`Error in function ${routeName}:`, error?.message || error);
                        if (!res.headersSent) {
                            res.status(500).json({ error: error?.message || 'Internal server error' });
                        }
                    }
                });
                console.log(`Loaded route: /functions/v1/${routeName}`);
            } catch (err: any) {
                console.error(`Failed to load ${routeName}:`, err?.message || err);
            }
        }
    }

    const PORT = process.env.PORT || 5000;
    app.listen(PORT, () => {
        console.log(`AuthHunt Core API Server running on port ${PORT}`);
        setInterval(() => { }, 1000000); // keep alive
    });
})();
