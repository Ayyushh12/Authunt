import type { VercelRequest, VercelResponse } from '@vercel/node';
import { handler } from '../server/src/functions/scan-sensitive-files';

export const config = { maxDuration: 60 };

export default async function (req: VercelRequest, res: VercelResponse) {
    if (req.method === 'OPTIONS') {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Access-Control-Allow-Headers', 'authorization, content-type');
        return res.status(200).end();
    }

    try {
        const protocol = req.headers['x-forwarded-proto'] || 'https';
        const host = req.headers.host || 'authhunt.vercel.app';
        
        let safeBody;
        if (req.method !== 'GET' && req.body) {
            safeBody = typeof req.body === 'string' ? req.body : JSON.stringify(req.body);
        }

        const webReq = new Request(`${protocol}://${host}${req.url}`, {
            method: req.method || 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: safeBody,
        });

        const webRes = await handler(webReq);

        res.status(webRes.status);
        webRes.headers.forEach((value: string, key: string) => {
            if (key.toLowerCase() !== 'transfer-encoding') {
                res.setHeader(key, value);
            }
        });

        // Handle SSE streaming responses
        const contentType = webRes.headers.get('content-type') || '';
        if (contentType.includes('text/event-stream') && webRes.body) {
            res.setHeader('X-Accel-Buffering', 'no');
            res.setHeader('Cache-Control', 'no-cache');
            res.setHeader('Connection', 'keep-alive');

            const reader = webRes.body.getReader();
            const decoder = new TextDecoder();

            try {
                while (true) {
                    const { done, value } = await reader.read();
                    if (done) break;
                    const chunk = decoder.decode(value, { stream: true });
                    res.write(chunk);
                    if (typeof (res as any).flush === 'function') {
                        (res as any).flush();
                    }
                }
            } catch (streamError) {
                console.error('Stream error:', streamError);
            } finally {
                res.end();
            }
        } else {
            const text = await webRes.text();
            res.send(text);
        }
    } catch (error: any) {
        console.error('Error in scan-sensitive-files:', error?.message || error);
        if (!res.headersSent) {
            res.status(500).json({ error: error?.message || 'Internal server error' });
        }
    }
}
