import type { VercelRequest, VercelResponse } from '@vercel/node';
import { handler } from '../server/src/functions/advanced-engine';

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

        // Check if it's a streaming response
        const contentType = webRes.headers.get('content-type');
        res.status(webRes.status);
        webRes.headers.forEach((value: string, key: string) => {
            if (key.toLowerCase() !== 'transfer-encoding') {
                res.setHeader(key, value);
            }
        });

        if (webRes.body && typeof (webRes.body as any).getReader === 'function' && contentType?.startsWith('text/plain')) {
            // Stream the response
            res.setHeader('Transfer-Encoding', 'chunked');
            const reader = (webRes.body as ReadableStream).getReader();
            try {
                while (true) {
                    const { done, value } = await reader.read();
                    if (done) break;
                    res.write(Buffer.from(value));
                }
            } finally {
                res.end();
            }
        } else {
            const text = await webRes.text();
            res.send(text);
        }
    } catch (error: any) {
        console.error('Error in advanced-engine:', error?.message || error);
        if (!res.headersSent) {
            res.status(500).json({ error: error?.message || 'Internal server error' });
        }
    }
}
