import { websocketHandler } from './core.js';
import { handleUpdate } from './bot.js';

export default {
    async fetch(request, env, ctx) {
        try {
            const url = new URL(request.url);
            const upgradeHeader = request.headers.get('Upgrade');

            // 1. WebSocket Proxy (VLESS / VMess / Trojan dengan validasi D1)
            if ((upgradeHeader || '').toLowerCase() === 'websocket') {
                return await websocketHandler(request, env, ctx);
            }

            // 2. Telegram Webhook Handler (dilindungi X-Telegram-Bot-Api-Secret-Token)
            if (request.method === 'POST' && url.pathname === '/webhook') {
                if (env.WEBHOOK_SECRET) {
                    const secretHeader = request.headers.get('X-Telegram-Bot-Api-Secret-Token') || '';
                    if (secretHeader !== env.WEBHOOK_SECRET) {
                        return new Response('Unauthorized', { status: 401 });
                    }
                }
                try {
                    const update = await request.json();
                    ctx.waitUntil(handleUpdate(update, env));
                    return new Response('OK', { status: 200 });
                } catch {
                    return new Response('Error', { status: 500 });
                }
            }

            // 3. Stealth root
            if (url.pathname === '/' || url.pathname === '') {
                return new Response('Not Found', { status: 404 });
            }

            // 4. Non-WS pass-through
            return fetch(request);
        } catch (err) {
            return new Response(`Error: ${err.toString()}`, { status: 500 });
        }
    }
};
