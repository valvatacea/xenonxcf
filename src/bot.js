import {
    COUNTRY_NAMES,
    DURATION_OPTIONS,
    QUOTA_OPTIONS,
    IP_LIMIT_OPTIONS,
    getAdminIds,
    getDomains,
    getWildcards,
    getProxyUrl,
    getBrandName,
    getFlagEmoji,
    formatBytes,
    formatExpiry
} from './config.js';
import { btoaUnicode } from './crypto.js';
import {
    createAccount,
    updateAccountLimits,
    listAccounts,
    countAccounts,
    getAccountById,
    countActiveIps,
    toggleAccountStatus,
    deleteAccount,
    setBotState,
    getBotState,
    clearBotState
} from './db.js';

function escapeHtml(str) {
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
}

function hashIsp(name) {
    let h = 0x811c9dc5;
    const s = String(name || 'Unknown');
    for (let i = 0; i < s.length; i++) {
        h ^= s.charCodeAt(i);
        h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h.toString(36).padStart(7, '0').slice(0, 7);
}

function buildConfigOutput(account) {
    const cleanBug = account.bug.replace(/^https?:\/\//, '').split('/')[0];
    const wildcardDomain =
        cleanBug === account.domain ? account.domain : `${cleanBug}.${account.domain}`;
    const path =
        account.protocol === 'vmess' && account.id
            ? `/vm/${account.id}/${account.proxy_ip}-${account.proxy_port}`
            : `/${account.proxy_ip}-${account.proxy_port}`;
    const remark = `${account.label} ${getFlagEmoji(account.country)}`;
    const proto = account.protocol;
    const uuid = account.uuid;

    let linkTLS = '';
    let linkNTLS = '';
    let clashYaml = '';

    if (proto === 'vless') {
        linkTLS = `vless://${uuid}@${cleanBug}:443?encryption=none&type=ws&host=${wildcardDomain}&path=${path}&security=tls&sni=${wildcardDomain}#${encodeURIComponent(remark)}`;
        linkNTLS = `vless://${uuid}@${cleanBug}:80?encryption=none&type=ws&host=${wildcardDomain}&path=${path}&security=none#${encodeURIComponent(remark)}`;
        clashYaml = `- name: ${remark}\n  server: ${cleanBug}\n  port: 443\n  type: vless\n  uuid: ${uuid}\n  cipher: auto\n  tls: true\n  skip-cert-verify: true\n  servername: ${wildcardDomain}\n  network: ws\n  ws-opts:\n    path: ${path}\n    headers:\n      Host: ${wildcardDomain}\n  udp: true`;
    } else if (proto === 'vmess') {
        const vmessObjTLS = {
            v: '2', ps: remark, add: cleanBug, port: '443', id: uuid, aid: '0', scy: 'zero',
            net: 'ws', type: 'none', host: wildcardDomain, path, tls: 'tls', sni: wildcardDomain, alpn: ''
        };
        const vmessObjNTLS = {
            v: '2', ps: remark, add: cleanBug, port: '80', id: uuid, aid: '0', scy: 'zero',
            net: 'ws', type: 'none', host: wildcardDomain, path, tls: '', sni: '', alpn: ''
        };
        linkTLS = `vmess://${btoaUnicode(JSON.stringify(vmessObjTLS))}`;
        linkNTLS = `vmess://${btoaUnicode(JSON.stringify(vmessObjNTLS))}`;
        clashYaml = `- name: ${remark}\n  server: ${cleanBug}\n  port: 443\n  type: vmess\n  uuid: ${uuid}\n  alterId: 0\n  cipher: zero\n  tls: true\n  skip-cert-verify: true\n  servername: ${wildcardDomain}\n  network: ws\n  ws-opts:\n    path: ${path}\n    headers:\n      Host: ${wildcardDomain}\n  udp: true`;
    } else if (proto === 'trojan') {
        linkTLS = `trojan://${uuid}@${cleanBug}:443?encryption=none&type=ws&host=${wildcardDomain}&path=${path}&security=tls&sni=${wildcardDomain}#${encodeURIComponent(remark)}`;
        linkNTLS = `trojan://${uuid}@${cleanBug}:80?encryption=none&type=ws&host=${wildcardDomain}&path=${path}&security=none#${encodeURIComponent(remark)}`;
        clashYaml = `- name: ${remark}\n  server: ${cleanBug}\n  port: 443\n  type: trojan\n  password: ${uuid}\n  network: ws\n  sni: ${wildcardDomain}\n  skip-cert-verify: true\n  ws-opts:\n    path: ${path}\n    headers:\n      Host: ${wildcardDomain}\n  udp: true`;
    }

    return { linkTLS, linkNTLS, clashYaml };
}

function getAccountStatusBadge(acc) {
    if (acc.status !== 'active') return '⛔ Nonaktif';
    if (acc.expired_at && Date.now() > Number(acc.expired_at)) return '🔴 Expired';
    const limit = Number(acc.quota_limit_bytes || 0);
    const used = Number(acc.quota_used_bytes || 0);
    if (limit > 0 && used >= limit) return '🟠 Kuota Habis';
    return '🟢 Aktif';
}

function tgApi(botToken, method, payload) {
    return fetch(`https://api.telegram.org/bot${botToken}/${method}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    });
}

async function tgMsg(botToken, chatId, text, keyboard = null) {
    const pl = { chat_id: chatId, text, parse_mode: 'HTML', disable_web_page_preview: true };
    if (keyboard) pl.reply_markup = { inline_keyboard: keyboard };
    const res = await tgApi(botToken, 'sendMessage', pl);
    return res.json();
}

async function tgEdit(botToken, chatId, messageId, text, keyboard = null) {
    const pl = {
        chat_id: chatId,
        message_id: messageId,
        text,
        parse_mode: 'HTML',
        disable_web_page_preview: true
    };
    if (keyboard) pl.reply_markup = { inline_keyboard: keyboard };
    await tgApi(botToken, 'editMessageText', pl);
}

async function tgAnswer(botToken, callbackQueryId, text, alert = false) {
    await tgApi(botToken, 'answerCallbackQuery', {
        callback_query_id: callbackQueryId,
        text,
        show_alert: alert
    });
}

async function removeKeyboard(botToken, chatId, messageId) {
    await tgApi(botToken, 'editMessageReplyMarkup', {
        chat_id: chatId,
        message_id: messageId,
        reply_markup: { inline_keyboard: [] }
    });
}

async function deleteMsg(botToken, chatId, messageId) {
    await tgApi(botToken, 'deleteMessage', { chat_id: chatId, message_id: messageId });
}

export async function handleUpdate(update, env) {
    const botToken = env.BOT_TOKEN;
    if (!botToken) return;

    const adminIds = getAdminIds(env);
    const domains = getDomains(env);
    const wildcards = getWildcards(env);
    const proxyUrl = getProxyUrl(env);
    const brandName = getBrandName(env);
    const bannerTitle = escapeHtml(brandName.toUpperCase().split('').join(' '));
    const logGroupId = (env.LOG_GROUP_ID || '').trim();

    const message = update.message;
    const callback = update.callback_query;

    const chatId = message ? message.chat.id : callback ? callback.message.chat.id : null;
    const userId = message ? message.from.id : callback ? callback.from.id : null;
    const text = message ? (message.text || '').trim() : null;
    const fromObj = message ? message.from : callback ? callback.from : null;
    const username = fromObj ? fromObj.username || fromObj.first_name || 'User' : 'User';

    if (!chatId || !userId) return;

    // Multi-admin access control
    if (!adminIds.includes(Number(userId))) {
        if (text === '/start') {
            return tgMsg(botToken, chatId, '⛔ <b>Akses Ditolak</b>\nBot ini khusus untuk admin terdaftar.');
        }
        if (callback) return tgAnswer(botToken, callback.id, 'Akses ditolak!', true);
        return;
    }

    if (callback) {
        const data = callback.data || '';
        const cbId = callback.id;
        const msgId = callback.message.message_id;

        if (data === 'menu_main') {
            await clearBotState(env.DB, userId);
            return sendMainMenu(botToken, env, chatId, msgId);
        }
        if (data === 'menu_main_new') {
            await clearBotState(env.DB, userId);
            removeKeyboard(botToken, chatId, msgId).catch(() => {});
            return sendMainMenu(botToken, env, chatId);
        }
        if (data === 'close') return deleteMsg(botToken, chatId, msgId);

        // --- LIST & MANAGE ACCOUNTS ---
        if (data === 'acc_list' || data.startsWith('acc_page_')) {
            await clearBotState(env.DB, userId);
            const page = data.startsWith('acc_page_') ? parseInt(data.replace('acc_page_', ''), 10) || 0 : 0;
            return showAccountList(botToken, env.DB, chatId, msgId, page);
        }

        if (data.startsWith('acc_view_')) {
            await clearBotState(env.DB, userId);
            const id = parseInt(data.replace('acc_view_', ''), 10);
            return showAccountDetail(botToken, env.DB, chatId, msgId, id);
        }

        if (data.startsWith('acc_edit_')) {
            const id = parseInt(data.replace('acc_edit_', ''), 10);
            return showEditLimitMenu(botToken, env.DB, chatId, msgId, id);
        }

        if (data.startsWith('ed_')) {
            // ed_<field>_<id> (field: d=durasi, q=kuota, i=ip)
            const [, field, idStr] = data.split('_');
            const id = parseInt(idStr, 10);
            const labels = {
                d: 'Kirim jumlah <b>hari aktif baru</b> dari sekarang (angka, <code>0</code> = Unlimited):',
                q: 'Kirim <b>limit kuota baru</b> dalam GB (angka, <code>0</code> = Unlimited):',
                i: 'Kirim <b>limit IP baru</b> (angka, <code>0</code> = Unlimited):'
            };
            await setBotState(env.DB, userId, `edit_${field}`, { id, chatId, msgId });
            await tgAnswer(botToken, cbId, 'Silakan ketik angka di chat');
            return tgMsg(
                botToken,
                chatId,
                `✏️ <b>Edit Limit Akun #${id}</b>\n${labels[field] || 'Kirim angka:'}\n\nKetik /cancel untuk batal.`
            );
        }

        if (data.startsWith('acc_tog_')) {
            const id = parseInt(data.replace('acc_tog_', ''), 10);
            await toggleAccountStatus(env.DB, id);
            await tgAnswer(botToken, cbId, 'Status diperbarui');
            return showAccountDetail(botToken, env.DB, chatId, msgId, id);
        }

        if (data.startsWith('acc_del_')) {
            const id = parseInt(data.replace('acc_del_', ''), 10);
            await deleteAccount(env.DB, id);
            await tgAnswer(botToken, cbId, 'Akun dihapus!');
            return showAccountList(botToken, env.DB, chatId, msgId, 0);
        }

        // --- VPN GENERATOR ---
        if (data === 'vpn_menu' || data === 'vpn_menu_new' || data.startsWith('vpn_page_')) {
            await clearBotState(env.DB, userId);
            const isNew = data === 'vpn_menu_new';
            const page = data.startsWith('vpn_page_') ? parseInt(data.replace('vpn_page_', ''), 10) || 0 : 0;
            if (isNew) removeKeyboard(botToken, chatId, msgId).catch(() => {});

            if (domains.length === 0) {
                const msg = '⚠️ <b>DOMAINS belum dikonfigurasi di GitHub Secrets.</b>';
                return isNew ? tgMsg(botToken, chatId, msg) : tgEdit(botToken, chatId, msgId, msg);
            }

            let loadingMsgId = msgId;
            if (isNew) {
                const sent = await tgMsg(botToken, chatId, '⏳ <i>Mengambil data negara...</i>');
                if (sent.ok) loadingMsgId = sent.result.message_id;
                else return;
            } else {
                await tgEdit(botToken, chatId, loadingMsgId, '⏳ <i>Mengambil data negara...</i>');
            }

            try {
                const proxies = await (await fetch(proxyUrl)).text();
                const allCcs = [
                    ...new Set(
                        proxies
                            .split('\n')
                            .map((line) => line.split(','))
                            .filter((parts) => parts.length >= 3 && parts[2])
                            .map((parts) => parts[2].trim().toUpperCase())
                            .filter((cc) => cc.length === 2)
                    )
                ].sort();

                if (allCcs.length === 0) {
                    return tgEdit(botToken, chatId, loadingMsgId, '⚠️ <b>Tidak ada server tersedia.</b>', [
                        [{ text: '◀ Kembali', callback_data: 'menu_main' }]
                    ]);
                }

                const itemsPerPage = 20;
                const totalPages = Math.ceil(allCcs.length / itemsPerPage);
                const startIndex = page * itemsPerPage;
                const currentCcs = allCcs.slice(startIndex, startIndex + itemsPerPage);

                const kb = [];
                let row = [];
                currentCcs.forEach((cc) => {
                    row.push({ text: `${getFlagEmoji(cc)} ${cc}`, callback_data: `cc_${cc}_0` });
                    if (row.length === 4) { kb.push(row); row = []; }
                });
                if (row.length > 0) kb.push(row);

                const navRow = [];
                if (page > 0) navRow.push({ text: '⬅️ Prev', callback_data: `vpn_page_${page - 1}` });
                if (page < totalPages - 1) navRow.push({ text: 'Next ➡️', callback_data: `vpn_page_${page + 1}` });
                if (navRow.length > 0) kb.push(navRow);
                kb.push([{ text: '◀ Kembali ke Menu', callback_data: 'menu_main' }]);

                const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>${bannerTitle}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛

:: SELECT LOCATION ───────────
├ Page   : ${page + 1}/${totalPages}
└ Status : Choose Country ↓`;
                return tgEdit(botToken, chatId, loadingMsgId, txt, kb);
            } catch {
                return tgEdit(botToken, chatId, loadingMsgId, '❌ <b>Gagal mengambil data dari server.</b>', [
                    [{ text: '◀ Coba Lagi', callback_data: 'vpn_menu' }]
                ]);
            }
        }

        if (data.startsWith('cc_')) {
            const [, cc, pageStr] = data.split('_');
            const page = parseInt(pageStr, 10) || 0;
            await tgEdit(botToken, chatId, msgId, '⏳ <i>Mengambil data ISP...</i>');

            try {
                const proxies = await (await fetch(proxyUrl)).text();
                const cands = proxies
                    .split('\n')
                    .filter(Boolean)
                    .map((line) => {
                        const [, , cty, org] = line.split(',');
                        return { cc: cty?.trim().toUpperCase(), org: org?.trim() || 'Unknown' };
                    })
                    .filter((p) => p.cc === cc);
                const uniqueIsps = [...new Set(cands.map((p) => p.org))].sort();
                if (uniqueIsps.length === 0) {
                    return tgEdit(botToken, chatId, msgId, `⚠️ <b>Server lokasi ${cc} kosong.</b>`, [
                        [{ text: '◀ Ganti Lokasi', callback_data: 'vpn_menu' }]
                    ]);
                }

                const itemsPerPage = 5;
                const totalPages = Math.max(1, Math.ceil(uniqueIsps.length / itemsPerPage));
                const startIndex = page * itemsPerPage;
                const currentIsps = uniqueIsps.slice(startIndex, startIndex + itemsPerPage);

                const kb = currentIsps.map((isp) => [
                    { text: `🏢 ${isp}`, callback_data: `isp_${cc}_${hashIsp(isp)}` }
                ]);

                const navRow = [];
                if (page > 0) navRow.push({ text: '⬅️ Prev', callback_data: `cc_${cc}_${page - 1}` });
                if (page < totalPages - 1) navRow.push({ text: 'Next ➡️', callback_data: `cc_${cc}_${page + 1}` });
                if (navRow.length > 0) kb.push(navRow);
                kb.push([{ text: '← Ganti Lokasi', callback_data: 'vpn_page_0' }]);

                const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>${bannerTitle}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛

:: SELECT ISP ────────────
├ Region : ${getFlagEmoji(cc)} ${COUNTRY_NAMES[cc] || cc}
├ Page   : ${page + 1}/${totalPages}
└ Status : Choose Provider ↓`;
                return tgEdit(botToken, chatId, msgId, txt, kb);
            } catch {
                return tgEdit(botToken, chatId, msgId, '❌ <b>Gagal mengambil data.</b>', [
                    [{ text: '◀ Coba Lagi', callback_data: 'vpn_menu' }]
                ]);
            }
        }

        if (data.startsWith('isp_')) {
            const [, cc, ispKey] = data.split('_');
            const kb = [
                [{ text: '🟣 VLESS', callback_data: `pr_${cc}_${ispKey}_vless_0` }],
                [{ text: '🔵 VMESS', callback_data: `pr_${cc}_${ispKey}_vmess_0` }],
                [{ text: '🟢 TROJAN', callback_data: `pr_${cc}_${ispKey}_trojan_0` }],
                [{ text: '← Ganti ISP', callback_data: `cc_${cc}_0` }]
            ];
            const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>${bannerTitle}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛

:: SELECT PROTOCOL ─────────
├ Region : ${getFlagEmoji(cc)} ${COUNTRY_NAMES[cc] || cc}
└ Status : Choose Protocol ↓`;
            return tgEdit(botToken, chatId, msgId, txt, kb);
        }

        if (data.startsWith('pr_')) {
            const [, cc, ispKey, proto, pageStr] = data.split('_');
            const page = parseInt(pageStr, 10) || 0;
            const itemsPerPage = 5;
            const totalPages = Math.max(1, Math.ceil(domains.length / itemsPerPage));
            const startIndex = page * itemsPerPage;
            const currentDoms = domains.slice(startIndex, startIndex + itemsPerPage);

            const kb = currentDoms.map((dom, idx) => [
                { text: `🌐 ${dom}`, callback_data: `dm_${cc}_${ispKey}_${proto}_${startIndex + idx}_0` }
            ]);

            const navRow = [];
            if (page > 0) navRow.push({ text: '⬅️ Prev', callback_data: `pr_${cc}_${ispKey}_${proto}_${page - 1}` });
            if (page < totalPages - 1) navRow.push({ text: 'Next ➡️', callback_data: `pr_${cc}_${ispKey}_${proto}_${page + 1}` });
            if (navRow.length > 0) kb.push(navRow);
            kb.push([{ text: '← Ganti Protokol', callback_data: `isp_${cc}_${ispKey}` }]);

            const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>${bannerTitle}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛

:: SELECT DOMAIN ─────────
├ Region : ${getFlagEmoji(cc)} ${COUNTRY_NAMES[cc] || cc}
├ Proto  : ${proto.toUpperCase()}
├ Page   : ${page + 1}/${totalPages}
└ Status : Choose Domain ↓`;
            return tgEdit(botToken, chatId, msgId, txt, kb);
        }

        if (data.startsWith('dm_')) {
            const [, cc, ispKey, proto, domIdx, bugPageStr] = data.split('_');
            const page = parseInt(bugPageStr, 10) || 0;
            const itemsPerPage = 10;
            const totalPages = Math.max(1, Math.ceil(wildcards.length / itemsPerPage));
            const startIndex = page * itemsPerPage;
            const currentBugs = wildcards.slice(startIndex, startIndex + itemsPerPage);

            const kb = [[{ text: '◈ Default (Host Only)', callback_data: `bg_${cc}_${ispKey}_${proto}_${domIdx}_-1` }]];
            let row = [];
            currentBugs.forEach((w, idx) => {
                row.push({ text: `◈ ${w}`, callback_data: `bg_${cc}_${ispKey}_${proto}_${domIdx}_${startIndex + idx}` });
                if (row.length === 2) { kb.push(row); row = []; }
            });
            if (row.length) kb.push(row);

            const navRow = [];
            if (page > 0) navRow.push({ text: '⬅️ Prev', callback_data: `dm_${cc}_${ispKey}_${proto}_${domIdx}_${page - 1}` });
            if (page < totalPages - 1) navRow.push({ text: 'Next ➡️', callback_data: `dm_${cc}_${ispKey}_${proto}_${domIdx}_${page + 1}` });
            if (navRow.length > 0) kb.push(navRow);
            kb.push([{ text: '← Ganti Domain', callback_data: `pr_${cc}_${ispKey}_${proto}_0` }]);

            const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>${bannerTitle}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛

:: SELECT BUG / WILDCARD ─────
├ Domain : ${domains[domIdx]}
├ Proto  : ${proto.toUpperCase()}
├ Page   : ${page + 1}/${totalPages}
└ Status : Choose Bug Host ↓`;
            return tgEdit(botToken, chatId, msgId, txt, kb);
        }

        if (data.startsWith('bg_')) {
            const [, cc, ispKey, proto, domIdx, wildIdx] = data.split('_');
            return showDurationMenu(botToken, chatId, msgId, { cc, ispKey, proto, domIdx, wildIdx, brandName });
        }

        if (data.startsWith('du_')) {
            const [, cc, ispKey, proto, domIdx, wildIdx, days] = data.split('_');
            if (days === 'c') {
                await setBotState(env.DB, userId, 'custom_days', {
                    cc, ispKey, proto, domIdx: Number(domIdx), wildIdx: Number(wildIdx), msgId
                });
                await tgAnswer(botToken, cbId, 'Ketik jumlah hari');
                return tgMsg(
                    botToken,
                    chatId,
                    '✏️ <b>Custom Masa Aktif</b>\nKirim jumlah <b>hari</b> (angka, <code>0</code> = Unlimited).\nKetik /cancel untuk batal.'
                );
            }
            return showQuotaMenu(botToken, chatId, msgId, {
                cc, ispKey, proto, domIdx, wildIdx, days: Number(days), brandName
            });
        }

        if (data.startsWith('qu_')) {
            const [, cc, ispKey, proto, domIdx, wildIdx, days, gb] = data.split('_');
            if (gb === 'c') {
                await setBotState(env.DB, userId, 'custom_quota', {
                    cc, ispKey, proto, domIdx: Number(domIdx), wildIdx: Number(wildIdx), days: Number(days), msgId
                });
                await tgAnswer(botToken, cbId, 'Ketik kuota GB');
                return tgMsg(
                    botToken,
                    chatId,
                    '✏️ <b>Custom Limit Kuota</b>\nKirim limit kuota dalam <b>GB</b> (angka, <code>0</code> = Unlimited).\nKetik /cancel untuk batal.'
                );
            }
            return showIpLimitMenu(botToken, chatId, msgId, {
                cc, ispKey, proto, domIdx, wildIdx, days: Number(days), quotaGb: Number(gb), brandName
            });
        }

        if (data.startsWith('gn_')) {
            const [, cc, ispKey, proto, domIdx, wildIdx, daysStr, gbStr, ipStr] = data.split('_');
            if (ipStr === 'c') {
                await setBotState(env.DB, userId, 'custom_ip', {
                    cc,
                    ispKey,
                    proto,
                    domIdx: Number(domIdx),
                    wildIdx: Number(wildIdx),
                    days: Number(daysStr),
                    quotaGb: Number(gbStr),
                    msgId
                });
                await tgAnswer(botToken, cbId, 'Ketik limit IP');
                return tgMsg(
                    botToken,
                    chatId,
                    '✏️ <b>Custom Limit IP</b>\nKirim maksimal <b>IP aktif</b> per akun (angka, <code>0</code> = Unlimited).\nKetik /cancel untuk batal.'
                );
            }
            await genVpn({
                botToken,
                db: env.DB,
                proxyUrl,
                domains,
                wildcards,
                logGroupId,
                chatId,
                msgId,
                userId,
                username,
                cc,
                ispKey,
                proto,
                domIdx: parseInt(domIdx, 10),
                wildIdx: parseInt(wildIdx, 10),
                days: parseInt(daysStr, 10),
                quotaGb: parseInt(gbStr, 10),
                ipLimit: parseInt(ipStr, 10),
                brandName
            });
            return tgAnswer(botToken, cbId, 'Berhasil Generate!');
        }
    }

    if (text) {
        if (text === '/cancel') {
            await clearBotState(env.DB, userId);
            return tgMsg(botToken, chatId, '✅ Dibatalkan.');
        }

        if (text === '/start') {
            await clearBotState(env.DB, userId);
            return sendMainMenu(botToken, env, chatId);
        }

        // Tangani input custom dari admin jika ada state aktif
        const state = await getBotState(env.DB, userId);
        if (state) {
            const num = parseInt(text, 10);
            if (!Number.isFinite(num) || num < 0 || String(num) !== text) {
                return tgMsg(
                    botToken,
                    chatId,
                    '⚠️ Masukkan <b>angka bulat ≥ 0</b> (atau <code>0</code> untuk Unlimited).\nKetik /cancel untuk batal.'
                );
            }

            await clearBotState(env.DB, userId);
            const p = state.payload;

            if (state.action === 'custom_days') {
                return showQuotaMenu(botToken, chatId, p.msgId, {
                    cc: p.cc, ispKey: p.ispKey, proto: p.proto, domIdx: p.domIdx, wildIdx: p.wildIdx, days: num, brandName
                });
            }
            if (state.action === 'custom_quota') {
                return showIpLimitMenu(botToken, chatId, p.msgId, {
                    cc: p.cc, ispKey: p.ispKey, proto: p.proto, domIdx: p.domIdx, wildIdx: p.wildIdx,
                    days: p.days, quotaGb: num, brandName
                });
            }
            if (state.action === 'custom_ip') {
                return genVpn({
                    botToken,
                    db: env.DB,
                    proxyUrl,
                    domains,
                    wildcards,
                    logGroupId,
                    chatId,
                    msgId: p.msgId,
                    userId,
                    username,
                    cc: p.cc,
                    ispKey: p.ispKey,
                    proto: p.proto,
                    domIdx: p.domIdx,
                    wildIdx: p.wildIdx,
                    days: p.days,
                    quotaGb: p.quotaGb,
                    ipLimit: num,
                    brandName
                });
            }
            if (state.action === 'edit_d') {
                const expiredAt = num > 0 ? Date.now() + num * 24 * 60 * 60 * 1000 : null;
                await updateAccountLimits(env.DB, p.id, { expiredAt });
                await tgMsg(botToken, chatId, `✅ Masa aktif akun #${p.id} diubah menjadi <b>${num === 0 ? 'Unlimited' : `${num} Hari`}</b>.`);
                return showAccountDetail(botToken, env.DB, chatId, p.msgId, p.id);
            }
            if (state.action === 'edit_q') {
                const quotaLimitBytes = num > 0 ? num * 1024 ** 3 : 0;
                await updateAccountLimits(env.DB, p.id, { quotaLimitBytes });
                await tgMsg(botToken, chatId, `✅ Limit kuota akun #${p.id} diubah menjadi <b>${num === 0 ? 'Unlimited' : `${num} GB`}</b>.`);
                return showAccountDetail(botToken, env.DB, chatId, p.msgId, p.id);
            }
            if (state.action === 'edit_i') {
                await updateAccountLimits(env.DB, p.id, { ipLimit: num });
                await tgMsg(botToken, chatId, `✅ Limit IP akun #${p.id} diubah menjadi <b>${num === 0 ? 'Unlimited' : `${num} IP`}</b>.`);
                return showAccountDetail(botToken, env.DB, chatId, p.msgId, p.id);
            }
        }
    }
}

function showDurationMenu(botToken, chatId, msgId, { cc, ispKey, proto, domIdx, wildIdx, brandName }) {
    const bannerTitle = escapeHtml((brandName || 'XenonXCF').toUpperCase().split('').join(' '));
    const kb = [];
    let row = [];
    DURATION_OPTIONS.forEach((opt) => {
        row.push({ text: `⏳ ${opt.label}`, callback_data: `du_${cc}_${ispKey}_${proto}_${domIdx}_${wildIdx}_${opt.days}` });
        if (row.length === 2) { kb.push(row); row = []; }
    });
    if (row.length) kb.push(row);
    kb.push([{ text: '✏️ Custom Hari', callback_data: `du_${cc}_${ispKey}_${proto}_${domIdx}_${wildIdx}_c` }]);
    kb.push([{ text: '← Ganti Bug Host', callback_data: `dm_${cc}_${ispKey}_${proto}_${domIdx}_0` }]);

    const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>${bannerTitle}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛

:: SELECT DURATION ─────────
├ Proto  : ${proto.toUpperCase()}
└ Status : Pilih Masa Aktif ↓`;
    return tgEdit(botToken, chatId, msgId, txt, kb);
}

function showQuotaMenu(botToken, chatId, msgId, { cc, ispKey, proto, domIdx, wildIdx, days, brandName }) {
    const bannerTitle = escapeHtml((brandName || 'XenonXCF').toUpperCase().split('').join(' '));
    const kb = [];
    let row = [];
    QUOTA_OPTIONS.forEach((opt) => {
        row.push({
            text: `📊 ${opt.label}`,
            callback_data: `qu_${cc}_${ispKey}_${proto}_${domIdx}_${wildIdx}_${days}_${opt.gb}`
        });
        if (row.length === 2) { kb.push(row); row = []; }
    });
    if (row.length) kb.push(row);
    kb.push([{ text: '✏️ Custom GB', callback_data: `qu_${cc}_${ispKey}_${proto}_${domIdx}_${wildIdx}_${days}_c` }]);
    kb.push([{ text: '← Ganti Durasi', callback_data: `bg_${cc}_${ispKey}_${proto}_${domIdx}_${wildIdx}` }]);

    const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>${bannerTitle}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛

:: SELECT QUOTA LIMIT ──────
├ Proto   : ${proto.toUpperCase()}
├ Durasi  : ${days === 0 ? 'Unlimited' : `${days} Hari`}
└ Status  : Pilih Limit Kuota ↓`;
    return tgEdit(botToken, chatId, msgId, txt, kb);
}

function showIpLimitMenu(botToken, chatId, msgId, { cc, ispKey, proto, domIdx, wildIdx, days, quotaGb, brandName }) {
    const bannerTitle = escapeHtml((brandName || 'XenonXCF').toUpperCase().split('').join(' '));
    const kb = [];
    let row = [];
    IP_LIMIT_OPTIONS.forEach((opt) => {
        row.push({
            text: `🌐 ${opt.label}`,
            callback_data: `gn_${cc}_${ispKey}_${proto}_${domIdx}_${wildIdx}_${days}_${quotaGb}_${opt.ip}`
        });
        if (row.length === 2) { kb.push(row); row = []; }
    });
    if (row.length) kb.push(row);
    kb.push([{ text: '✏️ Custom IP', callback_data: `gn_${cc}_${ispKey}_${proto}_${domIdx}_${wildIdx}_${days}_${quotaGb}_c` }]);
    kb.push([{ text: '← Ganti Kuota', callback_data: `du_${cc}_${ispKey}_${proto}_${domIdx}_${wildIdx}_${days}` }]);

    const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>${bannerTitle}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛

:: SELECT IP LIMIT ─────────
├ Proto   : ${proto.toUpperCase()}
├ Durasi  : ${days === 0 ? 'Unlimited' : `${days} Hari`}
├ Kuota   : ${quotaGb === 0 ? 'Unlimited' : `${quotaGb} GB`}
└ Status  : Pilih Limit IP ↓`;
    return tgEdit(botToken, chatId, msgId, txt, kb);
}

async function sendMainMenu(botToken, env, chatId, editMessageId = null) {
    let totalAccounts = 0;
    if (env.DB) {
        try { totalAccounts = await countAccounts(env.DB); } catch { totalAccounts = 0; }
    }
    const adminCount = getAdminIds(env).length;
    const bannerTitle = escapeHtml(getBrandName(env).toUpperCase().split('').join(' '));

    const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>${bannerTitle}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛

:: SYSTEM INFO ───────────
├ Status   : ONLINE (D1 Enabled)
├ Admin    : ${adminCount} terdaftar
├ Accounts : ${totalAccounts} tersimpan
└ Services : VLESS / VMESS / TROJAN

Silakan pilih menu di bawah:`;
    const kbd = [
        [{ text: '🚀 Create Account', callback_data: 'vpn_menu' }],
        [{ text: '📋 List & Manage Akun', callback_data: 'acc_list' }]
    ];
    if (editMessageId) return tgEdit(botToken, chatId, editMessageId, txt, kbd);
    return tgMsg(botToken, chatId, txt, kbd);
}

async function showAccountList(botToken, db, chatId, msgId, page = 0) {
    const perPage = 5;
    const total = await countAccounts(db);
    if (total === 0) {
        return tgEdit(botToken, chatId, msgId, '📭 <b>Belum ada akun tersimpan di D1.</b>', [
            [{ text: '🚀 Create Account', callback_data: 'vpn_menu' }],
            [{ text: '◀ Menu Utama', callback_data: 'menu_main' }]
        ]);
    }

    const totalPages = Math.max(1, Math.ceil(total / perPage));
    const safePage = Math.min(page, totalPages - 1);
    const items = await listAccounts(db, perPage, safePage * perPage);

    const kb = items.map((acc) => {
        const badge = getAccountStatusBadge(acc).split(' ')[0];
        return [
            {
                text: `${badge} ${acc.protocol.toUpperCase()} | ${acc.isp} (#${acc.id})`,
                callback_data: `acc_view_${acc.id}`
            }
        ];
    });

    const nav = [];
    if (safePage > 0) nav.push({ text: '⬅️ Prev', callback_data: `acc_page_${safePage - 1}` });
    if (safePage < totalPages - 1) nav.push({ text: 'Next ➡️', callback_data: `acc_page_${safePage + 1}` });
    if (nav.length) kb.push(nav);
    kb.push([{ text: '◀ Menu Utama', callback_data: 'menu_main' }]);

    const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>DAFTAR AKUN (D1)</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛
Total: ${total} akun | Halaman: ${safePage + 1}/${totalPages}
Pilih akun untuk melihat detail / edit limit:`;
    return tgEdit(botToken, chatId, msgId, txt, kb);
}

function showEditLimitMenu(botToken, db, chatId, msgId, id) {
    const kb = [
        [{ text: '⏳ Ubah Masa Aktif (Hari)', callback_data: `ed_d_${id}` }],
        [{ text: '📊 Ubah Limit Kuota (GB)', callback_data: `ed_q_${id}` }],
        [{ text: '🌐 Ubah Limit IP', callback_data: `ed_i_${id}` }],
        [{ text: '◀ Kembali ke Detail', callback_data: `acc_view_${id}` }]
    ];
    const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>EDIT LIMIT AKUN #${id}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛
Pilih limit yang ingin diubah langsung lewat chat:`;
    return tgEdit(botToken, chatId, msgId, txt, kb);
}

async function showAccountDetail(botToken, db, chatId, msgId, id) {
    const acc = await getAccountById(db, id);
    if (!acc) {
        return tgEdit(botToken, chatId, msgId, '⚠️ <b>Akun tidak ditemukan.</b>', [
            [{ text: '◀ Kembali', callback_data: 'acc_list' }]
        ]);
    }

    const activeIps = await countActiveIps(db, id);
    const { linkTLS, linkNTLS, clashYaml } = buildConfigOutput(acc);
    const statusText = getAccountStatusBadge(acc);
    const quotaText =
        Number(acc.quota_limit_bytes) > 0
            ? `${formatBytes(acc.quota_used_bytes)} / ${formatBytes(acc.quota_limit_bytes)}`
            : `${formatBytes(acc.quota_used_bytes)} / Unlimited`;
    const ipText =
        Number(acc.ip_limit) > 0 ? `${activeIps} aktif / ${acc.ip_limit} IP` : `${activeIps} aktif / Unlimited`;

    const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>DETAIL AKUN #${acc.id}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛
├ Status   : ${statusText}
├ Protocol : ${acc.protocol.toUpperCase()}
├ Location : ${getFlagEmoji(acc.country)} ${COUNTRY_NAMES[acc.country] || acc.country}
├ ISP      : ${escapeHtml(acc.isp)}
├ Domain   : ${escapeHtml(acc.domain)}
├ Bug Host : ${escapeHtml(acc.bug)}
├ Kuota    : ${quotaText}
├ Limit IP : ${ipText}
└ Expired  : ${formatExpiry(acc.expired_at)}

🔒 <b>TLS — PORT 443</b>
<code>${linkTLS}</code>

🔓 <b>NON-TLS — PORT 80</b>
<code>${linkNTLS}</code>

📦 <b>CLASH</b>
<pre><code class="language-yaml">${escapeHtml(clashYaml)}</code></pre>`;

    const toggleLabel = acc.status === 'active' ? '⏸ Nonaktifkan' : '▶️ Aktifkan';
    const kb = [
        [{ text: '⚙️ Edit Limit', callback_data: `acc_edit_${acc.id}` }],
        [
            { text: toggleLabel, callback_data: `acc_tog_${acc.id}` },
            { text: '🗑 Hapus', callback_data: `acc_del_${acc.id}` }
        ],
        [{ text: '◀ Kembali ke Daftar', callback_data: 'acc_list' }]
    ];
    return tgEdit(botToken, chatId, msgId, txt, kb);
}

async function genVpn(params) {
    const {
        botToken, db, proxyUrl, domains, wildcards, logGroupId,
        chatId, msgId, userId, username,
        cc, ispKey, proto, domIdx, wildIdx, days, quotaGb, ipLimit, brandName
    } = params;
    const safeBrand = (brandName || 'XenonXCF').trim();
    const bannerTitle = escapeHtml(safeBrand.toUpperCase().split('').join(' '));

    await tgEdit(botToken, chatId, msgId, `⏳ <i>Generating ${proto.toUpperCase()} & menyimpan ke D1...</i>`);

    const proxies = await (await fetch(proxyUrl)).text();
    const allProxies = proxies
        .split('\n')
        .filter(Boolean)
        .map((line) => {
            const [ip, port, cty, org] = line.split(',');
            return { proxyIP: ip?.trim(), proxyPort: port?.trim(), country: cty?.trim(), org: org?.trim() || 'Unknown' };
        });

    const candsCc = allProxies.filter((p) => p.country?.toUpperCase() === cc);
    const uniqueIsps = [...new Set(candsCc.map((p) => p.org))].sort();
    const targetIsp = uniqueIsps.find((org) => hashIsp(org) === ispKey);
    const finalCands = targetIsp ? candsCc.filter((p) => p.org === targetIsp) : [];

    if (!finalCands.length) {
        return tgEdit(botToken, chatId, msgId, `⚠️ <b>Server ${cc} sedang tidak tersedia.</b>`, [
            [{ text: '◀ Coba Lagi', callback_data: `cc_${cc}_0` }]
        ]);
    }

    const proxy = finalCands[Math.floor(Math.random() * finalCands.length)];
    const domain = domains[domIdx];
    const bug = wildIdx === -1 ? domain : wildcards[wildIdx];
    const uuid = crypto.randomUUID();
    const expiredAt = days > 0 ? Date.now() + days * 24 * 60 * 60 * 1000 : null;
    const quotaLimitBytes = quotaGb > 0 ? quotaGb * 1024 ** 3 : 0;
    const label = `${safeBrand}-${proxy.org}`;

    const accountId = await createAccount(db, {
        uuid,
        label,
        protocol: proto,
        country: proxy.country || cc,
        isp: proxy.org,
        domain,
        bug,
        proxyIp: proxy.proxyIP,
        proxyPort: proxy.proxyPort,
        createdBy: userId,
        expiredAt,
        quotaLimitBytes,
        ipLimit
    });

    const account = {
        id: accountId,
        uuid,
        label,
        protocol: proto,
        country: proxy.country || cc,
        isp: proxy.org,
        domain,
        bug,
        proxy_ip: proxy.proxyIP,
        proxy_port: proxy.proxyPort,
        expired_at: expiredAt,
        quota_limit_bytes: quotaLimitBytes,
        ip_limit: ipLimit
    };

    const { linkTLS, linkNTLS, clashYaml } = buildConfigOutput(account);
    const fullCountryName = COUNTRY_NAMES[cc.toUpperCase()] || cc;
    const quotaText = quotaGb > 0 ? `${quotaGb} GB` : 'Unlimited';
    const ipText = ipLimit > 0 ? `${ipLimit} IP` : 'Unlimited';

    const txt = `┏━━━━━━━━━━━━━━━━━━━━━━━━┓
   <b>${bannerTitle}</b>
┗━━━━━━━━━━━━━━━━━━━━━━━━┛

:: SERVER PROFILE (#${accountId || '-'}) ──
├ Protocol : ${proto.toUpperCase()}
├ Location : ${getFlagEmoji(proxy.country)} ${fullCountryName}
├ ISP      : ${escapeHtml(proxy.org)}
├ Proxy IP : ${proxy.proxyIP}:${proxy.proxyPort}
├ Domain   : ${escapeHtml(domain)}
├ Bug Host : ${escapeHtml(bug)}
├ Kuota    : 0 B / ${quotaText}
├ Limit IP : ${ipText}
└ Expired  : ${formatExpiry(expiredAt)}

🔒 <b>TLS — PORT 443</b>
<code>${linkTLS}</code>

🔓 <b>NON-TLS — PORT 80</b>
<code>${linkNTLS}</code>

📦 <b>PROXIES FORMAT (CLASH)</b>
<pre><code class="language-yaml">${escapeHtml(clashYaml)}</code></pre>`;

    if (logGroupId) {
        try {
            const timeNow = new Date().toLocaleString('id-ID', { timeZone: 'Asia/Jakarta' });
            const logMsg = `<b>${proto.toUpperCase()} GENERATED (#${accountId || '-'})</b>\n<pre><code class="language-text">👤 Admin : @${username} (${userId})\n🏢 ISP   : ${targetIsp}\n🌎 Loc   : ${fullCountryName}\n📊 Quota : ${quotaText}\n🌐 IP    : ${ipText}\n⏳ Exp   : ${formatExpiry(expiredAt)}\n⏰ Time  : ${timeNow}</code></pre>`;
            await tgMsg(botToken, logGroupId, logMsg);
        } catch (err) {
            console.error('Log group error:', err);
        }
    }

    await tgEdit(botToken, chatId, msgId, txt, [
        [{ text: '↺ Buat Lagi', callback_data: 'vpn_menu_new' }],
        [{ text: '📋 List Akun', callback_data: 'acc_list' }]
    ]);
}
