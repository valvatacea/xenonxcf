import { uuidToTrojanHash } from './crypto.js';
import { IP_WINDOW_MS } from './config.js';

let activeAccountsCache = { items: [], expiresAt: 0 };
const CACHE_TTL_MS = 15_000;

export function invalidateAccountCache() {
    activeAccountsCache = { items: [], expiresAt: 0 };
}

export function isAccountAllowed(account) {
    if (!account) return { ok: false, reason: 'Account not found' };
    if (account.status !== 'active') return { ok: false, reason: 'Account disabled' };
    if (account.expired_at && Date.now() > Number(account.expired_at)) {
        return { ok: false, reason: 'Account expired' };
    }
    const limit = Number(account.quota_limit_bytes || 0);
    const used = Number(account.quota_used_bytes || 0);
    if (limit > 0 && used >= limit) {
        return { ok: false, reason: 'Quota limit exceeded' };
    }
    return { ok: true, reason: '' };
}

export async function checkAndTouchClientIp(db, account, clientIp) {
    const ipLimit = Number(account?.ip_limit || 0);
    if (ipLimit <= 0 || !clientIp) return { ok: true, reason: '' };

    const now = Date.now();
    const cutoff = now - IP_WINDOW_MS;

    // Bersihkan IP yang sudah tidak aktif di jendela waktu
    await db
        .prepare(`DELETE FROM account_ips WHERE account_id = ? AND last_seen < ?`)
        .bind(account.id, cutoff)
        .run();

    const existing = await db
        .prepare(`SELECT ip FROM account_ips WHERE account_id = ? AND ip = ?`)
        .bind(account.id, clientIp)
        .first();

    if (existing) {
        await db
            .prepare(`UPDATE account_ips SET last_seen = ? WHERE account_id = ? AND ip = ?`)
            .bind(now, account.id, clientIp)
            .run();
        return { ok: true, reason: '' };
    }

    const row = await db
        .prepare(`SELECT COUNT(*) AS total FROM account_ips WHERE account_id = ?`)
        .bind(account.id)
        .first();
    const activeCount = Number(row?.total || 0);

    if (activeCount >= ipLimit) {
        return { ok: false, reason: `IP limit exceeded (${activeCount}/${ipLimit})` };
    }

    await db
        .prepare(`INSERT OR REPLACE INTO account_ips (account_id, ip, last_seen) VALUES (?, ?, ?)`)
        .bind(account.id, clientIp, now)
        .run();

    return { ok: true, reason: '' };
}

export async function countActiveIps(db, accountId) {
    const cutoff = Date.now() - IP_WINDOW_MS;
    const row = await db
        .prepare(`SELECT COUNT(*) AS total FROM account_ips WHERE account_id = ? AND last_seen >= ?`)
        .bind(Number(accountId), cutoff)
        .first();
    return Number(row?.total || 0);
}

export async function createAccount(db, data) {
    const trojanHash = uuidToTrojanHash(data.uuid);
    const now = Date.now();
    const result = await db
        .prepare(
            `INSERT INTO accounts (
                uuid, trojan_hash, label, protocol, country, isp,
                domain, bug, proxy_ip, proxy_port, created_by,
                created_at, expired_at, quota_limit_bytes, quota_used_bytes, ip_limit, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'active')`
        )
        .bind(
            data.uuid,
            trojanHash,
            data.label,
            data.protocol,
            data.country || '',
            data.isp || 'Unknown',
            data.domain,
            data.bug,
            data.proxyIp || '',
            data.proxyPort || '',
            Number(data.createdBy),
            now,
            data.expiredAt ? Number(data.expiredAt) : null,
            Number(data.quotaLimitBytes || 0),
            Number(data.ipLimit || 0)
        )
        .run();
    invalidateAccountCache();
    return result.meta?.last_row_id || null;
}

export async function updateAccountLimits(db, id, fields) {
    const sets = [];
    const vals = [];
    if ('expiredAt' in fields) {
        sets.push('expired_at = ?');
        vals.push(fields.expiredAt ? Number(fields.expiredAt) : null);
    }
    if ('quotaLimitBytes' in fields) {
        sets.push('quota_limit_bytes = ?');
        vals.push(Math.max(0, Number(fields.quotaLimitBytes || 0)));
    }
    if ('ipLimit' in fields) {
        sets.push('ip_limit = ?');
        vals.push(Math.max(0, Math.floor(Number(fields.ipLimit || 0))));
    }
    if (!sets.length) return;
    vals.push(Number(id));
    await db.prepare(`UPDATE accounts SET ${sets.join(', ')} WHERE id = ?`).bind(...vals).run();
    invalidateAccountCache();
}

export async function listAccounts(db, limit = 5, offset = 0) {
    const res = await db
        .prepare(`SELECT * FROM accounts ORDER BY created_at DESC LIMIT ? OFFSET ?`)
        .bind(limit, offset)
        .all();
    return res.results || [];
}

export async function countAccounts(db) {
    const row = await db.prepare(`SELECT COUNT(*) AS total FROM accounts`).first();
    return Number(row?.total || 0);
}

export async function getAccountById(db, id) {
    return db.prepare(`SELECT * FROM accounts WHERE id = ?`).bind(Number(id)).first();
}

export async function getAccountByUuid(db, uuid) {
    return db.prepare(`SELECT * FROM accounts WHERE uuid = ?`).bind(uuid).first();
}

export async function getAccountByTrojanHash(db, hash) {
    return db
        .prepare(`SELECT * FROM accounts WHERE trojan_hash = ?`)
        .bind(String(hash).toLowerCase())
        .first();
}

export async function getActiveAccountsForAuth(db, protocol) {
    const now = Date.now();
    if (now >= activeAccountsCache.expiresAt) {
        const res = await db
            .prepare(
                `SELECT id, uuid, trojan_hash, protocol, expired_at, quota_limit_bytes, quota_used_bytes, ip_limit, status
                 FROM accounts
                 WHERE status = 'active'
                   AND (expired_at IS NULL OR expired_at > ?)
                   AND (quota_limit_bytes = 0 OR quota_used_bytes < quota_limit_bytes)`
            )
            .bind(now)
            .all();
        activeAccountsCache = {
            items: res.results || [],
            expiresAt: now + CACHE_TTL_MS
        };
    }
    if (!protocol) return activeAccountsCache.items;
    return activeAccountsCache.items.filter((acc) => acc.protocol === protocol);
}

export async function addTrafficUsage(db, accountId, bytes) {
    const delta = Math.max(0, Math.floor(Number(bytes) || 0));
    if (!accountId || delta === 0) return;
    await db
        .prepare(`UPDATE accounts SET quota_used_bytes = quota_used_bytes + ? WHERE id = ?`)
        .bind(delta, Number(accountId))
        .run();
    invalidateAccountCache();
}

export async function toggleAccountStatus(db, id) {
    const acc = await getAccountById(db, id);
    if (!acc) return null;
    const nextStatus = acc.status === 'active' ? 'disabled' : 'active';
    await db
        .prepare(`UPDATE accounts SET status = ? WHERE id = ?`)
        .bind(nextStatus, Number(id))
        .run();
    invalidateAccountCache();
    return nextStatus;
}

export async function deleteAccount(db, id) {
    await db.prepare(`DELETE FROM account_ips WHERE account_id = ?`).bind(Number(id)).run();
    await db.prepare(`DELETE FROM accounts WHERE id = ?`).bind(Number(id)).run();
    invalidateAccountCache();
}

// --- Bot Conversation State (untuk input custom via chat) ---
export async function setBotState(db, userId, action, payload) {
    await db
        .prepare(
            `INSERT OR REPLACE INTO bot_state (user_id, action, payload, updated_at)
             VALUES (?, ?, ?, ?)`
        )
        .bind(Number(userId), String(action), JSON.stringify(payload || {}), Date.now())
        .run();
}

export async function getBotState(db, userId) {
    const row = await db
        .prepare(`SELECT action, payload, updated_at FROM bot_state WHERE user_id = ?`)
        .bind(Number(userId))
        .first();
    if (!row) return null;
    try {
        return { action: row.action, payload: JSON.parse(row.payload || '{}'), updatedAt: row.updated_at };
    } catch {
        return null;
    }
}

export async function clearBotState(db, userId) {
    await db.prepare(`DELETE FROM bot_state WHERE user_id = ?`).bind(Number(userId)).run();
}
