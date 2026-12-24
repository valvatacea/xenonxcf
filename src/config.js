export const DEFAULT_PROXY_URL =
    'https://raw.githubusercontent.com/papapapapdelesia/Emilia/refs/heads/main/Data/alive.txt';

export const IP_WINDOW_MS = 3 * 60 * 1000; // 3 menit jendela IP aktif

export const COUNTRY_NAMES = {
    AE: 'United Arab Emirates', AR: 'Argentina', AT: 'Austria', AU: 'Australia',
    BE: 'Belgium', BG: 'Bulgaria', BR: 'Brazil', CA: 'Canada', CH: 'Switzerland',
    CL: 'Chile', CN: 'China', CO: 'Colombia', CZ: 'Czechia', DE: 'Germany',
    DK: 'Denmark', EE: 'Estonia', EG: 'Egypt', ES: 'Spain', FI: 'Finland',
    FR: 'France', GB: 'United Kingdom', GR: 'Greece', HK: 'Hong Kong', HU: 'Hungary',
    ID: 'Indonesia', IE: 'Ireland', IL: 'Israel', IN: 'India', IS: 'Iceland',
    IT: 'Italy', JP: 'Japan', KR: 'South Korea', LT: 'Lithuania', LU: 'Luxembourg',
    LV: 'Latvia', MD: 'Moldova', MX: 'Mexico', MY: 'Malaysia', NL: 'Netherlands',
    NO: 'Norway', NZ: 'New Zealand', PE: 'Peru', PH: 'Philippines', PL: 'Poland',
    PT: 'Portugal', RO: 'Romania', RS: 'Serbia', RU: 'Russia', SA: 'Saudi Arabia',
    SE: 'Sweden', SG: 'Singapore', SI: 'Slovenia', SK: 'Slovakia', TH: 'Thailand',
    TR: 'Turkey', TW: 'Taiwan', UA: 'Ukraine', US: 'United States', VN: 'Vietnam',
    ZA: 'South Africa'
};

export const DURATION_OPTIONS = [
    { label: '7 Hari', days: 7 },
    { label: '14 Hari', days: 14 },
    { label: '30 Hari', days: 30 },
    { label: 'Unlimited', days: 0 }
];

export const QUOTA_OPTIONS = [
    { label: '10 GB', gb: 10 },
    { label: '50 GB', gb: 50 },
    { label: '100 GB', gb: 100 },
    { label: 'Unlimited', gb: 0 }
];

export const IP_LIMIT_OPTIONS = [
    { label: '1 IP', ip: 1 },
    { label: '2 IP', ip: 2 },
    { label: '3 IP', ip: 3 },
    { label: 'Unlimited', ip: 0 }
];

export function parseCsvList(value) {
    if (!value) return [];
    return String(value)
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean);
}

export function getAdminIds(env) {
    return parseCsvList(env.ADMIN_IDS)
        .map((id) => Number(id))
        .filter((id) => Number.isFinite(id) && id > 0);
}

export function getDomains(env) {
    return parseCsvList(env.DOMAINS).map((d) =>
        d.replace(/^https?:\/\//, '').replace(/\/+$/, '')
    );
}

export function getWildcards(env) {
    return parseCsvList(env.WILDCARDS);
}

export function getProxyUrl(env) {
    return (env.PROXY_URL || '').trim() || DEFAULT_PROXY_URL;
}

export function getBrandName(env) {
    const raw = (env.BRAND_NAME || '').trim();
    return raw || 'XenonXCF';
}

export function getFlagEmoji(cc) {
    if (!cc || cc.length < 2 || cc === 'Unknown') return '🏳️';
    return cc
        .toUpperCase()
        .split('')
        .map((c) => String.fromCodePoint(127397 + c.charCodeAt(0)))
        .join('');
}

export function formatBytes(bytes) {
    const num = Number(bytes) || 0;
    if (num === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(Math.floor(Math.log(num) / Math.log(1024)), units.length - 1);
    return `${(num / 1024 ** i).toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}

export function formatExpiry(expiredAt) {
    if (!expiredAt) return 'Unlimited';
    return (
        new Date(Number(expiredAt)).toLocaleString('id-ID', {
            timeZone: 'Asia/Jakarta',
            day: '2-digit',
            month: 'short',
            year: 'numeric',
            hour: '2-digit',
            minute: '2-digit'
        }) + ' WIB'
    );
}
