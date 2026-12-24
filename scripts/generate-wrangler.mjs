import fs from 'node:fs';

const workerName = (process.env.WORKER_NAME || 'xenonxcf-serverless').trim();
const compatibilityDate = (process.env.COMPATIBILITY_DATE || '2024-12-01').trim();
const dbName = (process.env.D1_DB_NAME || 'xenonxcf-db').trim();
const dbId = (process.env.D1_DB_ID || '').trim();
const customDomainsRaw = (process.env.CUSTOM_DOMAINS || '').trim();

if (!dbId) {
    console.error('Error: D1_DB_ID is required to generate wrangler.toml');
    process.exit(1);
}

const domains = customDomainsRaw
    .split(',')
    .map((d) => d.trim().replace(/^https?:\/\//, '').replace(/\/+$/, ''))
    .filter(Boolean);

const lines = [
    `name = ${JSON.stringify(workerName)}`,
    `main = "src/index.js"`,
    `compatibility_date = ${JSON.stringify(compatibilityDate)}`,
    `workers_dev = ${domains.length === 0 ? 'true' : 'false'}`
];

if (domains.length > 0) {
    lines.push('');
    lines.push('routes = [');
    lines.push(
        domains
            .map((domain) => `  { pattern = ${JSON.stringify(domain)}, custom_domain = true }`)
            .join(',\n')
    );
    lines.push(']');
}

lines.push('');
lines.push('[[d1_databases]]');
lines.push('binding = "DB"');
lines.push(`database_name = ${JSON.stringify(dbName)}`);
lines.push(`database_id = ${JSON.stringify(dbId)}`);

fs.writeFileSync('wrangler.toml', lines.join('\n').trimEnd() + '\n', 'utf8');
console.log(`Generated wrangler.toml for worker "${workerName}" with D1 "${dbName}" and ${domains.length} custom domain(s).`);
