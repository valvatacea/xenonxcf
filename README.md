# Serverless VPN Bot & Core (Cloudflare Workers + D1)

Proyek **1 Cloudflare Worker** dengan kode modular terpisah antara **Telegram Bot** dan **Core WebSocket Proxy** (`VLESS`, `VMess`, `Trojan`), lengkap dengan database **Cloudflare D1** untuk:

- **Multi-admin** (`ADMIN_IDS` dipisah koma)
- **Manajemen akun via bot** (Create, List, Detail, Edit Limit, Aktif/Nonaktif, Hapus)
- **Limit masa aktif (Expired)** per akun (`7 / 14 / 30 Hari / Unlimited` + tombol **Custom Hari**)
- **Limit kuota (Bandwidth)** per akun (`10 GB / 50 GB / 100 GB / Unlimited` + tombol **Custom GB**)
- **Limit IP** per akun (`1 / 2 / 3 IP / Unlimited` + tombol **Custom IP** berbasis `CF-Connecting-IP` dengan jendela aktif 3 menit di D1)
- **Branding dinamis** via GitHub Secret `BRAND_NAME` (header bot & prefix remark akun)
- **Deploy 100% via GitHub Secrets** (otomatis membuat D1, `wrangler.toml`, custom domain, sync secret, dan registrasi webhook Telegram dengan `secret_token`)

---

## Struktur Proyek

```text
.
├── .github/workflows/deploy.yml   # CI/CD otomatis ke Cloudflare Workers
├── .gitignore
├── package.json
├── schema.sql                     # Skema tabel D1 (accounts, account_ips, bot_state)
├── scripts/
│   └── generate-wrangler.mjs      # Membuat wrangler.toml dari GitHub Secrets
└── src/
    ├── index.js                   # Router: WS -> core.js, /webhook -> bot.js
    ├── bot.js                     # Bot Telegram multi-admin + manajemen akun & limit
    ├── core.js                    # Core WebSocket Proxy + validasi D1 (UUID/SHA-224/VMess/IP)
    ├── crypto.js                  # SHA-256, SHA-224 (Trojan), MD5, KDF, AES-GCM (VMess)
    ├── db.js                      # Query D1 (akun, kuota, IP aktif, state chat bot)
    └── config.js                  # Parser env, negara, opsi tombol limit, helper format
```

---

## Daftar GitHub Secrets

Buka **GitHub Repo → Settings → Secrets and variables → Actions → New repository secret**, lalu isi:

| Secret Name | Wajib? | Contoh Nilai | Keterangan |
| --- | :---: | --- | --- |
| `CLOUDFLARE_API_TOKEN` | Wajib | `cfut_xxxx...` | API Token Cloudflare (lihat bagian izin di bawah) |
| `CLOUDFLARE_ACCOUNT_ID` | Wajib | `a1b2c3d4...` | Account ID dari dashboard Cloudflare |
| `BOT_TOKEN` | Wajib | `123456:AAH...` | Token bot baru dari `@BotFather` |
| `ADMIN_IDS` | Wajib | `111111111,222222222` | ID Telegram admin (pisah koma untuk multi-admin) |
| `CUSTOM_DOMAINS` | Wajib | `vpn1.domain.com,vpn2.domain.com` | Dipakai untuk route Worker (`custom_domain = true`) sekaligus daftar domain di bot |
| `BRAND_NAME` | Opsional | `MYVPN` | Nama brand pada header bot & prefix remark akun (default: `XenonXCF`) |
| `WILDCARDS` | Opsional | `support.zoom.us,web.whatsapp.com` | Daftar bug/wildcard host (pisah koma) |
| `PROXY_URL` | Opsional | `https://raw.githubusercontent.com/.../alive.txt` | URL teks mentah daftar proxy (lihat format di bawah) |
| `LOG_GROUP_ID` | Opsional | `-1001234567890` | ID grup Telegram untuk log pembuatan akun |
| `WORKER_NAME` | Opsional | `xenonxcf-serverless` | Nama Worker (default: `xenonxcf-serverless`) |
| `D1_DB_NAME` | Opsional | `xenonxcf-db` | Nama database D1 (default: `xenonxcf-db`) |
| `WEBHOOK_SECRET` | Opsional | *(string acak)* | Jika kosong, dibuat otomatis saat deploy oleh GitHub Actions |
| `COMPATIBILITY_DATE` | Opsional | `2024-12-01` | Tanggal runtime Cloudflare Workers |

### Format Isi `PROXY_URL`

`PROXY_URL` harus mengarah ke file teks mentah (**raw text**, misalnya raw GitHub) dengan format **1 proxy per baris**:

```text
IP,PORT,KODE_NEGARA,NAMA_ISP
```

Contoh isi file:

```text
1.2.3.4,443,SG,Amazon
5.6.7.8,443,ID,Telkom Indonesia
9.10.11.12,443,JP,Oracle Corporation
```

Jika secret `PROXY_URL` dikosongkan, bot otomatis memakai nilai fallback dari `DEFAULT_PROXY_URL` di `src/config.js`:

```text
https://raw.githubusercontent.com/papapapapdelesia/Emilia/refs/heads/main/Data/alive.txt
```

> **Catatan keamanan:** Jangan menaruh `BOT_TOKEN` atau kredensial lain langsung di dalam file kode. Jika token lama pernah terpapar, segera **Revoke** di `@BotFather`.

---

## Izin Cloudflare API Token

Saat membuat token di **Cloudflare Dashboard → My Profile → API Tokens → Create Token (Custom Token)**, berikan izin:

- **Account** → **Workers Scripts** → `Edit`
- **Account** → **D1** → `Edit`
- **Zone** → **Workers Routes** → `Edit` (untuk semua zone yang dipakai di `CUSTOM_DOMAINS`)
- **Zone** → **DNS** → `Edit` (dibutuhkan saat membuat `custom_domain = true` pertama kali)

Pastikan domain induk dari `CUSTOM_DOMAINS` sudah berstatus **Active** di akun Cloudflare yang sama.

---

## Cara Deploy

1. Upload/push seluruh file repo ini ke repository GitHub (branch `main`).
2. Isi semua **GitHub Secrets** wajib di atas (dan secret opsional sesuai kebutuhan).
3. Setiap kali push ke branch `main` (atau klik **Run workflow** di tab **Actions**), GitHub Actions otomatis:
   1. Mengecek atau membuat database D1 (`D1_DB_NAME`).
   2. Membuat `wrangler.toml` berisi binding D1 dan `[[routes]]` dari `CUSTOM_DOMAINS`.
   3. Menjalankan `schema.sql` ke D1 remote.
   4. Menjalankan `wrangler deploy`.
   5. Menyinkronkan seluruh secret yang tidak kosong via `wrangler secret bulk`.
   6. Mendaftarkan webhook Telegram langsung ke `api.telegram.org` lengkap dengan `secret_token`.
4. Kirim `/start` ke bot Telegram kamu.

---

## Catatan Teknis

- **Validasi protokol:**
  - **VLESS:** UUID 16-byte pada header dicocokkan langsung ke D1 (`O(1)`).
  - **Trojan:** Hash SHA-224 hex 56-byte pada header dicocokkan ke kolom `trojan_hash` di D1 (`O(1)`).
  - **VMess:** Memakai path khusus `/vm/<id>/<proxyIP>-<proxyPort>` agar Worker langsung mengecek 1 akun di D1 (`O(1)` CPU). Jika klien lama terhubung tanpa prefix `/vm/<id>/`, otomatis fallback ke cache akun VMess aktif (15 detik).
  - **Shadowsocks** tidak dimasukkan ke menu bot dan ditolak di core karena format raw WS-nya tidak membawa identitas user per akun.
- **Pencatatan kuota (Free Tier friendly):** Upload dan download diakumulasi dan di-flush ke D1 setiap **10 MB** data lewat dan saat koneksi ditutup/abort.
- **Limit IP (Free Tier friendly):** IP klien (`CF-Connecting-IP`) dicatat ke tabel `account_ips` dengan jendela aktif **3 menit**. Jika jumlah IP aktif sudah mencapai `ip_limit`, koneksi dari IP baru akan ditolak.
- **Edit limit tanpa redeploy:** Semua akun baru bisa diberi limit lewat tombol cepat atau **`✏️ Custom`**, dan akun yang sudah dibuat bisa diubah limitnya lewat menu **`📋 List & Manage Akun` → Detail → `⚙️ Edit Limit`**.
- **Keamanan webhook:** Endpoint `POST /webhook` memvalidasi header `X-Telegram-Bot-Api-Secret-Token` (`401` jika tidak cocok). Tidak ada endpoint `/setup` publik.
