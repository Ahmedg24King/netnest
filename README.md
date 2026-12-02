# NetNest

NetNest is a private family dashboard for recording internet use per device. Each verified account receives an `NN-` server identifier; account-owned devices, usage, and plan settings are isolated in the local database. Each deployment runs its own app and SQLite database; no telemetry is centralized.

## What works

- Password-protected dashboard with totals and per-device download/upload breakdowns for the last 7, 30, or 90 days.
- Device creation, editing, and deletion, including an optional WireGuard peer public-key association.
- Manual daily usage entry and a bearer-token-protected ingestion API for gateways.
- Optional WireGuard peer-counter collector. It attributes VPN traffic by peer public key and adds only counter deltas, handling interface/counter resets without negative usage.
- Ad-supported free plan by default, with a clearly priced $1 one-time ad-free option. The checkout is disabled unless an explicit demo mode is enabled; no payment is implied or taken by default.
- SQLite persistence in a Docker volume, with no external app dependencies.

## Run one private family server

Requirements: Docker Engine and Docker Compose. Create a private deployment for each family; do not share its `.env` or database volume with another family.

```sh
cp .env.example .env
```

Fill both blank values with separate random secrets (for example, generate each with `openssl rand -base64 32`). `FAMILY_ADMIN_PASSWORD` must be at least 12 characters; a configured `FAMILY_INGEST_TOKEN` must be at least 32 characters. Keep `.env` private and backed up securely.

Billing is deferred and `FAMILY_BILLING_MODE=disabled`; the $1 checkout never collects card details or claims a payment. Do not send payment-card details in chat. The free-plan AdSense scaffold stays inactive until both `NETNEST_ADSENSE_CLIENT_ID` and `NETNEST_ADSENSE_SLOT_ID` are configured with IDs from an approved publisher account. When active, it requests non-personalized ads. Before enabling it publicly, configure an approved consent management platform where required and meet Google's publisher/privacy policies. No ad IDs or payment credentials are included here. `FAMILY_BILLING_MODE=mock` is only a local UX demo and never processes payment.

Start the app:

```sh
docker compose -p netnest-family-one up --build -d app
```

The app is published on `127.0.0.1:8080`, not all host interfaces. Open it locally, or place a trusted HTTPS reverse proxy in front of it. If using HTTPS, set `FAMILY_COOKIE_SECURE=1` in `.env` and recreate the app. Do not expose the app directly to the public internet over plain HTTP. Make a separate deployment and secrets for every family.

For production HTTPS, the optional Caddy service obtains and renews TLS certificates automatically. After selecting a domain you control, point its DNS A/AAAA records to the server and allow inbound TCP ports 80/443 (and UDP 443 for HTTP/3). Set `NETNEST_DOMAIN` to that hostname, set `NETNEST_PUBLIC_BASE_URL` to its `https://` URL, configure the SMTP values below, and keep `FAMILY_COOKIE_SECURE=1`. Then start the app and reverse proxy:

```sh
docker compose -p netnest-family-one --profile production up --build -d app caddy
```

The app remains bound to localhost; Caddy is the only service publishing web ports. Do not enable the production profile until DNS points to this host and the required ports can reach it. Caddy's certificate data persists in its named Docker volumes.

On a shared Docker host, give every family a unique Compose project name and a distinct `APP_PORT` so their database volumes and localhost ports remain separate. Use the same `-p` name for that family's later start/stop and backup commands.

Back up the `family-data` Docker volume to preserve usage history. Deleting a device also deletes its usage history.

## Account signup and server-number email

The Create account flow validates the email address and password, assigns a unique `NN-` server number, and sends a verification link through SMTP. The server number is sent only after the email link is verified. Passwords are salted and hashed with PBKDF2-SHA256; passwords and private WireGuard keys are never included in email. The server number identifies the account's NetNest server record; creating an account does not automatically provision new hosting or a WireGuard server.

Configure the email provider with environment variables before account signup:

```dotenv
NETNEST_SMTP_HOST=smtp.example.com
NETNEST_SMTP_PORT=587
NETNEST_SMTP_USER=your-smtp-user
NETNEST_SMTP_PASSWORD=your-smtp-password
NETNEST_SMTP_FROM=NetNest <no-reply@your-domain.example>
NETNEST_PUBLIC_BASE_URL=https://netnestinternetcalc.com
```

Use a provider SMTP account owned by the server operator. Keep `NETNEST_SMTP_PASSWORD` private and never commit `.env`. Signup requires SMTP host, username, password, sender, and an HTTPS public base URL; if these are missing it returns `email_not_configured` and does not create an account. Signup is rate-limited per client IP. Verification links expire after 24 hours and are single-use. Passwords must be 12-128 characters. The account dashboard only returns devices and usage owned by the signed-in account; legacy admin-password access is separate.

## Public domain and search indexing

The selected canonical URL, social preview metadata, `robots.txt`, and `sitemap.xml` use `https://netnestinternetcalc.com/`. The domain still needs to be owned/configured and pointed at a production host; no DNS or public deployment has been performed. After deployment, verify the canonical URL loads and submit its `sitemap.xml` in Google Search Console (and equivalent webmaster tools). Metadata helps identify the preferred URL but cannot guarantee search placement or timing.

## WireGuard setup (optional)

The app does not generate private keys, alter host firewall rules, or expose a VPN port automatically. Install and configure WireGuard on a Linux host or trusted gateway using your network's routing and firewall design. Generate unique keys using WireGuard's `wg genkey` / `wg pubkey` commands; keep the server and device private keys on their respective endpoints. A configuration outline is in `deploy/wireguard/wg0.conf.example`. Replace placeholders; never use them literally. Configure the UDP listen port and narrowly scoped forwarding/NAT rules for your topology. Give every device its own peer and unique tunnel address.

Add the device to this dashboard, then paste that peer's **public** key into the device form. With the interface running on the Docker host, start the optional collector:

```sh
docker compose -p netnest-family-one --profile wireguard up --build -d
```

The collector uses host networking and only `NET_ADMIN` (with other Linux capabilities dropped) to read WireGuard counters. Its service listens on no ports. It needs permission to run `wg show <interface> dump` on the host. On Linux, test that command as the host administrator first; if the collector cannot see the host interface, run `collectors/wireguard.py` directly on the host using Python 3 and the same environment variables instead of granting extra container privileges. Set a high-entropy `FAMILY_INGEST_TOKEN` in `.env`; ingestion is rejected if the token is unset or incorrect.

WireGuard counters include traffic carried inside each peer's VPN tunnel, not all internet traffic from that device. For whole-home totals, configure your router/gateway to post measured per-device deltas to the documented ingestion endpoint, or deploy an appropriate network accounting agent. A normal app server cannot infer traffic from other devices on the LAN.

## Gateway ingestion API

For a trusted gateway collector, send HTTPS `POST /api/collect/wireguard` with an `Authorization: Bearer <FAMILY_INGEST_TOKEN>` header and JSON:

```json
{
  "peers": [
    {
      "public_key": "<44-character WireGuard public key>",
      "rx_bytes": 123456,
      "tx_bytes": 789012
    }
  ]
}
```

Counters are cumulative for the current interface lifetime. `rx_bytes` maps to device upload and `tx_bytes` to device download. Unknown peer keys are reported as `unknown_peers` and ignored. Only the server API's `FAMILY_INGEST_TOKEN` authorizes collection; never put it in a browser or device config.

## Run without Docker

Requires Python 3.10 or later:

In PowerShell:

```powershell
$env:FAMILY_ADMIN_PASSWORD = "your-unique-long-password"
python server.py
```

The server stores data in `data/usage.sqlite3` by default and binds to localhost when run directly. To run the WireGuard collector separately, also set `FAMILY_INGEST_TOKEN`, `FAMILY_COLLECTOR_URL`, and `WG_INTERFACE`, then run `python collectors/wireguard.py`. Environment variables are shown with PowerShell syntax above for Windows; WireGuard collection itself requires a host where `wg` can read an active interface.

## Local visual preview

Requires Python 3.10 or later. This preview uses the real NetNest server and SQLite implementation, with sample data only:

```powershell
$env:NETNEST_PREVIEW_PASSWORD = "demo-preview"
$python = "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
& $python preview.py
```

Open `http://127.0.0.1:8765/` and sign in with `demo-preview`. The preview database is `data/preview.sqlite3`; delete that file to reset sample data. It does not enable production authentication, WireGuard, payments, or ads.

## Security and scope

Use unique admin and ingestion secrets for every family instance. The session cookie is HTTP-only and SameSite strict; enable its Secure flag when serving HTTPS. Login attempts are rate-limited per client address in process memory. HTTPS is required for remote access. The database is not encrypted at rest by the app, so protect the host and backups. Usage starts when a collector is configured; historical traffic cannot be reconstructed. This app is not a router, VPN key manager, or bandwidth shaper.
