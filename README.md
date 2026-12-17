# SPYWARE Control Console

Self-hosted web console (PWA) for the SPYWARE selfbot: live status, push alerts for DMs, mentions and keywords, remote bot controls, live log tail, and device security — all behind one password.

> **Not published yet.** The console listens on its own port (`8090`). Do not reuse port `8080` or the domain/Funnel of another website on the same machine.
>
> After sign-in, the Device page has an **Install App** button (or use “Add to Home Screen” in the browser menu).

---

## What it does

- **Overview** — online state, uptime, last heartbeat, unread alerts, farm / roulette / AFK status and quick switches.
- **Alerts** — inbox for direct messages, mentions and keyword hits. Delivered to your devices with Web Push (works while the console is closed).
- **Controls** — change auto-farm, roulette and AFK settings; the bot reloads `config.json` within a few seconds (no restart).
- **Activity** — live stream of the bot log (`spyware.log`), filterable by system, command, farm, casino and errors.
- **Device** — install as an app, enable two-factor authentication, change the password.
- **PWA** — web manifest, service worker with offline shell, maskable icons, standalone display.

No frameworks, no CDN, no analytics, no external requests. The frontend is plain HTML, CSS and JavaScript with locally bundled fonts (SIL OFL, licenses in `static/assets/fonts/`).

## Architecture

```
Discord ── bot (main.py, sek.py, core/logger.py)
             │  console/client.py  →  http://127.0.0.1:8090/api/internal/*
             ▼
      console/server.py (aiohttp, binds 127.0.0.1:8090)
             │  reads/writes config.json, afk_data.json, spyware.log
             │  stores alerts, sessions, push subscriptions in console/data/
             ▼
      HTTPS reverse proxy / tunnel (your own)  →  https://<your-domain>
             ▼
      Browser / installed PWA
```

- The console runs as its own service, independent of the bot process.
- The bot pushes logs, heartbeats and incoming messages to a localhost-only internal API protected by a shared token stored in `console/data/internal_token`.
- Internal endpoints return 404 when a request arrives through a tunnel or reverse proxy (proxy headers present), even with a valid token.

## Setup

Requirements: Python 3.11+, Linux with systemd (for the background service), and HTTPS (reverse proxy or tunnel) for Web Push.

The console is meant to live in the bot folder as `console/`:

```bash
cd /path/to/spywarbot
git clone https://github.com/spicy-os123-python-main/spyware-console.git console
python3 -m venv venv
venv/bin/pip install -r requirements.txt          # bot dependencies
venv/bin/pip install -r console/requirements.txt  # console dependencies
```

Start once in the foreground to read the initial password:

```bash
venv/bin/python -m console.server --root "$PWD" --port 8090
cat console/data/initial_password.txt   # deleted after the first successful login
```

Open `http://127.0.0.1:8090` locally, or publish it through your own HTTPS domain/tunnel that forwards to `127.0.0.1:8090`.

**Do not** point an existing website's tunnel at this console and do not use that website's port. Tailscale Funnel is tied to the machine name, so a second Funnel on the same machine needs its own separate hostname and setup. Keep the public URL stable so installed PWAs and push subscriptions stay valid.

### Run as a service

```bash
./console/install-service.sh
```

This writes `~/.config/systemd/user/spyware-console.service` for the current checkout, enables it and starts it on port `8090` (override with `CONSOLE_PORT`). Logs: `journalctl --user -u spyware-console -f`. To remove: `systemctl --user disable --now spyware-console` and delete the unit file.

### Bot integration

`main.py`, `sek.py` and `core/logger.py` call `console/client.py`, which posts to `SPYWARE_CONSOLE_URL` (default `http://127.0.0.1:8090`) with the internal token. No extra configuration is needed; when the console is not running, the bot keeps working and delivery fails silently.

### Forgot password / reset

```bash
venv/bin/python -m console.manage reset
```

Writes a new random password to `console/data/initial_password.txt`, disables two-factor authentication and signs out all sessions. Restart is not required.

### Install on phone or desktop

1. Open `https://<your-domain>/install` and sign in.
2. Tap **Install App** (Chromium browsers) or use **Share → Add to Home Screen** (iOS Safari).
3. Open **Alerts** in the installed app and enable notifications for that device.

On iOS, Web Push only works from an installed home-screen app (iOS 16.4+).

## Security

- Password hashed with PBKDF2-SHA256 (600,000 iterations, per-password salt); initial password is 20 random characters.
- Optional TOTP two-factor authentication (RFC 6238, 30 s step, ±1 window). Setup shows the key only once; enabling requires a valid code.
- Server-side sessions, stored hashed, 14-day lifetime, revoked on password change, reset or logout.
- Session cookie `__Host-spy_session`: `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`.
- Every state-changing request requires the `X-CSRF-Token` header; cross-origin writes are rejected.
- Login rate limiting per client and globally.
- Strict Content-Security-Policy (`default-src 'self'`, no inline scripts or styles, `frame-ancestors 'none'`), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, COOP/CORP and a restrictive `Permissions-Policy`.
- Internal bot API bound to localhost, token protected, and blocked when requests arrive through a proxy/tunnel.
- Web Push subscriptions are validated and restricted to known push service hosts; dead endpoints (404/410) are pruned automatically.
- Console data directory is `0700`, files `0600`, excluded from git (`.gitignore`), and never served as static files.
- No personal data, no hardcoded accounts, no tracking, no external resources.

## Moving to another machine

Keep the same public URL when you move, so installed PWAs and push subscriptions stay valid.

1. Copy the project folder, **including `console/data/`**, so password, 2FA secret, VAPID keys and push subscriptions stay valid:
   `rsync -a /path/to/spywarbot/ new-host:/path/to/spywarbot/`
2. On the new host, recreate the virtualenv if necessary (`python3 -m venv venv && venv/bin/pip install -r requirements.txt -r console/requirements.txt`).
3. `./console/install-service.sh` (listens on `127.0.0.1:8090` by default; override with `CONSOLE_PORT`).
4. Point your own HTTPS domain/tunnel at `127.0.0.1:8090`.
5. Forgot the password? `venv/bin/python -m console.manage reset`

## Files

```
console/
├── server.py          aiohttp app, auth, TOTP, SSE, push, internal API
├── store.py           config/alerts/sessions/push storage and action handlers
├── push.py            VAPID keys and Web Push delivery
├── client.py          bot-side hooks (logs, heartbeats, incoming messages)
├── manage.py          password reset and session cleanup (CLI)
├── install-service.sh systemd user service installer
├── requirements.txt
└── static/            index.html, login.html, manifest, service worker, CSS/JS, fonts, icons
```

Runtime data lives in `console/data/` and is never committed.
