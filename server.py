"""SPYWARE Console HTTP server.

Runs as a standalone daemon on 127.0.0.1:8090. An HTTPS reverse proxy or
tunnel in front of it publishes the public URL. The selfbot talks to the
internal endpoints with a local token kept in the private data directory.
"""

import argparse
import asyncio
import hmac
import json
import logging
import os
import secrets
import time
from collections import deque
from pathlib import Path

from aiohttp import web

from .push import PushManager
from .store import SESSION_TTL, ConsoleStore, clean_text, verify_totp

log = logging.getLogger("console")

COOKIE_NAME = "__Host-spy_session"
HEARTBEAT_TIMEOUT = 45
LOGIN_WINDOW = 600
MAX_LOGIN_FAILURES_KEY = 8
MAX_LOGIN_FAILURES_GLOBAL = 40

CSP = (
    "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
    "img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; "
    "font-src 'self'; manifest-src 'self'; worker-src 'self'; object-src 'none'"
)


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(message or code)
        self.status = status
        self.code = code
        self.message = message or code


class ConsoleServer:
    def __init__(self, root, data_dir=None, host: str = "127.0.0.1", port: int = 8090):
        self.root = Path(root).resolve()
        self.data_dir = Path(data_dir).resolve() if data_dir else Path(__file__).resolve().parent / "data"
        self.static_dir = Path(__file__).resolve().parent / "static"
        self.host = host
        self.port = int(port)

        self.store = ConsoleStore(self.root, self.data_dir)
        self.push = PushManager(self.store)

        self.last_heartbeat = 0.0
        self.last_ready = False
        self.connected_at = None
        self.sse_clients = set()
        self.login_failures = {}
        self.global_failures = deque(maxlen=200)
        self._background = set()
        self._runner = None

    # ------------------------------------------------------------ middleware
    @web.middleware
    async def _middleware(self, request, handler):
        try:
            resp = await handler(request)
        except ApiError as exc:
            resp = web.json_response(
                {"ok": False, "error": exc.code, "message": exc.message},
                status=exc.status,
            )
        except web.HTTPException as exc:
            if request.path.startswith("/api/"):
                reason = exc.reason or "Request failed."
                resp = web.json_response(
                    {"ok": False, "error": "http_error", "message": reason},
                    status=exc.status,
                )
            else:
                raise
        except Exception:
            log.exception("Unhandled error on %s %s", request.method, request.path)
            if request.path.startswith("/api/"):
                resp = web.json_response(
                    {"ok": False, "error": "server_error", "message": "Something went wrong."},
                    status=500,
                )
            else:
                resp = web.Response(status=500, text="Internal server error")

        if resp.prepared:
            return resp
        headers = resp.headers
        headers.setdefault(
            "Content-Security-Policy", CSP
        )
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("X-Frame-Options", "DENY")
        headers.setdefault("Referrer-Policy", "no-referrer")
        headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        )
        headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.path.startswith("/api/"):
            headers.setdefault("Cache-Control", "no-store")
        elif request.path.startswith("/assets/") and "Cache-Control" not in headers:
            headers["Cache-Control"] = "public, max-age=86400"
        elif "Cache-Control" not in headers:
            headers["Cache-Control"] = "no-store"
        return resp

    # --------------------------------------------------------------- helpers
    async def _json(self, request) -> dict:
        if request.content_length and request.content_length > 64 * 1024:
            raise ApiError(413, "too_large", "Request body is too large.")
        try:
            data = await request.json()
        except Exception:
            raise ApiError(400, "invalid_json", "Invalid request body.")
        if not isinstance(data, dict):
            raise ApiError(400, "invalid_json", "Invalid request body.")
        return data

    def _session(self, request):
        return self.store.get_session(request.cookies.get(COOKIE_NAME, ""))

    def _require(self, request, csrf: bool = True):
        session = self._session(request)
        if not session:
            raise ApiError(401, "unauthorized", "Sign in to continue.")
        if csrf and request.method not in ("GET", "HEAD", "OPTIONS"):
            token = request.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(token, session.get("csrf", "")):
                raise ApiError(403, "csrf", "Session token is invalid. Reload the page.")
        return session

    def _require_internal(self, request):
        if request.headers.get("X-Forwarded-For") or request.headers.get("Forwarded"):
            raise ApiError(404, "not_found", "Not found.")
        token = request.headers.get("X-Internal-Token", "")
        if not self.store.check_internal(token):
            raise ApiError(404, "not_found", "Not found.")

    @staticmethod
    def _client_key(request) -> str:
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()[:64]
        return (request.remote or "local")[:64]

    def _check_login_limit(self, key: str):
        now = time.time()
        failures = self.login_failures.setdefault(key, deque())
        while failures and now - failures[0] > LOGIN_WINDOW:
            failures.popleft()
        while self.global_failures and now - self.global_failures[0] > LOGIN_WINDOW:
            self.global_failures.popleft()
        if len(failures) >= MAX_LOGIN_FAILURES_KEY or len(self.global_failures) >= MAX_LOGIN_FAILURES_GLOBAL:
            waits = []
            if failures:
                waits.append(LOGIN_WINDOW - (now - failures[0]))
            if self.global_failures:
                waits.append(LOGIN_WINDOW - (now - self.global_failures[0]))
            retry = max(1, int(min(waits) if waits else LOGIN_WINDOW))
            raise ApiError(429, "rate_limited", f"Too many attempts. Try again in {retry} seconds.")

    def _record_failure(self, key: str):
        now = time.time()
        self.login_failures.setdefault(key, deque()).append(now)
        self.global_failures.append(now)

    def _prune_memory(self):
        now = time.time()
        for pending_id in [k for k, v in self.store.pending_logins.items() if v.get("expires", 0) < now]:
            self.store.pending_logins.pop(pending_id, None)
        for key in [k for k, v in self.store.pending_totp.items() if v.get("expires", 0) < now]:
            self.store.pending_totp.pop(key, None)
        if len(self.login_failures) > 500:
            self.login_failures.clear()

    # --------------------------------------------------------------- presence
    def _presence(self):
        now = time.time()
        online = bool(self.last_ready and (now - self.last_heartbeat) < HEARTBEAT_TIMEOUT)
        if online:
            if self.connected_at is None:
                self.connected_at = self.last_heartbeat or now
        else:
            self.connected_at = None
        return online, now

    @staticmethod
    def _as_int(value, default: int) -> int:
        if isinstance(value, bool):
            return default
        try:
            return int(value)
        except Exception:
            return default

    def _light_state(self) -> dict:
        cfg = self.store.read_config()
        afk = self.store.read_afk()
        auth = self.store.load_auth()
        prefs = self.store.get_prefs()
        online, now = self._presence()
        base_bet = cfg.get("auto_roulette_base_bet", "3000")
        max_bet = cfg.get("auto_roulette_max_bet", "50000")
        return {
            "server_time": now,
            "bot": {
                "online": online,
                "connected_at": self.connected_at,
                "last_seen": self.last_heartbeat or None,
                "farm_ready": bool(cfg.get("farm_channel_url")),
                "casino_ready": bool(cfg.get("casino_channel_url")),
                "afk": {
                    "enabled": bool(afk.get("enabled")),
                    "message": afk.get("message", ""),
                    "dm_reply": bool(afk.get("dm_reply", True)),
                    "ping_reply": bool(afk.get("ping_reply", True)),
                },
            },
            "config": {
                "farm_enabled": bool(cfg.get("farm_enabled", False)),
                "work_cooldown": self._as_int(cfg.get("work_cooldown"), 15),
                "slut_cooldown": self._as_int(cfg.get("slut_cooldown"), 25),
                "crime_cooldown": self._as_int(cfg.get("crime_cooldown"), 60),
                "slut_enabled": bool(cfg.get("slut_enabled", True)),
                "crime_enabled": bool(cfg.get("crime_enabled", True)),
                "auto_dep": bool(cfg.get("auto_dep", True)),
                "auto_roulette_enabled": bool(cfg.get("auto_roulette_enabled", False)),
                "auto_roulette_base_bet": str(base_bet),
                "auto_roulette_max_bet": str(max_bet),
            },
            "prefs": prefs,
            "push": {
                "devices": len(self.store.get_subscriptions()),
                "public_key": self.push.public_key,
            },
            "security": {
                "totp_enabled": bool(auth.get("totp", {}).get("enabled")),
                "initial_password_pending": self.store.initial_password_path.exists(),
            },
        }

    # ------------------------------------------------------------------- SSE
    def _subscribe(self):
        queue = asyncio.Queue(maxsize=200)
        self.sse_clients.add(queue)
        return queue

    def _broadcast(self, event: str, data) -> None:
        for queue in list(self.sse_clients):
            try:
                queue.put_nowait((event, data))
            except asyncio.QueueFull:
                pass

    @staticmethod
    def _sse_frame(event: str, data) -> bytes:
        payload = json.dumps(data, separators=(",", ":"))
        return f"event: {event}\ndata: {payload}\n\n".encode("utf-8")

    async def handle_stream(self, request):
        self._require(request, csrf=False)
        response = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "text/event-stream; charset=utf-8",
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "X-Accel-Buffering": "no",
            },
        )
        await response.prepare(request)
        queue = self._subscribe()
        try:
            await response.write(self._sse_frame("state", self._light_state()))
            while True:
                try:
                    event, data = await asyncio.wait_for(queue.get(), timeout=15)
                    await response.write(self._sse_frame(event, data))
                except asyncio.TimeoutError:
                    await response.write(b": keepalive\n\n")
        except (asyncio.CancelledError, ConnectionResetError, RuntimeError, OSError):
            pass
        finally:
            self.sse_clients.discard(queue)
        return response

    def _emit_log(self, level: str, msg: str, write_file: bool = False) -> None:
        entry = self.store.add_log(level, msg)
        if write_file:
            self.store.append_log_file(entry["level"], entry["msg"], entry["ts"])
        self._broadcast("log", entry)

    # ------------------------------------------------------------------ auth
    def _issue_session(self, key: str):
        token, csrf = self.store.create_session()
        self.login_failures.pop(key, None)
        try:
            self.store.initial_password_path.unlink(missing_ok=True)
        except OSError:
            pass
        response = web.json_response(
            {"ok": True, "authenticated": True, "totp_required": False, "csrf": csrf}
        )
        response.set_cookie(
            COOKIE_NAME,
            token,
            max_age=SESSION_TTL,
            path="/",
            httponly=True,
            secure=True,
            samesite="Strict",
        )
        return response

    async def handle_login(self, request):
        data = await self._json(request)
        key = self._client_key(request)
        self._prune_memory()
        self._check_login_limit(key)

        pending_id = data.get("pending_token")
        if pending_id:
            entry = self.store.pending_logins.get(str(pending_id))
            now = time.time()
            if not entry or entry.get("expires", 0) < now:
                self.store.pending_logins.pop(str(pending_id), None)
                raise ApiError(401, "login_expired", "The sign-in request expired. Enter your password again.")
            entry["attempts"] = entry.get("attempts", 0) + 1
            if entry["attempts"] > 6:
                self.store.pending_logins.pop(str(pending_id), None)
                raise ApiError(429, "rate_limited", "Too many code attempts. Enter your password again.")
            code = data.get("code")
            code = code.strip() if isinstance(code, str) else ""
            if not verify_totp(self.store.totp_secret(), code):
                self._record_failure(key)
                await asyncio.sleep(0.3)
                raise ApiError(401, "invalid_code", "That code is not valid. Check your authenticator app.")
            self.store.pending_logins.pop(str(pending_id), None)
            return self._issue_session(key)

        password = data.get("password")
        if not isinstance(password, str) or not password.strip():
            self._record_failure(key)
            raise ApiError(400, "invalid_request", "Enter your password.")
        if not self.store.verify_password(password.strip()):
            self._record_failure(key)
            await asyncio.sleep(0.35)
            raise ApiError(401, "invalid_credentials", "Wrong password. Try again.")

        if self.store.totp_enabled():
            pending_id = secrets.token_urlsafe(24)
            self.store.pending_logins[pending_id] = {"expires": time.time() + 300, "attempts": 0}
            return web.json_response({"ok": True, "totp_required": True, "pending_token": pending_id})
        return self._issue_session(key)

    async def handle_session(self, request):
        session = self._session(request)
        if not session:
            return web.json_response({"ok": True, "authenticated": False})
        return web.json_response({
            "ok": True,
            "authenticated": True,
            "csrf": session["csrf"],
            "totp_enabled": self.store.totp_enabled(),
        })

    async def handle_logout(self, request):
        self._require(request)
        self.store.delete_session(request.cookies.get(COOKIE_NAME, ""))
        response = web.json_response({"ok": True})
        response.del_cookie(COOKIE_NAME, path="/")
        return response

    async def handle_change_password(self, request):
        session = self._require(request)
        data = await self._json(request)
        current = data.get("current_password")
        new = data.get("new_password")
        current = current.strip() if isinstance(current, str) else ""
        new = new.strip() if isinstance(new, str) else ""
        if not self.store.verify_password(current):
            await asyncio.sleep(0.35)
            raise ApiError(400, "invalid_current", "Current password is wrong.")
        if len(new) < 10:
            raise ApiError(400, "weak_password", "Use at least 10 characters.")
        if len(new) > 200:
            raise ApiError(400, "invalid_request", "Password is too long.")
        if new == current:
            raise ApiError(400, "same_password", "Choose a different password.")
        self.store.set_password(new)
        self.store.delete_other_sessions(session["hash"])
        self._emit_log("System", "Console password changed.", write_file=True)
        return web.json_response({
            "ok": True,
            "message": "Password updated. Other devices were signed out.",
        })

    async def handle_totp_start(self, request):
        session = self._require(request)
        if self.store.totp_enabled():
            raise ApiError(400, "already_enabled", "Two-factor authentication is already on.")
        secret, uri = self.store.totp_begin(session["hash"])
        return web.json_response({"ok": True, "secret": secret, "uri": uri})

    async def handle_totp_enable(self, request):
        session = self._require(request)
        data = await self._json(request)
        code = data.get("code")
        code = code.strip() if isinstance(code, str) else ""
        if not self.store.totp_enable(session["hash"], code):
            raise ApiError(400, "invalid_code", "That code is not valid. Check your authenticator app.")
        self._emit_log("System", "Two-factor authentication enabled.", write_file=True)
        self._broadcast("state", self._light_state())
        return web.json_response({"ok": True, "message": "Two-factor authentication is on."})

    async def handle_totp_disable(self, request):
        self._require(request)
        data = await self._json(request)
        password = data.get("password")
        password = password.strip() if isinstance(password, str) else ""
        if not self.store.verify_password(password):
            await asyncio.sleep(0.35)
            raise ApiError(400, "invalid_current", "Password is wrong.")
        self.store.totp_disable()
        self._emit_log("System", "Two-factor authentication disabled.", write_file=True)
        self._broadcast("state", self._light_state())
        return web.json_response({"ok": True, "message": "Two-factor authentication is off."})

    # ------------------------------------------------------------------ state
    async def handle_state(self, request):
        self._require(request, csrf=False)
        state = self._light_state()
        state["alerts"] = self.store.get_alerts(80)
        state["logs"] = list(self.store.logs)
        return web.json_response({"ok": True, "state": state})

    async def handle_action(self, request):
        self._require(request)
        data = await self._json(request)
        action = data.get("action")
        if not isinstance(action, str):
            raise ApiError(400, "invalid_request", "Unknown action.")
        try:
            result = self.store.apply_action(action, data)
        except ValueError as exc:
            raise ApiError(400, "invalid_action", str(exc))
        if result.get("message") and result["message"] != "No change.":
            self._emit_log(result.get("level", "System"), result["message"], write_file=True)
        self._broadcast("state", self._light_state())
        return web.json_response({"ok": True, "message": result.get("message", "Saved.")})

    async def handle_alerts_read(self, request):
        self._require(request)
        data = await self._json(request)
        ids = data.get("ids")
        if ids is not None and not (isinstance(ids, list) and all(isinstance(i, str) for i in ids)):
            raise ApiError(400, "invalid_request", "Invalid alert ids.")
        alerts = self.store.mark_alerts_read(ids)
        self._broadcast("alerts", alerts[:80])
        return web.json_response({"ok": True})

    async def handle_prefs(self, request):
        self._require(request)
        data = await self._json(request)
        try:
            prefs = self.store.update_prefs(data)
        except ValueError as exc:
            raise ApiError(400, "invalid_request", str(exc))
        self._emit_log("System", "Notification preferences updated.", write_file=True)
        self._broadcast("state", self._light_state())
        return web.json_response({"ok": True, "message": "Notification preferences saved.", "prefs": prefs})

    # ------------------------------------------------------------------- push
    async def handle_push_subscribe(self, request):
        self._require(request)
        data = await self._json(request)
        try:
            count = self.store.add_subscription(data.get("subscription"))
        except ValueError as exc:
            raise ApiError(400, "invalid_subscription", str(exc))
        self._broadcast("state", self._light_state())
        return web.json_response({"ok": True, "devices": count})

    async def handle_push_unsubscribe(self, request):
        self._require(request)
        data = await self._json(request)
        endpoint = data.get("endpoint")
        if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
            raise ApiError(400, "invalid_request", "Invalid endpoint.")
        count = self.store.remove_subscription(endpoint)
        self._broadcast("state", self._light_state())
        return web.json_response({"ok": True, "devices": count})

    async def handle_push_test(self, request):
        self._require(request)
        payload = {
            "title": "Test signal",
            "body": "Push notifications are working.",
            "kind": "test",
            "tag": "spyware-test",
            "url": "/#alerts",
            "ts": time.time(),
        }
        sent, failed, removed = await self.push.send_all(payload)
        self._broadcast("state", self._light_state())
        if sent == 0:
            if failed:
                raise ApiError(502, "delivery_failed", "The push service rejected the message. Re-enable notifications on this device.")
            raise ApiError(400, "no_devices", "No push device is subscribed yet. Enable notifications on this device first.")
        return web.json_response({
            "ok": True,
            "message": f"Test sent to {sent} device{'s' if sent != 1 else ''}.",
            "sent": sent,
            "failed": failed,
        })

    # --------------------------------------------------------------- internal
    async def handle_internal_heartbeat(self, request):
        self._require_internal(request)
        data = await self._json(request)
        now = time.time()
        was_online = bool(self.last_ready and (now - self.last_heartbeat) < HEARTBEAT_TIMEOUT)
        ready = bool(data.get("ready"))
        self.last_heartbeat = now
        self.last_ready = ready
        if ready and not was_online:
            self.connected_at = now
        elif not ready:
            self.connected_at = None
        self._broadcast("state", self._light_state())
        return web.json_response({"ok": True})

    async def handle_internal_log(self, request):
        self._require_internal(request)
        data = await self._json(request)
        level = clean_text(data.get("level"), 20) or "Info"
        msg = clean_text(data.get("msg"), 1000)
        if msg:
            self._emit_log(level, msg, write_file=False)
        return web.json_response({"ok": True})

    async def handle_internal_incoming(self, request):
        self._require_internal(request)
        data = await self._json(request)
        kind = data.get("kind")
        if kind not in ("dm", "mention", "keyword"):
            raise ApiError(400, "invalid_request", "Unknown event kind.")
        author = clean_text(data.get("author"), 60) or "Unknown"
        content = clean_text(data.get("content"), 400)
        where = clean_text(data.get("where"), 80)
        prefs = self.store.get_prefs()
        low = content.casefold()
        keywords = [k for k in prefs.get("keywords", []) if isinstance(k, str) and k.strip()]

        matched = None
        if kind == "dm" and prefs.get("notify_dm", True):
            matched = "dm"
        elif kind == "mention" and prefs.get("notify_mention", True):
            matched = "mention"
        elif kind == "keyword" and prefs.get("notify_keyword", True) and any(k.casefold() in low for k in keywords):
            matched = "keyword"
        if not matched:
            return web.json_response({"ok": True, "queued": False})

        if matched == "dm":
            title = f"DM · {author}"
            body = content or "New direct message."
        elif matched == "mention":
            title = f"Mention · {author}"
            body = f"{where} — {content}" if where else (content or "You were mentioned.")
        else:
            title = f"Keyword · {author}"
            body = content or "Keyword matched."

        alert = self.store.add_alert(matched, title, body)
        self._broadcast("alert", alert)
        self._broadcast("state", self._light_state())
        task = asyncio.create_task(self._push_alert(alert))
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        return web.json_response({"ok": True, "queued": True})

    async def _push_alert(self, alert: dict):
        try:
            payload = {
                "title": alert["title"],
                "body": alert["body"],
                "kind": alert["kind"],
                "tag": f"spyware-alert-{alert['kind']}",
                "url": "/#alerts",
                "ts": alert["ts"],
            }
            sent, failed, removed = await self.push.send_all(payload)
            if removed:
                self._broadcast("state", self._light_state())
        except Exception:
            log.exception("Failed to send alert push")

    # ---------------------------------------------------------------- static
    async def _serve_file(self, path: Path, content_type: str, cache: str = "no-store", extra_headers=None):
        try:
            body = await asyncio.to_thread(path.read_bytes)
        except OSError:
            raise web.HTTPNotFound()
        headers = {"Content-Type": content_type, "Cache-Control": cache}
        if extra_headers:
            headers.update(extra_headers)
        return web.Response(body=body, headers=headers)

    async def handle_index(self, request):
        return await self._serve_file(self.static_dir / "index.html", "text/html; charset=utf-8")

    async def handle_login_page(self, request):
        return await self._serve_file(self.static_dir / "login.html", "text/html; charset=utf-8")

    async def handle_install(self, request):
        return web.Response(status=302, headers={"Location": "/#device", "Cache-Control": "no-store"})

    async def handle_manifest(self, request):
        return await self._serve_file(
            self.static_dir / "manifest.webmanifest",
            "application/manifest+json; charset=utf-8",
            cache="no-cache",
        )

    async def handle_service_worker(self, request):
        return await self._serve_file(
            self.static_dir / "sw.js",
            "text/javascript; charset=utf-8",
            cache="no-cache",
            extra_headers={"Service-Worker-Allowed": "/"},
        )

    async def handle_favicon(self, request):
        return await self._serve_file(
            self.static_dir / "assets" / "icons" / "favicon-32.png",
            "image/png",
            cache="public, max-age=86400",
        )

    # ------------------------------------------------------------------- app
    def make_app(self) -> web.Application:
        app = web.Application(middlewares=[self._middleware], client_max_size=64 * 1024)
        router = app.router
        router.add_get("/", self.handle_index)
        router.add_get("/login", self.handle_login_page)
        router.add_get("/install", self.handle_install)
        router.add_get("/manifest.webmanifest", self.handle_manifest)
        router.add_get("/sw.js", self.handle_service_worker)
        router.add_get("/favicon.ico", self.handle_favicon)
        router.add_static("/assets/", str(self.static_dir / "assets"), name="assets")

        router.add_post("/api/auth/login", self.handle_login)
        router.add_get("/api/auth/session", self.handle_session)
        router.add_post("/api/auth/logout", self.handle_logout)
        router.add_post("/api/auth/change-password", self.handle_change_password)
        router.add_post("/api/security/totp/start", self.handle_totp_start)
        router.add_post("/api/security/totp/enable", self.handle_totp_enable)
        router.add_post("/api/security/totp/disable", self.handle_totp_disable)
        router.add_get("/api/state", self.handle_state)
        router.add_get("/api/stream", self.handle_stream)
        router.add_post("/api/actions", self.handle_action)
        router.add_post("/api/alerts/read", self.handle_alerts_read)
        router.add_post("/api/prefs", self.handle_prefs)
        router.add_post("/api/push/subscribe", self.handle_push_subscribe)
        router.add_post("/api/push/unsubscribe", self.handle_push_unsubscribe)
        router.add_post("/api/push/test", self.handle_push_test)
        router.add_post("/api/internal/heartbeat", self.handle_internal_heartbeat)
        router.add_post("/api/internal/log", self.handle_internal_log)
        router.add_post("/api/internal/incoming", self.handle_internal_incoming)
        return app

    async def run(self):
        runner = web.AppRunner(self.make_app(), access_log=None)
        await runner.setup()
        site = web.TCPSite(runner, self.host, self.port)
        await site.start()
        self._runner = runner
        log.info("SPYWARE console listening on http://%s:%s", self.host, self.port)
        if self.store.initial_password_path.exists():
            log.info("Initial password is stored in %s", self.store.initial_password_path)
        try:
            await asyncio.Event().wait()
        finally:
            await runner.cleanup()


def main(argv=None):
    parser = argparse.ArgumentParser(description="SPYWARE console server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument(
        "--root",
        default=os.environ.get("SPYWARE_ROOT", str(Path(__file__).resolve().parent.parent)),
        help="Project root that contains config.json, afk_data.json and spyware.log.",
    )
    parser.add_argument("--data-dir", default=None, help="Private data directory (default: console/data).")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    server = ConsoleServer(args.root, args.data_dir, args.host, args.port)
    try:
        asyncio.run(server.run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
