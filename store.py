"""Persistent state for the SPYWARE console.

All operator data lives in a private data directory (never in the repo):
auth hashes, TOTP secret, sessions, push subscriptions, alerts, preferences
and the VAPID key. Bot files (config.json, afk_data.json, spyware.log) are
read from the project root and only touched for explicit operator actions.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time
from collections import deque
from pathlib import Path

ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
PBKDF2_ITERATIONS = 600_000
SESSION_TTL = 14 * 24 * 60 * 60
MAX_SESSIONS = 8
MAX_ALERTS = 120
MAX_LOGS = 400
MAX_SUBSCRIPTIONS = 12

DEFAULT_AFK = {
    "enabled": False,
    "message": "I'm currently AFK",
    "dm_reply": True,
    "ping_reply": True,
}
DEFAULT_PREFS = {
    "notify_dm": True,
    "notify_mention": True,
    "notify_keyword": True,
    "keywords": [],
}
DEFAULT_CONFIG = {
    "farm_enabled": False,
    "work_cooldown": 15,
    "slut_cooldown": 25,
    "crime_cooldown": 60,
    "slut_enabled": True,
    "crime_enabled": True,
    "auto_dep": True,
    "auto_roulette_enabled": False,
    "auto_roulette_base_bet": "3000",
    "auto_roulette_max_bet": "50000",
}

PUSH_HOSTS = {
    "fcm.googleapis.com",
    "android.googleapis.com",
    "updates.push.services.mozilla.com",
    "web.push.apple.com",
    "push.apple.com",
}
LOG_RE = re.compile(r"^\[(\d{2}:\d{2}:\d{2})\]\s+\[([A-Za-z]+)\]\s+(.*)$")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, path)


def write_json(path: Path, data, mode: int = 0o600) -> None:
    atomic_write_text(path, json.dumps(data, indent=2), mode)


def read_json_file(path: Path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def hash_password(password: str, salt: bytes = None, iterations: int = PBKDF2_ITERATIONS) -> dict:
    if salt is None:
        salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return {
        "algo": "pbkdf2_sha256",
        "iterations": iterations,
        "salt": salt.hex(),
        "hash": digest.hex(),
    }


def verify_password_hash(password: str, record: dict) -> bool:
    try:
        salt = bytes.fromhex(record["salt"])
        iterations = int(record["iterations"])
        expected = bytes.fromhex(record["hash"])
    except Exception:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(digest, expected)


def generate_password() -> str:
    raw = "".join(secrets.choice(ALPHABET) for _ in range(20))
    return "-".join(raw[i:i + 4] for i in range(0, 20, 4))


def _totp_value(secret: str, step: int) -> str:
    padded = secret + "=" * (-len(secret) % 8)
    key = base64.b32decode(padded, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_totp(secret: str, code: str, window: int = 1, now: float = None) -> bool:
    """Checks a 6-digit TOTP code with one step of clock tolerance."""
    if not isinstance(code, str) or not re.fullmatch(r"\d{6}", code.strip()):
        return False
    code = code.strip()
    try:
        step = int((time.time() if now is None else now) // 30)
        for candidate in range(step - window, step + window + 1):
            if hmac.compare_digest(_totp_value(secret, candidate), code):
                return True
    except Exception:
        return False
    return False


def clean_text(value, limit: int) -> str:
    """Removes control characters and collapses whitespace."""
    if not isinstance(value, str):
        return ""
    value = "".join(ch if (ch in "\n\t" or ord(ch) >= 32) else " " for ch in value)
    value = " ".join(value.split())
    return value[:limit]


def push_host_allowed(host: str) -> bool:
    host = (host or "").lower()
    if host in PUSH_HOSTS:
        return True
    return (
        host.endswith(".notify.windows.com")
        or host.endswith(".push.apple.com")
        or host.endswith(".push.services.mozilla.com")
    )


class ConsoleStore:
    """Owns the console data directory and the bot files it may read/write."""

    def __init__(self, root: Path, data_dir: Path):
        self.root = Path(root).resolve()
        self.data = Path(data_dir).resolve()
        self.data.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.data, 0o700)
        except OSError:
            pass

        self.logs = deque(maxlen=MAX_LOGS)
        self.sessions = {}
        self.pending_logins = {}
        self.pending_totp = {}
        self._auth = None
        self._auth_mtime = None
        self._subs_lock = None

        self.initial_password_path = self.data / "initial_password.txt"
        self.internal_token = self._ensure_internal_token()
        self.load_auth()
        self._load_sessions()
        self._seed_logs()

    # ------------------------------------------------------------------ paths
    @property
    def auth_path(self) -> Path:
        return self.data / "auth.json"

    @property
    def sessions_path(self) -> Path:
        return self.data / "sessions.json"

    @property
    def alerts_path(self) -> Path:
        return self.data / "alerts.json"

    @property
    def prefs_path(self) -> Path:
        return self.data / "prefs.json"

    @property
    def subscriptions_path(self) -> Path:
        return self.data / "subscriptions.json"

    # ---------------------------------------------------------------- secrets
    def _ensure_internal_token(self) -> str:
        path = self.data / "internal_token"
        token = ""
        try:
            token = path.read_text(encoding="utf-8").strip()
        except OSError:
            pass
        if not token:
            token = secrets.token_urlsafe(32)
            atomic_write_text(path, token + "\n", 0o600)
        return token

    def check_internal(self, token: str) -> bool:
        return hmac.compare_digest((token or "").encode("utf-8"), self.internal_token.encode("utf-8"))

    # ------------------------------------------------------------------- auth
    def ensure_auth(self) -> dict:
        if self.auth_path.exists():
            return self.load_auth(force=True)
        password = generate_password()
        auth = {
            "password": hash_password(password),
            "totp": {"enabled": False, "secret": ""},
        }
        write_json(self.auth_path, auth, 0o600)
        atomic_write_text(self.initial_password_path, password + "\n", 0o600)
        self._auth = auth
        try:
            self._auth_mtime = self.auth_path.stat().st_mtime_ns
        except OSError:
            self._auth_mtime = None
        return auth

    def load_auth(self, force: bool = False) -> dict:
        try:
            mtime = self.auth_path.stat().st_mtime_ns
        except OSError:
            return self.ensure_auth()
        if force or self._auth is None or self._auth_mtime != mtime:
            data = read_json_file(self.auth_path, None)
            if not isinstance(data, dict) or "password" not in data:
                return self.ensure_auth()
            data.setdefault("totp", {"enabled": False, "secret": ""})
            self._auth = data
            self._auth_mtime = mtime
        return self._auth

    def _save_auth(self, auth: dict) -> None:
        write_json(self.auth_path, auth, 0o600)
        self._auth = auth
        try:
            self._auth_mtime = self.auth_path.stat().st_mtime_ns
        except OSError:
            self._auth_mtime = None

    def verify_password(self, password: str) -> bool:
        record = self.load_auth().get("password", {})
        return verify_password_hash(password, record)

    def set_password(self, new_password: str) -> None:
        auth = json.loads(json.dumps(self.load_auth()))
        auth["password"] = hash_password(new_password)
        self._save_auth(auth)
        try:
            self.initial_password_path.unlink(missing_ok=True)
        except OSError:
            pass

    def totp_enabled(self) -> bool:
        return bool(self.load_auth().get("totp", {}).get("enabled"))

    def totp_secret(self) -> str:
        return str(self.load_auth().get("totp", {}).get("secret", ""))

    def totp_begin(self, session_hash: str):
        secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
        self.pending_totp[session_hash] = {"secret": secret, "expires": time.time() + 600}
        uri = (
            "otpauth://totp/SPYWARE%20Console?secret="
            f"{secret}&issuer=SPYWARE&algorithm=SHA1&digits=6&period=30"
        )
        return secret, uri

    def totp_enable(self, session_hash: str, code: str) -> bool:
        entry = self.pending_totp.get(session_hash)
        if not entry or entry["expires"] < time.time():
            return False
        if not verify_totp(entry["secret"], code):
            return False
        auth = json.loads(json.dumps(self.load_auth()))
        auth["totp"] = {"enabled": True, "secret": entry["secret"]}
        self._save_auth(auth)
        self.pending_totp.pop(session_hash, None)
        return True

    def totp_disable(self) -> None:
        auth = json.loads(json.dumps(self.load_auth()))
        auth["totp"] = {"enabled": False, "secret": ""}
        self._save_auth(auth)

    # --------------------------------------------------------------- sessions
    def _load_sessions(self) -> None:
        data = read_json_file(self.sessions_path, {})
        now = time.time()
        if isinstance(data, dict):
            self.sessions = {
                k: v for k, v in data.items()
                if isinstance(v, dict) and float(v.get("expires", 0)) > now
            }
        # Drop a stale initial password when someone already signed in before.
        if self.initial_password_path.exists():
            changed = False
            try:
                changed = self.sessions_path.stat().st_mtime_ns > self.initial_password_path.stat().st_mtime_ns
            except OSError:
                pass
            if changed and self.sessions:
                try:
                    self.initial_password_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def _save_sessions(self) -> None:
        write_json(self.sessions_path, self.sessions, 0o600)

    def create_session(self):
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        now = time.time()
        self.sessions[sha256_hex(token)] = {
            "expires": now + SESSION_TTL,
            "csrf": csrf,
            "created": now,
        }
        if len(self.sessions) > MAX_SESSIONS:
            ordered = sorted(self.sessions.items(), key=lambda item: item[1].get("created", 0))
            for key, _ in ordered[: len(self.sessions) - MAX_SESSIONS]:
                self.sessions.pop(key, None)
        self._save_sessions()
        return token, csrf

    def get_session(self, token: str):
        if not token:
            return None
        key = sha256_hex(token)
        session = self.sessions.get(key)
        if not session:
            return None
        if float(session.get("expires", 0)) < time.time():
            self.sessions.pop(key, None)
            self.pending_totp.pop(key, None)
            self._save_sessions()
            return None
        result = dict(session)
        result["hash"] = key
        return result

    def delete_session(self, token: str) -> None:
        key = sha256_hex(token or "")
        if self.sessions.pop(key, None) is not None:
            self.pending_totp.pop(key, None)
            self._save_sessions()

    def delete_other_sessions(self, keep_hash: str) -> None:
        self.sessions = {k: v for k, v in self.sessions.items() if k == keep_hash}
        self._save_sessions()

    # ------------------------------------------------------- bot root files
    def read_config(self) -> dict:
        data = read_json_file(self.root / "config.json", {})
        return data if isinstance(data, dict) else {}

    def write_config(self, config: dict) -> None:
        write_json(self.root / "config.json", config, 0o600)

    def read_afk(self) -> dict:
        data = read_json_file(self.root / "afk_data.json", {})
        merged = dict(DEFAULT_AFK)
        if isinstance(data, dict):
            merged.update({k: data[k] for k in DEFAULT_AFK if k in data})
        return merged

    def write_afk(self, data: dict) -> None:
        write_json(self.root / "afk_data.json", data, 0o600)

    def append_log_file(self, level: str, msg: str, ts: str = None) -> None:
        try:
            line = f"[{ts or time.strftime('%H:%M:%S')}] [{level}] {msg}\n"
            with open(self.root / "spyware.log", "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass

    def add_log(self, level: str, msg: str, ts: str = None):
        entry = {
            "ts": ts or time.strftime("%H:%M:%S"),
            "level": clean_text(level, 20) or "Info",
            "msg": clean_text(msg, 1000),
        }
        self.logs.append(entry)
        return entry

    def _seed_logs(self) -> None:
        path = self.root / "spyware.log"
        try:
            size = path.stat().st_size
            with open(path, "rb") as f:
                if size > 128 * 1024:
                    f.seek(size - 128 * 1024)
                raw = f.read().decode("utf-8", errors="replace")
            for line in raw.splitlines()[-MAX_LOGS:]:
                match = LOG_RE.match(line.strip())
                if match:
                    self.logs.append({
                        "ts": match.group(1),
                        "level": match.group(2),
                        "msg": match.group(3),
                    })
        except OSError:
            pass

    # ------------------------------------------------------------------ prefs
    def get_prefs(self) -> dict:
        prefs = dict(DEFAULT_PREFS)
        data = read_json_file(self.prefs_path, {})
        if isinstance(data, dict):
            for key in ("notify_dm", "notify_mention", "notify_keyword"):
                if key in data:
                    prefs[key] = bool(data[key])
            kws = data.get("keywords")
            if isinstance(kws, list):
                prefs["keywords"] = [str(k) for k in kws if isinstance(k, str) and k.strip()][:20]
        return prefs

    def update_prefs(self, payload: dict) -> dict:
        prefs = self.get_prefs()
        for key in ("notify_dm", "notify_mention", "notify_keyword"):
            if key in payload:
                if not isinstance(payload[key], bool):
                    raise ValueError("Invalid preference value.")
                prefs[key] = payload[key]
        if "keywords" in payload:
            raw = payload["keywords"]
            if isinstance(raw, str):
                items = raw.split(",")
            elif isinstance(raw, list):
                items = [str(item) for item in raw]
            else:
                raise ValueError("Invalid keyword list.")
            cleaned = []
            for item in items:
                word = " ".join(item.split()).strip()
                if not word:
                    continue
                if len(word) > 40:
                    raise ValueError("Keywords can be at most 40 characters.")
                if word.casefold() not in [c.casefold() for c in cleaned]:
                    cleaned.append(word)
            if len(cleaned) > 20:
                raise ValueError("Use at most 20 keywords.")
            prefs["keywords"] = cleaned
        write_json(self.prefs_path, prefs, 0o600)
        return prefs

    # ----------------------------------------------------------------- alerts
    def get_alerts(self, limit: int = MAX_ALERTS) -> list:
        data = read_json_file(self.alerts_path, [])
        if not isinstance(data, list):
            return []
        alerts = []
        for item in data[:limit]:
            if isinstance(item, dict) and "id" in item:
                alerts.append(item)
        return alerts

    def add_alert(self, kind: str, title: str, body: str) -> dict:
        alert = {
            "id": secrets.token_hex(6),
            "kind": kind,
            "title": clean_text(title, 120) or "Notification",
            "body": clean_text(body, 400),
            "ts": time.time(),
            "read": False,
        }
        alerts = self.get_alerts()
        alerts.insert(0, alert)
        del alerts[MAX_ALERTS:]
        write_json(self.alerts_path, alerts, 0o600)
        return alert

    def mark_alerts_read(self, ids=None) -> list:
        alerts = self.get_alerts()
        wanted = set(ids) if isinstance(ids, list) else None
        changed = False
        for alert in alerts:
            if (wanted is None or alert.get("id") in wanted) and not alert.get("read"):
                alert["read"] = True
                changed = True
        if changed:
            write_json(self.alerts_path, alerts, 0o600)
        return alerts

    # ---------------------------------------------------------- subscriptions
    def get_subscriptions(self) -> list:
        data = read_json_file(self.subscriptions_path, [])
        return [s for s in data if isinstance(s, dict) and s.get("endpoint")] if isinstance(data, list) else []

    def set_subscriptions(self, subscriptions: list) -> None:
        write_json(self.subscriptions_path, subscriptions[:MAX_SUBSCRIPTIONS], 0o600)

    def add_subscription(self, sub) -> int:
        if not isinstance(sub, dict):
            raise ValueError("Invalid subscription.")
        endpoint = sub.get("endpoint")
        keys = sub.get("keys")
        if not isinstance(endpoint, str) or not endpoint.startswith("https://") or len(endpoint) > 900:
            raise ValueError("Invalid push subscription.")
        try:
            from urllib.parse import urlparse

            parsed = urlparse(endpoint)
            host = (parsed.hostname or "").lower()
        except Exception:
            raise ValueError("Invalid push subscription.")
        if parsed.scheme != "https" or not push_host_allowed(host):
            raise ValueError("Unsupported push service.")
        if not isinstance(keys, dict):
            raise ValueError("Invalid push subscription.")
        p256dh = keys.get("p256dh")
        auth = keys.get("auth")
        if not all(isinstance(v, str) and 8 <= len(v) <= 200 for v in (p256dh, auth)):
            raise ValueError("Invalid push subscription.")
        subscriptions = [s for s in self.get_subscriptions() if s.get("endpoint") != endpoint]
        subscriptions.append({
            "endpoint": endpoint,
            "keys": {"p256dh": p256dh, "auth": auth},
            "added": time.time(),
        })
        if len(subscriptions) > MAX_SUBSCRIPTIONS:
            subscriptions = subscriptions[-MAX_SUBSCRIPTIONS:]
        self.set_subscriptions(subscriptions)
        return len(subscriptions)

    def remove_subscription(self, endpoint: str) -> int:
        subscriptions = self.get_subscriptions()
        kept = [s for s in subscriptions if s.get("endpoint") != endpoint]
        if len(kept) != len(subscriptions):
            self.set_subscriptions(kept)
        return len(kept)

    # ---------------------------------------------------------------- actions
    def apply_action(self, action: str, data: dict) -> dict:
        if action == "farm.toggle":
            enabled = self._bool(data, "enabled")
            config = self.read_config()
            if not config:
                raise ValueError("Bot config not found on this machine.")
            if enabled and not config.get("farm_channel_url"):
                raise ValueError("No farm channel is set. Use .setfarm in Discord first.")
            if bool(config.get("farm_enabled", False)) == enabled:
                return {"message": "No change.", "level": "Farm"}
            config["farm_enabled"] = enabled
            self.write_config(config)
            return {"message": "Farm enabled via console." if enabled else "Farm paused via console.", "level": "Farm"}

        if action == "roulette.toggle":
            enabled = self._bool(data, "enabled")
            config = self.read_config()
            if not config:
                raise ValueError("Bot config not found on this machine.")
            if enabled and not config.get("casino_channel_url"):
                raise ValueError("No casino channel is set. Start roulette once in Discord first.")
            if bool(config.get("auto_roulette_enabled", False)) == enabled:
                return {"message": "No change.", "level": "Casino"}
            config["auto_roulette_enabled"] = enabled
            self.write_config(config)
            return {"message": "Auto roulette enabled via console." if enabled else "Auto roulette stopped via console.", "level": "Casino"}

        if action == "farm.save":
            config = self.read_config()
            if not config:
                raise ValueError("Bot config not found on this machine.")
            limits = {"work_cooldown": (1, 1440), "slut_cooldown": (1, 1440), "crime_cooldown": (1, 1440)}
            for key, (lo, hi) in limits.items():
                if key in data:
                    config[key] = self._int(data, key, lo, hi)
            for key in ("slut_enabled", "crime_enabled", "auto_dep"):
                if key in data:
                    config[key] = self._bool(data, key)
            if "enabled" in data:
                enabled = self._bool(data, "enabled")
                if enabled and not config.get("farm_channel_url"):
                    raise ValueError("No farm channel is set. Use .setfarm in Discord first.")
                config["farm_enabled"] = enabled
            self.write_config(config)
            return {"message": "Farm settings saved.", "level": "Farm"}

        if action == "casino.save":
            config = self.read_config()
            if not config:
                raise ValueError("Bot config not found on this machine.")
            for key in ("auto_roulette_base_bet", "auto_roulette_max_bet"):
                if key in data:
                    value = data[key]
                    if isinstance(value, int) and not isinstance(value, bool):
                        value = str(value)
                    if not isinstance(value, str) or not re.fullmatch(r"[1-9]\d{0,8}", value.strip()):
                        raise ValueError("Bets must be whole numbers between 1 and 999,999,999.")
                    config[key] = value.strip()
            if "enabled" in data:
                enabled = self._bool(data, "enabled")
                if enabled and not config.get("casino_channel_url"):
                    raise ValueError("No casino channel is set. Start roulette once in Discord first.")
                config["auto_roulette_enabled"] = enabled
            self.write_config(config)
            return {"message": "Casino settings saved.", "level": "Casino"}

        if action == "afk.toggle":
            enabled = self._bool(data, "enabled")
            afk = self.read_afk()
            if bool(afk.get("enabled", False)) == enabled:
                return {"message": "No change.", "level": "System"}
            afk["enabled"] = enabled
            self.write_afk(afk)
            return {
                "message": "AFK mode enabled via console." if enabled else "AFK mode disabled via console.",
                "level": "System",
            }

        if action == "afk.save":
            afk = self.read_afk()
            if "enabled" in data:
                afk["enabled"] = self._bool(data, "enabled")
            for key in ("dm_reply", "ping_reply"):
                if key in data:
                    afk[key] = self._bool(data, key)
            if "message" in data:
                message = clean_text(data.get("message"), 200)
                if not message:
                    message = "I'm currently AFK"
                afk["message"] = message
            self.write_afk(afk)
            return {"message": "Presence settings saved.", "level": "System"}

        raise ValueError("Unknown action.")

    @staticmethod
    def _bool(data: dict, key: str) -> bool:
        if key not in data or not isinstance(data[key], bool):
            raise ValueError("Invalid value.")
        return data[key]

    @staticmethod
    def _int(data: dict, key: str, lo: int, hi: int) -> int:
        value = data.get(key)
        if isinstance(value, bool) or value is None:
            raise ValueError("Invalid number.")
        if isinstance(value, str) and value.strip().isdigit():
            value = int(value.strip())
        if not isinstance(value, int) or not (lo <= value <= hi):
            raise ValueError(f"Value must be between {lo} and {hi}.")
        return value
