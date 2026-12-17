"""Selfbot-side bridge to the local SPYWARE console daemon.

The bot does not host the website. It sends logs, heartbeats and incoming
message events to the console via localhost using a shared internal token.
If the console is not installed or not running, every call fails silently.
"""

import asyncio
import json
import os
from pathlib import Path

import aiohttp

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "console" / "data"
TOKEN_FILE = DATA_DIR / "internal_token"
PREFS_FILE = DATA_DIR / "prefs.json"
BASE_URL = os.environ.get("SPYWARE_CONSOLE_URL", "http://127.0.0.1:8080").rstrip("/")

_queue = None
_worker_task = None
_session = None
_loop = None
_token_cache = {"mtime": None, "value": None}
_prefs_cache = {"mtime": None, "value": None}


def _token():
    try:
        stat = TOKEN_FILE.stat()
    except OSError:
        return None
    if _token_cache["mtime"] != stat.st_mtime_ns:
        try:
            _token_cache["value"] = TOKEN_FILE.read_text(encoding="utf-8").strip()
            _token_cache["mtime"] = stat.st_mtime_ns
        except OSError:
            return None
    return _token_cache["value"] or None


def _prefs():
    try:
        stat = PREFS_FILE.stat()
    except OSError:
        return None
    if _prefs_cache["mtime"] != stat.st_mtime_ns:
        try:
            _prefs_cache["value"] = json.loads(PREFS_FILE.read_text(encoding="utf-8"))
            _prefs_cache["mtime"] = stat.st_mtime_ns
        except Exception:
            return _prefs_cache["value"] if isinstance(_prefs_cache["value"], dict) else None
    value = _prefs_cache["value"]
    return value if isinstance(value, dict) else None


async def _get_session():
    global _session
    if _session is None or _session.closed:
        _session = aiohttp.ClientSession()
    return _session


async def _worker():
    while True:
        path, payload = await _queue.get()
        token = _token()
        if not token:
            continue
        try:
            session = await _get_session()
            async with session.post(
                BASE_URL + path,
                json=payload,
                headers={"X-Internal-Token": token},
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                await resp.read()
        except asyncio.CancelledError:
            raise
        except Exception:
            continue


def _ensure_worker() -> bool:
    global _queue, _worker_task, _loop
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return False
    if _loop is not loop:
        _loop = loop
        _queue = asyncio.Queue(maxsize=300)
        _worker_task = None
    if _worker_task is None or _worker_task.done():
        _worker_task = loop.create_task(_worker())
    return True


def _enqueue(path: str, payload: dict) -> bool:
    if not _ensure_worker():
        return False
    try:
        _queue.put_nowait((path, payload))
        return True
    except asyncio.QueueFull:
        return False


def emit_log(level, msg):
    """Forwards a bot log line to the console. Safe to call from sync code."""
    try:
        _enqueue("/api/internal/log", {"level": str(level)[:20], "msg": str(msg)[:1000]})
    except Exception:
        pass


def handle_message(message, my_id):
    """Classifies an incoming Discord message and forwards it to the console."""
    try:
        if message.author.id == my_id or getattr(message.author, "bot", False):
            return
        prefs = _prefs() or {
            "notify_dm": True,
            "notify_mention": True,
            "notify_keyword": True,
            "keywords": [],
        }
        content = message.content or ""
        if not content:
            if getattr(message, "attachments", None) or getattr(message, "stickers", None):
                content = "[attachment]"
            else:
                return

        is_dm = message.guild is None
        mentioned = (not is_dm) and (
            f"<@{my_id}>" in content or f"<@!{my_id}>" in content
        )
        keywords = [k for k in (prefs.get("keywords") or []) if isinstance(k, str) and k.strip()]
        low = content.casefold()
        keyword_hit = bool(prefs.get("notify_keyword", True)) and any(
            k.casefold() in low for k in keywords
        )

        kind = None
        if is_dm and prefs.get("notify_dm", True):
            kind = "dm"
        elif mentioned and prefs.get("notify_mention", True):
            kind = "mention"
        elif keyword_hit:
            kind = "keyword"
        if not kind:
            return

        author = getattr(message.author, "name", None) or "unknown"
        where = ""
        guild = getattr(message, "guild", None)
        if guild is not None:
            channel_name = getattr(message.channel, "name", None) or "channel"
            where = f"{getattr(guild, 'name', '')} / #{channel_name}"
        _enqueue(
            "/api/internal/incoming",
            {
                "kind": kind,
                "author": str(author)[:60],
                "content": content[:400],
                "where": where[:80],
            },
        )
    except Exception:
        pass


async def heartbeat_loop(is_ready):
    """Tells the console every 15 seconds whether the Discord client is ready."""
    while True:
        try:
            token = _token()
            if token:
                session = await _get_session()
                async with session.post(
                    BASE_URL + "/api/internal/heartbeat",
                    json={"ready": bool(is_ready())},
                    headers={"X-Internal-Token": token},
                    timeout=aiohttp.ClientTimeout(total=4),
                ) as resp:
                    await resp.read()
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        await asyncio.sleep(15)


async def close():
    global _session, _worker_task
    if _worker_task is not None and not _worker_task.done():
        _worker_task.cancel()
    _worker_task = None
    if _session is not None and not _session.closed:
        await _session.close()
    _session = None
