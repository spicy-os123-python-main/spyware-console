"""Web Push delivery (VAPID) for the SPYWARE console."""

import asyncio
import json
import logging
import os

from cryptography.hazmat.primitives import serialization

from .store import b64url_encode, write_json

log = logging.getLogger("console.push")
VAPID_SUBJECT = "mailto:admin@localhost"


class PushManager:
    """Creates the VAPID key pair once and sends encrypted Web Push messages."""

    def __init__(self, store):
        self.store = store
        self.key_path = store.data / "vapid_private.pem"
        self.meta_path = store.data / "vapid.json"
        self.public_key = self._ensure_keys()

    def _ensure_keys(self) -> str:
        meta = {}
        if self.meta_path.exists():
            try:
                meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
            except Exception:
                meta = {}
        if self.key_path.exists() and isinstance(meta.get("public_key"), str) and meta["public_key"]:
            return meta["public_key"]

        from py_vapid import Vapid

        vapid = Vapid()
        vapid.generate_keys()
        vapid.save_key(str(self.key_path))
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        raw = vapid.public_key.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        public_key = b64url_encode(raw)
        write_json(self.meta_path, {"public_key": public_key}, 0o600)
        return public_key

    def _send_one(self, subscription: dict, payload_json: str) -> str:
        from pywebpush import WebPushException, webpush

        try:
            webpush(
                subscription_info={
                    "endpoint": subscription["endpoint"],
                    "keys": subscription["keys"],
                },
                data=payload_json,
                vapid_private_key=str(self.key_path),
                vapid_claims={"sub": VAPID_SUBJECT},
                ttl=3600,
                timeout=10,
            )
            return "ok"
        except WebPushException as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status in (404, 410):
                return "gone"
            log.warning("Push delivery failed with status %s", status)
            return "error"
        except Exception as exc:  # pragma: no cover - network failures vary
            log.warning("Push delivery error: %s", exc)
            return "error"

    async def send_all(self, payload: dict):
        """Sends a payload to every subscribed device. Returns (sent, failed, removed)."""
        subscriptions = self.store.get_subscriptions()
        if not subscriptions:
            return 0, 0, 0
        payload_json = json.dumps(payload, separators=(",", ":"))
        results = await asyncio.gather(
            *(asyncio.to_thread(self._send_one, sub, payload_json) for sub in subscriptions)
        )
        sent = failed = removed = 0
        kept = []
        for sub, result in zip(subscriptions, results):
            if result == "ok":
                sent += 1
                kept.append(sub)
            elif result == "gone":
                removed += 1
            else:
                failed += 1
                kept.append(sub)
        if removed:
            self.store.set_subscriptions(kept)
        return sent, failed, removed
