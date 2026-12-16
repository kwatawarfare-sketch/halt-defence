"""Telegram reader (stub): passive, read-only monitoring of PUBLIC channels.

Needs a dedicated research account registered to Blackhalt (never a fake persona). Credentials come
from https://my.telegram.org and are supplied by the owner later:

    TG_API_ID, TG_API_HASH, TG_SESSION (path to the Telethon session file)
    TG_CHANNELS   comma-separated public channel usernames
    TG_LEGAL_BASIS  recorded in the audit log (required)

Hard rule: this module only calls read methods (get_entity, iter_messages). It never joins private
groups by invite, never sends messages, never reacts, never contacts sellers.

    pip install telethon
"""
from __future__ import annotations

import os
from collections.abc import Iterator

from collectors.base import Collector

FORBIDDEN = ("send_message", "send_file", "forward_messages", "send_reaction", "edit_message")


class TelegramReader(Collector):
    kind = "telegram"
    name = "telegram-public"
    min_interval_s = 3.0

    def __init__(self, limit_per_channel: int = 200, **kw):
        super().__init__(legal_basis=os.environ.get("TG_LEGAL_BASIS", ""), **kw)
        self.channels = [c.strip().lstrip("@") for c in os.environ.get("TG_CHANNELS", "").split(",") if c.strip()]
        self.limit = limit_per_channel
        self.enabled = all(os.environ.get(k) for k in ("TG_API_ID", "TG_API_HASH", "TG_SESSION")) and bool(self.channels)

    def fetch(self) -> Iterator[dict]:
        from telethon.sync import TelegramClient  # imported lazily: optional dependency

        with TelegramClient(os.environ["TG_SESSION"], int(os.environ["TG_API_ID"]), os.environ["TG_API_HASH"]) as client:
            for name in FORBIDDEN:      # belt and braces: make write methods unusable
                setattr(client, name, _blocked)
            for ch in self.channels:
                self.throttle()
                entity = client.get_entity(ch)
                for msg in client.iter_messages(entity, limit=self.limit):
                    if not msg.message:
                        continue
                    yield {"text": msg.message, "url": f"https://t.me/{ch}/{msg.id}",
                           "author": f"@{ch}", "observed_at": msg.date.isoformat() if msg.date else None,
                           "meta": {"channel": ch, "views": getattr(msg, "views", None)}}


def _blocked(*_a, **_k):
    raise PermissionError("Halt Defence collectors are read-only")
