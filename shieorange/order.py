"""Keep the Telegram delivery order through command handling and first-message selection."""

import asyncio
from contextlib import asynccontextmanager
from typing import Any, Awaitable
from weakref import WeakValueDictionary

from telegram import Update
from telegram.ext import BaseUpdateProcessor


class MessageOrder(BaseUpdateProcessor):
    def __init__(self) -> None:
        super().__init__(max_concurrent_updates=32)
        self._locks: WeakValueDictionary[tuple[int, int], asyncio.Lock] = WeakValueDictionary()
        self._active: dict[asyncio.Task, asyncio.Lock] = {}

    async def initialize(self) -> None:
        pass

    async def shutdown(self) -> None:
        pass

    @asynccontextmanager
    async def turn(self, msg):
        task = asyncio.current_task()
        # The handler can also be called directly, outside the Telegram dispatcher.
        if not msg or task in self._active or not msg.chat:
            yield
            return
        sender = msg.sender_chat or msg.from_user or msg.chat
        key = (msg.chat.id, sender.id)
        lock = self._locks.setdefault(key, asyncio.Lock())
        await lock.acquire()
        self._active[task] = lock
        try:
            yield
        finally:
            self.release()

    def release(self) -> None:
        # Release before CAS / inference so subsequent hard rules need not wait for the model.
        lock = self._active.pop(asyncio.current_task(), None)
        if lock is not None:
            lock.release()

    async def do_process_update(self, update: object, coroutine: Awaitable[Any]) -> None:
        msg = (update.message or update.edited_message) if isinstance(update, Update) else None
        async with self.turn(msg):
            await coroutine
