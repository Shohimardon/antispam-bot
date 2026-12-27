"""Bounded concurrency, load detection and IO helpers for PTB 21.10."""
import asyncio
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
import logging
import time

from aiolimiter import AsyncLimiter
from telegram.error import RetryAfter
from telegram.ext import BaseRateLimiter, BaseUpdateProcessor

log = logging.getLogger(__name__)


class KeyedLocks:
    def __init__(self):
        self.entries = {}

    @asynccontextmanager
    async def hold(self, key):
        entry = self.entries.setdefault(key, [asyncio.Lock(), 0])
        entry[1] += 1
        try:
            async with entry[0]:
                yield
        finally:
            entry[1] -= 1
            if not entry[1]:
                self.entries.pop(key, None)


class Activity:
    def __init__(self, threshold=20, window=5, hold=60, clock=time.monotonic):
        self.threshold, self.window, self.hold, self.clock = threshold, window, hold, clock
        self.chats = OrderedDict()
        self.global_window = deque(maxlen=threshold * 3)
        self.global_until = 0
        self.manual = {}
        self.seen = OrderedDict()

    def observe(self, update):
        # Count new human/group messages once, including retries of the same update.
        msg = getattr(update, "message", None)
        chat = getattr(update, "effective_chat", None)
        if not msg or not chat or chat.type not in ("group", "supergroup"):
            return
        if not (msg.text or msg.caption or msg.photo or msg.document or msg.video
                or msg.animation or msg.voice or msg.audio or msg.sticker):
            return
        uid = getattr(update, "update_id", None)
        if uid in self.seen:
            return
        self.seen[uid] = True
        if len(self.seen) > 8192:
            self.seen.popitem(last=False)
        now = self.clock()
        stamps, until = self.chats.setdefault(chat.id, (deque(maxlen=self.threshold), 0))
        while stamps and now - stamps[0] >= self.window:
            stamps.popleft()
        stamps.append(now)
        if len(stamps) >= self.threshold:
            if now >= until:
                log.info("ТУРБО | включён автоматически | чат=%s", chat.id)
            until = now + self.hold
        self.chats[chat.id] = (stamps, until)
        self.chats.move_to_end(chat.id)
        if len(self.chats) > 2048:
            self.chats.popitem(last=False)
        while self.global_window and now - self.global_window[0] >= self.window:
            self.global_window.popleft()
        self.global_window.append(now)
        if len(self.global_window) == self.global_window.maxlen:
            self.global_until = now + self.hold

    def turbo(self, chat_id=None):
        now = self.clock()
        if chat_id is not None:
            mode = self.manual.get(chat_id)
            if mode and mode[1] > now:
                return mode[0]
            self.manual.pop(chat_id, None)
            return self.global_until > now or self.chats.get(chat_id, (None, 0))[1] > now
        return (self.global_until > now
                or any(state[1] > now and self.turbo(chat) for chat, state in self.chats.items())
                or any(on and until > now for on, until in self.manual.values()))

    def set_mode(self, chat_id, mode):
        if mode == "auto":
            self.manual.pop(chat_id, None)
        else:
            if len(self.manual) >= 2048 and chat_id not in self.manual:
                self.manual.pop(next(iter(self.manual)))
            self.manual[chat_id] = (mode == "on", self.clock() + 600)


class AdaptiveProcessor(BaseUpdateProcessor):
    def __init__(self, activity, normal=8, turbo=32):
        super().__init__(turbo * 2)
        self.activity, self.normal, self.turbo_limit = activity, normal, turbo
        self.running = 0
        self.completed = 0
        self.locks = KeyedLocks()
        self.condition = asyncio.Condition()

    async def initialize(self):
        pass

    async def shutdown(self):
        pass

    async def do_process_update(self, update, coroutine):
        consumed = False
        self.activity.observe(update)
        chat = getattr(update, "effective_chat", None)
        msg = getattr(update, "effective_message", None)
        user = getattr(msg, "sender_chat", None) or getattr(update, "effective_user", None)
        key = (getattr(chat, "id", None), getattr(user, "id", None))
        try:
            # One participant stays ordered; different participants may run together.
            async with self.locks.hold(key):
                async with self.condition:
                    self.condition.notify_all()
                    await self.condition.wait_for(lambda: self.running < (
                        self.turbo_limit if self.activity.turbo() else self.normal))
                    self.running += 1
                try:
                    consumed = True
                    await coroutine
                finally:
                    async with self.condition:
                        self.running -= 1
                        self.completed += 1
                        self.condition.notify_all()
        finally:
            if not consumed and hasattr(coroutine, "close"):
                coroutine.close()


class AdminCache:
    """One single-flight admin list request per chat per minute, not per message."""
    def __init__(self, ttl=60, clock=time.monotonic):
        self.ttl, self.clock = ttl, clock
        self.cache = OrderedDict()
        self.locks = KeyedLocks()
        self.fail_until = {}
        self.versions = {}

    def invalidate(self, chat_id):
        self.cache.pop(chat_id, None)
        self.fail_until.pop(chat_id, None)
        # Invalidate an in-flight snapshot too.
        if chat_id in self.locks.entries:
            self.versions[chat_id] = self.versions.get(chat_id, 0) + 1

    async def get(self, bot, chat_id):
        async with self.locks.hold(chat_id):
            now = self.clock()
            cached = self.cache.get(chat_id)
            if cached and cached[0] > now:
                return cached[1]
            if self.fail_until.get(chat_id, 0) > now:
                return None
            generation = self.versions.get(chat_id, 0)
            try:
                members = await bot.get_chat_administrators(chat_id)
            except Exception as exc:
                self.versions.pop(chat_id, None)
                if len(self.fail_until) >= 2048:
                    self.fail_until.pop(next(iter(self.fail_until)))
                self.fail_until[chat_id] = self.clock() + 1
                log.warning("Права | повторная проверка отложена | чат=%s | %s", chat_id, exc)
                return None
            if generation != self.versions.get(chat_id, 0):
                self.versions.pop(chat_id, None)
                return None
            result = {member.user.id: member for member in members}
            self.cache[chat_id] = (self.clock() + self.ttl, result)
            self.cache.move_to_end(chat_id)
            self.fail_until.pop(chat_id, None)
            if len(self.cache) > 2048:
                self.cache.popitem(last=False)
            return result


class ModerationLimiter(BaseRateLimiter):
    """Keep outbound-message limits away from admin reads and moderation calls."""
    def __init__(self):
        self.outbound = AsyncLimiter(25, 1)
        self.other = AsyncLimiter(30, 1)
        self.groups = OrderedDict()
        self.cooldowns = OrderedDict()
        self.network = asyncio.Semaphore(40)

    async def initialize(self):
        pass

    async def shutdown(self):
        pass

    async def process_request(self, callback, args, kwargs, endpoint, data, rate_limit_args):
        chat = data.get("chat_id")
        outbound = endpoint.startswith(("send", "copy", "forward", "editMessage"))
        is_group = isinstance(chat, int) and chat < 0 or isinstance(chat, str)
        limiter = None
        if outbound and is_group:
            limiter = self.groups.setdefault(chat, AsyncLimiter(18, 60))
            self.groups.move_to_end(chat)
            # Never evict active/waiting buckets: that would reset their quota.
            if len(self.groups) > 2048:
                for key, bucket in list(self.groups.items()):
                    if key != chat and bucket.has_capacity(bucket.max_rate):
                        self.groups.pop(key, None)
                        break
        cooldown_key = (chat, outbound)
        for attempt in range(3):
            delay = self.cooldowns.get(cooldown_key, 0) - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)
            if limiter:
                await limiter.acquire()
            await (self.outbound if outbound else self.other).acquire()
            try:
                async with self.network:
                    return await callback(*args, **kwargs)
            except RetryAfter as exc:
                seconds = exc.retry_after
                if hasattr(seconds, "total_seconds"):
                    seconds = seconds.total_seconds()
                self.cooldowns[cooldown_key] = time.monotonic() + seconds + 0.1
                self.cooldowns.move_to_end(cooldown_key)
                if len(self.cooldowns) > 4096:
                    for key, until in list(self.cooldowns.items()):
                        if until <= time.monotonic():
                            self.cooldowns.pop(key, None)
                if attempt == 2:
                    raise


class StateWriter:
    """Immutable JSON snapshots, coalesced writes on a single background writer."""
    def __init__(self, write_batch):
        self.write_batch = write_batch
        self.pending = {}
        self.task = None
        self.lock = asyncio.Lock()
        self.event = asyncio.Event()
        self.closing = False

    def start(self):
        self.task = asyncio.create_task(self.run())

    def put(self, key, payload):
        self.pending[key] = payload
        self.event.set()

    async def flush(self):
        async with self.lock:
            batch, self.pending = self.pending, {}
            if not batch:
                return True
            try:
                success = await asyncio.to_thread(self.write_batch, batch)
            except Exception:
                log.exception("SQLite | запись не выполнена")
                success = False
            if not success:
                for key, payload in batch.items():
                    self.pending.setdefault(key, payload)
            return success

    async def run(self):
        while not self.closing:
            await self.event.wait()
            self.event.clear()
            await asyncio.sleep(0.25)
            if not await self.flush():
                await asyncio.sleep(1)
                self.event.set()

    async def close(self):
        self.closing = True
        self.event.set()
        if self.task:
            # Do not cancel to_thread halfway through a transaction.
            await self.task
        if not await self.flush():
            log.error("SQLite | при остановке остались несохранённые данные: %s", list(self.pending))


class DeferredUpdates:
    """Bounded retries when admin status is unknown; resubmit via the processor."""
    def __init__(self, maximum=256, clock=time.monotonic):
        self.maximum, self.clock = maximum, clock
        self.pending = {}
        self.attempts = OrderedDict()

    def defer(self, update):
        key = update.update_id
        if key in self.pending:
            return True
        attempt = self.attempts.get(key, (0, 0))[0] + 1
        if attempt > 3 or len(self.pending) >= self.maximum:
            log.error("Модерация | повтор не запланирован | обновление=%s попытка=%s очередь=%s",
                      key, attempt, len(self.pending))
            return False
        self.attempts[key] = (attempt, self.clock())
        self.attempts.move_to_end(key)
        if len(self.attempts) > 4096:
            self.attempts.popitem(last=False)
        self.pending[key] = (self.clock() + (1, 3, 10)[attempt - 1], update)
        return True

    def drain(self, queue):
        now = self.clock()
        for key, (due, update) in list(self.pending.items()):
            if due <= now:
                try:
                    queue.put_nowait(update)
                except asyncio.QueueFull:
                    break
                self.pending.pop(key, None)
        for key, (_, stamp) in list(self.attempts.items()):
            if now - stamp > 120:
                self.attempts.pop(key, None)


class Notices:
    """At most one queued notice per chat; never blocks spam deletion."""
    def __init__(self, activity, maximum=256):
        self.activity, self.maximum = activity, maximum
        self.pending = OrderedDict()
        self.event = asyncio.Event()
        self.tasks = []

    def put(self, context, chat_id, body):
        if self.activity.turbo(chat_id):
            return
        self.pending[chat_id] = (context, body)
        self.pending.move_to_end(chat_id)
        if len(self.pending) > self.maximum:
            self.pending.popitem(last=False)
        self.event.set()

    def start(self, sender):
        self.tasks = [asyncio.create_task(self.run(sender)) for _ in range(2)]

    async def run(self, sender):
        while True:
            await self.event.wait()
            if not self.pending:
                self.event.clear()
                continue
            chat_id, (context, body) = self.pending.popitem(last=False)
            if not self.pending:
                self.event.clear()
            if self.activity.turbo(chat_id):
                continue
            try:
                async with asyncio.timeout(8):
                    await sender(context, chat_id, body)
            except Exception as exc:
                log.warning("Уведомление | пропущено | чат=%s | %s", chat_id, exc)

    async def close(self):
        for task in self.tasks:
            task.cancel()
        if self.tasks:
            await asyncio.gather(*self.tasks, return_exceptions=True)
        self.pending.clear()
