"""Offline concurrency and load regressions; no Telegram network access."""
import asyncio
import json
import logging
from pathlib import Path
import sqlite3
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from telegram import Update, User
from telegram.error import RetryAfter, TimedOut

from test_trusted_bots import BotFixture
from turbo_runtime import (
    Activity, AdaptiveProcessor, AdminCache, DeferredUpdates, ModerationLimiter,
    Notices, StateWriter,
)


def activity_update(i, chat_id=-1001, user_id=None):
    message = SimpleNamespace(
        text="Javob", caption=None, photo=(), document=None, video=None,
        animation=None, voice=None, audio=None, sticker=None, sender_chat=None)
    return SimpleNamespace(
        update_id=i, message=message, effective_message=message,
        effective_chat=SimpleNamespace(id=chat_id, type="supergroup"),
        effective_user=SimpleNamespace(id=user_id if user_id is not None else i))


class RuntimeTests(unittest.IsolatedAsyncioTestCase):
    def test_turbo_enters_on_burst_and_expires(self):
        clock = [0.0]
        activity = Activity(clock=lambda: clock[0])
        for i in range(19):
            activity.observe(activity_update(i))
        self.assertFalse(activity.turbo(-1001))
        activity.observe(activity_update(19))
        self.assertTrue(activity.turbo(-1001))
        clock[0] = 59
        self.assertTrue(activity.turbo(-1001))
        clock[0] = 61
        self.assertFalse(activity.turbo(-1001))

    def test_duplicate_updates_do_not_trigger_turbo(self):
        activity = Activity()
        for _ in range(30):
            activity.observe(activity_update(1))
        self.assertFalse(activity.turbo())

    def test_manual_mode_expires_and_auto_can_be_restored(self):
        clock = [0.0]
        activity = Activity(clock=lambda: clock[0])
        activity.set_mode(-1001, "on")
        self.assertTrue(activity.turbo(-1001))
        activity.set_mode(-1001, "off")
        self.assertFalse(activity.turbo(-1001))
        activity.set_mode(-1001, "auto")
        self.assertNotIn(-1001, activity.manual)
        activity.set_mode(-1001, "on")
        clock[0] = 601
        self.assertFalse(activity.turbo(-1001))

    async def test_adaptive_parallelism_rises_but_stays_bounded(self):
        processor = AdaptiveProcessor(Activity(threshold=5), normal=2, turbo=8)
        active = peak = 0

        async def handler():
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.005)
            active -= 1

        await asyncio.gather(*(processor.process_update(activity_update(i), handler()) for i in range(40)))
        self.assertGreater(peak, 2)
        self.assertLessEqual(peak, 8)
        self.assertEqual(processor.completed, 40)
        self.assertFalse(processor.locks.entries)

    async def test_normal_parallelism_stays_at_normal_limit(self):
        processor = AdaptiveProcessor(Activity(threshold=200), normal=2, turbo=8)
        active = peak = 0

        async def handler():
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.005)
            active -= 1

        await asyncio.gather(*(processor.process_update(activity_update(i), handler()) for i in range(10)))
        self.assertEqual(peak, 2)

    async def test_messages_from_one_participant_keep_order(self):
        processor = AdaptiveProcessor(Activity(), normal=4, turbo=8)
        events = []

        async def handler(i):
            events.append((i, "start"))
            await asyncio.sleep(0.003)
            events.append((i, "end"))

        await asyncio.gather(*(processor.process_update(
            activity_update(i, user_id=99), handler(i)) for i in range(12)))
        self.assertEqual(events, [(i, event) for i in range(12) for event in ("start", "end")])
        self.assertFalse(processor.locks.entries)

    async def test_admin_snapshot_is_single_flight_and_invalidated(self):
        member = SimpleNamespace(user=SimpleNamespace(id=99))

        async def fetch(chat):
            await asyncio.sleep(0.01)
            return [member]

        bot = SimpleNamespace(get_chat_administrators=AsyncMock(side_effect=fetch))
        cache = AdminCache()
        results = await asyncio.gather(*(cache.get(bot, -1001) for _ in range(64)))
        self.assertEqual(bot.get_chat_administrators.await_count, 1)
        self.assertTrue(all(99 in result for result in results))
        cache.invalidate(-1001)
        await cache.get(bot, -1001)
        self.assertEqual(bot.get_chat_administrators.await_count, 2)

    async def test_inflight_admin_snapshot_cannot_undo_invalidation(self):
        started, release = asyncio.Event(), asyncio.Event()

        async def fetch(chat):
            started.set()
            await release.wait()
            return []

        cache = AdminCache()
        task = asyncio.create_task(cache.get(SimpleNamespace(
            get_chat_administrators=fetch), -1001))
        await started.wait()
        cache.invalidate(-1001)
        release.set()
        self.assertIsNone(await task)
        self.assertNotIn(-1001, cache.cache)

    async def test_admin_failure_has_backoff_instead_of_one_request_per_message(self):
        bot = SimpleNamespace(get_chat_administrators=AsyncMock(side_effect=TimedOut()))
        cache = AdminCache()
        result = await asyncio.gather(*(cache.get(bot, -1001) for _ in range(40)))
        self.assertEqual(bot.get_chat_administrators.await_count, 1)
        self.assertTrue(all(item is None for item in result))

    async def test_saturated_notice_bucket_does_not_delay_moderation(self):
        limiter = ModerationLimiter()
        callback = AsyncMock(return_value=True)
        data = {"chat_id": -1001}
        for _ in range(18):
            await limiter.process_request(callback, (), {}, "sendMessage", data, None)
        waiting_notice = asyncio.create_task(limiter.process_request(
            callback, (), {}, "sendMessage", data, None))
        await asyncio.sleep(0)
        self.assertFalse(waiting_notice.done())
        try:
            await asyncio.wait_for(limiter.process_request(
                callback, (), {}, "deleteMessage", data, None), timeout=0.5)
            await asyncio.wait_for(limiter.process_request(
                callback, (), {}, "getChatAdministrators", data, None), timeout=0.5)
        finally:
            waiting_notice.cancel()
            await asyncio.gather(waiting_notice, return_exceptions=True)

    async def test_twenty_one_admin_reads_have_no_group_message_quota(self):
        limiter = ModerationLimiter()
        callback = AsyncMock(return_value=True)
        started = time.monotonic()
        for _ in range(21):
            await limiter.process_request(callback, (), {}, "getChatMember", {"chat_id": -1001}, None)
        self.assertLess(time.monotonic() - started, 0.5)

    async def test_rate_limiter_retries_retryafter(self):
        limiter = ModerationLimiter()
        callback = AsyncMock(side_effect=[RetryAfter(0), True])
        self.assertTrue(await limiter.process_request(
            callback, (), {}, "deleteMessage", {"chat_id": -1001}, None))
        self.assertEqual(callback.await_count, 2)

    async def test_slow_state_disk_does_not_block_event_loop(self):
        writes = []
        disk_started = threading.Event()

        def write(batch):
            disk_started.set()
            time.sleep(0.08)
            writes.append(batch)
            return True

        writer = StateWriter(write)
        writer.put("state", '{"count":1}')
        flush = asyncio.create_task(writer.flush())
        while not disk_started.is_set():
            await asyncio.sleep(0.001)
        ticks = 0
        while not flush.done():
            await asyncio.sleep(0.002)
            ticks += 1
        self.assertGreater(ticks, 5)
        self.assertTrue(await flush)
        self.assertEqual(writes, [{"state": '{"count":1}'}])

    async def test_writer_failure_keeps_newest_snapshot_and_shutdown_flushes(self):
        stored = {}
        calls = 0
        writer = None

        def write(batch):
            nonlocal calls
            calls += 1
            if calls == 1:
                return False
            stored.update(batch)
            return True

        writer = StateWriter(write)
        writer.put("state", "old")
        self.assertFalse(await writer.flush())
        writer.put("state", "new")
        await writer.close()
        self.assertEqual(stored, {"state": "new"})

    def test_deferred_queue_is_bounded_and_stops_after_three_retries(self):
        clock = [0.0]
        deferred = DeferredUpdates(maximum=1, clock=lambda: clock[0])
        first, second = activity_update(1), activity_update(2)
        queue = asyncio.Queue()
        self.assertTrue(deferred.defer(first))
        self.assertFalse(deferred.defer(second))
        for i in range(3):
            clock[0] += 20
            deferred.drain(queue)
            self.assertEqual(queue.get_nowait().update_id, 1)
            self.assertEqual(deferred.defer(first), i < 2)
        self.assertFalse(deferred.pending)

    def test_notice_queue_suppresses_turbo_and_coalesces_normal_chat(self):
        activity = Activity()
        notices = Notices(activity, maximum=2)
        notices.put(None, -1001, "old")
        notices.put(None, -1001, "new")
        self.assertEqual(len(notices.pending), 1)
        self.assertEqual(notices.pending[-1001][1], "new")
        activity.set_mode(-1002, "on")
        notices.put(None, -1002, "should not queue")
        self.assertNotIn(-1002, notices.pending)


class BotTurboTests(BotFixture, unittest.IsolatedAsyncioTestCase):
    async def route(self, update):
        from telegram.ext import ApplicationHandlerStop
        try:
            await self.bot.handle_bot_message(update, self.context)
        except ApplicationHandlerStop:
            return
        await self.bot.handle_text(update, self.context)

    async def test_lesson_480_messages_does_not_freeze_group(self):
        async def admins(chat):
            await asyncio.sleep(0.01)
            return [SimpleNamespace(user=User(999, "Moderator", True), status="administrator",
                                    can_delete_messages=True, can_restrict_members=True)]

        self.api.get_chat_administrators.side_effect = admins
        processor = AdaptiveProcessor(self.bot.ACTIVITY)
        started = time.monotonic()
        with patch.object(self.bot, "trigger_raid_lock", new_callable=AsyncMock) as raid:
            updates = [Update(i + 1, message=self.message(
                message_id=i + 1, from_user=User(20000 + i % 120, "Student", False),
                text="Javob 42")) for i in range(480)]
            await asyncio.gather(*(processor.process_update(update, self.route(update)) for update in updates))
        elapsed = time.monotonic() - started
        self.assertTrue(self.bot.ACTIVITY.turbo(self.chat.id))
        raid.assert_not_awaited()
        self.api.delete_message.assert_not_awaited()
        self.api.ban_chat_member.assert_not_awaited()
        self.assertEqual(self.api.get_chat_administrators.await_count, 1)
        self.assertEqual(processor.completed, 480)
        print(f"\nLesson simulation: 480 messages / 120 participants; {elapsed:.3f}s; "
              "1 admin snapshot; 0 freezes; 0 deletions.")

    async def test_spam_is_deleted_during_turbo_with_no_inline_notice(self):
        self.bot.ACTIVITY.set_mode(self.chat.id, "on")
        await self.dispatch(self.message(text="Advertisement", via_bot=self.source("Milliydaman_bot")))
        self.api.delete_message.assert_awaited_once()
        self.api.ban_chat_member.assert_awaited_once()

    async def test_spam_is_deleted_among_many_simultaneous_lesson_messages(self):
        processor = AdaptiveProcessor(self.bot.ACTIVITY)
        updates = []
        for i in range(208):
            extra = {"via_bot": self.source("Milliydaman_bot")} if i % 26 == 0 else {}
            updates.append(Update(i + 1000, message=self.message(
                message_id=i + 1000, from_user=User(30000 + i, "Student", False),
                text="Reklama" if extra else "Javob 42", **extra)))
        await asyncio.gather(*(processor.process_update(update, self.route(update)) for update in updates))
        self.assertEqual(self.api.delete_message.await_count, 8)
        self.assertEqual(self.api.ban_chat_member.await_count, 8)
        self.assertEqual(self.api.get_chat_administrators.await_count, 1)
        self.assertTrue(self.bot.ACTIVITY.turbo(self.chat.id))

    async def test_unknown_rights_are_retried_and_ad_is_then_deleted(self):
        clock = [0.0]
        self.bot.ADMIN_CACHE = AdminCache(clock=lambda: clock[0])
        self.bot.DEFERRED = DeferredUpdates(clock=lambda: clock[0])
        members = self.api.get_chat_administrators.return_value
        self.api.get_chat_administrators.side_effect = [TimedOut(), members]
        message = self.message(text="Advertisement", via_bot=self.source("Milliydaman_bot"))
        update = Update(71, message=message)
        await self.route(update)
        self.api.delete_message.assert_not_awaited()
        self.assertIn(71, self.bot.DEFERRED.pending)
        queue = asyncio.Queue()
        clock[0] = 2
        self.bot.DEFERRED.drain(queue)
        await self.route(queue.get_nowait())
        self.api.delete_message.assert_awaited_once()
        self.api.ban_chat_member.assert_awaited_once()

    async def test_one_participant_gets_one_warning_then_one_kick(self):
        async def delete(**kwargs):
            await asyncio.sleep(0.005)
            return True

        self.api.delete_message.side_effect = delete
        processor = AdaptiveProcessor(self.bot.ACTIVITY)
        updates = [Update(i, message=self.message(
            message_id=i, text="https://example.com")) for i in (1, 2)]
        await asyncio.gather(*(processor.process_update(update, self.route(update)) for update in updates))
        self.assertEqual(self.api.delete_message.await_count, 2)
        self.api.ban_chat_member.assert_awaited_once()
        self.api.unban_chat_member.assert_awaited_once()

    async def test_confirmed_violations_still_trigger_message_raid_protection(self):
        with patch.object(self.bot, "trigger_raid_lock", new_callable=AsyncMock) as raid:
            for i in range(80):
                update = Update(i, message=self.message(
                    message_id=i, from_user=User(20000 + i % 12, "Sender", False), text="spam"))
                await self.bot.check_group_burst(update, self.context)
            await asyncio.sleep(0)
            raid.assert_awaited_once()

    async def test_runtime_flushes_database_at_shutdown(self):
        app = SimpleNamespace()
        self.bot._STATE_WRITER = None
        await self.bot.start_runtime(app)
        try:
            self.assertTrue(self.bot.save_json("turbo-test.json", {"count": 100}))
            self.assertEqual(self.bot.load_json("turbo-test.json", {}), {"count": 100})
        finally:
            await self.bot.stop_runtime(app)
            self.bot._STATE_WRITER = None
        with sqlite3.connect(self.bot.DB_FILE) as conn:
            value = conn.execute("SELECT value FROM state WHERE key='turbo-test.json'").fetchone()[0]
        self.assertEqual(json.loads(value), {"count": 100})

    async def test_application_wires_processor_jobs_and_admin_updates(self):
        with patch.object(self.bot, "BOT_TOKEN", "123456:offline_dummy_token"):
            app = self.bot.build_application()
        self.assertIsInstance(app.update_processor, AdaptiveProcessor)
        self.assertIsInstance(app.bot.rate_limiter, ModerationLimiter)
        self.assertEqual(app.post_init, self.bot.start_runtime)
        self.assertEqual(app.post_stop, self.bot.stop_runtime)
        callbacks = {job.callback for job in app.job_queue.jobs()}
        self.assertIn(self.bot.drain_deferred, callbacks)
        self.assertIn(self.bot.runtime_heartbeat, callbacks)
        self.assertIn(-3, app.handlers)


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    unittest.main(verbosity=2)
