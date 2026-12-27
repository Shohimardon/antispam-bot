"""Offline regression tests. Run: python -m unittest -v test_trusted_bots.py"""
import datetime as dt
import importlib.util
import logging
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from telegram import (
    Chat, Document, InlineKeyboardButton, InlineKeyboardMarkup, Message,
    MessageOriginHiddenUser, MessageOriginUser, PhotoSize, Update, User,
)
from telegram.ext import ApplicationHandlerStop
from turbo_runtime import Activity, AdminCache, DeferredUpdates, Notices


class BotFixture:
    @classmethod
    def setUpClass(cls):
        cls.storage = tempfile.TemporaryDirectory(prefix="trusted-bots-test-")
        cls.addClassCleanup(cls.storage.cleanup)
        with patch.dict(os.environ, {
            "RAILWAY_VOLUME_MOUNT_PATH": cls.storage.name,
            "TRUSTED_BOT_USERNAMES": "nasiba_abdullayeva_bot,Nasiba_AI_agent",
            "TRUSTED_BOT_IDS": "",
            "BOT_TOKEN": "",
        }):
            spec = importlib.util.spec_from_file_location(
                "trusted_bot_under_test", Path(__file__).with_name("antispam_bot.py"))
            cls.bot = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.bot)

    def setUp(self):
        self.bot.ADMIN_CACHE = AdminCache()
        self.bot.ACTIVITY = Activity()
        self.bot.DEFERRED = DeferredUpdates()
        self.bot.NOTICES = Notices(self.bot.ACTIVITY)
        self.bot.group_message_windows.clear()
        self.bot.flood_tracker.clear()
        self.bot.slowmode_tracker.clear()
        self.bot.locked_chats.clear()
        self.bot.WHITELIST.clear()
        self.bot.BLACKLIST.clear()
        self.bot.TRUSTED_BOT_IDS.clear()
        self.bot.moderation_admin_cache.clear()
        self.bot.WARNED_USERS.clear()
        self.bot.KEYWORDS.clear()
        self.api = SimpleNamespace(
            id=999, username="moderator_bot",
            get_chat_member=AsyncMock(side_effect=lambda chat_id, user_id: SimpleNamespace(
                status="administrator" if user_id == 999 else "member",
                can_delete_messages=True, can_restrict_members=True)),
            delete_message=AsyncMock(return_value=True),
            ban_chat_member=AsyncMock(return_value=True),
            unban_chat_member=AsyncMock(return_value=True),
            get_chat_administrators=AsyncMock(return_value=[SimpleNamespace(
                user=User(999, "Moderator", True), status="administrator",
                can_delete_messages=True, can_restrict_members=True)]),
        )
        self.context = SimpleNamespace(bot=self.api)
        self.human = User(12345, "Participant", False)
        self.chat = Chat(-1001234567890, "supergroup")
        self.date = dt.datetime.now(dt.timezone.utc)
        for name, value in (
            ("send_rotating_action_notice", AsyncMock()),
            ("add_kick_stat", lambda chat_id: None),
            ("save_blacklist", lambda users: True),
        ):
            p = patch.object(self.bot, name, value)
            p.start()
            self.addCleanup(p.stop)

    def source(self, username="nasiba_abdullayeva_bot", **kwargs):
        return User(kwargs.pop("id", 45678), kwargs.pop("name", "Our bot"),
                    kwargs.pop("is_bot", True), username=username, **kwargs)

    def message(self, **kwargs):
        fields = {
            "message_id": 10, "date": self.date, "chat": self.chat,
            "from_user": self.human,
        }
        fields.update(kwargs)
        message = Message(**fields)
        message.set_bot(self.api)
        return message

    def certificate(self, **kwargs):
        fields = {
            "photo": [PhotoSize("photo", "unique", 400, 600)],
            "caption": "Test yakunlandi!",
            "reply_markup": InlineKeyboardMarkup([[InlineKeyboardButton(
                "Testni yechish", url="https://example.com/test")]]),
        }
        fields.update(kwargs)
        return self.message(**fields)

    async def dispatch(self, message):
        update = Update(1, message=message)
        try:
            await self.bot.handle_bot_message(update, self.context)
        except ApplicationHandlerStop:
            return
        if message.photo or message.document:
            await self.bot.handle_media(update, self.context)
        else:
            await self.bot.handle_text(update, self.context)

    def assert_allowed(self):
        self.api.delete_message.assert_not_awaited()
        self.api.ban_chat_member.assert_not_awaited()
        self.api.get_chat_member.assert_not_awaited()


class TrustedBotTests(BotFixture, unittest.IsolatedAsyncioTestCase):
    async def test_both_inline_certificate_bots_are_allowed(self):
        for username in ("nasiba_abdullayeva_bot", "Nasiba_AI_agent"):
            with self.subTest(username=username):
                await self.dispatch(self.certificate(via_bot=self.source(username)))
        self.assert_allowed()

    async def test_both_forwarded_certificate_bots_are_allowed(self):
        for username in ("nasiba_abdullayeva_bot", "Nasiba_AI_agent"):
            with self.subTest(username=username):
                await self.dispatch(self.certificate(forward_origin=MessageOriginUser(
                    self.date, self.source(username))))
        self.assert_allowed()

    async def test_forwarded_pdf_certificate_is_allowed(self):
        await self.dispatch(self.message(
            document=Document("pdf", "unique", file_name="certificate.pdf"),
            forward_origin=MessageOriginUser(self.date, self.source("Nasiba_AI_agent"))))
        self.assert_allowed()

    async def test_direct_bot_certificate_is_allowed(self):
        await self.dispatch(self.certificate(from_user=self.source("Nasiba_AI_agent")))
        self.assert_allowed()

    async def test_username_matching_ignores_case(self):
        await self.dispatch(self.certificate(via_bot=self.source("NASIBA_ABDULLAYEVA_BOT")))
        self.assert_allowed()

    async def test_optional_bot_id_works_without_username(self):
        self.bot.TRUSTED_BOT_IDS.add(45678)
        await self.dispatch(self.certificate(via_bot=self.source(None)))
        self.assert_allowed()

    async def test_milliydaman_inline_ad_is_still_deleted_and_kicked(self):
        await self.dispatch(self.message(text="Advertisement", via_bot=self.source("Milliydaman_bot")))
        self.api.delete_message.assert_awaited_once()
        self.api.ban_chat_member.assert_awaited_once()
        self.api.unban_chat_member.assert_awaited_once()

    async def test_similar_bot_username_is_not_trusted(self):
        message = self.certificate(via_bot=self.source("nasiba_abdullayeva_bot_fake"))
        self.assertFalse(self.bot.is_trusted_bot_message(message))
        await self.dispatch(message)
        self.api.ban_chat_member.assert_awaited_once()

    async def test_bot_name_in_caption_does_not_grant_exemption(self):
        message = self.certificate(caption="via @nasiba_abdullayeva_bot")
        self.assertFalse(self.bot.is_trusted_bot_message(message))

    async def test_bot_display_name_does_not_grant_exemption(self):
        message = self.certificate(via_bot=self.source(
            "untrusted_bot", name="Nasiba AI Kurator"))
        self.assertFalse(self.bot.is_trusted_bot_message(message))

    async def test_hidden_forward_name_does_not_grant_exemption(self):
        message = self.certificate(forward_origin=MessageOriginHiddenUser(
            self.date, "Nasiba AI Kurator"))
        self.assertFalse(self.bot.is_trusted_bot_message(message))

    async def test_nonbot_user_with_matching_username_is_not_trusted(self):
        message = self.certificate(from_user=self.source("Nasiba_AI_agent", is_bot=False))
        self.assertFalse(self.bot.is_trusted_bot_message(message))

    async def test_reply_to_trusted_bot_does_not_grant_exemption(self):
        original = self.certificate(from_user=self.source())
        reply = self.certificate(reply_to_message=original)
        self.assertFalse(self.bot.is_trusted_bot_message(reply))

    async def test_ordinary_photo_is_still_deleted(self):
        await self.dispatch(self.certificate())
        self.api.delete_message.assert_awaited_once()

    async def test_foreign_forwarded_certificate_is_still_deleted(self):
        await self.dispatch(self.certificate(forward_origin=MessageOriginUser(
            self.date, self.source("foreign_bot"))))
        self.api.delete_message.assert_awaited_once()

    async def test_blacklist_is_enforced_for_trusted_inline_message(self):
        self.bot.BLACKLIST.add(self.human.id)
        await self.dispatch(self.certificate(via_bot=self.source()))
        self.api.delete_message.assert_awaited_once()
        self.api.ban_chat_member.assert_awaited_once()
        self.api.unban_chat_member.assert_not_awaited()

    async def test_apk_is_enforced_for_trusted_inline_message(self):
        with patch.object(self.bot, "ADMIN_IDS", set()):
            await self.dispatch(self.message(
                via_bot=self.source(), document=Document(
                    "apk", "unique", file_name="application.apk")))
        self.api.delete_message.assert_awaited_once()
        self.api.ban_chat_member.assert_awaited_once()
        self.assertIn(self.human.id, self.bot.BLACKLIST)


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    unittest.main(verbosity=2)
