"""Reproduce a human's advertisement with a photo and clickable Telegram links."""
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from telegram import MessageEntity, PhotoSize, Update

from test_trusted_bots import BotFixture


class MessageDiagnosticsTests(BotFixture, unittest.IsolatedAsyncioTestCase):
    def advertisement(self, **kwargs):
        fields = {
            "photo": [PhotoSize("photo", "unique", 400, 600)],
            "caption": "💎 Official Telegram\nClick to subscribe\nhttps://t.me/+example_invite",
            "caption_entities": [MessageEntity(
                "text_link", offset=3, length=17, url="https://t.me/example_channel")],
        }
        fields.update(kwargs)
        return self.message(**fields)

    async def members(self):
        return await self.bot.ADMIN_CACHE.get(self.api, self.chat.id)

    async def test_human_photo_with_caption_and_invite_link_is_deleted(self):
        message = self.advertisement()
        self.assertTrue(self.bot.message_has_link(message, message.caption))
        await self.dispatch(message)
        self.api.delete_message.assert_awaited_once()

    async def test_human_text_with_invite_link_is_deleted(self):
        await self.dispatch(self.message(text="Click to subscribe\nhttps://t.me/+example_invite"))
        self.api.delete_message.assert_awaited_once()

    async def test_hidden_link_in_photo_caption_is_deleted(self):
        await self.dispatch(self.advertisement(
            caption="Official Telegram", caption_entities=[MessageEntity(
                "text_link", offset=0, length=17, url="https://t.me/example_channel")]))
        self.api.delete_message.assert_awaited_once()

    async def test_white_list_explains_skip(self):
        self.bot.WHITELIST.add(self.human.id)
        message = self.advertisement()
        await self.dispatch(message)
        self.api.delete_message.assert_not_awaited()
        report = self.bot.describe_message_policy(message, await self.members())
        self.assertIn("отправитель в белом списке", report)

    async def test_administrator_explains_skip(self):
        self.api.get_chat_administrators.return_value.append(SimpleNamespace(
            user=self.human, status="administrator"))
        message = self.advertisement()
        await self.dispatch(message)
        self.api.delete_message.assert_not_awaited()
        self.assertIn("администратор или владелец", self.bot.describe_message_policy(
            message, await self.members()))

    async def test_disabled_filters_explain_skip(self):
        message = self.advertisement()
        with patch.dict(self.bot.SETTINGS, {"block_links": False, "block_photos": False}):
            await self.dispatch(message)
            self.api.delete_message.assert_not_awaited()
            self.assertIn("фильтр ссылок выключен", self.bot.describe_message_policy(
                message, await self.members()))

    async def test_report_contains_missing_delete_permission(self):
        self.api.get_chat_administrators.return_value[0].can_delete_messages = False
        report = self.bot.describe_message_policy(self.advertisement(), await self.members())
        self.assertIn("Право бота удалять сообщения: нет", report)

    async def test_report_does_not_claim_historical_reason(self):
        report = self.bot.describe_message_policy(self.advertisement(), await self.members())
        self.assertIn("По текущим данным сообщение должно удаляться", report)
        self.assertIn("на момент публикации могли отличаться", report)

    async def test_candidate_log_records_received_message_without_its_text(self):
        message = self.advertisement()
        with self.assertLogs(self.bot.logger, "INFO") as captured:
            await self.bot.trace_link_message(Update(51, message=message), self.context)
        output = "\n".join(captured.output)
        self.assertIn("Получено", output)
        self.assertIn("сообщение=10", output)
        self.assertNotIn("example_invite", output)

    async def test_check_is_available_to_admin_and_does_not_delete_target(self):
        target = self.advertisement()
        command = self.message(message_id=11, text="/check", reply_to_message=target)
        self.api.send_message = AsyncMock(return_value=True)
        with patch.object(self.bot, "ADMIN_IDS", {self.human.id}):
            await self.bot.cmd_check(Update(52, message=command), self.context)
        self.api.send_message.assert_awaited_once()
        self.api.delete_message.assert_not_awaited()
        self.assertIn("Версия: turbo-2026-12-28.1", self.api.send_message.call_args.kwargs["text"])

    async def test_check_is_not_available_to_ordinary_participant(self):
        command = self.message(text="/check", reply_to_message=self.advertisement())
        self.api.send_message = AsyncMock(return_value=True)
        with patch.object(self.bot, "ADMIN_IDS", set()):
            await self.bot.cmd_check(Update(53, message=command), self.context)
        self.api.send_message.assert_not_awaited()


if __name__ == "__main__":
    unittest.main(verbosity=2)
