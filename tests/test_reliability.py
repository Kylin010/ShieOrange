"""Offline regressions for first-message selection, outages and queued updates."""

import asyncio
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

from telegram import Chat, Message, MessageEntity, Update, User
from telegram.error import TimedOut
from telegram.ext import ApplicationHandlerStop, ExtBot

from shieorange import updater
from shieorange.cas import CASChecker
from shieorange.config import AppConfig
from shieorange.guard import GuardEngine
from shieorange.llm import SpamVerdict, UniversalAIClient
from shieorange.main import PollingBot, _skip_stale_actions
from shieorange.storage import Storage
from test_shieorange import _fake_msg


def answer(content):
    return NS(choices=[NS(message=NS(content=content))])


class TestReview(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Storage(str(Path(temp.name) / "test.db"))
        self.addCleanup(self.db.close)
        cfg = AppConfig(telegram_bot_token="test", owner_ids={999}, cas_api_key="")
        self.llm = UniversalAIClient("test", "https://example.invalid/v1", "mock")
        self.addAsyncCleanup(self.llm.close)
        self.infer = AsyncMock(return_value=answer('{"state":1,"spam_score":98}'))
        self.llm.client.chat.completions.create = self.infer
        self.engine = GuardEngine(cfg, self.db, self.llm)
        self.gs = self.engine.get_group_settings(-1001)
        self.gs.announce_in_group = False
        self.db.save_group(self.gs)
        self.bot = NS(
            id=1, get_chat_administrators=AsyncMock(return_value=[]),
            get_chat=AsyncMock(return_value=NS(photo=object(), bio="", personal_chat=None)),
            get_chat_member=AsyncMock(return_value=NS(status="member")),
            ban_chat_member=AsyncMock(), restrict_chat_member=AsyncMock(),
            delete_message=AsyncMock(), ban_chat_sender_chat=AsyncMock(), send_message=AsyncMock(),
        )

    async def send(self, msg):
        await self.engine.handle_message(NS(message=msg, edited_message=None), NS(bot=self.bot))

    def review(self):
        return tuple(self.db.conn.execute(
            "SELECT first_message_id, first_review_status, first_message_reviewed FROM user_stats"
        ).fetchone())

    async def test_slow_admin_lookup_preserves_first_message(self):
        entered, resume = asyncio.Event(), asyncio.Event()

        async def delayed(chat_id):
            entered.set()
            await resume.wait()
            return []

        self.bot.get_chat_administrators.side_effect = delayed
        first = asyncio.create_task(self.send(_fake_msg(msg_id=1, text="第一句广告")))
        await asyncio.wait_for(entered.wait(), 2)
        second = asyncio.create_task(self.send(_fake_msg(msg_id=2, text="第二句问好")))
        await asyncio.sleep(0)
        resume.set()
        await asyncio.wait_for(asyncio.gather(first, second), 3)
        self.assertEqual(self.review(), (1, "done", 1))
        self.infer.assert_awaited_once()
        self.assertIn("第一句广告", self.infer.call_args.kwargs["messages"][-1]["content"])
        self.bot.ban_chat_member.assert_awaited_once()
        self.assertFalse(self.engine.order._active)

    async def test_dispatcher_orders_handlers_before_selection(self):
        order = self.engine.order
        entered, resume = asyncio.Event(), asyncio.Event()
        calls = []

        async def handle(mid):
            if mid == 1:
                entered.set()
                await resume.wait()
            calls.append(mid)
            await self.send(_fake_msg(msg_id=mid))

        def dispatch(mid):
            message = Message(mid, datetime.now(timezone.utc), Chat(-1001, "supergroup"),
                              from_user=User(500, "Test", False), text="test")
            return asyncio.create_task(order.process_update(Update(mid, message=message), handle(mid)))

        first = dispatch(1)
        await asyncio.wait_for(entered.wait(), 2)
        second = dispatch(2)
        await asyncio.sleep(0)
        resume.set()
        await asyncio.wait_for(asyncio.gather(first, second), 2)
        self.assertEqual(calls, [1, 2])
        self.assertEqual(self.review(), (1, "done", 1))

    async def test_empty_response_retries_exact_input_once(self):
        self.infer.side_effect = [NS(choices=[]), answer('{"state":1,"spam_score":98}')]
        await self.send(_fake_msg(msg_id=1))
        await self.send(_fake_msg(msg_id=2))
        self.assertEqual(self.infer.await_count, 2)
        self.assertEqual(*self.infer.await_args_list)
        self.assertEqual(self.review(), (1, "done", 1))
        self.bot.ban_chat_member.assert_awaited_once()
        self.bot.delete_message.assert_awaited_once_with(-1001, 1)

    async def test_permanent_error_only_alerts_owner_and_preserves_message_id(self):
        error = RuntimeError("do not forward raw upstream error")
        error.status_code = 402
        self.infer.side_effect = error
        await self.send(_fake_msg(msg_id=3))
        await self.send(_fake_msg(msg_id=4))
        self.infer.assert_awaited_once()
        self.assertEqual(self.review(), (3, "failed", 0))
        self.bot.ban_chat_member.assert_not_awaited()
        self.bot.send_message.assert_awaited_once()
        owner, detail = self.bot.send_message.await_args.args
        self.assertEqual(owner, 999)
        self.assertIn("402", detail)
        self.assertNotIn(str(error), detail)

    async def test_interrupted_message_is_never_replaced(self):
        self.assertTrue(self.db.claim_first_message_review(-1001, 500, 12))
        self.assertEqual(self.db.mark_interrupted_reviews(), 1)
        self.assertEqual(self.db.mark_interrupted_reviews(), 0)
        await self.send(_fake_msg(msg_id=13))
        self.infer.assert_not_awaited()
        self.assertEqual(self.review(), (12, "interrupted", 0))

    async def test_admin_timeout_checks_member_or_defers(self):
        self.bot.get_chat_administrators.side_effect = TimedOut()
        self.bot.get_chat_member.side_effect = [NS(status="administrator"), TimedOut(), NS(status="member")]
        await self.send(_fake_msg(user_id=20))
        await self.send(_fake_msg(user_id=21))
        self.bot.delete_message.assert_not_awaited()
        self.infer.assert_not_awaited()
        self.bot.send_message.assert_awaited_once()
        await self.send(_fake_msg(user_id=22))
        self.bot.ban_chat_member.assert_awaited_once_with(-1001, 22, revoke_messages=True)

    async def test_unknown_identity_does_not_move_review_to_second_line(self):
        self.bot.get_chat_administrators.side_effect = [TimedOut(), []]
        self.bot.get_chat_member.side_effect = TimedOut()
        await self.send(_fake_msg(msg_id=71))
        await self.send(_fake_msg(msg_id=72))
        self.infer.assert_not_awaited()
        self.assertEqual(self.review(), (71, "failed", 0))

    async def test_unknown_linked_channel_is_not_cached_or_punished(self):
        channel = NS(id=-10050, title="linked", username="test")
        self.bot.get_chat.side_effect = [TimedOut(), NS(linked_chat_id=channel.id)]
        for mid in (1, 2):
            await self.send(_fake_msg(user_id=0, msg_id=mid, sender_chat=channel))
        self.assertEqual(self.bot.get_chat.await_count, 2)
        self.infer.assert_not_awaited()
        self.bot.delete_message.assert_not_awaited()
        self.bot.ban_chat_sender_chat.assert_not_awaited()

    async def test_queued_chat_replayed_without_false_flood(self):
        self.llm.classify = AsyncMock(return_value=SpamVerdict(False, 1, "正常"))
        for i in range(6):
            msg = _fake_msg(msg_id=i + 1, text="收到")
            msg.date = datetime.fromtimestamp(time.time() - 900 + 60 * i, timezone.utc)
            await self.send(msg)
        self.llm.classify.assert_awaited_once()
        self.bot.restrict_chat_member.assert_not_awaited()
        self.bot.delete_message.assert_not_awaited()

    async def test_probe_requires_json_and_real_color(self):
        self.infer.return_value = NS(choices=[])
        report = await self.llm.probe_capabilities()
        self.assertFalse(report.text_ok or report.vision_supported)
        self.infer.assert_awaited_once()
        for bad in [NS(choices=[]), answer("blue"), answer("OK")]:
            self.infer.side_effect = [answer('{"state":0,"spam_score":10}'), bad]
            report = await self.llm.probe_capabilities()
            self.assertTrue(report.text_ok)
            self.assertFalse(report.vision_supported)

    async def test_cas_offline_without_key_then_counts_real_queries_only(self):
        http = NS(is_closed=False, get=AsyncMock())
        self.engine.cas._client = http
        await self.send(_fake_msg())
        http.get.assert_not_awaited()
        self.infer.assert_awaited_once()
        self.assertIn("未配置", self.engine.cas.status())
        self.engine.cas = CASChecker(api_key="test")
        self.engine.cas._client = http
        http.get.side_effect = [NS(status_code=200, json=lambda: {"ok": False, "error_code": 404}),
                                NS(status_code=302)]
        for uid in (10, 10, 11, 12):
            self.assertFalse(await self.engine._cas_banned(-1001, uid))
        self.assertEqual(http.get.await_count, 2)
        self.assertIn("302", self.engine.cas.status())
        metrics = self.db.get_today_metrics(-1001)
        self.assertEqual((metrics["cas_successes"], metrics["cas_errors"]), (1, 1))


class TestStartup(unittest.IsolatedAsyncioTestCase):
    async def test_skip_stale_command_but_keep_chat(self):
        ctx = NS(application=NS(bot_data={"startup_time": time.time()}))
        msg = dict(chat=Chat(-1001, "supergroup"), date=datetime.fromtimestamp(time.time() - 600, timezone.utc),
                   from_user=User(500, "Test", False))
        await _skip_stale_actions(Update(1, message=Message(1, text="hello", **msg)), ctx)
        command = Message(2, text="/sban", entities=[MessageEntity("bot_command", 0, 5)], **msg)
        with self.assertRaises(ApplicationHandlerStop):
            await _skip_stale_actions(Update(2, message=command), ctx)

    async def test_polling_confirmation_requires_telegram_response(self):
        bot = PollingBot("1:test")
        with patch.object(ExtBot, "get_updates", new=AsyncMock(side_effect=[TimedOut(), (), ()])):
            with self.assertRaises(TimedOut):
                await bot.get_updates()
            self.assertFalse(bot._confirmed)
            with self.assertLogs("shieorange.polling") as logs:
                await bot.get_updates()
                await bot.get_updates()
            self.assertEqual(len(logs.output), 1)

    def test_health_waits_for_stable_polling(self):
        status = "running expected 0 timestamp"
        poll = "shieorange.polling: Telegram polling confirmed"
        with patch.object(updater.time, "sleep"), patch.object(
            updater, "command", side_effect=[status, "Application started", status, poll, status, poll]
        ) as command:
            updater.wait_for_polling("expected")
            self.assertEqual(command.call_count, 6)

    def test_started_then_stopped_is_not_healthy(self):
        status = "running expected 0 timestamp"
        start = "telegram.ext.Application: Application started"
        poll = "shieorange.polling: Telegram polling confirmed"
        with patch.object(updater.time, "sleep"), patch.object(
            updater, "command", side_effect=[status, start, status, poll, status, poll + " telegram.ext.Application: Application.stop() complete"]
        ):
            with self.assertRaises(RuntimeError):
                updater.wait_for_polling("expected")
