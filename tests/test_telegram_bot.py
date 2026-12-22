"""Testy bota Telegram na atrapach Telegrama, Gemini i Supabase.
Uruchomienie: pip install pytest && python -m pytest tests
"""
import asyncio
import datetime
import json
import os
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.update(
    SUPABASE_URL="https://db.test", SUPABASE_KEY="k", TELEGRAM_BOT_TOKEN="t",
    GEMINI_API_KEY="g", BARTOSZ_TELEGRAM_ID="1", TELEGRAM_WEBHOOK_SECRET=""
)
import main  # noqa: E402

FUTURE = (datetime.date.today() + datetime.timedelta(days=30)).isoformat()


def gemini_ok(events=(), reply="Gotowe", finish="STOP"):
    actions = [{"action": "add_calendar", "calendar_events": list(events)}] if events else []
    text = json.dumps({"actions": actions, "reply": reply})
    return httpx.Response(200, json={"candidates": [{
        "finishReason": finish,
        "content": {"parts": [{"text": "myślę...", "thought": True}, {"text": text}]}
    }]})


class Bot:
    def __init__(self):
        self.sent, self.saved, self.gemini_calls = [], [], []
        self.gemini = lambda model: gemini_ok()
        self.db_status = 201
        self.next_id = 0

    def handle(self, req):
        url = str(req.url)
        if "generativelanguage" in url:
            model = url.split("/models/")[1].split(":")[0]
            self.gemini_calls.append((model, json.loads(req.content)))
            return self.gemini(model)
        if "getFile" in url:
            return httpx.Response(200, json={"ok": True, "result": {"file_path": "p.jpg"}})
        if "/file/bot" in url:
            return httpx.Response(200, content=b"img")
        if "api.telegram.org" in url:
            body = json.loads(req.content)
            if body.get("parse_mode") and "<3" in body.get("text", ""):
                return httpx.Response(400, json={"description": "can't parse entities"})
            self.sent.append(body)
            return httpx.Response(200, json={"ok": True, "result": {}})
        if req.method == "POST" and "home_calendar" in url:
            if self.db_status == 201:
                self.saved.extend(json.loads(req.content))
            return httpx.Response(self.db_status, json=[])
        return httpx.Response(200, json=[])

    async def update(self, **body):
        self.next_id += 1
        await main.telegram_webhook(None, {"update_id": self.next_id, **body})
        await asyncio.gather(*main.BACKGROUND_TASKS)

    async def msg(self, **m):
        await self.update(message={"chat": {"id": 1}, "from": {"id": 1}, **m})

    async def click(self, prefix):
        data = next(
            b["callback_data"] for s in reversed(self.sent) if s.get("reply_markup")
            for row in s["reply_markup"]["inline_keyboard"] for b in row
            if b["callback_data"].startswith(prefix)
        )
        await self.update(callback_query={
            "id": "c", "data": data, "from": {"id": 1}, "message": {"message_id": 5, "chat": {"id": 1}}
        })

    @property
    def last(self):
        return [s["text"] for s in self.sent if "chat_id" in s][-1]


@pytest.fixture
def bot(monkeypatch):
    b = Bot()
    real = httpx.AsyncClient
    monkeypatch.setattr(main.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(b.handle)))
    main.HTTP_CLIENT = None
    for store in (main.PENDING_CALENDAR_ACTIONS, main.LAST_PENDING_PER_CHAT, main.RECENT_UPDATE_IDS, main.CHAT_LOCKS):
        store.clear()
    return b


def ev(title, time=""):
    return {"title": title, "event_date": FUTURE, "event_time": time, "category": "Bartosz"}


PHOTO = {"photo": [{"file_id": "small"}, {"file_id": "big"}]}


def test_photo_with_many_events_is_saved(bot):
    bot.gemini = lambda m: gemini_ok([ev(f"Wizyta {i}", "10:00") for i in range(12)])

    async def run():
        await bot.msg(**PHOTO)
        await bot.click("cal_ok")
    asyncio.run(run())
    assert len(bot.saved) == 12
    config = bot.gemini_calls[0][1]["generation_config"]
    assert config["max_output_tokens"] >= 4096


def test_truncated_answer_falls_through_to_next_model(bot):
    cut = httpx.Response(200, json={"candidates": [{
        "finishReason": "MAX_TOKENS", "content": {"parts": [{"text": '{"actions": [{"act'}]}}]})
    empty = httpx.Response(200, json={"candidates": [{"finishReason": "MAX_TOKENS", "content": {}}]})
    answers = iter([cut, empty, gemini_ok(reply="Widzę mleko")])
    bot.gemini = lambda m: next(answers)
    asyncio.run(bot.msg(**PHOTO))
    assert bot.last == "Widzę mleko"


@pytest.mark.parametrize("status,expected", [(429, "limit"), (403, "403"), (503, "nie odpowiada")])
def test_photo_failure_is_reported(bot, status, expected):
    bot.gemini = lambda m: httpx.Response(status, json={})
    asyncio.run(bot.msg(**PHOTO))
    assert "Nie udało się odczytać zdjęcia" in bot.last and expected in bot.last


def test_photo_sent_as_file(bot):
    asyncio.run(bot.msg(document={"file_id": "d", "mime_type": "image/png"}))
    parts = bot.gemini_calls[0][1]["contents"][0]["parts"]
    assert parts[0]["inline_data"]["mime_type"] == "image/png"


def test_photo_is_not_taken_as_time_answer(bot):
    async def run():
        await bot.msg(text="termin dentysta jutro")
        await bot.click("cal_time_yes")
        await bot.msg(**PHOTO)
    asyncio.run(run())
    assert len(bot.gemini_calls) == 1


def test_second_event_is_not_taken_as_time_answer(bot):
    async def run():
        await bot.msg(text="termin dentysta jutro")
        await bot.msg(text="termin fryzjer pojutrze o 12")
        await bot.click("cal_ok")
        assert [e["title"] for e in bot.saved] == ["Fryzjer"]
        # Pierwszy termin nadal da się dokończyć
        await bot.click("cal_time_yes")
        await bot.msg(text="o 14")
        await bot.click("cal_ok")
    asyncio.run(run())
    assert [(e["title"], e["event_time"]) for e in bot.saved] == [("Fryzjer", "12:00"), ("Dentysta", "14:00")]


def test_many_events_in_one_text_go_to_ai(bot):
    bot.gemini = lambda m: gemini_ok([ev("Dentysta", "10:00"), ev("Fryzjer", "12:00")])

    async def run():
        await bot.msg(text="dodaj terminy: 5.01 dentysta o 10, 7.01 fryzjer o 12")
        await bot.msg(text="tak")
    asyncio.run(run())
    assert len(bot.saved) == 2


def test_many_events_without_ai(bot):
    bot.gemini = lambda m: httpx.Response(429, json={})
    asyncio.run(bot.msg(text="dodaj terminy: 5.01 dentysta o 10, 7.01 fryzjer o 12"))
    assert "Dentysta" in bot.last and "Fryzjer" in bot.last


def test_all_remaining_events_all_day(bot):
    bot.gemini = lambda m: gemini_ok([ev("A1"), ev("B2"), ev("C3")])

    async def run():
        await bot.msg(**PHOTO)
        await bot.click("cal_time_rest")
        await bot.click("cal_ok")
    asyncio.run(run())
    assert len(bot.saved) == 3


def test_failed_save_is_reported_and_can_be_retried(bot):
    async def run():
        await bot.msg(text="termin dentysta jutro o 10")
        bot.db_status = 400
        await bot.click("cal_ok")
        assert "Nie udało się zapisać" in bot.last and not bot.saved
        bot.db_status = 201
        await bot.click("cal_ok")
    asyncio.run(run())
    assert len(bot.saved) == 1


def test_repeated_update_is_ignored(bot):
    async def run():
        await bot.msg(text="cześć")
        bot.next_id -= 1
        await bot.msg(text="cześć")
    asyncio.run(run())
    assert len(bot.gemini_calls) == 1


def test_broken_html_and_long_text_still_arrive(bot):
    bot.gemini = lambda m: gemini_ok(reply="kocham <3")
    asyncio.run(bot.msg(text="cześć"))
    assert bot.last == "kocham <3"
    parts = main.split_telegram_text("\n".join(["x" * 100] * 100))
    assert all(len(p) <= 4096 for p in parts) and sum(p.count("x") for p in parts) == 10000


@pytest.mark.parametrize("text,expected", [
    ("5.01 dentysta o 10, 7.01 fryzjer 12:00", [("Dentysta", "10:00"), ("Fryzjer", "12:00")]),
    ("jutro dentysta o 10 i fryzjer o 15", [("Dentysta", "10:00"), ("Fryzjer", "15:00")]),
    ("terminy:\n5.01 - dentysta\n12 stycznia, neonatolog, szpital miejski", [("Dentysta", ""), ("Neonatolog szpital miejski", "")]),
    ("dentysta 5.01, 16:30", [("Dentysta", "16:30")]),
    ("31.02 dentysta", []),
    ("jaki termin?", []),
])
def test_fallback_parser(text, expected):
    got = main.parse_multiple_calendar_events(text, "Bartosz")
    assert [(e["title"], e["event_time"]) for e in got] == expected


def test_time_reply():
    assert main.parse_time_reply("o 16") == "16:00"
    assert main.parse_time_reply("14:30") == "14:30"
    assert main.parse_time_reply("fryzjer 5.01 o 12") is None
