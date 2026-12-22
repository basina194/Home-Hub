# main.py
import os
import re
import json
import base64
import asyncio
import datetime
import html
import time
import uuid
import logging
import secrets
from collections import deque
from typing import List, Optional
from contextlib import asynccontextmanager

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends, Header, WebSocket, WebSocketDisconnect, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("NexusCloud")

# Zmienne środowiskowe (konfigurowane w panelu chmury)
APP_PIN = os.environ.get("APP_PIN", "1234")
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "")
HA_URL = os.environ.get("HA_URL", "").rstrip("/")
HA_TOKEN = os.environ.get("HA_TOKEN", "")
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
TELEGRAM_WEBHOOK_SECRET = os.environ.get("TELEGRAM_WEBHOOK_SECRET", "")
WIFE_TELEGRAM_ID = os.environ.get("WIFE_TELEGRAM_ID", "9216839954")
BARTOSZ_TELEGRAM_ID = os.environ.get("BARTOSZ_TELEGRAM_ID", "7939517140")
TWILIO_AUTH_TOKEN = os.environ.get("TWILIO_AUTH_TOKEN", "")
LATITUDE = os.environ.get("LATITUDE", "52.7676")
LONGITUDE = os.environ.get("LONGITUDE", "17.7558")

# Agent AI Gemini
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash")


def get_poland_time() -> datetime.datetime:
    """Zwraca aktualny czas w Polsce z poprawnym uwzględnieniem czasu letniego (CEST) i zimowego (CET)."""
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    year = now_utc.year
    d_mar = datetime.date(year, 3, 31)
    dst_start = d_mar - datetime.timedelta(days=(d_mar.weekday() + 1) % 7)
    d_oct = datetime.date(year, 10, 31)
    dst_end = d_oct - datetime.timedelta(days=(d_oct.weekday() + 1) % 7)
    today = now_utc.date()
    offset = 2 if (dst_start <= today < dst_end) else 1
    return now_utc.astimezone(datetime.timezone(datetime.timedelta(hours=offset)))


# --- OCHRONA PRZED BRUTE-FORCE I WERYFIKACJA PIN ---
PIN_FAILED_ATTEMPTS: dict[str, list[float]] = {}
PIN_BLOCKED_IPS: dict[str, float] = {}
MAX_PIN_FAILURES = 5
PIN_LOCKOUT_SECONDS = 900  # 15 minut blokady IP po 5 błędnych próbach
PIN_WINDOW_SECONDS = 60    # w oknie 1 minuty


def get_client_ip(request: Request) -> str:
    """Pobiera rzeczywisty adres IP klienta uwzględniając proxy (Render, Cloudflare itp.)."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def verify_pin(request: Request, x_app_pin: Optional[str] = Header(None)) -> None:
    """Weryfikuje nagłówek x-app-pin z odpornością na ataki czasowe i blokadą brute-force."""
    client_ip = get_client_ip(request)
    now = time.time()

    # Sprawdzenie czy IP jest zablokowane
    if client_ip in PIN_BLOCKED_IPS:
        blocked_until = PIN_BLOCKED_IPS[client_ip]
        if now < blocked_until:
            remaining = int(blocked_until - now)
            logger.warning("Odrzucono zapytanie ze zablokowanego IP %s (pozostało %ds)", client_ip, remaining)
            raise HTTPException(
                status_code=429,
                detail=f"Zbyt wiele błędnych prób logowania. Dostęp zablokowany na {remaining} sekund."
            )
        else:
            del PIN_BLOCKED_IPS[client_ip]
            PIN_FAILED_ATTEMPTS.pop(client_ip, None)

    # Bezpieczne porównanie stałoczasowe (Timing Attack Prevention)
    is_valid = secrets.compare_digest(x_app_pin or "", APP_PIN) if APP_PIN else False
    if not is_valid:
        attempts = PIN_FAILED_ATTEMPTS.setdefault(client_ip, [])
        attempts = [t for t in attempts if now - t < PIN_WINDOW_SECONDS]
        attempts.append(now)
        PIN_FAILED_ATTEMPTS[client_ip] = attempts

        if len(attempts) >= MAX_PIN_FAILURES:
            PIN_BLOCKED_IPS[client_ip] = now + PIN_LOCKOUT_SECONDS
            logger.warning("ZABLOKOWANO IP %s na 15 minut z powodu %d błędnych prób PIN", client_ip, len(attempts))
            raise HTTPException(
                status_code=429,
                detail="Zbyt wiele błędnych prób logowania. Adres IP został zablokowany na 15 minut."
            )

        logger.warning("Błędny kod PIN z IP %s (próba %d/%d)", client_ip, len(attempts), MAX_PIN_FAILURES)
        raise HTTPException(status_code=401, detail="Błędny kod PIN.")

    # Reset historii po udanym logowaniu
    if client_ip in PIN_FAILED_ATTEMPTS:
        del PIN_FAILED_ATTEMPTS[client_ip]


def supabase_headers() -> dict:
    if not SUPABASE_URL or not SUPABASE_KEY:
        raise HTTPException(status_code=500, detail="Brak konfiguracji SUPABASE_URL / SUPABASE_KEY.")
    return {
        "apikey": SUPABASE_KEY,
        "Authorization": f"Bearer {SUPABASE_KEY}",
        "Content-Type": "application/json",
        "Prefer": "return=representation"
    }


HTTP_CLIENT: Optional[httpx.AsyncClient] = None


def get_http_client() -> httpx.AsyncClient:
    """Zwraca współdzieloną instancję klienta HTTP ze stałą pulą połączeń (Connection Pool)
    dla eliminacji narzutu ponawiania uścisków dłoni TLS."""
    global HTTP_CLIENT
    if HTTP_CLIENT is None or HTTP_CLIENT.is_closed:
        HTTP_CLIENT = httpx.AsyncClient(
            timeout=25.0,
            limits=httpx.Limits(max_keepalive_connections=20, max_connections=40)
        )
    return HTTP_CLIENT


class ConnectionManager:
    def __init__(self) -> None:
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast_refresh(self, module: str) -> None:
        for connection in list(self.active_connections):
            try:
                await connection.send_json({"action": "refresh", "module": module})
            except Exception:
                self.disconnect(connection)


ws_manager = ConnectionManager()


async def send_telegram_alert(message: str, category: str = "Wspólne") -> None:
    """Wysyła alert/powiadomienie na Telegramie w zależności od kategorii zadania:
    - 'Śmieci' lub 'Wspólne' -> otrzymują obydwoje domowników (Bartosz i Daria)
    - 'Bartosz' -> wyłącznie Bartosz
    - 'Daria' -> wyłącznie Daria
    """
    if not TELEGRAM_BOT_TOKEN:
        return

    cat = (category or "Wspólne").strip()
    norm = cat.lower()

    bartosz_targets = set()
    daria_targets = set()

    if BARTOSZ_TELEGRAM_ID:
        bartosz_targets.add(str(BARTOSZ_TELEGRAM_ID).strip())
    if TELEGRAM_CHAT_ID and str(TELEGRAM_CHAT_ID).strip() != WIFE_TELEGRAM_ID:
        bartosz_targets.add(str(TELEGRAM_CHAT_ID).strip())

    if WIFE_TELEGRAM_ID:
        daria_targets.add(str(WIFE_TELEGRAM_ID).strip())

    # Pobierz dynamicznie zarejestrowanych subskrybentów (chat_id + name)
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{SUPABASE_URL}/rest/v1/telegram_subscribers?select=chat_id,name", headers=supabase_headers())
            if resp.status_code == 200:
                for row in resp.json():
                    cid = str(row.get("chat_id", "")).strip()
                    name = str(row.get("name", "")).strip().lower()
                    if not cid:
                        continue
                    if "daria" in name or cid == WIFE_TELEGRAM_ID:
                        daria_targets.add(cid)
                    else:
                        bartosz_targets.add(cid)
    except Exception as exc:
        logger.warning("Błąd odczytu telegram_subscribers: %s", exc)

    if norm == "bartosz":
        targets = bartosz_targets
    elif norm == "daria":
        targets = daria_targets
    else:
        # 'Śmieci', 'Wspólne' i inne zadania ogólne -> do obojga
        targets = bartosz_targets.union(daria_targets)

    if not targets:
        return

    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    async with httpx.AsyncClient(timeout=8.0) as client:
        for tid in targets:
            try:
                await client.post(url, json={"chat_id": tid, "text": message, "parse_mode": "HTML"})
            except Exception as exc:
                logger.error("Błąd wysyłki Telegram do %s (kat: %s): %s", tid, category, exc)


SUNDAY_SUMMARY_CACHE_FILE = ".last_sunday_summary"


def was_sunday_summary_sent(sunday_date_str: str) -> bool:
    try:
        if os.path.exists(SUNDAY_SUMMARY_CACHE_FILE):
            with open(SUNDAY_SUMMARY_CACHE_FILE, "r", encoding="utf-8") as f:
                return f.read().strip() == sunday_date_str
    except Exception:
        pass
    return False


def mark_sunday_summary_sent(sunday_date_str: str) -> None:
    try:
        with open(SUNDAY_SUMMARY_CACHE_FILE, "w", encoding="utf-8") as f:
            f.write(sunday_date_str)
    except Exception:
        pass


async def send_sunday_weekly_summary(now: datetime.datetime):
    """Wysyła w każdą niedzielę o 19:00 spersonalizowane podsumowanie wydarzeń
    na cały nadchodzący tydzień (od poniedziałku do niedzieli).
    """
    if not SUPABASE_URL or not SUPABASE_KEY or not TELEGRAM_BOT_TOKEN:
        return

    today = now.date()
    monday = today + datetime.timedelta(days=1)
    next_sunday = today + datetime.timedelta(days=7)

    url = (
        f"{SUPABASE_URL}/rest/v1/home_calendar"
        f"?event_date=gte.{monday}&event_date=lte.{next_sunday}"
        f"&order=event_date.asc,event_time.asc"
    )

    try:
        client = get_http_client()
        resp = await client.get(url, headers=supabase_headers())
        if resp.status_code != 200:
            return
        events = resp.json()
        if not isinstance(events, list):
            return

        cat_icons = {"Bartosz": "🧔", "Daria": "🌸", "Wspólne": "🏡", "Śmieci": "🗑️"}
        days_names = ["Poniedziałek", "Wtorek", "Środa", "Czwartek", "Piątek", "Sobota", "Niedziela"]

        def build_user_summary(user_name: str, allowed_categories: set) -> str:
            user_events = [e for e in events if e.get("category", "Wspólne") in allowed_categories]
            header = (
                f"🗓️ <b>PLAN NA NOWY TYDZIEŃ ({monday.strftime('%d.%m')} – {next_sunday.strftime('%d.%m')}):</b>\n"
                f"Cześć <b>{user_name}</b>! Oto Twoje plany i wydarzenia na nadchodzący tydzień:\n\n"
            )
            if not user_events:
                return (
                    f"{header}"
                    f"✨ <i>Brak zaplanowanych wydarzeń na ten tydzień. Czas na odpoczynek i spokój!</i>"
                )

            events_by_date = {}
            for e in user_events:
                d_str = e.get("event_date", "")
                events_by_date.setdefault(d_str, []).append(e)

            body_lines = []
            for d_str in sorted(events_by_date.keys()):
                try:
                    d_obj = datetime.date.fromisoformat(d_str)
                    d_name = days_names[d_obj.weekday()]
                    date_label = f"📅 <b>{d_name} ({d_obj.strftime('%d.%m')}):</b>"
                except Exception:
                    date_label = f"📅 <b>{d_str}:</b>"

                body_lines.append(date_label)
                for item in events_by_date[d_str]:
                    t = item.get("title", "Wydarzenie")
                    tm = item.get("event_time", "").strip()
                    c = item.get("category", "Wspólne")
                    ic = cat_icons.get(c, "📌")
                    time_str = f" o godz. <b>{tm}</b>" if tm else " (cały dzień)"
                    body_lines.append(f"  • {ic} <b>{t}</b>{time_str} <i>[{c}]</i>")
                body_lines.append("")

            footer = "💪 <i>Życzę udanego i spokojnego tygodnia!</i>"
            return header + "\n".join(body_lines) + "\n" + footer

        summary_bartosz = build_user_summary("Bartosz", {"Bartosz", "Wspólne", "Śmieci"})
        summary_daria = build_user_summary("Daria", {"Daria", "Wspólne", "Śmieci"})

        if BARTOSZ_TELEGRAM_ID:
            await client.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                json={"chat_id": BARTOSZ_TELEGRAM_ID, "text": summary_bartosz, "parse_mode": "HTML"}
            )
        if TELEGRAM_CHAT_ID and str(TELEGRAM_CHAT_ID) != str(BARTOSZ_TELEGRAM_ID) and str(TELEGRAM_CHAT_ID) != str(WIFE_TELEGRAM_ID):
            await client.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                json={"chat_id": TELEGRAM_CHAT_ID, "text": summary_bartosz, "parse_mode": "HTML"}
            )

        if WIFE_TELEGRAM_ID:
            await client.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                json={"chat_id": WIFE_TELEGRAM_ID, "text": summary_daria, "parse_mode": "HTML"}
            )

        logger.info("Pomyślnie wysłano niedzielne podsumowanie tygodniowe do domowników.")
    except Exception as exc:
        logger.error("Błąd podczas wysyłania niedzielnego podsumowania: %s", exc)


async def check_and_send_calendar_reminders():
    """Sprawdza reguły powiadomień:
    - W każdą niedzielę o 19:00: podsumowanie na cały nadchodzący tydzień
    - Dla śmieci: 1 dzień przed o 9:00 oraz w dniu wywozu rano (od godz. 6:00)
    - Dla pozostałych wydarzeń:
        - Jeżeli jest podana godzina: dokładnie 24h przed rozpoczęciem
        - Jeżeli brak godziny: dzień przed o 9:00 rano
        - Oraz na 1h przed rozpoczęciem (o ile podano godzinę)
    """
    if not SUPABASE_URL or not SUPABASE_KEY or not TELEGRAM_BOT_TOKEN:
        return

    now = get_poland_time()
    today = now.date()

    # 1. Niedzielne podsumowanie tygodnia o 19:00
    if now.weekday() == 6 and now.hour >= 19:
        today_str = str(today)
        if not was_sunday_summary_sent(today_str):
            await send_sunday_weekly_summary(now)
            mark_sunday_summary_sent(today_str)

    # 2. Sprawdzamy okno od dziś do 2 dni do przodu dla bieżących przypomnień
    url = f"{SUPABASE_URL}/rest/v1/home_calendar?event_date=gte.{today}&event_date=lte.{today + datetime.timedelta(days=2)}&order=event_date.asc"

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url, headers=supabase_headers())
            if resp.status_code != 200:
                return
            events = resp.json()
            if not isinstance(events, list):
                return

            cat_icons = {"Bartosz": "🧔", "Daria": "🌸", "Wspólne": "🏡", "Śmieci": "🗑️"}

            for ev in events:
                ev_id = ev.get("id")
                title = ev.get("title", "Wydarzenie")
                category = ev.get("category", "Wspólne")
                is_waste = (category == "Śmieci")
                notified = set(ev.get("notified_milestones") or [])
                new_milestones = set()

                try:
                    ev_date = datetime.date.fromisoformat(ev.get("event_date", str(today)))
                except Exception:
                    continue

                days_until = (ev_date - today).days
                ev_time = str(ev.get("event_time") or "").strip()
                icon = cat_icons.get(category, "📌")

                # --- 1. REGUŁY DLA ŚMIECI ---
                if is_waste:
                    # 1 dzień przed o 9:00 rano
                    if days_until == 1 and now.hour >= 9 and "smieci_1d_before" not in notified:
                        msg = (
                            f"🗑️ <b>PRZYPOMNIENIE: WYWÓZ ŚMIECI JUTRO!</b>\n\n"
                            f"• Frakcja: <b>{title}</b>\n"
                            f"• Data odbioru: <b>{ev_date}</b>\n\n"
                            f"👉 <i>Pamiętajcie o wystawieniu odpowiedniego kubła lub worków przed posesję!</i>"
                        )
                        await send_telegram_alert(msg, category="Śmieci")
                        new_milestones.add("smieci_1d_before")

                    # W dniu wydarzenia rano (od godz. 6:00)
                    elif days_until == 0 and "smieci_day_of" not in notified and now.hour >= 6:
                        msg = (
                            f"🚨 <b>WYWÓZ ŚMIECI DZISIAJ RANO!</b>\n\n"
                            f"• Frakcja: <b>{title}</b>\n\n"
                            f"👉 <i>Upewnijcie się, że odpady są wystawione przy drodze przed przyjazdem śmieciarki!</i>"
                        )
                        await send_telegram_alert(msg, category="Śmieci")
                        new_milestones.add("smieci_day_of")

                # --- 2. REGUŁY DLA POZOSTAŁYCH WYDARZEŃ ---
                else:
                    # A) Gdy jest podana godzina -> dokładnie 24h przed rozpoczęciem
                    if ev_time and "24h_before" not in notified:
                        m_time = re.match(r"^(\d{1,2}):(\d{2})$", ev_time)
                        if m_time:
                            h = int(m_time.group(1))
                            m = int(m_time.group(2))
                            ev_dt = datetime.datetime.combine(ev_date, datetime.time(h, m)).replace(tzinfo=now.tzinfo)
                            diff_hours = (ev_dt - now).total_seconds() / 3600.0
                            if 0 < diff_hours <= 24.1:
                                msg = (
                                    f"⏰ <b>Przypomnienie (za 24h):</b>\n"
                                    f"• {icon} <b>{title}</b> <i>[{category}]</i>\n"
                                    f"• Termin: <b>{ev_date}</b> o godz. <b>{ev_time}</b>"
                                )
                                await send_telegram_alert(msg, category=category)
                                new_milestones.add("24h_before")

                    # B) Gdy NIE ma podanej godziny -> dzień przed o 9:00 rano
                    elif not ev_time and days_until == 1 and now.hour >= 9 and "1d_before" not in notified:
                        msg = (
                            f"⏰ <b>Przypomnienie na JUTRO:</b>\n"
                            f"• {icon} <b>{title}</b> <i>[{category}]</i>\n"
                            f"• Termin: <b>{ev_date}</b> (Cały dzień)"
                        )
                        await send_telegram_alert(msg, category=category)
                        new_milestones.add("1d_before")

                    # C) Przypomnienie 1h przed rozpoczęciem (o ile podano godzinę)
                    if ev_time and "1h_before" not in notified:
                        m_time = re.match(r"^(\d{1,2}):(\d{2})$", ev_time)
                        if m_time:
                            h = int(m_time.group(1))
                            m = int(m_time.group(2))
                            ev_dt = datetime.datetime.combine(ev_date, datetime.time(h, m)).replace(tzinfo=now.tzinfo)
                            diff_minutes = (ev_dt - now).total_seconds() / 60.0
                            if 0 <= diff_minutes <= 65:
                                msg = (
                                    f"🔔 <b>PRZYPOMNIENIE (ZA GODZINĘ):</b>\n"
                                    f"• {icon} <b>{title}</b> <i>[{category}]</i>\n"
                                    f"• Godzina rozpoczęcia: <b>{ev_time}</b>!"
                                )
                                await send_telegram_alert(msg, category=category)
                                new_milestones.add("1h_before")

                # Zapisujemy odhaczone powiadomienia w Supabase
                if new_milestones:
                    updated_milestones = list(notified.union(new_milestones))
                    await client.patch(
                        f"{SUPABASE_URL}/rest/v1/home_calendar?id=eq.{ev_id}",
                        headers=supabase_headers(),
                        json={"notified_milestones": updated_milestones}
                    )
    except Exception as exc:
        logger.error("Błąd podczas sprawdzania przypomnień kalendarza: %s", exc)


REMINDERS_LOCK = asyncio.Lock()
BACKGROUND_TASKS: set = set()


async def run_reminders_once() -> bool:
    """Uruchamia jedno sprawdzenie przypomnień, chyba że inne już trwa.
    Pętla w aplikacji i zewnętrzny cron mogą trafić w ten sam moment; blokada
    zapobiega podwójnej wysyłce tego samego powiadomienia na Telegram.
    Zwraca False, jeśli sprawdzenie zostało pominięte, bo inne jeszcze trwa.
    """
    if REMINDERS_LOCK.locked():
        return False
    async with REMINDERS_LOCK:
        try:
            await check_and_send_calendar_reminders()
        except Exception as exc:
            logger.error("Błąd w sprawdzaniu przypomnień: %s", exc)
    return True


async def calendar_reminder_loop():
    """Cykliczna pętla sprawdzająca przypomnienia co 60 sekund."""
    logger.info("Uruchomiono pętlę automatycznych przypomnień kalendarza (Telegram).")
    while True:
        await run_reminders_once()
        await asyncio.sleep(60)


# Adres, pod który aplikacja pinguje samą siebie. Render ustawia RENDER_EXTERNAL_URL sam.
SELF_PING_URL = (os.environ.get("SELF_PING_URL") or os.environ.get("RENDER_EXTERNAL_URL") or "").rstrip("/")
SELF_PING_INTERVAL = int(os.environ.get("SELF_PING_INTERVAL", "600"))  # 10 min (< 15 min usypiania)


async def self_keepalive_loop():
    """Pinguje publiczny adres aplikacji co SELF_PING_INTERVAL sekund.
    Zapytanie wychodzi do internetu i wraca przez proxy Render, więc liczy się jako ruch
    przychodzący i darmowa instancja nie zasypia. Nie zależy od cron-job.org, którego
    zapytania Render potrafi odrzucać (503/403), mimo że aplikacja działa.
    """
    if not SELF_PING_URL:
        logger.info("Self-ping wyłączony: brak RENDER_EXTERNAL_URL/SELF_PING_URL.")
        return
    url = f"{SELF_PING_URL}/ping"
    logger.info("Self-ping co %s s na %s", SELF_PING_INTERVAL, url)
    while True:
        await asyncio.sleep(SELF_PING_INTERVAL)
        try:
            resp = await get_http_client().get(url, timeout=30.0)
            if resp.status_code != 200:
                logger.warning("Self-ping: HTTP %s", resp.status_code)
        except Exception as exc:
            logger.warning("Self-ping nieudany: %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global HTTP_CLIENT
    HTTP_CLIENT = httpx.AsyncClient(
        timeout=25.0,
        limits=httpx.Limits(max_keepalive_connections=20, max_connections=40)
    )
    reminder_task = asyncio.create_task(calendar_reminder_loop())
    keepalive_task = asyncio.create_task(self_keepalive_loop())
    yield
    reminder_task.cancel()
    keepalive_task.cancel()
    if HTTP_CLIENT and not HTTP_CLIENT.is_closed:
        await HTTP_CLIENT.aclose()


app = FastAPI(title="Home Hub", lifespan=lifespan)

# CORS Middleware (obsługa localhost, 127.0.0.1, LiveServer i urządzeń w sieci)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Security Headers Middleware
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response

os.makedirs("static", exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")


class CalendarEventCreate(BaseModel):
    title: str
    event_date: str
    event_time: Optional[str] = ""
    category: str = "Wspólne"
    created_by: str = "Aplikacja"


class ShoppingItemCreate(BaseModel):
    item: str
    quantity: Optional[str] = "1"
    category: str = "Wszystko"
    added_by: str = "Aplikacja"


class BizTaskCreate(BaseModel):
    client_name: str
    task_type: str
    due_date: str
    priority: str = "Normalny"


class HAToggleRequest(BaseModel):
    entity_id: str


@app.get("/")
async def serve_pwa():
    return FileResponse(
        "static/index.html",
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "Expires": "0"
        }
    )


@app.head("/")
async def serve_pwa_head():
    """Obsługa zapytań HEAD z monitoringu i cronów (0 bajtów)."""
    return Response(content=b"", media_type="text/html")


# --- ULTRA-LEKKIE ENDPOINTY KEEP-ALIVE DLA CRON-JOB.ORG / UPTIME ---
@app.get("/ping")
@app.head("/ping")
@app.get("/healthz")
@app.head("/healthz")
@app.get("/api/cron/keepalive")
@app.head("/api/cron/keepalive")
async def keepalive_ping():
    """Ultra-lekki endpoint (2 bajty 'OK') dedykowany pod cron-job.org / UptimeRobot.
    Utrzymuje darmowy serwer Render wybudzonym bez ryzyka przekroczenia limitu rozmiaru odpowiedzi.
    """
    return Response(content="OK", media_type="text/plain")


@app.get("/manifest.json")
async def serve_manifest():
    return FileResponse("static/manifest.json")


@app.get("/sw.js")
async def serve_sw():
    return FileResponse(
        "static/sw.js",
        media_type="application/javascript",
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "Expires": "0"
        }
    )


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    # Weryfikacja PIN dla połączeń WebSocket
    pin = websocket.query_params.get("pin", "")
    if not APP_PIN or not secrets.compare_digest(pin, APP_PIN):
        await websocket.close(code=1008)  # 1008: Policy Violation
        return

    await ws_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)


# --- POGODA (OPEN-METEO) ---
@app.get("/api/home/weather", dependencies=[Depends(verify_pin)])
async def get_weather():
    url = (
        f"https://api.open-meteo.com/v1/forecast"
        f"?latitude={LATITUDE}&longitude={LONGITUDE}"
        f"&current=temperature_2m,wind_speed_10m,weather_code"
        f"&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max"
        f"&timezone=Europe%2FWarsaw&forecast_days=7"
    )
    client = get_http_client()
    resp = await client.get(url)
    resp.raise_for_status()
    return resp.json()


# --- LISTA ZAKUPÓW (SUPABASE) ---
@app.get("/api/home/shopping", dependencies=[Depends(verify_pin)])
async def list_shopping():
    url = f"{SUPABASE_URL}/rest/v1/home_shopping?select=*&order=is_bought.asc,id.desc&limit=50"
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(url, headers=supabase_headers())
        resp.raise_for_status()
        return resp.json()


@app.post("/api/home/shopping", dependencies=[Depends(verify_pin)])
async def add_shopping(payload: ShoppingItemCreate):
    url = f"{SUPABASE_URL}/rest/v1/home_shopping"
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(url, headers=supabase_headers(), json=payload.model_dump())
        resp.raise_for_status()
    await ws_manager.broadcast_refresh("shopping")
    return {"status": "ok"}


@app.patch("/api/home/shopping/{item_id}/toggle", dependencies=[Depends(verify_pin)])
async def toggle_shopping(item_id: int):
    async with httpx.AsyncClient(timeout=5.0) as client:
        get_url = f"{SUPABASE_URL}/rest/v1/home_shopping?id=eq.{item_id}&select=is_bought"
        curr = (await client.get(get_url, headers=supabase_headers())).json()
        if not curr:
            raise HTTPException(status_code=404, detail="Nie znaleziono pozycji.")
        new_val = not curr[0]["is_bought"]
        patch_url = f"{SUPABASE_URL}/rest/v1/home_shopping?id=eq.{item_id}"
        await client.patch(patch_url, headers=supabase_headers(), json={"is_bought": new_val})
    await ws_manager.broadcast_refresh("shopping")
    return {"status": "ok"}


@app.delete("/api/home/shopping/clear-bought", dependencies=[Depends(verify_pin)])
async def clear_bought():
    url = f"{SUPABASE_URL}/rest/v1/home_shopping?is_bought=eq.true"
    async with httpx.AsyncClient(timeout=5.0) as client:
        await client.delete(url, headers=supabase_headers())
    await ws_manager.broadcast_refresh("shopping")
    return {"status": "ok"}


@app.delete("/api/home/shopping/{item_id}", dependencies=[Depends(verify_pin)])
async def delete_shopping_item(item_id: int):
    url = f"{SUPABASE_URL}/rest/v1/home_shopping?id=eq.{item_id}"
    async with httpx.AsyncClient(timeout=5.0) as client:
        await client.delete(url, headers=supabase_headers())
    await ws_manager.broadcast_refresh("shopping")
    return {"status": "ok"}


# --- MODUŁ KALENDARZ (SUPABASE) ---
@app.get("/api/home/calendar", dependencies=[Depends(verify_pin)])
async def list_calendar_events():
    url = f"{SUPABASE_URL}/rest/v1/home_calendar?select=*&order=event_date.asc,event_time.asc&limit=100"
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(url, headers=supabase_headers())
        resp.raise_for_status()
        return resp.json()


@app.post("/api/home/calendar", dependencies=[Depends(verify_pin)])
async def add_calendar_event(payload: CalendarEventCreate):
    url = f"{SUPABASE_URL}/rest/v1/home_calendar"
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(url, headers=supabase_headers(), json=payload.model_dump())
        resp.raise_for_status()
    await ws_manager.broadcast_refresh("calendar")
    return {"status": "ok"}


@app.delete("/api/home/calendar/{event_id}", dependencies=[Depends(verify_pin)])
async def delete_calendar_event(event_id: int):
    url = f"{SUPABASE_URL}/rest/v1/home_calendar?id=eq.{event_id}"
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.delete(url, headers=supabase_headers())
        resp.raise_for_status()
    await ws_manager.broadcast_refresh("calendar")
    return {"status": "ok"}


@app.api_route("/api/home/reminders/trigger", methods=["GET", "POST"])
@app.api_route("/api/cron/reminders", methods=["GET", "POST"])
async def trigger_reminders_cron(request: Request):
    """Sprawdzenie i wysyłka przypomnień kalendarza.
    Obsługuje GET i POST z zewnętrznego crona (np. cron-job.org) oraz wywołania z aplikacji.
    Zwraca ultra-krótką odpowiedź tekstową 2 bajty ('OK'), co zapobiega błędowi 'zbyt duży rozmiar danych wyjściowych'.
    Sprawdzenie startuje w tle, a odpowiedź wraca od razu: cron nie czeka na Supabase
    i Telegram, więc nie przekracza swojego limitu czasu (cron-job.org: 30 s).
    """
    task = asyncio.create_task(run_reminders_once())
    BACKGROUND_TASKS.add(task)
    task.add_done_callback(BACKGROUND_TASKS.discard)
    return Response(content="OK", media_type="text/plain")


# --- MODUŁ FIRMA (SUPABASE) ---
@app.get("/api/biz/tasks", dependencies=[Depends(verify_pin)])
async def list_biz_tasks():
    url = f"{SUPABASE_URL}/rest/v1/biz_tasks?select=*&order=status.desc,due_date.asc"
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(url, headers=supabase_headers())
        resp.raise_for_status()
        return resp.json()


@app.post("/api/biz/tasks", dependencies=[Depends(verify_pin)])
async def create_biz_task(payload: BizTaskCreate):
    url = f"{SUPABASE_URL}/rest/v1/biz_tasks"
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(url, headers=supabase_headers(), json=payload.model_dump())
        resp.raise_for_status()
    if payload.priority == "Krytyczny":
        await send_telegram_alert(
            f"🚨 <b>Pilne zadanie firmowe:</b>\nKlient: {payload.client_name}\nTyp: {payload.task_type}\nTermin: {payload.due_date}",
            category="Bartosz"
        )
    await ws_manager.broadcast_refresh("biz")
    return {"status": "ok"}


@app.patch("/api/biz/tasks/{task_id}/done", dependencies=[Depends(verify_pin)])
async def toggle_biz_task(task_id: int):
    async with httpx.AsyncClient(timeout=5.0) as client:
        get_url = f"{SUPABASE_URL}/rest/v1/biz_tasks?id=eq.{task_id}&select=status"
        curr = (await client.get(get_url, headers=supabase_headers())).json()
        if not curr:
            raise HTTPException(status_code=404, detail="Nie znaleziono zadania.")
        new_status = "Done" if curr[0]["status"] != "Done" else "Todo"
        patch_url = f"{SUPABASE_URL}/rest/v1/biz_tasks?id=eq.{task_id}"
        await client.patch(patch_url, headers=supabase_headers(), json={"status": new_status})
    await ws_manager.broadcast_refresh("biz")
    return {"status": "ok"}


# --- HOME ASSISTANT (GOTOWE NA PODPIĘCIE ZDALNEGO URL) ---
@app.get("/api/home/ha/states", dependencies=[Depends(verify_pin)])
async def get_ha_states():
    if not HA_URL or not HA_TOKEN:
        return [
            {"entity_id": "light.salon", "state": "on", "attributes": {"friendly_name": "Salon Światło (Tryb Demo)"}},
            {"entity_id": "sensor.temp_dom", "state": "22.1 °C", "attributes": {"friendly_name": "Temperatura Dom (Tryb Demo)"}}
        ]
    headers = {"Authorization": f"Bearer {HA_TOKEN}"}
    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.get(f"{HA_URL}/api/states", headers=headers)
        resp.raise_for_status()
        allowed = ("light.", "switch.", "sensor.")
        return [s for s in resp.json() if s.get("entity_id", "").startswith(allowed)][:10]


# Słownik polskich liczebników głównych
POLISH_NUM_WORDS = {
    'jeden': '1', 'jedna': '1', 'jedno': '1',
    'dwa': '2', 'dwie': '2', 'dwoje': '2',
    'trzy': '3', 'troje': '3',
    'cztery': '4', 'czworo': '4',
    'pięć': '5', 'piec': '5',
    'sześć': '6', 'szesc': '6',
    'siedem': '7',
    'osiem': '8',
    'dziewięć': '9', 'dziewiec': '9',
    'dziesięć': '10', 'dziesiec': '10',
    'jedenaście': '11', 'jedenascie': '11',
    'dwanaście': '12', 'dwanascie': '12',
    'trzynaście': '13', 'trzynascie': '13',
    'czternaście': '14', 'czternascie': '14',
    'piętnaście': '15', 'pietnascie': '15',
    'szesnaście': '16', 'szesnascie': '16',
    'siedemnaście': '17', 'siedemnascie': '17',
    'osiemnaście': '18', 'osiemnascie': '18',
    'dziewiętnaście': '19', 'dziewietnascie': '19',
    'dwadzieścia': '20', 'dwadziescia': '20',
    'trzydzieści': '30', 'trzydziesci': '30',
    'czterdzieści': '40', 'czterdziesci': '40',
    'pięćdziesiąt': '50', 'piecdziesiat': '50',
    'pół': '0.5', 'pol': '0.5',
}

KNOWN_SHOPPING_UNITS = [
    'x', 'szt', 'sztuk', 'sztuki', 'sztukę', 'sztuke', 'op', 'opak', 'opakowanie', 'opakowania', 'opakowań', 'opakowan',
    'kg', 'g', 'dag', 'l', 'litr', 'litry', 'litrow', 'litrów', 'butelka', 'butelki', 'butelek',
    'puszka', 'puszki', 'puszek', 'karton', 'kartony', 'kartonów', 'kartonow', 'zgrzewka', 'zgrzewki', 'zgrzewek',
    'pęczek', 'peczek', 'pęczki', 'bochenek', 'bochenki'
]


def parse_polish_item(raw: str) -> tuple[str, str]:
    """Inteligentne rozpoznawanie ilości i nazwy w języku polskim:
    - '2 mleka' -> ('mleka', '2')
    - '5 jajek' -> ('jajek', '5')
    - 'jajka 10' -> ('jajka', '10')
    - 'chleb 2' -> ('chleb', '2')
    - '2x chleb' -> ('chleb', '2 szt.')
    - '1.5 kg mąki' -> ('mąki', '1.5 kg')
    - 'woda 6 butelek' -> ('woda', '6 butelek')
    - 'mleko - 2 opakowania' -> ('mleko', '2 opakowania')
    """
    raw = raw.strip()
    if not raw:
        return "", "1"

    # 1. Sprawdź myślnik: 'towar - ilość'
    if " - " in raw:
        parts = raw.split(" - ", 1)
        return parts[0].strip(), parts[1].strip()

    known_units = set(KNOWN_SHOPPING_UNITS)

    # 2. Liczba na początku: '2 mleka', '2x chleb', '2 kg ziemniaków', '1.5l wody'
    m_start = re.match(r'^(\d+(?:[.,]\d+)?)\s*([a-zA-ZąćęłńóśźżĄĆĘŁŃÓŚŹŻ]{1,10})?\s+(.+)$', raw)
    if m_start:
        num = m_start.group(1).replace(",", ".")
        unit = m_start.group(2)
        rest = m_start.group(3).strip()
        if unit and unit.lower() in known_units:
            qty = f"{num} {unit}" if unit.lower() != 'x' else f"{num} szt."
            return rest, qty
        elif not unit:
            return rest, num

    # 3. Liczba na końcu: 'jajka 10', 'mleko 2', 'chleb 2 szt', 'woda 6 butelek'
    m_end = re.match(r'^(.+?)\s+(\d+(?:[.,]\d+)?)\s*([a-zA-ZąćęłńóśźżĄĆĘŁŃÓŚŹŻ]{1,10})?$', raw)
    if m_end:
        item = m_end.group(1).strip()
        num = m_end.group(2).replace(",", ".")
        unit = m_end.group(3)
        if unit and unit.lower() in known_units:
            return item, f"{num} {unit}"
        elif not unit:
            return item, num

    return raw, "1"


SHOPPING_COMMAND_PREFIXES = [
    "/dodaj do listy zakupów", "dodaj do listy zakupów",
    "/dodaj do listy zakupow", "dodaj do listy zakupow",
    "/dodaj na listę zakupów", "dodaj na listę zakupów",
    "/dodaj na liste zakupow", "dodaj na liste zakupow",
    "/dopisz do listy zakupów", "dopisz do listy zakupów",
    "/dopisz do listy zakupow", "dopisz do listy zakupow",
    "/dopisz na listę zakupów", "dopisz na listę zakupów",
    "/dopisz na liste zakupow", "dopisz na liste zakupow",
    "/dodaj do zakupów", "dodaj do zakupów",
    "/dodaj do zakupow", "dodaj do zakupow",
    "/dopisz do zakupów", "dopisz do zakupów",
    "/dopisz do zakupow", "dopisz do zakupow",
    "/dodaj do listy", "dodaj do listy",
    "/dopisz do listy", "dopisz do listy",
    "/dodaj na zakupy", "dodaj na zakupy",
    "/dopisz na zakupy", "dopisz na zakupy",
    "/dodaj na listę", "dodaj na listę",
    "/dodaj na liste", "dodaj na liste",
    "/dopisz na listę", "dopisz na listę",
    "/dopisz na liste", "dopisz na liste",
    "/do listy zakupów", "do listy zakupów",
    "/do listy zakupow", "do listy zakupow",
    "/na listę zakupów", "na listę zakupów",
    "/na liste zakupow", "na liste zakupow",
    "/lista zakupów", "lista zakupów",
    "/lista zakupow", "lista zakupow",
    "/do zakupów", "do zakupów",
    "/do zakupow", "do zakupow",
    "/do listy", "do listy",
    "/na zakupy", "na zakupy",
    "/na listę", "na listę",
    "/na liste", "na liste",
    "/zakupy", "zakupy",
    "/kupić", "kupić",
    "/kupic", "kupic",
    "/kup", "kup",
    "/dopisz", "dopisz",
    "/dodaj", "dodaj",
    "/wrzuć", "wrzuć",
    "/wrzuc", "wrzuc"
]


def strip_shopping_prefixes(text: str) -> str:
    """Usuwa komendy i prefiksy zakupowe (np. 'dodaj do zakupów', 'kup', 'na listę:')."""
    cleaned = text.strip()
    sorted_prefixes = sorted(SHOPPING_COMMAND_PREFIXES, key=len, reverse=True)
    low = cleaned.lower()
    for prefix in sorted_prefixes:
        if low.startswith(prefix):
            rest = cleaned[len(prefix):]
            if not rest or rest[0] in " \t:\n-,":
                cleaned = rest.lstrip(" \t:\n-,")
                low = cleaned.lower()
                break
    return cleaned


def split_and_parse_shopping(raw_text: str) -> list[tuple[str, str]]:
    """Rozbija tekst zakupów na poszczególne produkty z ilościami, nawet gdy nie ma przecinków
    (np. '2 jajka 3 mleka 5 bułek i sok' -> [('jajka', '2'), ('mleka', '3'), ('bułek', '5'), ('sok', '1')])
    oraz zamienia liczebniki słowne ('trzy mleka i chleb' -> [('mleka', '3'), ('chleb', '1')]).
    """
    cleaned = strip_shopping_prefixes(raw_text)

    # 1. Zamiana słownych liczebników na cyfry
    for word, num in POLISH_NUM_WORDS.items():
        cleaned = re.sub(rf'\b{word}\b', num, cleaned, flags=re.I)

    # 2. Zamiana spójników na przecinek
    cleaned = re.sub(r'\s+(?:i|oraz|\+|a także|a takze)\s+', ', ', cleaned, flags=re.I)

    # 3. Wstaw przecinek przed liczbą, która zaczyna kolejną pozycję
    unit_pattern = '|'.join(KNOWN_SHOPPING_UNITS)
    cleaned = re.sub(
        rf'([^\W\d_]+)\s+(?=\d+(?:[.,]\d+)?\s+(?!{unit_pattern}\b)[^\W\d_]+)',
        r'\1, ',
        cleaned,
        flags=re.I
    )
    cleaned = re.sub(
        rf'([^\W\d_]+)\s+(?=\d+(?:[.,]\d+)?\s+(?:{unit_pattern})\s+[^\W\d_]+)',
        r'\1, ',
        cleaned,
        flags=re.I
    )

    chunks = [c.strip() for c in re.split(r'[,;\n]+', cleaned) if c.strip()]
    results = []
    for chunk in chunks:
        chunk_clean = strip_shopping_prefixes(chunk)
        item_name, qty = parse_polish_item(chunk_clean or chunk)
        if item_name:
            # Estetyczna pierwsza wielka litera
            clean_item = item_name[0].upper() + item_name[1:] if len(item_name) > 1 else item_name.upper()
            results.append((clean_item, qty))
    return results


POLISH_CALENDAR_MONTHS = {
    'stycz': 1, 'lut': 2, 'marz': 3, 'kwiet': 4, 'maj': 5, 'czerwc': 6,
    'lip': 7, 'sierp': 8, 'wrześ': 9, 'wrzes': 9, 'październik': 10, 'pazdziernik': 10,
    'listopad': 11, 'grudzi': 12
}

WEEKDAYS_PL = [
    ('poniedział', 0), ('poniedzial', 0),
    ('wtork', 1), ('wtorek', 1),
    ('środ', 2), ('srod', 2),
    ('czwart', 3),
    ('piąt', 4), ('piat', 4),
    ('sobot', 5),
    ('niedziel', 6)
]


def extract_time_from_calendar_text(text: str) -> tuple[str, str]:
    """Wyszukuje godzinę w tekście i usuwa jej oznaczenie z tekstu.
    Zwraca: (oczyszczony_tekst, 'HH:MM' lub '')
    Obsługuje:
    - 'o godz. 10.00', 'godz 10.00', 'o godzinie 14:30', 'godzina 9'
    - 'o 10.00', 'o 10:00', 'o 16', 'o 9 rano', '18:00'
    - '10.00', '15.30'
    """
    s = text

    # 1. 'o godz(ina/inie)? HH:MM lub HH.MM' lub 'godz(ina/inie)? HH:MM/HH.MM'
    m1 = re.search(
        r'\b(?:o\s+)?(?:godz(?:ina|inie|\.)?)\s*([01]?\d|2[0-3])[:.]([0-5]\d)\b',
        s,
        flags=re.IGNORECASE
    )
    if m1:
        time_str = f"{int(m1.group(1)):02d}:{int(m1.group(2)):02d}"
        s = s[:m1.start()] + " " + s[m1.end():]
        return re.sub(r'\s+', ' ', s).strip(), time_str

    # 2. 'o HH:MM' lub 'o HH.MM' (np. 'o 10.00', 'o 14:30')
    m2 = re.search(
        r'\b(?:o|na)\s+([01]?\d|2[0-3])[:.]([0-5]\d)\b',
        s,
        flags=re.IGNORECASE
    )
    if m2:
        time_str = f"{int(m2.group(1)):02d}:{int(m2.group(2)):02d}"
        s = s[:m2.start()] + " " + s[m2.end():]
        return re.sub(r'\s+', ' ', s).strip(), time_str

    # 3. Godzina z dwukropkiem HH:MM (np. '10:00')
    m3 = re.search(
        r'\b([01]?\d|2[0-3]):([0-5]\d)\b',
        s
    )
    if m3:
        time_str = f"{int(m3.group(1)):02d}:{int(m3.group(2)):02d}"
        s = s[:m3.start()] + " " + s[m3.end():]
        return re.sub(r'\s+', ' ', s).strip(), time_str

    # 4. 'o godz(ina/inie)? HH' lub 'godz(ina/inie)? HH' (np. 'godz 10', 'godzina 9')
    m4 = re.search(
        r'\b(?:o\s+)?(?:godz(?:ina|inie|\.)?)\s*([01]?\d|2[0-3])\b',
        s,
        flags=re.IGNORECASE
    )
    if m4:
        h = int(m4.group(1))
        time_str = f"{h:02d}:00"
        s = s[:m4.start()] + " " + s[m4.end():]
        return re.sub(r'\s+', ' ', s).strip(), time_str

    # 5. 'o HH' lub 'na HH' z ewentualnym określeniem pory (np. 'o 16', 'o 9 rano', 'o 6 wieczorem')
    m5 = re.search(
        r'\b(?:o|na)\s+([01]?\d|2[0-3])(?:\s*(rano|wieczorem|w\s+południe|po\s+południu))?\b',
        s,
        flags=re.IGNORECASE
    )
    if m5:
        h = int(m5.group(1))
        mod = (m5.group(2) or "").lower()
        if ("południu" in mod or "wieczorem" in mod) and 1 <= h <= 11:
            h += 12
        time_str = f"{h:02d}:00"
        s = s[:m5.start()] + " " + s[m5.end():]
        return re.sub(r'\s+', ' ', s).strip(), time_str

    # 6. Samo HH.MM (z kropką, np. '10.00' lub '15.30'), ale nie data!
    m6 = re.search(
        r'(?<![.\d])([01]?\d|2[0-3])\.([0-5]\d)(?![.\d])',
        s
    )
    if m6:
        time_str = f"{int(m6.group(1)):02d}:{int(m6.group(2)):02d}"
        s = s[:m6.start()] + " " + s[m6.end():]
        return re.sub(r'\s+', ' ', s).strip(), time_str

    return s.strip(), ""


def parse_calendar_input(text: str, default_user: str = "Bartosz") -> tuple[str, str, str, str]:
    """Inteligentne rozpoznawanie daty, godziny, tytułu i kategorii:
    - 'kalendarz 12 stycznia godz 10.00 neonatolog szpital miejski' -> ('Neonatolog szpital miejski', '2027-01-12', '10:00', 'Bartosz')
    - '15.11 dentysta 16:30' -> ('Dentysta', '2026-11-15', '16:30', 'Bartosz')
    - 'śmieci jutro bio' -> ('Bio', '2026-11-10', '', 'Śmieci')
    """
    now = get_poland_time().date()
    cleaned = text.strip()

    # 1. Obsługa prefixów (w tym z literówkami i 'dodaj')
    for prefix in [
        "dodaj do kalendarza", "dodaj kalendarz", "dodaj kalednarz", "dodaj terminy", "dodaj termin", "dodaj do terminu",
        "dodaj wydarzenie", "dodaj wizytę", "dodaj wizyte", "dodaj spotkanie", "dodaj śmieci", "dodaj smieci",
        "/kalendarz", "kalendarz", "/kalednarz", "kalednarz", "/terminy", "terminy", "/termin", "termin",
        "/smieci", "smieci", "/śmieci", "śmieci", "/wydarzenie", "wydarzenie",
        "/spotkanie", "spotkanie", "/wizyta", "wizyta", "/event", "event"
    ]:
        if cleaned.lower().startswith(prefix):
            cleaned = cleaned[len(prefix):].strip()
            cleaned = re.sub(r'^[:\-,\s]+', '', cleaned).strip()
            break

    lower = cleaned.lower()
    cat = "Wspólne"
    if any(k in lower for k in ['śmieci', 'smieci', 'bio', 'plastik', 'papier', 'zmieszane', 'odpady']):
        cat = "Śmieci"
    elif any(k in lower for k in ['daria', 'darii']):
        cat = "Daria"
    elif any(k in lower for k in ['bartosz', 'bartosza', 'bartek', 'bartka']):
        cat = "Bartosz"
    elif any(k in lower for k in ['wspólne', 'wspolne', 'wspólny', 'wspolny', 'razem', 'dom']):
        cat = "Wspólne"
    else:
        cat = "Daria" if default_user.lower() == "daria" else "Bartosz"

    event_date = str(now)
    time_str = ""

    # 2. Wstępne wyciągnięcie jawnej godziny (godz., dwukropek, o HH.MM)
    m_godz = re.search(r'\b(?:o\s+)?godz(?:ina|inie|\.)?\s*([01]?\d|2[0-3])(?:[:.]([0-5]\d))?\b', cleaned, flags=re.I)
    if m_godz:
        h = int(m_godz.group(1))
        m = int(m_godz.group(2)) if m_godz.group(2) is not None else 0
        time_str = f"{h:02d}:{m:02d}"
        cleaned = cleaned[:m_godz.start()] + " " + cleaned[m_godz.end():]
        cleaned = re.sub(r'\s+', ' ', cleaned).strip()

    if not time_str:
        m_colon = re.search(r'\b(?:o\s+)?([01]?\d|2[0-3]):([0-5]\d)\b', cleaned, flags=re.I)
        if m_colon:
            time_str = f"{int(m_colon.group(1)):02d}:{int(m_colon.group(2)):02d}"
            cleaned = cleaned[:m_colon.start()] + " " + cleaned[m_colon.end():]
            cleaned = re.sub(r'\s+', ' ', cleaned).strip()

    if not time_str:
        m_at_dot = re.search(r'\b(?:o|na)\s+([01]?\d|2[0-3])\.([0-5]\d)\b', cleaned, flags=re.I)
        if m_at_dot:
            time_str = f"{int(m_at_dot.group(1)):02d}:{int(m_at_dot.group(2)):02d}"
            cleaned = cleaned[:m_at_dot.start()] + " " + cleaned[m_at_dot.end():]
            cleaned = re.sub(r'\s+', ' ', cleaned).strip()

    # 3. Szukaj daty: pojutrze, jutro, dziś, miesiące słownie, dni tygodnia, format numeryczny
    lower = cleaned.lower()
    found_date = False

    if "pojutrze" in lower:
        event_date = str(now + datetime.timedelta(days=2))
        cleaned = re.sub(r'\bpojutrze\b', '', cleaned, flags=re.I).strip()
        found_date = True
    elif "jutro" in lower:
        event_date = str(now + datetime.timedelta(days=1))
        cleaned = re.sub(r'\bjutro\b', '', cleaned, flags=re.I).strip()
        found_date = True
    elif "dzisiaj" in lower or "dziś" in lower:
        event_date = str(now)
        cleaned = re.sub(r'\b(dzisiaj|dziś)\b', '', cleaned, flags=re.I).strip()
        found_date = True

    if not found_date:
        # Polskie miesiące słownie, np. '12 stycznia', '9 listopad'
        m_month = re.search(r'\b(\d{1,2})\s+([a-zA-ZąćęłńóśźżĄĆĘŁŃÓŚŹŻ]+)(?:\s+(\d{4}))?\b', cleaned)
        if m_month:
            d_val = int(m_month.group(1))
            m_word = m_month.group(2).lower()
            for prefix_m, m_num in POLISH_CALENDAR_MONTHS.items():
                if m_word.startswith(prefix_m):
                    y_val = int(m_month.group(3)) if m_month.group(3) else now.year
                    # Jeśli nie podano roku, a data minęła w bieżącym roku -> kolejny rok
                    if not m_month.group(3):
                        if m_num < now.month or (m_num == now.month and d_val < now.day):
                            y_val = now.year + 1
                    event_date = f"{y_val:04d}-{m_num:02d}-{d_val:02d}"
                    cleaned = cleaned[:m_month.start()] + " " + cleaned[m_month.end():]
                    cleaned = re.sub(r'\s+', ' ', cleaned).strip()
                    found_date = True
                    break

    if not found_date:
        # Dni tygodnia (np. 'we wtorek', 'w piątek', 'sobota')
        m_wday = re.search(r'\b(?:w|we)?\s*(poniedzia[łl][a-z]*|wtork?[a-z]*|wtorek|\bśrod[a-z]*|\bsrod[a-z]*|czwart[a-z]*|pi[ąa]t[a-z]*|sobot[a-z]*|niedziel[a-z]*)\b', cleaned, flags=re.I)
        if m_wday:
            w_word = m_wday.group(1).lower()
            target_w = None
            for pfx, w_num in WEEKDAYS_PL:
                if w_word.startswith(pfx):
                    target_w = w_num
                    break
            if target_w is not None:
                days_ahead = (target_w - now.weekday()) % 7
                if days_ahead == 0:
                    days_ahead = 7
                event_date = str(now + datetime.timedelta(days=days_ahead))
                cleaned = cleaned[:m_wday.start()] + " " + cleaned[m_wday.end():]
                cleaned = re.sub(r'\s+', ' ', cleaned).strip()
                found_date = True

    if not found_date:
        # Format numeryczny DD.MM lub DD.MM.YYYY
        m_date = re.search(r'\b(\d{1,2})[./-](\d{1,2})(?:[./-](\d{4}))?\b', cleaned)
        if m_date:
            day = int(m_date.group(1))
            month = int(m_date.group(2))
            year = int(m_date.group(3)) if m_date.group(3) else now.year
            if not m_date.group(3):
                if month < now.month or (month == now.month and day < now.day):
                    year = now.year + 1
            event_date = f"{year:04d}-{month:02d}-{day:02d}"
            cleaned = cleaned[:m_date.start()] + " " + cleaned[m_date.end():]
            cleaned = re.sub(r'\s+', ' ', cleaned).strip()
            found_date = True

    # 4. Jeśli data została już wycięta, a nadal nie ma godziny:
    # wywołujemy extract_time_from_calendar_text na pozostałym tekście
    if not time_str:
        cleaned, time_str = extract_time_from_calendar_text(cleaned)

    # 5. Oczyszczenie tytułu ze zbędnych słów kluczowych i łączników
    cleaned = re.sub(r'\b(daria|darii|bartosz|bartosza|bartek|bartka|wspólne|wspolne|wspólny|wspolny)\b', '', cleaned, flags=re.I).strip()
    cleaned = re.sub(r'^(o|w|we|na|ze|z|dla|do)\s+', '', cleaned, flags=re.I).strip()
    cleaned = re.sub(r'\s+', ' ', cleaned).strip(' \t-–—:,;')
    title = (cleaned[0].upper() + cleaned[1:]) if cleaned else "Wydarzenie"

    return title, event_date, time_str, cat


DATE_MENTION_RE = re.compile(
    r'\b(?:'
    r'pojutrze|jutro|dzisiaj|dziś'
    r'|(?:0?[1-9]|[12]\d|3[01])[./-](?:0?[1-9]|1[0-2])(?:[./-]\d{4})?(?!\d)'
    r'|\d{1,2}\s+(?:stycz|lut|marz|kwiet|maj|czerwc|lip|sierp|wrze[śs]|pa[źz]dziernik|listopad|grudzi)\w*'
    r'|poniedzia[łl]\w*|wtor\w*|[śs]rod\w*|czwart\w*|pi[ąa]t(?:ek|k)\w*|sobot\w*|niedziel\w*'
    r')',
    flags=re.IGNORECASE
)
TIME_MENTION_RE = re.compile(
    r'\b(?:o\s+|godz(?:ina|inie|\.)?\s*)(?:[01]?\d|2[0-3])\b|\b(?:[01]?\d|2[0-3]):[0-5]\d\b',
    flags=re.IGNORECASE
)


def looks_like_multiple_events(text: str) -> bool:
    """Czy wiadomość opisuje więcej niż jeden termin (kilka dat, kilka godzin albo kilka linii)."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return (
        len(lines) > 1
        or len(DATE_MENTION_RE.findall(text)) > 1
        or len(TIME_MENTION_RE.findall(text)) > 1
    )


def parse_multiple_calendar_events(text: str, default_user: str = "Bartosz") -> list[dict]:
    """Prosty parser awaryjny (bez AI) dla wiadomości z jednym lub kilkoma terminami.
    Fragment bez własnej daty dziedziczy datę poprzedniego ('jutro dentysta o 10 i fryzjer o 15').
    Zwraca pustą listę, gdy w tekście nie ma żadnej daty."""
    def has_title(chunk: str) -> bool:
        return parse_calendar_input(chunk, default_user)[0] != "Wydarzenie"

    chunks: list[str] = []
    for piece in re.split(r'\n|;|,|\s+(?:i|oraz)\s+', text):
        piece = piece.strip()
        if not piece:
            continue
        has_date = bool(DATE_MENTION_RE.search(piece))
        has_when = has_date or bool(TIME_MENTION_RE.search(piece))
        # Nowy termin: kolejna data, albo data/godzina, gdy obie strony mają własną treść
        if not chunks or (has_date and DATE_MENTION_RE.search(chunks[-1])) or (
            has_when and has_title(piece) and has_title(chunks[-1])
        ):
            chunks.append(piece)
        else:
            chunks[-1] += " " + piece

    events = []
    last_date = ""
    for chunk in chunks:
        title, ev_date, ev_time, cat = parse_calendar_input(chunk, default_user)
        if DATE_MENTION_RE.search(chunk):
            last_date = ev_date
        elif not last_date:
            continue
        events.append({"title": title, "event_date": last_date, "event_time": ev_time, "category": cat})
    return normalize_calendar_events(events)[0]


def normalize_calendar_events(raw_events: list) -> tuple[list[dict], int]:
    """Sprawdza daty i godziny, usuwa duplikaty. Zwraca (poprawne wydarzenia, liczba pominiętych)."""
    events: list[dict] = []
    seen = set()
    skipped = 0
    for raw in raw_events:
        title = str(raw.get("title") or "").strip()
        try:
            ev_date = datetime.date.fromisoformat(str(raw.get("event_date") or "").strip()[:10]).isoformat()
        except ValueError:
            ev_date = ""
        if not title or not ev_date:
            skipped += 1
            continue
        m_time = re.match(r'^([01]?\d|2[0-3])[:.]([0-5]\d)', str(raw.get("event_time") or "").strip())
        ev_time = f"{int(m_time.group(1)):02d}:{m_time.group(2)}" if m_time else ""
        key = (title.lower(), ev_date, ev_time)
        if key in seen:
            continue
        seen.add(key)
        events.append({
            "title": title,
            "event_date": ev_date,
            "event_time": ev_time,
            "category": raw.get("category") or "Wspólne"
        })
    return events, skipped


TELEGRAM_TEXT_LIMIT = 4000  # Telegram odrzuca wiadomości powyżej 4096 znaków


def split_telegram_text(text: str) -> list[str]:
    """Dzieli długi tekst na części mieszczące się w limicie Telegrama (po liniach)."""
    parts = [""]
    for line in text.split("\n"):
        while len(line) > TELEGRAM_TEXT_LIMIT:
            parts.append(line[:TELEGRAM_TEXT_LIMIT])
            line = line[TELEGRAM_TEXT_LIMIT:]
        if len(parts[-1]) + len(line) + 1 > TELEGRAM_TEXT_LIMIT:
            parts.append(line)
        else:
            parts[-1] = f"{parts[-1]}\n{line}" if parts[-1] else line
    return [part for part in parts if part.strip()]


async def call_telegram(method: str, payload: dict) -> Optional[dict]:
    """Wywołuje Telegram API. Gdy Telegram odrzuci formatowanie HTML (np. znak '<' w tekście od AI),
    ponawia wysyłkę czystym tekstem, żeby wiadomość nie przepadła."""
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/{method}"
    client = get_http_client()
    resp = await client.post(url, json=payload)
    if resp.status_code == 400 and "parse entities" in resp.text:
        plain = {k: v for k, v in payload.items() if k != "parse_mode"}
        plain["text"] = html.unescape(re.sub(r'</?(?:b|i|u|s|code|pre)>', '', payload["text"]))
        resp = await client.post(url, json=plain)
    if resp.status_code != 200:
        logger.warning("Telegram %s zwrócił kod %s: %s", method, resp.status_code, resp.text[:200])
        return None
    return resp.json()


async def reply_telegram(chat_id: int | str, text: str) -> None:
    if not TELEGRAM_BOT_TOKEN or not chat_id:
        return
    try:
        for part in split_telegram_text(text):
            await call_telegram("sendMessage", {"chat_id": chat_id, "text": part, "parse_mode": "HTML"})
    except Exception as exc:
        logger.error("Błąd wysyłki Telegram reply: %s", exc)


async def download_telegram_file(file_id: str) -> tuple[bytes, str]:
    """Pobiera zawartość pliku (zdjęcie, audio) bezpośrednio z Telegram API."""
    if not TELEGRAM_BOT_TOKEN or not file_id:
        return b"", ""
    try:
        client = get_http_client()
        info_res = await client.get(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/getFile",
            params={"file_id": file_id}
        )
        data = info_res.json()
        if not data.get("ok"):
            logger.error("Telegram getFile odrzucony: %s", data.get("description"))
            return b"", ""
        file_path = data["result"]["file_path"]
        file_res = await client.get(f"https://api.telegram.org/file/bot{TELEGRAM_BOT_TOKEN}/{file_path}")
        if file_res.status_code != 200:
            logger.error("Pobieranie pliku Telegram: HTTP %s", file_res.status_code)
            return b"", ""
        return file_res.content, file_path
    except Exception as exc:
        logger.error("Błąd pobierania pliku Telegram (%s): %s", file_id, exc)
        return b"", ""


# --- PAMIĘĆ OCZEKUJĄCYCH ZATWIERDZEŃ WYDARZEŃ KALENDARZA ---
PENDING_CALENDAR_ACTIONS: dict[str, dict] = {}
LAST_PENDING_PER_CHAT: dict[str, str] = {}


def cleanup_pending_actions() -> None:
    now_ts = time.time()
    expired = [k for k, v in PENDING_CALENDAR_ACTIONS.items() if now_ts - v.get("created_at", 0) > 7200]
    for k in expired:
        PENDING_CALENDAR_ACTIONS.pop(k, None)


def parse_time_from_text(t: str) -> Optional[str]:
    """Wyciąga godzinę w formacie HH:MM z dowolnego tekstu użytkownika (np. '14:30', '9.15', 'o 16', '9')."""
    if not t:
        return None
    s = t.strip().lower()
    # 1. Format HH:MM lub H:MM lub HH.MM lub H.MM
    m1 = re.search(r'\b([01]?\d|2[0-3])[:.]([0-5]\d)\b', s)
    if m1:
        return f"{int(m1.group(1)):02d}:{int(m1.group(2)):02d}"
    # 2. Format HH MM (np. 14 30)
    m2 = re.search(r'\b([01]?\d|2[0-3])\s+([0-5]\d)\b', s)
    if m2:
        return f"{int(m2.group(1)):02d}:{int(m2.group(2)):02d}"
    # 3. Sama godzina (np. 'o 14', '14', 'o 9', '9')
    m3 = re.search(r'\b(?:o\s+)?([01]?\d|2[0-3])(?:\s*(?:rano|wieczorem|w południe|po południu))?\b', s)
    if m3:
        h = int(m3.group(1))
        if 0 <= h <= 23:
            return f"{h:02d}:00"
    return None


def _non_time_words(text: str) -> list[str]:
    fillers = {
        "o", "na", "godz", "godzina", "godzinie", "około", "okolo", "ok", "chyba", "rano",
        "wieczorem", "w", "południe", "po", "południu", "będzie", "bedzie", "tak"
    }
    return [w for w in re.findall(r'[^\W\d_]+', text.lower()) if w not in fillers]


def parse_time_reply(text: str) -> Optional[str]:
    """Godzina tylko wtedy, gdy cała wiadomość jest godziną ('14:30', 'o 16').
    'Fryzjer 5.01 o 12' to nowy termin, a nie odpowiedź na pytanie o godzinę."""
    if _non_time_words(text) or len(re.findall(r'\d+', text)) > 2:
        return None
    return parse_time_from_text(text)


async def save_calendar_events(events: list[dict], sender: str) -> bool:
    """Zapisuje wszystkie wydarzenia jednym zapytaniem (albo wszystkie, albo żadne)."""
    try:
        resp = await get_http_client().post(
            f"{SUPABASE_URL}/rest/v1/home_calendar",
            headers=supabase_headers(),
            json=[{
                "title": ev.get("title", "Wydarzenie"),
                "event_date": ev.get("event_date"),
                "event_time": ev.get("event_time", ""),
                "category": ev.get("category", "Wspólne"),
                "created_by": f"TG ({sender})"
            } for ev in events]
        )
    except Exception as exc:
        logger.error("Błąd zapisu wydarzeń do Supabase: %s", exc)
        return False
    if resp.status_code not in (200, 201):
        logger.error("Supabase odrzucił zapis wydarzeń: HTTP %s %s", resp.status_code, resp.text[:200])
        return False
    await ws_manager.broadcast_refresh("calendar")
    return True


CALENDAR_SAVE_ERROR = "⚠️ <b>Nie udało się zapisać wydarzeń w kalendarzu.</b>\nNic nie zostało dodane. Spróbuj zatwierdzić jeszcze raz za chwilę."


def find_next_event_needing_time(events: list[dict], start_idx: int = 0) -> Optional[int]:
    """Zwraca indeks pierwszego wydarzenia bez ustalonej godziny (z pominięciem kategorii Śmieci)."""
    for idx in range(start_idx, len(events)):
        ev = events[idx]
        cat = ev.get("category", "Wspólne")
        if cat != "Śmieci" and not ev.get("event_time"):
            return idx
    return None


def format_events_summary(events: list[dict]) -> str:
    cat_icons = {"Bartosz": "🧔", "Daria": "🌸", "Wspólne": "🏡", "Śmieci": "🗑️"}
    lines = []
    for idx, ev in enumerate(events, 1):
        cat = ev.get("category", "Wspólne")
        icon = cat_icons.get(cat, "📌")
        title = ev.get("title", "Wydarzenie")
        d = ev.get("event_date", "")
        t = ev.get("event_time", "")
        time_part = f" o godz. <b>{t}</b>" if t else ""
        if len(events) == 1:
            lines.append(f"• {icon} <b>{title}</b>\n  📅 Data: <b>{d}</b>{time_part}\n  🏷️ Kategoria: <b>{cat}</b>")
        else:
            lines.append(f"{idx}. {icon} <b>{title}</b> — <b>{d}</b>{time_part} <i>[{cat}]</i>")
    return "\n".join(lines)


async def send_telegram_with_keyboard(chat_id: int | str, text: str, inline_keyboard: list) -> Optional[dict]:
    if not TELEGRAM_BOT_TOKEN or not chat_id:
        return None
    try:
        parts = split_telegram_text(text)
        for part in parts[:-1]:
            await call_telegram("sendMessage", {"chat_id": chat_id, "text": part, "parse_mode": "HTML"})
        data = await call_telegram("sendMessage", {
            "chat_id": chat_id,
            "text": parts[-1],
            "parse_mode": "HTML",
            "reply_markup": {"inline_keyboard": inline_keyboard}
        })
        if data:
            return data.get("result")
    except Exception as exc:
        logger.error("Błąd wysyłki Telegram z klawiaturą: %s", exc)
    return None


async def edit_telegram_message(
    chat_id: int | str,
    message_id: int,
    text: str,
    remove_keyboard: bool = True,
    inline_keyboard: Optional[list] = None
) -> None:
    if not TELEGRAM_BOT_TOKEN or not chat_id or not message_id:
        return
    parts = split_telegram_text(text)
    payload = {
        "chat_id": chat_id,
        "message_id": message_id,
        "text": parts[0],
        "parse_mode": "HTML"
    }
    if inline_keyboard is not None:
        payload["reply_markup"] = {"inline_keyboard": inline_keyboard}
    elif remove_keyboard:
        payload["reply_markup"] = {"inline_keyboard": []}
    try:
        await call_telegram("editMessageText", payload)
        for part in parts[1:]:
            await call_telegram("sendMessage", {"chat_id": chat_id, "text": part, "parse_mode": "HTML"})
    except Exception as exc:
        logger.error("Błąd edycji wiadomości Telegram: %s", exc)


async def answer_telegram_callback(callback_query_id: str, text: str = "") -> None:
    if not TELEGRAM_BOT_TOKEN or not callback_query_id:
        return
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/answerCallbackQuery"
    try:
        client = get_http_client()
        await client.post(url, json={"callback_query_id": callback_query_id, "text": text})
    except Exception as exc:
        logger.error("Błąd answerCallbackQuery: %s", exc)


async def ask_time_decision_for_event(
    chat_id: int | str,
    token: str,
    event_idx: int,
    message_id: Optional[int] = None
) -> None:
    """Pyta użytkownika, czy dla danego wydarzenia ustalono godzinę (Tak / Nie)."""
    pending = PENDING_CALENDAR_ACTIONS.get(token)
    if not pending or event_idx >= len(pending.get("events", [])):
        return

    pending["current_time_idx"] = event_idx
    pending["state"] = "awaiting_time_decision"
    ev = pending["events"][event_idx]

    title = ev.get("title", "Wydarzenie")
    d = ev.get("event_date", "")
    cat = ev.get("category", "Wspólne")
    cat_icons = {"Bartosz": "🧔", "Daria": "🌸", "Wspólne": "🏡", "Śmieci": "🗑️"}
    icon = cat_icons.get(cat, "📌")
    total = len(pending["events"])
    position = f" ({event_idx + 1} z {total})" if total > 1 else ""

    msg = (
        f"📋 <b>Dodawanie wydarzenia do kalendarza{position}:</b>\n"
        f"• {icon} <b>{title}</b>\n"
        f"  📅 Data: <b>{d}</b> <i>[{cat}]</i>\n\n"
        f"❓ <b>Czy ustalono już godzinę tego wydarzenia?</b>"
    )
    keyboard = [
        [
            {"text": "🕒 Tak, podaj godzinę", "callback_data": f"cal_time_yes:{token}"},
            {"text": "❌ Nie, cały dzień", "callback_data": f"cal_time_no:{token}"}
        ]
    ]
    if find_next_event_needing_time(pending["events"], event_idx + 1) is not None:
        keyboard.append([{"text": "⏭️ Wszystkie pozostałe na cały dzień", "callback_data": f"cal_time_rest:{token}"}])

    if message_id:
        await edit_telegram_message(
            chat_id,
            message_id,
            msg,
            remove_keyboard=False,
            inline_keyboard=keyboard
        )
    else:
        await send_telegram_with_keyboard(chat_id, msg, keyboard)


async def ask_calendar_final_approval(
    chat_id: int | str,
    token: str,
    message_id: Optional[int] = None
) -> None:
    """Prezentuje ostateczne podsumowanie wszystkich danych wydarzenia i prosi o potwierdzenie dodania."""
    pending = PENDING_CALENDAR_ACTIONS.get(token)
    if not pending:
        return

    pending["state"] = "pending_approval"
    events = pending.get("events", [])
    intro_msg = pending.get("intro_msg", "")
    count = len(events)
    summary = format_events_summary(events)

    msg_lines = []
    if intro_msg and intro_msg.strip() != "Zrobione!":
        msg_lines.append(intro_msg.strip())
        msg_lines.append("")

    if count == 1:
        msg_lines.append("📋 <b>Podsumowanie wydarzenia:</b>")
    else:
        msg_lines.append(f"📋 <b>Podsumowanie {count} wydarzeń:</b>")

    msg_lines.append(summary)
    msg_lines.append("")
    msg_lines.append("❓ <b>Czy zatwierdzasz dodanie do kalendarza?</b>")
    msg_lines.append("<i>(Kliknij przycisk poniżej lub odpisz 'tak' / 'nie')</i>")

    full_text = "\n".join(msg_lines)
    btn_ok = "✅ Zatwierdź i dodaj" if count == 1 else f"✅ Zatwierdź wszystkie ({count})"
    keyboard = [
        [
            {"text": btn_ok, "callback_data": f"cal_ok:{token}"},
            {"text": "❌ Odrzuć", "callback_data": f"cal_no:{token}"}
        ]
    ]

    if message_id and len(full_text) <= TELEGRAM_TEXT_LIMIT:
        await edit_telegram_message(
            chat_id,
            message_id,
            full_text,
            remove_keyboard=False,
            inline_keyboard=keyboard
        )
    else:
        await send_telegram_with_keyboard(chat_id, full_text, keyboard)


async def ask_calendar_confirmation(
    chat_id: int | str,
    sender: str,
    events: list[dict],
    intro_msg: str = ""
) -> None:
    """Główny punkt wejścia przy wykryciu wydarzeń:
    - Jeśli wydarzenie nie ma podanej godziny -> najpierw pyta 'Czy ustalono godzinę?'
    - Jeśli ma już godzinę -> od razu pyta o ostateczne zatwierdzenie wszystkich danych.
    """
    if not events:
        if intro_msg:
            await reply_telegram(chat_id, intro_msg)
        return

    cleanup_pending_actions()
    token = uuid.uuid4().hex[:10]
    chat_id_str = str(chat_id)

    pending_obj = {
        "sender": sender,
        "chat_id": chat_id_str,
        "created_at": time.time(),
        "events": events,
        "intro_msg": intro_msg,
        "current_time_idx": None,
        "state": "pending_approval"
    }
    PENDING_CALENDAR_ACTIONS[token] = pending_obj
    LAST_PENDING_PER_CHAT[chat_id_str] = token

    # Sprawdź, czy któreś wydarzenie nie ma ustalonej godziny, ale ma ją w tytule
    for ev in events:
        if not ev.get("event_time") and ev.get("category") != "Śmieci":
            clean_t, det_time = extract_time_from_calendar_text(ev.get("title", ""))
            if det_time:
                ev["event_time"] = det_time
                if clean_t:
                    clean_t = re.sub(r'^(o|w|we|na|ze|z|dla|do)\s+', '', clean_t, flags=re.I).strip()
                    ev["title"] = (clean_t[0].upper() + clean_t[1:]) if len(clean_t) > 1 else clean_t.upper()

    # Sprawdź, czy któreś wydarzenie nadal nie ma ustalonej godziny
    idx_no_time = find_next_event_needing_time(events, 0)
    if idx_no_time is not None:
        await ask_time_decision_for_event(chat_id, token, idx_no_time)
        return

    # Wszystkie wydarzenia mają już godzinę (lub to Śmieci) -> ostateczne potwierdzenie
    await ask_calendar_final_approval(chat_id, token)


async def handle_calendar_callback(
    callback_query_id: str,
    chat_id: int | str,
    message_id: Optional[int],
    data: str,
    user_name: str
) -> None:
    # 1. Użytkownik wybrał: TAK, ustalono godzinę
    if data.startswith("cal_time_yes:"):
        token = data.split(":", 1)[1]
        pending = PENDING_CALENDAR_ACTIONS.get(token)
        if not pending:
            await answer_telegram_callback(callback_query_id, "Wpis wygasł lub został anulowany.")
            return

        # Wpisana za chwilę godzina ma trafić do tego wydarzenia, nawet jeśli w międzyczasie doszły nowe
        LAST_PENDING_PER_CHAT[str(chat_id)] = token
        pending["state"] = "awaiting_time_input"
        idx = pending.get("current_time_idx", 0)
        ev = pending["events"][idx]
        title = ev.get("title", "Wydarzenie")
        d = ev.get("event_date", "")

        await answer_telegram_callback(callback_query_id, "Wprowadź godzinę")
        prompt_text = (
            f"🕒 <b>Podaj godzinę rozpoczęcia wydarzenia:</b>\n"
            f"• <b>{title}</b> ({d})\n\n"
            f"✍️ <i>Napisz godzinę w odpowiedzi (np. <b>14:30</b> lub <b>9:00</b>):</i>"
        )
        cancel_kb = [[{"text": "❌ Anuluj / Cały dzień", "callback_data": f"cal_time_no:{token}"}]]
        if message_id:
            await edit_telegram_message(chat_id, message_id, prompt_text, remove_keyboard=False, inline_keyboard=cancel_kb)
        else:
            await send_telegram_with_keyboard(chat_id, prompt_text, cancel_kb)
        return

    # 2. Użytkownik wybrał: NIE, wydarzenie na cały dzień
    if data.startswith("cal_time_no:"):
        token = data.split(":", 1)[1]
        pending = PENDING_CALENDAR_ACTIONS.get(token)
        if not pending:
            await answer_telegram_callback(callback_query_id, "Wpis wygasł lub został anulowany.")
            return

        idx = pending.get("current_time_idx", 0)
        if idx < len(pending["events"]):
            pending["events"][idx]["event_time"] = ""

        await answer_telegram_callback(callback_query_id, "Ustawiono: cały dzień")

        # Sprawdź czy kolejne wydarzenie potrzebuje godziny
        next_idx = find_next_event_needing_time(pending["events"], idx + 1)
        if next_idx is not None:
            await ask_time_decision_for_event(chat_id, token, next_idx, message_id=message_id)
        else:
            await ask_calendar_final_approval(chat_id, token, message_id=message_id)
        return

    # 2b. Pozostałe wydarzenia bez godziny zostają na cały dzień
    if data.startswith("cal_time_rest:"):
        token = data.split(":", 1)[1]
        if token not in PENDING_CALENDAR_ACTIONS:
            await answer_telegram_callback(callback_query_id, "Wpis wygasł lub został anulowany.")
            return
        await answer_telegram_callback(callback_query_id, "Ustawiono: cały dzień")
        await ask_calendar_final_approval(chat_id, token, message_id=message_id)
        return

    # 3. Ostateczne zatwierdzenie dodania do kalendarza
    if data.startswith("cal_ok:"):
        token = data.split(":", 1)[1]
        pending = PENDING_CALENDAR_ACTIONS.pop(token, None)
        chat_id_str = str(chat_id)
        if LAST_PENDING_PER_CHAT.get(chat_id_str) == token:
            LAST_PENDING_PER_CHAT.pop(chat_id_str, None)

        if not pending:
            await answer_telegram_callback(callback_query_id, "Wpis już przetworzony lub wygasł.")
            if message_id:
                await edit_telegram_message(chat_id, message_id, "⚠️ <i>To wydarzenie zostało już wcześniej zatwierdzone lub wygasło.</i>")
            return

        events = pending.get("events", [])
        sender = pending.get("sender", user_name)

        if not await save_calendar_events(events, sender):
            PENDING_CALENDAR_ACTIONS[token] = pending
            LAST_PENDING_PER_CHAT[chat_id_str] = token
            await answer_telegram_callback(callback_query_id, "Błąd zapisu.")
            await reply_telegram(chat_id, CALENDAR_SAVE_ERROR)
            return
        await answer_telegram_callback(callback_query_id, "Dodano do kalendarza!")

        summary = format_events_summary(events)
        edit_text = (
            f"✅ <b>ZATWIERDZONO! Dodano do kalendarza ({user_name}):</b>\n\n"
            f"{summary}\n\n"
            f"🔔 <i>Powiadomienia i przypomnienia Telegram zostały zaplanowane.</i>"
        )
        if message_id:
            await edit_telegram_message(chat_id, message_id, edit_text)
        else:
            await reply_telegram(chat_id, edit_text)

    # 4. Odrzucenie / Anulowanie
    elif data.startswith("cal_no:"):
        token = data.split(":", 1)[1]
        PENDING_CALENDAR_ACTIONS.pop(token, None)
        chat_id_str = str(chat_id)
        if LAST_PENDING_PER_CHAT.get(chat_id_str) == token:
            LAST_PENDING_PER_CHAT.pop(chat_id_str, None)

        await answer_telegram_callback(callback_query_id, "Anulowano.")
        edit_text = f"❌ <b>Odrzucono dodawanie ({user_name}).</b>\nŻadne wydarzenia nie zostały zapisane w kalendarzu."
        if message_id:
            await edit_telegram_message(chat_id, message_id, edit_text)
        else:
            await reply_telegram(chat_id, edit_text)

# --- INTERAKTYWNY TRYB SKLEPOWY TELEGRAM ---
def build_shop_keyboard(items: list[dict]) -> tuple[str, list]:
    """Buduje czytelną wiadomość i klawiaturę Inline dla trybu sklepowego.
    Każda pozycja (nawet z ilością np. '2 sztuki') jest odznaczana jednym kliknięciem.
    """
    if not items:
        return "🎉 <b>Lista zakupów jest pusta!</b>\nWszystko zostało już kupione. Dobra robota! ✨", []

    text = (
        f"🛒 <b>TRYB SKLEPOWY ({len(items)} do kupienia):</b>\n"
        f"<i>Dotknij produktu, aby potwierdzić zakup (np. mleko 2 szt. skreśla się jednym kliknięciem):</i>"
    )

    keyboard = []
    for it in items:
        item_id = it.get("id")
        name = it.get("item", "Produkt")
        qty = str(it.get("quantity") or "1").strip()
        qty_str = f" ({qty})" if qty and qty != "1" else ""
        btn_title = f"🛒 {name}{qty_str}"
        if len(btn_title) > 36:
            btn_title = btn_title[:33] + "..."
        keyboard.append([{"text": btn_title, "callback_data": f"shop_buy:{item_id}"}])

    keyboard.append([
        {"text": "🔄 Odśwież listę", "callback_data": "shop_refresh"},
        {"text": "🏁 Zakończ zakupy", "callback_data": "shop_done"}
    ])
    return text, keyboard


async def send_shop_mode(chat_id: int | str, user_name: str) -> None:
    """Wysyła interaktywny widok trybu sklepowego na Telegramie."""
    url = f"{SUPABASE_URL}/rest/v1/home_shopping?is_bought=eq.false&order=id.asc"
    try:
        client = get_http_client()
        resp = await client.get(url, headers=supabase_headers())
        items = resp.json() if resp.status_code == 200 else []
        text, keyboard = build_shop_keyboard(items)
        if keyboard:
            await send_telegram_with_keyboard(chat_id, text, keyboard)
        else:
            await reply_telegram(chat_id, text)
    except Exception as exc:
        logger.error("Błąd podczas uruchamiania trybu sklepowego: %s", exc)
        await reply_telegram(chat_id, "Wystąpił błąd podczas ładowania listy zakupów.")


async def handle_shop_callback(
    callback_query_id: str,
    chat_id: int | str,
    message_id: Optional[int],
    data: str,
    user_name: str
) -> None:
    """Obsługuje interakcje w trybie sklepowym (zakup, odświeżenie, zakończenie)."""
    client = get_http_client()

    if data == "shop_refresh":
        url = f"{SUPABASE_URL}/rest/v1/home_shopping?is_bought=eq.false&order=id.asc"
        resp = await client.get(url, headers=supabase_headers())
        items = resp.json() if resp.status_code == 200 else []
        text, keyboard = build_shop_keyboard(items)
        await answer_telegram_callback(callback_query_id, "Zaktualizowano listę")
        if message_id:
            await edit_telegram_message(
                chat_id,
                message_id,
                text,
                remove_keyboard=(len(keyboard) == 0),
                inline_keyboard=keyboard
            )
        return

    if data == "shop_done":
        await answer_telegram_callback(callback_query_id, "Zakończono zakupy!")
        finish_text = (
            f"🛒 <b>Zakupy zakończone przez {user_name}!</b>\n"
            f"Lista została zsynchronizowana z aplikacją domową Home Hub. 👏"
        )
        if message_id:
            await edit_telegram_message(chat_id, message_id, finish_text, remove_keyboard=True)
        return

    if data.startswith("shop_buy:"):
        item_id_str = data.split(":", 1)[1]
        try:
            item_id = int(item_id_str)
        except ValueError:
            await answer_telegram_callback(callback_query_id, "Błąd identyfikatora produktu.")
            return

        # 1. Pobierz dane o produkcie przed oznaczeniem
        get_url = f"{SUPABASE_URL}/rest/v1/home_shopping?id=eq.{item_id}&select=item,quantity,is_bought"
        get_resp = await client.get(get_url, headers=supabase_headers())
        bought_item_name = "Produkt"
        if get_resp.status_code == 200 and get_resp.json():
            item_data = get_resp.json()[0]
            if item_data.get("is_bought"):
                await answer_telegram_callback(callback_query_id, "Produkt został już wcześniej odhaczony!")
                return
            raw_name = item_data.get("item", "Produkt")
            raw_qty = str(item_data.get("quantity") or "1").strip()
            bought_item_name = f"{raw_name} ({raw_qty})" if raw_qty and raw_qty != "1" else raw_name

        # 2. Oznacz produkt jako kupiony (jednorazowe potwierdzenie całej pozycji)
        patch_url = f"{SUPABASE_URL}/rest/v1/home_shopping?id=eq.{item_id}"
        await client.patch(patch_url, headers=supabase_headers(), json={"is_bought": True})

        # 3. Odśwież natychmiast frontend PWA przez WebSocket (0ms opóźnienia u Darii i Bartosza)
        await ws_manager.broadcast_refresh("shopping")

        # 4. Wyświetl toast w Telegramie
        await answer_telegram_callback(callback_query_id, f"✅ Kupiono: {bought_item_name}!")

        # 5. Pobierz pozostałe niekupione pozycje i zaktualizuj wiadomość w Telegramie
        url_rem = f"{SUPABASE_URL}/rest/v1/home_shopping?is_bought=eq.false&order=id.asc"
        resp_rem = await client.get(url_rem, headers=supabase_headers())
        remaining_items = resp_rem.json() if resp_rem.status_code == 200 else []

        if not remaining_items:
            final_text = (
                f"🎉 <b>WSZYSTKIE ZAKUPY ZROBIONE!</b>\n"
                f"Ostatnio kupiono: <b>{bought_item_name}</b> (przez: <b>{user_name}</b>).\n"
                f"Koszyk jest pusty. Dobra robota! 👏"
            )
            if message_id:
                await edit_telegram_message(chat_id, message_id, final_text, remove_keyboard=True)
        else:
            text, keyboard = build_shop_keyboard(remaining_items)
            text += f"\n\n✅ <i>Ostatnio odhaczono: <b>{bought_item_name}</b> ({user_name})</i>"
            if message_id:
                await edit_telegram_message(
                    chat_id,
                    message_id,
                    text,
                    remove_keyboard=False,
                    inline_keyboard=keyboard
                )


def select_models_for_task(user_prompt: str, media_parts: Optional[list] = None) -> list[str]:
    """Inteligentny dobór kaskady modeli Gemini w oparciu o poziom skomplikowania zadania oraz limity konta:
    - Modele Lite (gemini-3.5-flash-lite, gemini-flash-lite-latest, gemini-3.1-flash-lite):
      Limit konta: 500 zapytań/dzień (RPD), 15 zapytań/minutę (RPM).
    - Modele Top (gemini-3.8-flash, gemini-3.6-flash, gemini-flash-latest):
      Limit konta: 20 zapytań/dzień (RPD), 5 zapytań/minutę (RPM).

    Strategia:
    1. Zadania złożone (zdjęcia paragonów/lodówki/harmonogramów, nagrania głosowe audio, rozbudowane zapytania):
       Startujemy od modeli Top (3.8 Flash, 3.6 Flash) dla najwyższej precyzji OCR i transkrypcji.
       Gdy napotkamy limit (429 Quota Exceeded) lub przeciążenie (503 High Demand) -> automatycznie i bezbłędnie
       przechodzimy na sprawdzony Lite (3.5 Flash Lite, flash-lite-latest), który także świetnie radzi sobie z multimodalem.
    2. Zadania proste (krótkie wiadomości tekstowe, zakupy, pojedynczy termin, odznaczanie kupionego):
       Startujemy bezpośrednio z puli Lite (500 zapytań/dzień!), oszczędzając limit 20 zapytań modeli Top.
       W razie niedostępności Lite przechodzimy na Top.
    """
    has_media = bool(media_parts and len(media_parts) > 0)
    prompt_len = len(user_prompt.strip()) if user_prompt else 0

    complex_keywords = [
        "zaplanuj", "jadłospis", "jadlospis", "przepis", "ugotuj", "porównaj", "porownaj",
        "przeanalizuj", "harmonogram", "rozpisz", "co polecasz", "dlaczego", "opowiedz", "podsumuj"
    ]
    is_complex_query = any(k in user_prompt.lower() for k in complex_keywords) if user_prompt else False
    is_long_text = prompt_len > 120

    is_heavy_task = has_media or is_complex_query or is_long_text

    if is_heavy_task:
        return [
            "gemini-3.8-flash",
            "gemini-3.6-flash",
            "gemini-flash-latest",
            "gemini-3.5-flash-lite",
            "gemini-flash-lite-latest",
            "gemini-3.1-flash-lite"
        ]
    else:
        return [
            "gemini-3.5-flash-lite",
            "gemini-flash-lite-latest",
            "gemini-3.1-flash-lite",
            "gemini-3.8-flash",
            "gemini-3.6-flash"
        ]


async def run_gemini_agent(
    user_prompt: str,
    sender: str,
    media_parts: Optional[list] = None
) -> tuple[str, bool, list[dict]]:
    """Wywołuje Agenta Gemini z kontekstem aktualnego stanu domu i adaptacyjnym doborem modelu."""
    if not GEMINI_API_KEY:
        return "Brak klucza GEMINI_API_KEY na serwerze.", False, []

    now_pl = get_poland_time()
    today_str = now_pl.date().isoformat()
    now_time = now_pl.strftime("%H:%M")
    weekday = ["poniedziałek", "wtorek", "środa", "czwartek", "piątek", "sobota", "niedziela"][now_pl.weekday()]
    client = get_http_client()

    # 1. Równoległe, zwięzłe pobranie stanu z Supabase (oszczędność ~300ms i 80% tokenów)
    shopping_text = "brak"
    calendar_text = "brak"

    try:
        s_task = client.get(
            f"{SUPABASE_URL}/rest/v1/home_shopping?is_bought=eq.false&select=item,quantity&order=id.asc&limit=15",
            headers=supabase_headers()
        )
        c_task = client.get(
            f"{SUPABASE_URL}/rest/v1/home_calendar?event_date=gte.{today_str}&select=title,event_date,event_time,category&order=event_date.asc&limit=10",
            headers=supabase_headers()
        )
        s_res, c_res = await asyncio.gather(s_task, c_task, return_exceptions=True)

        if not isinstance(s_res, Exception) and s_res.status_code == 200:
            items = s_res.json()
            if items:
                shopping_text = ", ".join([f"{it['item']} ({it.get('quantity') or '1'})" for it in items])

        if not isinstance(c_res, Exception) and c_res.status_code == 200:
            evs = c_res.json()
            if evs:
                calendar_text = "; ".join([f"{ev['event_date']} {ev.get('event_time') or ''}: {ev['title']} [{ev.get('category')}]" for ev in evs])
    except Exception as e:
        logger.warning("Błąd szybkiego odczytu kontekstu: %s", e)

    # Zoptymalizowany, ultra-zwięzły prompt (zmniejsza zużycie tokenów o ponad 60%)
    system_prompt = f"""Asystent domowy Home Hub dla Bartosza i Darii (Gąsawa, 88-410). Dziś: {weekday} {today_str} {now_time}.
Aktywne zakupy: {shopping_text}.
Nadchodzący kalendarz: {calendar_text}.
Instrukcje:
1. Zakupy -> 'add_shopping' (nazwy, ilości). Nigdy nie wstawiaj do nazwy produktu prefiksów takich jak 'dodaj do zakupów', 'kup', 'na listę'.
2. Kupione rzeczy ('kupiłem', 'skreśl') -> 'complete_shopping'.
3. Terminy/wydarzenia/śmieci (tekst/foto/głos) -> 'add_calendar' z listą 'calendar_events' (event_date: RRRR-MM-DD, kategoria: Bartosz/Daria/Wspólne/Śmieci). KAŻDY termin z treści lub zdjęcia to osobny element listy, nie pomijaj i nie łącz żadnego. ZAWSZE jeśli w treści podano godzinę (np. '10.00', '10:00', 'godz 10', 'o 14'), wpisz ją do 'event_time' (HH:MM) i usuń ją z 'title'.
4. W polu 'reply' napisz zwięzłą, naturalną odpowiedź (1-2 zdania, emoji)."""

    generation_config = {
        # Limit obejmuje też tokeny "myślenia" modelu. Przy 400 odpowiedź urywała się w połowie JSON-a.
        "max_output_tokens": 8192,
        "thinking_config": {"thinking_level": "low"},
        "response_mime_type": "application/json",
        "response_schema": {
            "type": "OBJECT",
            "properties": {
                "actions": {
                    "type": "ARRAY",
                    "items": {
                        "type": "OBJECT",
                        "properties": {
                            "action": {
                                "type": "STRING",
                                "enum": ["add_shopping", "complete_shopping", "add_calendar", "delete_calendar", "none"]
                            },
                            "shopping_items": {
                                "type": "ARRAY",
                                "items": {
                                    "type": "OBJECT",
                                    "properties": {
                                        "item": {"type": "STRING"},
                                        "quantity": {"type": "STRING"}
                                    },
                                    "required": ["item"]
                                }
                            },
                            "complete_items": {
                                "type": "ARRAY",
                                "items": {"type": "STRING"}
                            },
                            "calendar_events": {
                                "type": "ARRAY",
                                "items": {
                                    "type": "OBJECT",
                                    "properties": {
                                        "title": {"type": "STRING"},
                                        "event_date": {"type": "STRING"},
                                        "event_time": {"type": "STRING"},
                                        "category": {"type": "STRING", "enum": ["Bartosz", "Daria", "Wspólne", "Śmieci"]}
                                    },
                                    "required": ["title", "event_date", "category"]
                                }
                            },
                            "delete_calendar_query": {"type": "STRING"}
                        },
                        "required": ["action"]
                    }
                },
                "reply": {"type": "STRING"}
            },
            "required": ["actions", "reply"]
        }
    }

    parts = []
    if media_parts:
        parts.extend(media_parts)
    parts.append({"text": f"Nadawca: {sender}\nTreść: {user_prompt or 'Przeanalizuj przesłany załącznik'}"})

    models_to_try = select_models_for_task(user_prompt, media_parts)
    payload = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": parts}],
        "generation_config": generation_config
    }

    try:
        result = None
        statuses = []
        deadline = time.monotonic() + 100
        for m in models_to_try:
            remaining = deadline - time.monotonic()
            if remaining < 5:
                logger.warning("Przekroczono łączny czas oczekiwania na Gemini.")
                break
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent?key={GEMINI_API_KEY}"
            try:
                r = await client.post(url, json=payload, timeout=min(40.0 if media_parts else 20.0, remaining))
            except httpx.RequestError as net_err:
                statuses.append("timeout")
                logger.warning("Timeout/błąd sieciowy dla %s: %s. Próbuję kolejnego...", m, type(net_err).__name__)
                continue
            if r.status_code != 200:
                statuses.append(r.status_code)
                logger.warning("Model %s zwrócił kod %s (%s). Próbuję kolejnego...", m, r.status_code, r.text[:200])
                continue
            try:
                candidate = r.json()["candidates"][0]
                raw_json = "".join(
                    part.get("text", "") for part in candidate["content"]["parts"] if not part.get("thought")
                )
                parsed = json.loads(raw_json)
                if not isinstance(parsed, dict):
                    raise ValueError("odpowiedź nie jest obiektem JSON")
            except (KeyError, IndexError, ValueError) as parse_err:
                statuses.append("format")
                finish = (r.json().get("candidates") or [{}])[0].get("finishReason")
                logger.warning("Model %s zwrócił niepełną odpowiedź (finishReason=%s, %s). Próbuję kolejnego...", m, finish, parse_err)
                continue
            result = parsed
            logger.info("Zapytanie AI pomyślnie zrealizowane przez model: %s", m)
            break

        if result is None:
            logger.error("Żaden model Gemini nie odpowiedział poprawnie: %s", statuses)
            if 429 in statuses:
                reason = "Wyczerpany limit zapytań do Gemini (429)."
            elif any(code in (400, 401, 402, 403) for code in statuses):
                code = next(c for c in statuses if c in (400, 401, 402, 403))
                reason = f"Gemini odrzuca zapytania (kod {code}). Sprawdź klucz API i rozliczenia w Google."
            else:
                reason = "Gemini chwilowo nie odpowiada."
            return reason, False, []

        actions = result.get("actions", [])
        reply_text = result.get("reply", "Zrobione!")

        refresh_shopping = False
        refresh_calendar = False
        proposed_calendar_events = []
        db_tasks = []

        for act in actions:
            action_type = act.get("action")

            if action_type == "add_shopping" and act.get("shopping_items"):
                for s_item in act["shopping_items"]:
                    it_name = s_item.get("item", "").strip()
                    it_qty = s_item.get("quantity", "1").strip() or "1"
                    if it_name:
                        db_tasks.append(client.post(
                            f"{SUPABASE_URL}/rest/v1/home_shopping",
                            headers=supabase_headers(),
                            json={"item": it_name, "quantity": it_qty, "category": "Wszystko", "added_by": f"AI: {sender}"}
                        ))
                        refresh_shopping = True

            elif action_type == "complete_shopping" and act.get("complete_items"):
                for c_name in act["complete_items"]:
                    db_tasks.append(client.patch(
                        f"{SUPABASE_URL}/rest/v1/home_shopping?item=ilike.*{c_name.strip()}*&is_bought=eq.false",
                        headers=supabase_headers(),
                        json={"is_bought": True}
                    ))
                    refresh_shopping = True

            elif action_type == "add_calendar":
                proposed_calendar_events.extend(act.get("calendar_events") or [])

            elif action_type == "delete_calendar" and act.get("delete_calendar_query"):
                query = act["delete_calendar_query"].strip()
                db_tasks.append(client.delete(
                    f"{SUPABASE_URL}/rest/v1/home_calendar?title=ilike.*{query}*",
                    headers=supabase_headers()
                ))
                refresh_calendar = True

        if db_tasks:
            await asyncio.gather(*db_tasks, return_exceptions=True)

        proposed_calendar_events, skipped = normalize_calendar_events(proposed_calendar_events)
        if skipped:
            reply_text += f"\n⚠️ Pominięte wpisy bez czytelnej daty: {skipped}."

        if refresh_shopping:
            await ws_manager.broadcast_refresh("shopping")
        if refresh_calendar:
            await ws_manager.broadcast_refresh("calendar")

        return reply_text, True, proposed_calendar_events

    except Exception as exc:
        logger.error("Błąd wykonania Agenta Gemini: %s", exc)
        return "Wystąpił błąd podczas przetwarzania odpowiedzi AI.", False, []


def check_telegram_authorization(user_id_str: str, chat_id_str: str) -> tuple[bool, str]:
    """Weryfikuje czy nadawca jest uprawnionym domownikiem (Daria lub Bartosz).
    Wszyscy inni są bezwzględnie blokowani.
    """
    valid_daria = {str(WIFE_TELEGRAM_ID).strip()} - {"", "None"}
    valid_bartosz = {str(BARTOSZ_TELEGRAM_ID).strip(), str(TELEGRAM_CHAT_ID).strip()} - {"", "None"}

    u_str = str(user_id_str or "").strip()
    c_str = str(chat_id_str or "").strip()

    if (u_str and u_str in valid_daria) or (c_str and c_str in valid_daria):
        return True, "Daria"
    if (u_str and u_str in valid_bartosz) or (c_str and c_str in valid_bartosz):
        return True, "Bartosz"
    return False, ""


# --- TELEGRAM WEBHOOK ---
RECENT_UPDATE_IDS: deque = deque(maxlen=500)
CHAT_LOCKS: dict[str, asyncio.Lock] = {}
BACKGROUND_TASKS: set = set()


@app.post("/api/webhook/telegram")
async def telegram_webhook(request: Request, update: dict):
    # Weryfikacja Secret Token Telegrama (jeśli skonfigurowany w środowisku)
    if TELEGRAM_WEBHOOK_SECRET:
        secret_header = request.headers.get("x-telegram-bot-api-secret-token", "")
        if not secrets.compare_digest(secret_header, TELEGRAM_WEBHOOK_SECRET):
            logger.warning("Odrzucono zapytanie do webhooka Telegram: nieprawidłowy nagłówek Secret Token")
            raise HTTPException(status_code=403, detail="Brak uprawnień.")

    # Telegram ponawia wiadomość, gdy nie dostanie szybko odpowiedzi, a analiza zdjęcia trwa.
    # Dlatego potwierdzamy od razu, pracujemy w tle i pomijamy powtórki.
    update_id = update.get("update_id")
    if update_id is not None:
        if update_id in RECENT_UPDATE_IDS:
            return {"ok": True}
        RECENT_UPDATE_IDS.append(update_id)

    task = asyncio.create_task(handle_telegram_update_safely(update))
    BACKGROUND_TASKS.add(task)
    task.add_done_callback(BACKGROUND_TASKS.discard)
    return {"ok": True}


async def handle_telegram_update_safely(update: dict) -> None:
    chat_id = (update.get("message") or {}).get("chat", {}).get("id")
    try:
        if not chat_id:
            await process_telegram_update(update)
            return
        # Wiadomości z jednego czatu po kolei (np. album zdjęć), przyciski bez czekania
        async with CHAT_LOCKS.setdefault(str(chat_id), asyncio.Lock()):
            await process_telegram_update(update)
    except Exception:
        logger.exception("Błąd obsługi wiadomości Telegram")
        if chat_id and check_telegram_authorization("", str(chat_id))[0]:
            await reply_telegram(chat_id, "⚠️ Coś poszło nie tak przy tej wiadomości. Spróbuj jeszcze raz.")


async def process_telegram_update(update: dict) -> dict:
    # 0. Obsługa kliknięć w przyciski Inline (callback_query)
    if "callback_query" in update:
        cq = update["callback_query"]
        cq_id = str(cq.get("id", ""))
        data = str(cq.get("data", ""))
        msg = cq.get("message", {})
        chat_id = msg.get("chat", {}).get("id")
        message_id = msg.get("message_id")
        from_user = cq.get("from", {})
        from_id_str = str(from_user.get("id", ""))
        chat_id_str = str(chat_id) if chat_id else ""

        is_auth, user_name = check_telegram_authorization(from_id_str, chat_id_str)
        if not is_auth:
            logger.warning("ZABLOKOWANO nieautoryzowany callback Telegram od ID: %s (chat %s)", from_id_str, chat_id_str)
            await answer_telegram_callback(cq_id, "⛔ Brak dostępu. Bot jest prywatny.")
            return {"ok": True}

        if data.startswith("shop_"):
            await handle_shop_callback(cq_id, chat_id, message_id, data, user_name)
            return {"ok": True}

        await handle_calendar_callback(cq_id, chat_id, message_id, data, user_name)
        return {"ok": True}

    message = update.get("message", {})
    chat_id = message.get("chat", {}).get("id")

    if not chat_id:
        return {"ok": True}

    text = message.get("text", "").strip()
    caption = message.get("caption", "").strip()
    photo = message.get("photo")
    voice = message.get("voice")
    document = message.get("document")

    if not text and not photo and not voice and not document:
        return {"ok": True}

    raw_sender = message.get("from", {})
    user_id_str = str(raw_sender.get("id", ""))
    chat_id_str = str(chat_id)

    # Ścisła autoryzacja nadawcy: Daria lub Bartosz
    is_auth, sender = check_telegram_authorization(user_id_str, chat_id_str)
    if not is_auth:
        logger.warning(
            "ODRZUCONO nieautoryzowaną wiadomość Telegram od nieznanego użytkownika: user_id=%s, chat_id=%s",
            user_id_str,
            chat_id_str
        )
        await reply_telegram(chat_id, "⛔ Dostęp zablokowany. Ten bot jest prywatnym asystentem domowym.")
        return {"ok": True}

    # Bezpieczna rejestracja/aktualizacja subskrybenta powiadomień w Supabase
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            await client.post(
                f"{SUPABASE_URL}/rest/v1/telegram_subscribers",
                headers=supabase_headers(),
                json={"chat_id": chat_id_str, "name": sender}
            )
    except Exception:
        pass

    logger.info("Odebrano Telegram od %s (user %s, chat %s): text=%s, photo=%s, voice=%s", sender, user_id_str, chat_id, bool(text), bool(photo), bool(voice))

    # Sprawdzenie czy użytkownik odpowiada na proces dodawania kalendarza (godzina / zatwierdzenie)
    clean_text = text.lower().strip()
    last_token = LAST_PENDING_PER_CHAT.get(chat_id_str)
    # Tylko tekst może być odpowiedzią: zdjęcie lub głosówka to zawsze nowa sprawa
    if text and last_token and last_token in PENDING_CALENDAR_ACTIONS:
        pending = PENDING_CALENDAR_ACTIONS[last_token]
        st = pending.get("state", "pending_approval")

        # KROK A: Użytkownik odpowiada na pytanie 'Czy ustalono godzinę wydarzenia?'
        if st == "awaiting_time_decision":
            if clean_text in ["nie", "brak", "cały dzień", "caly dzien", "nie ma", "nieustalona", "nie ustalono", "nie ma godziny"]:
                idx = pending.get("current_time_idx", 0)
                if idx < len(pending["events"]):
                    pending["events"][idx]["event_time"] = ""
                next_idx = find_next_event_needing_time(pending["events"], idx + 1)
                if next_idx is not None:
                    await ask_time_decision_for_event(chat_id, last_token, next_idx)
                else:
                    await ask_calendar_final_approval(chat_id, last_token)
                return {"ok": True}

            elif clean_text in ["tak", "ustalono", "jest", "podaj", "ustalona", "tak jest"]:
                pending["state"] = "awaiting_time_input"
                idx = pending.get("current_time_idx", 0)
                ev = pending["events"][idx]
                prompt_msg = (
                    f"🕒 <b>Podaj godzinę rozpoczęcia wydarzenia:</b>\n"
                    f"• <b>{ev.get('title')}</b> ({ev.get('event_date')})\n\n"
                    f"✍️ <i>Napisz godzinę w odpowiedzi (np. <b>14:30</b> lub <b>9:00</b>):</i>"
                )
                cancel_kb = [[{"text": "❌ Anuluj / Cały dzień", "callback_data": f"cal_time_no:{last_token}"}]]
                await send_telegram_with_keyboard(chat_id, prompt_msg, cancel_kb)
                return {"ok": True}

            # A jeśli użytkownik od razu wpisał godzinę (np. '14:30' lub 'o 16'):
            parsed_t = parse_time_reply(text)
            if parsed_t:
                idx = pending.get("current_time_idx", 0)
                if idx < len(pending["events"]):
                    pending["events"][idx]["event_time"] = parsed_t
                next_idx = find_next_event_needing_time(pending["events"], idx + 1)
                if next_idx is not None:
                    await ask_time_decision_for_event(chat_id, last_token, next_idx)
                else:
                    await ask_calendar_final_approval(chat_id, last_token)
                return {"ok": True}

        # KROK B: Użytkownik wprowadza godzinę tekstem (dłuższa wiadomość to nowa sprawa, idzie dalej)
        elif st == "awaiting_time_input":
            no_time = clean_text in ["brak", "nie", "nie wiem", "anuluj", "cały dzień", "caly dzien", "pomiń", "pomin"]
            parsed_t = None if no_time else parse_time_reply(text)
            if no_time or parsed_t:
                idx = pending.get("current_time_idx", 0)
                if idx < len(pending["events"]):
                    pending["events"][idx]["event_time"] = parsed_t or ""
                next_idx = find_next_event_needing_time(pending["events"], idx + 1)
                if next_idx is not None:
                    await ask_time_decision_for_event(chat_id, last_token, next_idx)
                else:
                    await ask_calendar_final_approval(chat_id, last_token)
                return {"ok": True}

            if len(_non_time_words(text)) < 2 and not text.startswith("/"):
                await reply_telegram(
                    chat_id,
                    "⚠️ <i>Nie rozpoznałem godziny.</i>\n"
                    "Napisz np. <b>14:30</b> lub <b>9:00</b> (albo napisz <i>brak</i>, jeśli wydarzenie ma być na cały dzień):"
                )
                return {"ok": True}

        # KROK C: Ostateczne zatwierdzenie wszystkich danych
        elif st == "pending_approval":
            if clean_text in ["tak", "zatwierdź", "zatwierdz", "dodaj", "ok", "jasne", "potwierdzam", "zapisz", "pewnie", "tak jest"]:
                pending_act = PENDING_CALENDAR_ACTIONS.pop(last_token, None)
                LAST_PENDING_PER_CHAT.pop(chat_id_str, None)
                if pending_act:
                    events = pending_act.get("events", [])
                    if not await save_calendar_events(events, sender):
                        PENDING_CALENDAR_ACTIONS[last_token] = pending_act
                        LAST_PENDING_PER_CHAT[chat_id_str] = last_token
                        await reply_telegram(chat_id, CALENDAR_SAVE_ERROR)
                        return {"ok": True}
                    summary = format_events_summary(events)
                    await reply_telegram(
                        chat_id,
                        f"✅ <b>ZATWIERDZONO! Dodano do kalendarza ({sender}):</b>\n\n{summary}\n\n🔔 <i>Powiadomienia i przypomnienia Telegram zostały zaplanowane.</i>"
                    )
                    return {"ok": True}

            elif clean_text in ["nie", "anuluj", "odrzuć", "odrzuc", "skasuj", "nie dodawaj", "stop", "wstrzymaj"]:
                PENDING_CALENDAR_ACTIONS.pop(last_token, None)
                LAST_PENDING_PER_CHAT.pop(chat_id_str, None)
                await reply_telegram(chat_id, f"❌ <b>Odrzucono dodawanie ({sender}).</b>\nŻadne wydarzenia nie zostały zapisane w kalendarzu.")
                return {"ok": True}

    # 1. Obsługa załączników: zdjęcia (także wysłane jako plik), PDF i notatki głosowe
    if photo or voice or document:
        doc_mime = (document or {}).get("mime_type") or ""
        if photo:
            file_id, mime = photo[-1]["file_id"], "image/jpeg"
        elif voice:
            file_id, mime = voice["file_id"], "audio/ogg"
        elif doc_mime.startswith("image/") or doc_mime == "application/pdf":
            file_id, mime = document["file_id"], doc_mime
        else:
            await reply_telegram(chat_id, "⚠️ Nie obsługuję tego typu pliku. Wyślij zdjęcie, PDF albo notatkę głosową.")
            return {"ok": True}

        if voice:
            prompt = "Wiadomość głosowa. Wykonaj dyspozycje domownika."
        else:
            prompt = caption or (
                "Przeanalizuj ten obraz. Jeśli to lista zakupów lub paragon/lodówka - dodaj brakujące produkty. "
                "Jeśli są na nim terminy (harmonogram śmieci, wizyty, plan zajęć, zaproszenie) - dodaj każdy z nich do kalendarza."
            )

        content, _ = await download_telegram_file(file_id)
        if not content:
            await reply_telegram(chat_id, "⚠️ Nie udało się pobrać pliku z Telegrama (limit to 20 MB). Wyślij go jeszcze raz.")
            return {"ok": True}

        media_parts = [{"inline_data": {"mime_type": mime, "data": base64.b64encode(content).decode("utf-8")}}]
        reply, success, pending_events = await run_gemini_agent(prompt, sender, media_parts)
        if not success:
            what = "nagrania" if voice else "zdjęcia"
            await reply_telegram(chat_id, f"⚠️ Nie udało się odczytać {what}. {reply}")
        elif pending_events:
            await ask_calendar_confirmation(chat_id, sender, pending_events, intro_msg=reply)
        elif reply:
            await reply_telegram(chat_id, reply)
        return {"ok": True}

    # 3. Komendy systemowe / pomoc
    if text.lower() in ("/start", "/help", "/pomoc"):
        help_msg = (
            f"👋 Cześć <b>{sender}</b>! Jestem <b>Agentem AI Home Hub (Gemini 3.5)</b> 🧠🏠\n\n"
            "Możesz ze mną rozmawiać zupełnie swobodnie:\n\n"
            "🛒 <b>Zakupy:</b>\n"
            "• <i>'Kup 2 mleka, 5 bułek i sok'</i>\n"
            "• <i>'Dopisz składniki na pizzę dla 4 osób'</i>\n"
            "• <i>'Kupiłem masło i chleb, skreśl je'</i>\n\n"
            "📅 <b>Kalendarz & Śmieci:</b>\n"
            "• <i>'Dodaj kalendarz wspólny szpital miejski 9 listopad usg'</i>\n"
            "• <i>'Jutro o 16:30 dentysta dla Darii'</i>\n"
            "• <i>'Wywóz plastiku w piątek'</i>\n"
            "• <i>'Kiedy mamy najbliższy wywóz bio?'</i>\n\n"
            "📸 <b>Zdjęcia & 🎙️ Głos:</b>\n"
            "• Prześlij <b>zdjęcie lodówki</b> lub <b>harmonogramu śmieci</b> z kartki!\n"
            "• Nagraj <b>notatkę głosową</b> w biegu lub z auta!\n\n"
            "Aplikacja: https://home-hub-sewt.onrender.com/"
        )
        await reply_telegram(chat_id, help_msg)
        return {"ok": True}

    # 4. Szybkie skróty podglądu i interaktywny TRYB SKLEPOWY
    SHOP_TRIGGERS = (
        "/sklep", "sklep", "/zakupy", "zakupy", "/lista", "lista",
        "tryb sklepowy", "idę do sklepu", "ide do sklepu", "jestem w sklepie",
        "co kupić", "co kupic", "co mamy kupić", "co mamy kupic", "pokaż zakupy", "pokaz zakupy"
    )
    if text.lower().strip() in SHOP_TRIGGERS:
        await send_shop_mode(chat_id, sender)
        return {"ok": True}

    if text.lower() in ("/kalendarz", "kalendarz", "/terminy", "terminy", "/wydarzenia", "wydarzenia"):
        today_str = get_poland_time().date().isoformat()
        url = f"{SUPABASE_URL}/rest/v1/home_calendar?event_date=gte.{today_str}&order=event_date.asc,event_time.asc&limit=15"
        client = get_http_client()
        resp = await client.get(url, headers=supabase_headers())
        events = resp.json() if resp.status_code == 200 else []

        if not events:
            await reply_telegram(chat_id, "📅 <b>Kalendarz jest pusty!</b> Brak nadchodzących wydarzeń.")
        else:
            cat_icons = {"Bartosz": "🧔", "Daria": "🌸", "Wspólne": "🏡", "Śmieci": "🗑️"}
            lines = ["📅 <b>Nadchodzące wydarzenia i terminy:</b>"]
            for ev in events:
                icon = cat_icons.get(ev.get("category", "Wspólne"), "📌")
                time_str = f" ({ev.get('event_time')})" if ev.get("event_time") else ""
                lines.append(f"• {icon} <b>{ev.get('event_date')}{time_str}</b>: {ev.get('title')} <i>[{ev.get('category')}]</i>")
            await reply_telegram(chat_id, "\n".join(lines))
        return {"ok": True}

    # Słowa kluczowe wskazujące na zamiar kalendarza / wydarzenia
    CALENDAR_KEYWORDS = [
        "kalendarz", "kalednarz", "termin", "wydarzen", "spotkan", "wizyt",
        "lekarz", "szpital", "doktor", "badani", "usg", "dentyst", "stomatolog",
        "urodzin", "imienin", "rocznic",
        "śmieci", "smieci", "odpad", "wywóz", "wywoz", "odbior", "odbiór", "bio", "plastik", "papier", "szkło", "szklo",
        "listopad", "grudzi", "stycz", "lut", "marz", "kwiet", "maj", "czerwc", "lip", "sierp", "wrześ", "wrzes", "październik", "pazdziernik",
        "jutro", "pojutrze", "dzisiaj", "dziś"
    ]
    has_calendar_keyword = any(k in text.lower() for k in CALENDAR_KEYWORDS)

    # 5. SZYBKA ŚCIEŻKA (FAST-PATH) - Natychmiastowa obsługa (<50ms) bez zużywania limitów/tokenów AI
    # A. Bezpośrednie komendy kalendarza (np. "termin dentysta jutro 16:00", "Dodaj kalednarz ...", "śmieci piątek")
    CALENDAR_PREFIXES = [
        "/kalendarz", "kalendarz", "/kalednarz", "kalednarz",
        "/termin", "termin", "/smieci", "smieci", "/śmieci", "śmieci",
        "/wydarzenie", "wydarzenie", "/spotkanie", "spotkanie", "/wizyta", "wizyta",
        "dodaj kalendarz", "dodaj kalednarz", "dodaj do kalendarza", "dodaj termin",
        "dodaj do terminu", "dodaj wydarzenie", "dodaj wizytę", "dodaj wizyte",
        "dodaj spotkanie", "dodaj śmieci", "dodaj smieci"
    ]
    is_calendar_prefix = any(text.lower().startswith(p) for p in CALENDAR_PREFIXES)

    # Kilka terminów w jednej wiadomości rozdziela AI (krok 6), szybki parser zna tylko jeden
    if is_calendar_prefix and not looks_like_multiple_events(text):
        title, ev_date, ev_time, cat = parse_calendar_input(text, sender)
        pending_events = [{
            "title": title,
            "event_date": ev_date,
            "event_time": ev_time,
            "category": cat
        }]
        await ask_calendar_confirmation(chat_id, sender, pending_events)
        return {"ok": True}

    # B. Bezpośrednie komendy zakupów (np. "kup 2 mleka, 5 bułek i masło", "/kup chleb")
    # WAŻNE: Szybka ścieżka zakupów uruchamia się TYLKO gdy tekst NIE zawiera słów kluczowych kalendarza!
    is_shopping_prefix = False
    if not has_calendar_keyword:
        low_text = text.strip().lower()
        is_shopping_prefix = any(
            low_text.startswith(p + " ") or low_text.startswith(p + ":") or low_text.startswith(p + ",") or low_text == p
            for p in SHOPPING_COMMAND_PREFIXES
        )

    if is_shopping_prefix:
        parsed_items = split_and_parse_shopping(text)
        if parsed_items:
            client = get_http_client()
            url = f"{SUPABASE_URL}/rest/v1/home_shopping"
            db_tasks = [
                client.post(
                    url,
                    headers=supabase_headers(),
                    json={"item": item_name, "quantity": qty, "category": "Wszystko", "added_by": f"TG: {sender}"}
                )
                for item_name, qty in parsed_items if item_name
            ]
            if db_tasks:
                await asyncio.gather(*db_tasks, return_exceptions=True)
                await ws_manager.broadcast_refresh("shopping")
                added_summary = [f"{it} ({q})" if q != "1" else it for it, q in parsed_items if it]
                await reply_telegram(chat_id, f"✅ <b>Dodano do listy ({sender}):</b>\n• " + "\n• ".join(added_summary))
                return {"ok": True}

    # 6. GŁÓWNY SILNIK: AGENT AI GEMINI (dla konwersacji, pytań kulinarnych, skreślania kupionego, planowania)
    reply, success, pending_events = await run_gemini_agent(text, sender)
    if success:
        if pending_events:
            await ask_calendar_confirmation(chat_id, sender, pending_events, intro_msg=reply)
        elif reply:
            await reply_telegram(chat_id, reply)
        return {"ok": True}

    # 7. AWARYJNY FALLBACK (gdyby Gemini było offline): terminy z datą, a bez słów kalendarzowych zakupy
    if has_calendar_keyword or DATE_MENTION_RE.search(text):
        events = parse_multiple_calendar_events(text, sender)
        if events:
            await ask_calendar_confirmation(
                chat_id, sender, events,
                intro_msg=f"⚠️ {reply} Terminy odczytałem prostym parserem, sprawdź je uważnie."
            )
        else:
            await reply_telegram(chat_id, f"⚠️ {reply} Spróbuj ponownie za chwilę.")
    else:
        parsed_items = split_and_parse_shopping(text)
        if parsed_items:
            client = get_http_client()
            url = f"{SUPABASE_URL}/rest/v1/home_shopping"
            db_tasks = [
                client.post(
                    url,
                    headers=supabase_headers(),
                    json={"item": item_name, "quantity": qty, "category": "Wszystko", "added_by": f"TG: {sender}"}
                )
                for item_name, qty in parsed_items if item_name
            ]
            if db_tasks:
                await asyncio.gather(*db_tasks, return_exceptions=True)
                await ws_manager.broadcast_refresh("shopping")
                added_summary = [f"{it} ({q})" if q != "1" else it for it, q in parsed_items if it]
                await reply_telegram(chat_id, f"✅ <b>Dodano do listy ({sender}):</b>\n• " + "\n• ".join(added_summary))

    return {"ok": True}


# --- WHATSAPP WEBHOOK (TWILIO) ---
@app.post("/api/webhook/whatsapp")
async def whatsapp_webhook(request: Request):
    if not TWILIO_AUTH_TOKEN:
        logger.warning("Zablokowano próbę wywołania /api/webhook/whatsapp: integracja Twilio nie jest skonfigurowana.")
        raise HTTPException(status_code=404, detail="Webhook wyłączony.")

    body = ""
    sender = "WhatsApp"
    try:
        form = await request.form()
        body = str(form.get("Body", "")).strip()
        sender = str(form.get("ProfileName") or form.get("From", "WhatsApp")).replace("whatsapp:", "")
    except Exception:
        raw_body = (await request.body()).decode("utf-8")
        from urllib.parse import parse_qs
        parsed = parse_qs(raw_body)
        body = parsed.get("Body", [""])[0].strip()
        sender = parsed.get("ProfileName", parsed.get("From", ["WhatsApp"]))[0].replace("whatsapp:", "")

    logger.info("Odebrano wiadomość WhatsApp od %s: %s", sender, body)

    if not body:
        return Response(content='<Response></Response>', media_type="application/xml")

    # Obsługa: "kup mleko", "/kup mleko" lub bezpośrednio "mleko, chleb"
    text = body
    if text.lower().startswith("/kup "):
        text = text[5:].strip()
    elif text.lower().startswith("kup "):
        text = text[4:].strip()

    items_raw = [i.strip() for i in text.split(",") if i.strip()]
    if not items_raw:
        return Response(content='<Response></Response>', media_type="application/xml")

    url = f"{SUPABASE_URL}/rest/v1/home_shopping"
    added_summary = []
    async with httpx.AsyncClient(timeout=10.0) as client:
        for raw in items_raw:
            item_name = raw
            qty = "1"
            if " - " in raw:
                parts = raw.split(" - ", 1)
                item_name = parts[0].strip()
                qty = parts[1].strip()
            elif "x " in raw and raw.split("x ", 1)[0].isdigit():
                parts = raw.split("x ", 1)
                qty = f"{parts[0]} szt."
                item_name = parts[1].strip()

            added_summary.append(f"{item_name} ({qty})" if qty != "1" else item_name)
            await client.post(
                url,
                headers=supabase_headers(),
                json={"item": item_name, "quantity": qty, "category": "Wszystko", "added_by": f"WA: {sender}"}
            )

    await ws_manager.broadcast_refresh("shopping")

    reply_text = f"✅ Dodano do listy zakupów: {', '.join(added_summary)}"
    twiml = f'<?xml version="1.0" encoding="UTF-8"?><Response><Message>{reply_text}</Message></Response>'
    return Response(content=twiml, media_type="application/xml")

