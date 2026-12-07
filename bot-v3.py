"""
Koval Bot v4 — Telegram Business auto-reply + សុវត្ថិភាព + Link Scanner

Environment Variables:
  BOT_TOKEN            (ចាំបាច់)  token ពី @BotFather
  OWNER_ID             (ចាំបាច់)  Telegram user ID របស់ម្ចាស់ (ប្រើ @userinfobot ដើម្បីដឹង)
  ALLOWED_USER_IDS     (ជម្រើស)   ID ផ្សេងទៀតដែលអនុញ្ញាតឱ្យភ្ជាប់ Business, ចែកដោយ comma
  BOT_NAME, BOT_USERNAME
  SAFE_BROWSING_KEY    (ជម្រើស)   Google Safe Browsing API key
  VT_API_KEY           (ជម្រើស)   VirusTotal API key
  PUBLIC_SCAN          true/false  អនុញ្ញាតឱ្យអ្នកផ្សេងប្រើ /scan (លំនាំដើម false)
  ENABLE_GROUP_SCAN    true/false  scan link ក្នុង Group (លំនាំដើម false)
  DELETE_DANGEROUS     true/false  លុបសារ link គ្រោះថ្នាក់ក្នុង Group (ត្រូវការ admin right)
  AUTOREPLY_COOLDOWN   វិនាទី រវាងការតបស្វ័យប្រវត្តិក្នុង chat តែមួយ (លំនាំដើម 300)
  RATE_LIMIT_MAX / RATE_LIMIT_WINDOW  (លំនាំដើម 6 សារ / 20 វិនាទី)
  DATA_DIR             ថតរក្សាទុក state.json (Railway: ភ្ជាប់ Volume ទើបមិនបាត់)
  LOG_MESSAGE_CONTENT  true/false  (លំនាំដើម false — មិនកត់ត្រាខ្លឹមសារសារ)
"""

import asyncio
import base64
import html
import ipaddress
import json
import logging
import os
import re
import socket
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from functools import wraps
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx
from telegram import MessageEntity, Update
from telegram.constants import ParseMode
from telegram.ext import (
    Application,
    BusinessConnectionHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

# ───────────────────────────── Config ─────────────────────────────


def _bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _id_set(raw: str) -> set[int]:
    return {int(x) for x in re.split(r"[,\s]+", raw) if x.strip().lstrip("-").isdigit()}


BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
BOT_NAME = os.environ.get("BOT_NAME", "Koval")
BOT_USERNAME = os.environ.get("BOT_USERNAME", "@Romkhan_bot")
OWNER_ID = _int("OWNER_ID", 0)
ALLOWED_USER_IDS = _id_set(os.environ.get("ALLOWED_USER_IDS", "")) | ({OWNER_ID} if OWNER_ID else set())

SAFE_BROWSING_KEY = os.environ.get("SAFE_BROWSING_KEY", "")
VT_API_KEY = os.environ.get("VT_API_KEY", "")
PUBLIC_SCAN = _bool("PUBLIC_SCAN")
ENABLE_GROUP_SCAN = _bool("ENABLE_GROUP_SCAN")
DELETE_DANGEROUS = _bool("DELETE_DANGEROUS")
LOG_MESSAGE_CONTENT = _bool("LOG_MESSAGE_CONTENT")

AUTOREPLY_COOLDOWN = _int("AUTOREPLY_COOLDOWN", 300)
RATE_LIMIT_MAX = _int("RATE_LIMIT_MAX", 6)
RATE_LIMIT_WINDOW = _int("RATE_LIMIT_WINDOW", 20)
MAX_TEXT_LEN = 4000
MAX_LINKS_PER_MESSAGE = 5
SCAN_CACHE_TTL = 3600
DATA_DIR = Path(os.environ.get("DATA_DIR", "."))

STARTED_AT = time.time()

# ───────────────────────────── Logging (លាក់ token) ─────────────────────────────


class RedactFilter(logging.Filter):
    """ការពារកុំឱ្យ BOT_TOKEN / API key លេចក្នុង log ដាច់ខាត។"""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        for secret in (BOT_TOKEN, SAFE_BROWSING_KEY, VT_API_KEY):
            if secret:
                message = message.replace(secret, "***")
        record.msg, record.args = message, ()
        return True


logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
for _h in logging.getLogger().handlers:
    _h.addFilter(RedactFilter())
# httpx បោះ URL ពេញ (មាន token) ក្នុង INFO → បិទ
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("koval")

# ───────────────────────────── State (blocklist + stats) ─────────────────────────────


class State:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.blocked: set[int] = set()
        self.stats: dict[str, int] = defaultdict(int)
        self.conn_owner: dict[str, int] = {}  # business_connection_id -> owner user id
        self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.blocked = {int(x) for x in data.get("blocked", [])}
            self.stats.update({k: int(v) for k, v in data.get("stats", {}).items()})
        except FileNotFoundError:
            pass
        except Exception:
            logger.warning("មិនអាចអាន state.json — ចាប់ផ្តើមថ្មី")

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(
                json.dumps({"blocked": sorted(self.blocked), "stats": self.stats}, ensure_ascii=False),
                encoding="utf-8",
            )
            os.replace(tmp, self.path)  # atomic write
        except OSError:
            logger.warning("មិនអាចរក្សាទុក state.json")


state = State(DATA_DIR / "state.json")


class RateLimiter:
    def __init__(self, limit: int, window: int) -> None:
        self.limit, self.window = limit, window
        self.hits: dict[int, deque] = defaultdict(deque)

    def allow(self, key: int) -> bool:
        now = time.monotonic()
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True


chat_limiter = RateLimiter(RATE_LIMIT_MAX, RATE_LIMIT_WINDOW)
scan_limiter = RateLimiter(5, 60)
last_autoreply: dict[int, float] = {}
last_alert: dict[tuple, float] = {}

# ───────────────────────────── Link Scanner ─────────────────────────────

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "s.id", "v.gd", "lnkd.in", "soo.gd",
}
RISKY_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "support",
    "loan", "men", "cam", "icu", "rest", "buzz", "country", "monster",
}
RISKY_KEYWORDS = (
    "login", "signin", "verify", "wallet", "airdrop", "claim", "giveaway", "bonus", "freegift",
    "password", "otp", "seedphrase", "recovery", "suspend", "unlock", "usdt", "reward", "prize",
    "invest", "casino", "bet", "កាក់",
)
DANGEROUS_EXT = (
    ".apk", ".exe", ".scr", ".bat", ".cmd", ".msi", ".vbs", ".jar", ".lnk", ".iso",
    ".dmg", ".ps1", ".js", ".hta", ".apkm",
)
TELEGRAM_OFFICIAL = ("telegram.org", "t.me", "telegra.ph", "telesco.pe", "tg.dev", "telegram.me")
BRAND_DOMAINS = {
    "telegram": TELEGRAM_OFFICIAL,
    "facebook": ("facebook.com", "fb.com", "fb.me"),
    "instagram": ("instagram.com",),
    "paypal": ("paypal.com",),
    "binance": ("binance.com",),
    "google": ("google.com", "google.com.kh", "goo.gl"),
    "apple": ("apple.com", "icloud.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com"),
    "tiktok": ("tiktok.com",),
    "whatsapp": ("whatsapp.com", "wa.me"),
    "aba": ("ababank.com", "payway.com.kh"),
    "acleda": ("acledabank.com.kh",),
    "wing": ("wingmoney.com", "wingbank.com.kh"),
}

URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'«»]+")
TRAILING = ".,;:!?)]}»”’'\""


@dataclass
class LinkRef:
    url: str
    shown: str = ""  # អត្ថបទដែលបង្ហាញ (សម្រាប់ text_link)


@dataclass
class Verdict:
    url: str
    host: str = ""
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    final_url: str = ""

    def add(self, points: int, reason: str) -> None:
        self.score = min(100, self.score + points)
        self.reasons.append(reason)

    @property
    def level(self) -> str:
        if self.score >= 50:
            return "danger"
        if self.score >= 20:
            return "warn"
        return "safe"


def clean_url(raw: str) -> str:
    raw = raw.strip().rstrip(TRAILING)
    if not re.match(r"(?i)^[a-z][a-z0-9+.-]*://", raw):
        raw = "http://" + raw
    return raw[:2048]


def _looks_like_domain(text: str) -> bool:
    t = text.strip()
    return bool(t) and " " not in t and "." in t and len(t) < 100


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def extract_links(message) -> list[LinkRef]:
    """ទាញ link ពី entities (ត្រឹមត្រូវជាង regex) + regex បម្រុង។"""
    text = message.text or message.caption or ""
    from_caption = message.text is None
    entities = (message.caption_entities if from_caption else message.entities) or ()
    refs: list[LinkRef] = []

    for e in entities:
        if e.type == MessageEntity.TEXT_LINK and e.url:
            shown = message.parse_caption_entity(e) if from_caption else message.parse_entity(e)
            refs.append(LinkRef(clean_url(e.url), shown))
        elif e.type == MessageEntity.URL:
            raw = message.parse_caption_entity(e) if from_caption else message.parse_entity(e)
            refs.append(LinkRef(clean_url(raw)))

    for m in URL_RE.findall(text[:MAX_TEXT_LEN]):
        refs.append(LinkRef(clean_url(m)))

    seen, unique = set(), []
    for r in refs:
        if r.url not in seen:
            seen.add(r.url)
            unique.append(r)
    return unique[:MAX_LINKS_PER_MESSAGE]


def analyze_static(ref: LinkRef) -> Verdict:
    """ពិនិត្យ heuristic ដោយមិនចាំបាច់ចូលទៅ link (មិនបញ្ចេញ IP ទៅឱ្យអ្នកវាយប្រហារ)។"""
    url = ref.url
    v = Verdict(url=url)
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        v.add(60, "URL មានទម្រង់ខុសប្រក្រតី")
        return v
    v.host = host
    if not host:
        v.add(60, "រកមិនឃើញ domain")
        return v

    path_query = (parts.path + "?" + parts.query).lower()

    if parts.scheme.lower() not in {"http", "https"}:
        v.add(50, f"ប្រើ scheme ចម្លែក ({parts.scheme}://)")
    elif parts.scheme.lower() == "http":
        v.add(10, "មិនប្រើ HTTPS")

    if parts.username or parts.password or "@" in parts.netloc:
        v.add(45, "មាន «@» ក្នុង URL (ល្បិចបន្លំ domain)")

    try:
        ipaddress.ip_address(host.strip("[]"))
        v.add(40, "ប្រើ IP address ជំនួស domain")
    except ValueError:
        pass

    if "xn--" in host or not host.isascii():
        v.add(40, "Domain ប្រើតួអក្សរបន្លំ (Punycode/IDN homograph)")

    if host in SHORTENERS:
        v.add(15, "Link ខ្លី (URL shortener) លាក់ទិសដៅពិត")

    tld = host.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        v.add(15, f"TLD «.{tld}» ច្រើនត្រូវបានប្រើក្នុងការបោកប្រាស់")

    if host.count(".") >= 4:
        v.add(15, "Subdomain ច្រើនជ្រុល")
    if host.count("-") >= 3:
        v.add(10, "Domain មានសញ្ញា «-» ច្រើន")
    if port and port not in (80, 443):
        v.add(10, f"ប្រើ port មិនធម្មតា ({port})")
    if len(url) > 200:
        v.add(5, "URL វែងខុសធម្មតា")

    if parts.path.lower().endswith(DANGEROUS_EXT):
        v.add(45, "Link ទាញយកឯកសារអាចប្រតិបត្តិ/ដំឡើងបាន (apk, exe ...)")

    tokens = set(re.split(r"[.\-]", host))
    for brand, official in BRAND_DOMAINS.items():
        if brand in tokens and not any(host == d or host.endswith("." + d) for d in official):
            v.add(50, f"ធ្វើត្រាប់តាម «{brand}» ប៉ុន្តែមិនមែន domain ផ្លូវការ")
            break

    hits = [k for k in RISKY_KEYWORDS if k in host or k in path_query]
    if hits:
        v.add(min(25, 10 * len(hits)), f"មានពាក្យគួរឱ្យសង្ស័យ: {', '.join(hits[:3])}")

    if host in ("t.me", "telegram.me"):
        if re.match(r"^/(\+|joinchat/)", parts.path):
            v.add(20, "Link អញ្ជើញចូល Group/Channel (ប្រយ័ត្ន scam/spam)")
        elif "start=" in parts.query:
            v.add(10, "Link បើក Bot ជាមួយ parameter (ពិនិត្យ Bot មុនចុច)")

    # text_link បន្លំ: អត្ថបទបង្ហាញជា domain មួយ តែចុចទៅមួយទៀត
    if ref.shown and _looks_like_domain(ref.shown):
        shown_host = _host_of(clean_url(ref.shown))
        if shown_host and shown_host != host and not host.endswith("." + shown_host):
            v.add(50, f"អត្ថបទបង្ហាញ «{ref.shown[:40]}» ខុសពីគោលដៅពិត")
    return v


async def _is_public_host(host: str) -> bool:
    """ការពារ SSRF: មិនបើក link ទៅ localhost / network ផ្ទៃក្នុង។"""
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    try:
        return bool(infos) and all(ipaddress.ip_address(i[4][0]).is_global for i in infos)
    except ValueError:
        return False


async def resolve_redirects(url: str, max_hops: int = 4) -> tuple[list[str], str]:
    """តាម redirect (សម្រាប់ shortener ប៉ុណ្ណោះ) ដោយពិនិត្យគ្រប់ជំហាន។"""
    chain = [url]
    headers = {"User-Agent": "Mozilla/5.0 (LinkScanner)"}
    async with httpx.AsyncClient(follow_redirects=False, timeout=5) as client:
        for _ in range(max_hops):
            parts = urlsplit(chain[-1])
            if parts.scheme not in {"http", "https"} or (parts.port not in (None, 80, 443)):
                return chain, "redirect ទៅកាន់ port/scheme គ្មានសុវត្ថិភាព"
            if not await _is_public_host(parts.hostname or ""):
                return chain, "redirect ទៅកាន់ host ផ្ទៃក្នុង/មិនអាចដោះស្រាយ"
            try:
                async with client.stream("GET", chain[-1], headers=headers) as r:
                    loc = r.headers.get("location")
                    if r.status_code in (301, 302, 303, 307, 308) and loc:
                        chain.append(urljoin(chain[-1], loc)[:2048])
                        continue
                    return chain, ""
            except httpx.HTTPError:
                return chain, "មិនអាចតភ្ជាប់ទៅ link"
    return chain, "redirect ច្រើនជ្រុល"


async def check_reputation(target: str, v: Verdict) -> None:
    async with httpx.AsyncClient(timeout=6) as client:
        if SAFE_BROWSING_KEY:
            try:
                r = await client.post(
                    "https://safebrowsing.googleapis.com/v4/threatMatches:find",
                    params={"key": SAFE_BROWSING_KEY},
                    json={
                        "client": {"clientId": "koval-bot", "clientVersion": "4.0"},
                        "threatInfo": {
                            "threatTypes": [
                                "MALWARE", "SOCIAL_ENGINEERING",
                                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION",
                            ],
                            "platformTypes": ["ANY_PLATFORM"],
                            "threatEntryTypes": ["URL"],
                            "threatEntries": [{"url": target}],
                        },
                    },
                )
                if r.status_code == 200 and r.json().get("matches"):
                    kinds = {m.get("threatType", "?") for m in r.json()["matches"]}
                    v.add(90, f"Google Safe Browsing ចាត់ទុកថាគ្រោះថ្នាក់ ({', '.join(sorted(kinds))})")
            except (httpx.HTTPError, ValueError):
                logger.warning("Safe Browsing lookup បរាជ័យ")

        if VT_API_KEY:
            try:
                url_id = base64.urlsafe_b64encode(target.encode()).decode().rstrip("=")
                r = await client.get(
                    f"https://www.virustotal.com/api/v3/urls/{url_id}",
                    headers={"x-apikey": VT_API_KEY},
                )
                if r.status_code == 200:
                    stats = r.json()["data"]["attributes"]["last_analysis_stats"]
                    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
                    if mal >= 3:
                        v.add(85, f"VirusTotal: {mal} engine រកឃើញថាមាន malware/phishing")
                    elif mal >= 1:
                        v.add(40, f"VirusTotal: {mal} engine ដាក់ទង់ក្រហម")
                    if sus:
                        v.add(15, f"VirusTotal: {sus} engine ថាគួរឱ្យសង្ស័យ")
            except (httpx.HTTPError, KeyError, ValueError):
                logger.warning("VirusTotal lookup បរាជ័យ")


_scan_cache: dict[str, tuple[float, Verdict]] = {}


async def scan_link(ref: LinkRef) -> Verdict:
    now = time.time()
    cache_key = f"{ref.url}|{ref.shown}"
    hit = _scan_cache.get(cache_key)
    if hit and now - hit[0] < SCAN_CACHE_TTL:
        return hit[1]

    v = analyze_static(ref)
    if v.host in SHORTENERS:
        chain, err = await resolve_redirects(ref.url)
        if err:
            v.add(10, err)
        if len(chain) > 1:
            v.final_url = chain[-1]
            inner = analyze_static(LinkRef(v.final_url))
            for reason in inner.reasons:
                v.reasons.append(f"[ទិសដៅពិត] {reason}")
            v.score = min(100, v.score + inner.score)
    await check_reputation(v.final_url or ref.url, v)

    if len(_scan_cache) > 500:
        _scan_cache.clear()
    _scan_cache[cache_key] = (now, v)
    state.stats["links_scanned"] += 1
    if v.level != "safe":
        state.stats["links_flagged"] += 1
    return v


def defang(url: str) -> str:
    """ធ្វើឱ្យ link ចុចមិនកើត ដើម្បីការពារចុចដោយចៃដន្យ។"""
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def format_verdict(v: Verdict) -> str:
    icon, label = {
        "safe": ("🟢", "មើលទៅមានសុវត្ថិភាព"),
        "warn": ("🟡", "គួរឱ្យសង្ស័យ — ប្រយ័ត្នមុនចុច"),
        "danger": ("🔴", "គ្រោះថ្នាក់ — កុំចុច!"),
    }[v.level]
    lines = [f"{icon} <b>{label}</b> (ពិន្ទុ {v.score}/100)", f"<code>{html.escape(defang(v.url))}</code>"]
    if v.final_url:
        lines.append(f"↪️ ទិសដៅពិត: <code>{html.escape(defang(v.final_url))}</code>")
    for reason in v.reasons[:6]:
        lines.append(f"• {html.escape(reason)}")
    if v.level == "safe":
        lines.append("<i>ការពិនិត្យនេះមិនអាចធានា 100% ទេ។</i>")
    return "\n".join(lines)


# ───────────────────────────── Helpers ─────────────────────────────


def safe_name(user) -> str:
    name = (user.first_name if user and user.first_name else "គ្នាយើង")
    return re.sub(r"[\x00-\x1f\u202a-\u202e\u2066-\u2069]", "", name)[:30] or "គ្នាយើង"


def owner_only(fn):
    @wraps(fn)
    async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE):
        user, chat = update.effective_user, update.effective_chat
        if not OWNER_ID or not user or user.id != OWNER_ID or not chat or chat.type != "private":
            return  # ស្ងាត់ — មិនបង្ហាញថាមាន command នេះ
        return await fn(update, context)

    return wrapper


async def notify(context: ContextTypes.DEFAULT_TYPE, user_id: int, text: str, key: tuple | None = None,
                 cooldown: int = 3600) -> None:
    if key is not None:
        now = time.time()
        if now - last_alert.get(key, 0) < cooldown:
            return
        last_alert[key] = now
    try:
        await context.bot.send_message(user_id, text, parse_mode=ParseMode.HTML,
                                       disable_web_page_preview=True)
    except Exception:
        logger.warning("ផ្ញើ alert ទៅម្ចាស់មិនបាន (ម្ចាស់ត្រូវ /start Bot ជាមុន)")


async def get_connection_owner(context: ContextTypes.DEFAULT_TYPE, conn_id: str | None) -> int | None:
    if not conn_id:
        return None
    if conn_id in state.conn_owner:
        return state.conn_owner[conn_id]
    try:
        conn = await context.bot.get_business_connection(conn_id)
        state.conn_owner[conn_id] = conn.user.id
        return conn.user.id
    except Exception:
        return None


# ───────────────────────────── Public commands ─────────────────────────────


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if update.message:
        await update.message.reply_text(
            f"សួស្តី! ខ្ញុំគឺ {BOT_NAME} ({BOT_USERNAME})។\n"
            "ខ្ញុំជួយតបសារស្វ័យប្រវត្តិតាម Telegram Business និងពិនិត្យ link គ្រោះថ្នាក់។"
        )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    text = (
        f"របៀបប្រើប្រាស់ {BOT_NAME}៖\n"
        "១. បើក Business Mode ក្នុង @BotFather\n"
        "២. Settings > Telegram Business > Chat Automation ជ្រើស Bot នេះ\n"
        "៣. ជ្រើសមិត្តភក្តិក្នុង Only Selected Chats ឬ Excluded Chats\n"
        "៤. ផ្ញើ link មកខ្ញុំដើម្បី scan ឬប្រើ /scan <link>"
    )
    if update.effective_user and update.effective_user.id == OWNER_ID:
        text += (
            "\n\nពាក្យបញ្ជាម្ចាស់៖\n"
            "/status — ស្ថានភាព\n/block <chat_id> — ទប់ស្កាត់\n"
            "/unblock <chat_id> — ដោះចេញ\n/blocked — បញ្ជីទប់ស្កាត់"
        )
    await update.message.reply_text(text)


async def scan_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg, user = update.message, update.effective_user
    if not msg or not user:
        return
    if user.id != OWNER_ID and not PUBLIC_SCAN:
        return
    if not scan_limiter.allow(user.id):
        await msg.reply_text("⏳ សូមរង់ចាំបន្តិច មុនស្កេនម្តងទៀត។")
        return
    arg = " ".join(context.args or [])[:2048]
    refs = [LinkRef(clean_url(m)) for m in URL_RE.findall(arg)] or ([LinkRef(clean_url(arg))] if arg.strip() else [])
    if not refs:
        await msg.reply_text("ប្រើ: /scan https://example.com")
        return
    for ref in refs[:MAX_LINKS_PER_MESSAGE]:
        v = await scan_link(ref)
        await msg.reply_text(format_verdict(v), parse_mode=ParseMode.HTML, disable_web_page_preview=True)


async def private_links(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """ផ្ញើ link ដោយផ្ទាល់មក Bot → scan ភ្លាម (ម្ចាស់ ឬ PUBLIC_SCAN)។"""
    msg, user = update.message, update.effective_user
    if not msg or not user or (user.id != OWNER_ID and not PUBLIC_SCAN):
        return
    refs = extract_links(msg)
    if not refs:
        return
    if not scan_limiter.allow(user.id):
        await msg.reply_text("⏳ សូមរង់ចាំបន្តិច មុនស្កេនម្តងទៀត។")
        return
    for ref in refs:
        v = await scan_link(ref)
        await msg.reply_text(format_verdict(v), parse_mode=ParseMode.HTML, disable_web_page_preview=True)


# ───────────────────────────── Owner commands ─────────────────────────────


@owner_only
async def status_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    up = int(time.time() - STARTED_AT)
    s = state.stats
    await update.message.reply_text(
        f"✅ {BOT_NAME} កំពុងដំណើរការ\n"
        f"⏱ Uptime: {up // 3600}ម៉ោង {(up % 3600) // 60}នាទី\n"
        f"💬 សារ Business: {s['business_messages']} | តបស្វ័យប្រវត្តិ: {s['auto_replies']}\n"
        f"🔗 Link ស្កេន: {s['links_scanned']} | ដាក់ទង់: {s['links_flagged']}\n"
        f"🚫 ទប់ស្កាត់: {len(state.blocked)} chat | Rate-limited: {s['rate_limited']}\n"
        f"🛡 Safe Browsing: {'បើក' if SAFE_BROWSING_KEY else 'បិទ'} | "
        f"VirusTotal: {'បើក' if VT_API_KEY else 'បិទ'}"
    )


def _parse_chat_id(context: ContextTypes.DEFAULT_TYPE) -> int | None:
    try:
        return int(context.args[0])
    except (IndexError, ValueError):
        return None


@owner_only
async def block_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    cid = _parse_chat_id(context)
    if cid is None:
        await update.message.reply_text("ប្រើ: /block <chat_id>")
        return
    state.blocked.add(cid)
    state.save()
    await update.message.reply_text(f"🚫 បានទប់ស្កាត់ {cid}")


@owner_only
async def unblock_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    cid = _parse_chat_id(context)
    if cid is None:
        await update.message.reply_text("ប្រើ: /unblock <chat_id>")
        return
    state.blocked.discard(cid)
    state.save()
    await update.message.reply_text(f"✅ បានដោះ {cid}")


@owner_only
async def blocked_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    ids = sorted(state.blocked)
    await update.message.reply_text("🚫 បញ្ជីទប់ស្កាត់:\n" + ("\n".join(map(str, ids)) if ids else "(ទទេ)"))


# ───────────────────────────── Business handlers ─────────────────────────────


async def on_business_connection(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    conn = update.business_connection
    if not conn:
        return
    state.conn_owner[conn.id] = conn.user.id
    authorized = conn.user.id in ALLOWED_USER_IDS
    logger.info(
        "[%s] Business connection %s | user=%s | enabled=%s | authorized=%s",
        BOT_NAME, conn.id, conn.user.id, conn.is_enabled, authorized,
    )
    if not authorized and OWNER_ID:
        await notify(
            context, OWNER_ID,
            f"⚠️ មានគណនី <b>{html.escape(conn.user.full_name)}</b> (<code>{conn.user.id}</code>) "
            "ព្យាយាមភ្ជាប់ Bot នេះ ប៉ុន្តែមិនមានសិទ្ធិ — Bot នឹងមិនឆ្លើយតបឡើយ។",
            key=("conn", conn.user.id),
        )


def pick_reply(friend: str, text: str) -> str:
    t = text.lower()
    if any(w in t for w in ["សួស្តី", "hello", "hi", "អាឡូ", "ហេឡូ", "ប្រូ", "bro", "ពួកម៉ាក"]):
        return f"អេ {friend}! មានការអីហ្នឹង? ឥឡូវរវល់បន្តិច ចាំបន្តិចទៀតតបវិញណា! 😎"
    if any(w in t for w in ["នៅណា", "ធ្វើអី", "where", "រវល់អត់"]):
        return f"កំពុងរវល់ការងារបន្តិច {friend} មានការអីសំខាន់ផ្ញើទុកមកសិន ចាំទំនេរឆែកមើលភ្លាម!"
    if any(w in t for w in ["ផឹក", "កាហ្វេ", "បាយ", "ដើរលេង", "ជុំគ្នា", "coffee"]):
        return f"ចាំមើលម៉ោងទំនេរសិន {friend}! ផ្ញើទីតាំង ឬម៉ោងមកទុកសិន តិចទៀតតបវិញ។ ☕🍻"
    return f"អូខេ {friend} បានឃើញសារហើយ! ឥឡូវកំពុងជាប់ដៃបន្តិច ចាំទំនេរតបទៅវិញណា។ 👍"


async def handle_business_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.business_message
    if not msg or not msg.from_user:
        return

    owner_id = await get_connection_owner(context, msg.business_connection_id)
    # 1) មិនទុកចិត្តគណនីដែលមិនមានក្នុងបញ្ជីអនុញ្ញាត (អ្នកណាក៏អាចភ្ជាប់ Bot សាធារណៈបាន)
    if owner_id is None or owner_id not in ALLOWED_USER_IDS:
        return
    # 2) មិនតបសាររបស់ម្ចាស់គណនីខ្លួនឯង ឬ Bot ផ្សេង (v3 ពិនិត្យតែ is_bot ដែលមិនគ្រប់គ្រាន់)
    if msg.from_user.id == owner_id or msg.from_user.is_bot:
        return
    chat_id = msg.chat.id
    # 3) Blocklist
    if chat_id in state.blocked or msg.from_user.id in state.blocked:
        return
    # 4) Rate limit
    if not chat_limiter.allow(chat_id):
        state.stats["rate_limited"] += 1
        await notify(
            context, owner_id,
            f"⚠️ <b>{html.escape(safe_name(msg.from_user))}</b> (<code>{chat_id}</code>) ផ្ញើសារញឹកញាប់ពេក។\n"
            f"ទប់ស្កាត់៖ <code>/block {chat_id}</code>",
            key=("rate", chat_id),
        )
        return

    state.stats["business_messages"] += 1
    friend = safe_name(msg.from_user)
    text = (msg.text or msg.caption or "")[:MAX_TEXT_LEN].strip()
    if LOG_MESSAGE_CONTENT:
        logger.info("[%s] %s (%s): %s", BOT_NAME, friend, chat_id, text)
    else:
        logger.info("[%s] សារថ្មីពី chat %s (%d តួអក្សរ)", BOT_NAME, chat_id, len(text))

    # 5) Scan link → ជូនដំណឹងម្ចាស់ (មិនឆ្លើយទៅមិត្តភក្តិ ព្រោះគណនីគាត់អាចត្រូវគេលួច)
    flagged = False
    for ref in extract_links(msg):
        v = await scan_link(ref)
        if v.level != "safe":
            flagged = True
            await notify(
                context, owner_id,
                f"🔗 Link ក្នុងសារពី <b>{html.escape(friend)}</b> (<code>{chat_id}</code>)\n\n{format_verdict(v)}\n\n"
                f"ទប់ស្កាត់៖ <code>/block {chat_id}</code>",
            )
    if flagged:
        return  # កុំតបស្វ័យប្រវត្តិទៅសារដែលមាន link គួរឱ្យសង្ស័យ

    # 6) តបស្វ័យប្រវត្តិ (មាន cooldown កុំឱ្យ spam, មិន echo សារ)
    now = time.time()
    if now - last_autoreply.get(chat_id, 0) < AUTOREPLY_COOLDOWN:
        return
    last_autoreply[chat_id] = now
    reply = pick_reply(friend, text) if text else f"បានទទួលហើយ {friend}! ចាំទំនេរបន្តិចបើកមើលណា។ 👀"
    try:
        await context.bot.send_message(
            chat_id=chat_id, text=reply, business_connection_id=msg.business_connection_id
        )
        state.stats["auto_replies"] += 1
    except Exception:
        logger.warning("តបសារ Business មិនបាន")


# ───────────────────────────── Group scanning (ជម្រើស) ─────────────────────────────


async def handle_group_links(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg or not msg.from_user or msg.from_user.is_bot:
        return
    for ref in extract_links(msg):
        v = await scan_link(ref)
        if v.level == "safe":
            continue
        if v.level == "danger" and DELETE_DANGEROUS:
            try:
                await msg.delete()
            except Exception:
                logger.warning("លុបសារក្នុង Group មិនបាន (Bot ត្រូវការសិទ្ធិលុបសារ)")
        await context.bot.send_message(
            msg.chat.id,
            f"⚠️ <b>ប្រយ័ត្ន!</b> link ដែល {html.escape(safe_name(msg.from_user))} ផ្ញើ៖\n\n{format_verdict(v)}",
            parse_mode=ParseMode.HTML,
            disable_web_page_preview=True,
        )
        break  # ព្រមានម្តងគ្រប់គ្រាន់ក្នុងមួយសារ


async def error_handler(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    logger.error("Exception: %s", type(context.error).__name__)  # មិន dump ខ្លឹមសារ/URL ដែលមាន token


# ───────────────────────────── main ─────────────────────────────


def main() -> None:
    if not BOT_TOKEN:
        raise ValueError("រកមិនឃើញ BOT_TOKEN ទេ! សូមកំណត់ក្នុង Environment Variables។")
    if not OWNER_ID:
        logger.warning("មិនបានកំណត់ OWNER_ID — ពាក្យបញ្ជាម្ចាស់ និង Business auto-reply នឹងត្រូវបិទ!")

    app = Application.builder().token(BOT_TOKEN).build()

    app.add_handler(CommandHandler("start", start_command))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(CommandHandler("scan", scan_command))
    app.add_handler(CommandHandler("status", status_command))
    app.add_handler(CommandHandler("block", block_command))
    app.add_handler(CommandHandler("unblock", unblock_command))
    app.add_handler(CommandHandler("blocked", blocked_command))

    app.add_handler(BusinessConnectionHandler(on_business_connection))
    app.add_handler(
        MessageHandler(filters.UpdateType.BUSINESS_MESSAGE & ~filters.COMMAND, handle_business_message)
    )
    app.add_handler(
        MessageHandler(filters.ChatType.PRIVATE & ~filters.COMMAND & (filters.TEXT | filters.CAPTION),
                       private_links)
    )
    if ENABLE_GROUP_SCAN:
        app.add_handler(
            MessageHandler(
                filters.ChatType.GROUPS & ~filters.COMMAND
                & (filters.Entity(MessageEntity.URL) | filters.Entity(MessageEntity.TEXT_LINK)
                   | filters.CaptionEntity(MessageEntity.URL) | filters.CaptionEntity(MessageEntity.TEXT_LINK)),
                handle_group_links,
            )
        )
    app.add_error_handler(error_handler)

    logger.info("%s (%s) កំពុងដំណើរការ...", BOT_NAME, BOT_USERNAME)
    # ទទួលតែ update ដែលត្រូវការ (least privilege) ជំនួស ALL_TYPES
    app.run_polling(allowed_updates=["message", "business_connection", "business_message"],
                    drop_pending_updates=True)


if __name__ == "__main__":
    main()
