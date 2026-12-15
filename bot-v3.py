from __future__ import annotations
from __future__ import annotations
"""Koval Bot v10 - Business auto-reply, security, and Link Scanner"""
+ ព័ត៌មានអ្នកផ្ញើ + ការពារសិទ្ធិប្រើ Bot + ម៉ូដសម្រាក Do Not Disturb (/dnd) + លុបសារស្វ័យប្រវត្តិក្រោយ 24ម៉ោង

⚠️ មុខងារលុបសារស្វ័យប្រវត្តិ ត្រូវការ៖
  ១. `pip install "python-telegram-bot[job-queue]"` (មាននៅក្នុង requirements.txt រួចហើយ)
  ២. ពេល link Bot ទៅ Telegram Business (Settings > Telegram Business > Chat Automation) ត្រូវ
     បើកសិទ្ធិ «Delete sent messages» ឱ្យ Bot។ បើចង់លុបសាររបស់អតិថិជនខ្លួនឯងផង (AUTO_DELETE_SCOPE=all)
     ត្រូវបើក «Delete messages of other participants» បន្ថែម។ គ្មានសិទ្ធិនេះទេ ការលុបនឹងបរាជ័យស្ងាត់ៗ។
  ៣. Telegram អាចដាក់កម្រិតពេលវេលាលុបសារចាស់ (ជាធម្មតាមិនលើសពី ~48ម៉ោង) — ដូច្នេះកុំកំណត់ AUTO_DELETE_HOURS
     ធំជាង 47 បើចង់ឱ្យការលុបដំណើរការជាប់លាប់។

Environment Variables:
  BOT_TOKEN            (ចាំបាច់)  token ពី @BotFather
  OWNER_ID             (ចាំបាច់)  Telegram user ID របស់ម្ចាស់ (ប្រើ @userinfobot ដើម្បីដឹង)
  ALLOWED_USER_IDS     (ជម្រើស)   ID ដែលអនុញ្ញាតជាអចិន្ត្រៃយ៍ (ភ្ជាប់ Business + ប្រើ Bot), ចែកដោយ comma
                        (ម្ចាស់ក៏អាចបន្ថែម/ដកអ្នកប្រើពេល Bot កំពុងរត់ ដោយប្រើ /allow និង /deny)
  BOT_NAME, BOT_USERNAME
  SAFE_BROWSING_KEY    (ជម្រើស)   Google Safe Browsing API key
  VT_API_KEY           (ជម្រើស)   VirusTotal API key
  PUBLIC_SCAN          true/false  អនុញ្ញាតឱ្យអ្នកផ្សេងប្រើ /scan (លំនាំដើម false)
  ENABLE_GROUP_SCAN    true/false  scan link ក្នុង Group (លំនាំដើម true)
  ALERT_SAFE_LINKS     true/false  ជូនដំណឹងម្ចាស់ទោះ link សុវត្ថិភាព (លំនាំដើម false)
  DEFAULT_LANG         ភាសាបម្រុង km/en/th/vi/lo/zh/ja/ko/ru/id (លំនាំដើម km)
  DELETE_DANGEROUS     true/false  លុបសារ link គ្រោះថ្នាក់ក្នុង Group (ត្រូវការ admin right)
  AUTOREPLY_COOLDOWN   វិនាទី រវាងការតបស្វ័យប្រវត្តិក្នុង chat តែមួយ (លំនាំដើម 300)
  RATE_LIMIT_MAX / RATE_LIMIT_WINDOW  (លំនាំដើម 6 សារ / 20 វិនាទី)
  DATA_DIR             ថតរក្សាទុក state.json (Railway: ភ្ជាប់ Volume ទើបមិនបាត់)
  LOG_MESSAGE_CONTENT  true/false  (លំនាំដើម false — មិនកត់ត្រាខ្លឹមសារសារ)
  AUTO_DELETE_HOURS    ចំនួនម៉ោងរង់ចាំមុនលុបសារស្វ័យប្រវត្តិ (លំនាំដើម 24, ដាក់ 0 ដើម្បីបិទ; ប្តូរពេលរត់បានដោយ /autodelete)
  AUTO_DELETE_SCOPE    bot = លុបតែសារដែល Bot ឆ្លើយតប (លំនាំដើម) | all = លុបទាំងសាររបស់អតិថិជនខ្លួនឯងផង
  AUTO_DELETE_SWEEP_SECONDS  រយៈពេលរវាងការត្រួតពិនិត្យសារដែលដល់ពេលលុប (លំនាំដើម 300)
"""

import asyncio
import base64
import html
import ipaddress
import json
import logging
import os
import random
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


def _id_set(raw: str):
    return {int(x) for x in re.split(r"[,\s]+", raw) if x.strip().lstrip("-").isdigit()}


BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
BOT_NAME = os.environ.get("BOT_NAME", "Koval")
BOT_USERNAME = os.environ.get("BOT_USERNAME", "@Romkhan_bot")
OWNER_ID = _int("OWNER_ID", 0)
ALLOWED_USER_IDS = _id_set(os.environ.get("ALLOWED_USER_IDS", "")) | ({OWNER_ID} if OWNER_ID else set())

SAFE_BROWSING_KEY = os.environ.get("SAFE_BROWSING_KEY", "")
VT_API_KEY = os.environ.get("VT_API_KEY", "")
PUBLIC_SCAN = _bool("PUBLIC_SCAN")
ENABLE_GROUP_SCAN = _bool("ENABLE_GROUP_SCAN", True)
ALERT_SAFE_LINKS = _bool("ALERT_SAFE_LINKS")
DELETE_DANGEROUS = _bool("DELETE_DANGEROUS")
LOG_MESSAGE_CONTENT = _bool("LOG_MESSAGE_CONTENT")

AUTOREPLY_COOLDOWN = _int("AUTOREPLY_COOLDOWN", 300)
RATE_LIMIT_MAX = _int("RATE_LIMIT_MAX", 6)
RATE_LIMIT_WINDOW = _int("RATE_LIMIT_WINDOW", 20)
MAX_TEXT_LEN = 4000
MAX_LINKS_PER_MESSAGE = 5
SCAN_CACHE_TTL = 3600
DATA_DIR = Path(os.environ.get("DATA_DIR", "."))

AUTO_DELETE_HOURS_DEFAULT = float(os.environ.get("AUTO_DELETE_HOURS", "24") or 0)
AUTO_DELETE_SCOPE = os.environ.get("AUTO_DELETE_SCOPE", "bot").strip().lower()  # bot | all
AUTO_DELETE_SWEEP_SECONDS = _int("AUTO_DELETE_SWEEP_SECONDS", 300)
AUTO_DELETE_MAX_ATTEMPTS = 3
AUTO_DELETE_BATCH_SIZE = 100  # កម្រិត Telegram ក្នុងមួយការហៅ deleteBusinessMessages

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
        self.allowed: set[int] = set()  # អ្នកប្រើដែលម្ចាស់បានអនុញ្ញាតដោយដៃ (/allow)
        self.stats: dict[str, int] = defaultdict(int)
        self.conn_owner: dict[str, int] = {}  # business_connection_id -> owner user id
        self.dnd_enabled: bool = False  # ពេលសម្រាក (Do Not Disturb)
        self.dnd_until: float = 0.0  # unix time ផុតកំណត់ដោយស្វ័យប្រវត្តិ, 0 = មិនកំណត់ (ត្រូវបិទដោយដៃ)
        self.auto_delete_hours: float = AUTO_DELETE_HOURS_DEFAULT  # 0 = បិទ
        self.pending_deletes: list[dict] = []  # សារដែលកំពុងរង់ចាំលុប
        self._load()

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.blocked = {int(x) for x in data.get("blocked", [])}
            self.allowed = {int(x) for x in data.get("allowed", [])}
            self.stats.update({k: int(v) for k, v in data.get("stats", {}).items()})
            self.dnd_enabled = bool(data.get("dnd_enabled", False))
            self.dnd_until = float(data.get("dnd_until", 0.0))
            self.auto_delete_hours = float(data.get("auto_delete_hours", AUTO_DELETE_HOURS_DEFAULT))
            self.pending_deletes = list(data.get("pending_deletes", []))
        except FileNotFoundError:
            pass
        except Exception:
            logger.warning("មិនអាចអាន state.json — ចាប់ផ្តើមថ្មី")

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(
                json.dumps(
                    {
                        "blocked": sorted(self.blocked),
                        "allowed": sorted(self.allowed),
                        "stats": self.stats,
                        "dnd_enabled": self.dnd_enabled,
                        "dnd_until": self.dnd_until,
                        "auto_delete_hours": self.auto_delete_hours,
                        "pending_deletes": self.pending_deletes[-5000:],  # កំណត់កុំឱ្យធំពេក
                    },
                    ensure_ascii=False,
                ),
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
last_autoreply = {}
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
    """ឈ្មោះពេញ (first + last) សម្រាប់ហៅនៅក្នុងការតបសារ។"""
    name = (getattr(user, "full_name", None) or (user.first_name if user else None) or "គ្នាយើង")
    return re.sub(r"[\x00-\x1f\u202a-\u202e\u2066-\u2069]", "", name).strip()[:50] or "គ្នាយើង"


def user_profile_line(user) -> str:
    """ព័ត៌មានដែល Telegram Bot API ផ្តល់ពិតប្រាកដអំពីអ្នកផ្ញើ (គ្មាន IP/device/app version ទេ —
    Telegram មិនបញ្ជូនវាមក Bot ឡើយ ព្រោះជាការរចនាដើម្បីការពារភាពឯកជន)។"""
    if not user:
        return "👤 មិនស្គាល់អ្នកផ្ញើ"
    uname = f"@{html.escape(user.username)}" if user.username else "(គ្មាន username)"
    full = html.escape(re.sub(r"[\x00-\x1f\u202a-\u202e\u2066-\u2069]", "", user.full_name or "-"))
    lang = (user.language_code or "-")
    premium = "✅" if getattr(user, "is_premium", False) else "—"
    return (
        f"👤 {full} {uname}\n"
        f"🆔 ID: <code>{user.id}</code> | Lang: <code>{html.escape(lang)}</code> | Premium: {premium}"
    )


def owner_only(fn):
    @wraps(fn)
    async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE):
        user, chat = update.effective_user, update.effective_chat
        if not OWNER_ID or not user or user.id != OWNER_ID or not chat or chat.type != "private":
            return  # ស្ងាត់ — មិនបង្ហាញថាមាន command នេះ
        return await fn(update, context)

    return wrapper


def is_authorized(user_id: int) -> bool:
    return user_id == OWNER_ID or user_id in ALLOWED_USER_IDS or user_id in state.allowed


async def request_access(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """ពេលមានអ្នកគ្មានសិទ្ធិ ព្យាយាមប្រើ Bot: ប្រាប់គាត់ម្តង ហើយជូនដំណឹងម្ចាស់ម្តងក្នុងមួយថ្ងៃ (កុំ spam)។"""
    user = update.effective_user
    if not user:
        return
    if update.message:
        try:
            await update.message.reply_text(
                "🔒 Bot នេះត្រូវការការអនុញ្ញាតពីម្ចាស់ទើបប្រើបាន។\n"
                "សំណើរបស់អ្នកត្រូវបានផ្ញើទៅម្ចាស់ សូមរង់ចាំ។"
            )
        except Exception:
            pass
    if OWNER_ID:
        await notify(
            context, OWNER_ID,
            f"{user_profile_line(user)}\n\n"
            "🙋 បានព្យាយាមប្រើ Bot ដោយមិនទាន់មានសិទ្ធិ។\n"
            f"អនុញ្ញាត៖ <code>/allow {user.id}</code>",
            key=("access_request", user.id),
            cooldown=86400,
        )


def authorized_only(fn):
    """ដាក់លើ command/handler ណាមួយ ដើម្បីកំណត់ឱ្យប្រើបានតែអ្នកក្នុងបញ្ជីអនុញ្ញាត (OWNER_ID, ALLOWED_USER_IDS, state.allowed)។"""
    @wraps(fn)
    async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE):
        user = update.effective_user
        if not user or not is_authorized(user.id):
            await request_access(update, context)
            return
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


# ───────────────────────────── លុបសារស្វ័យប្រវត្តិក្រោយ N ម៉ោង ─────────────────────────────

_delete_support: bool | None = None  # None = មិនទាន់ឆែក, True/False = លទ្ធផលឆែករួច


def queue_delete(business_connection_id: str | None, chat_id: int, message_id: int) -> None:
    """ដាក់សារចូលជួរ លុបក្រោយ state.auto_delete_hours ម៉ោង (0 = បិទមុខងារនេះ)។"""
    if state.auto_delete_hours <= 0 or not business_connection_id:
        return
    state.pending_deletes.append({
        "bcid": business_connection_id,
        "chat_id": chat_id,
        "message_id": message_id,
        "delete_at": time.time() + state.auto_delete_hours * 3600,
        "attempts": 0,
    })
    state.save()


async def sweep_pending_deletes(context: ContextTypes.DEFAULT_TYPE) -> None:
    """Job ដែលរត់ជារៀងរាល់ចន្លោះពេល ត្រួតពិនិត្យ និងលុបសារដែលដល់ពេល។"""
    global _delete_support
    now = time.time()
    due = [d for d in state.pending_deletes if d.get("delete_at", 0) <= now]
    if not due:
        return

    due_ids = {id(d) for d in due}
    delete_fn = getattr(context.bot, "delete_business_messages", None)
    if delete_fn is None:
        if _delete_support is not False:
            _delete_support = False
            logger.warning(
                "python-telegram-bot ជំនាន់នេះគ្មាន delete_business_messages ទេ — "
                "សូម upgrade: pip install -U \"python-telegram-bot[job-queue]\". "
                "មុខងារលុបសារស្វ័យប្រវត្តិនឹងមិនដំណើរការទេ។"
            )
        state.pending_deletes = [d for d in state.pending_deletes if id(d) not in due_ids]
        state.save()
        return
    _delete_support = True

    by_conn: dict[str, list[dict]] = defaultdict(list)
    for d in due:
        by_conn[d["bcid"]].append(d)

    failed: list[dict] = []
    for bcid, items in by_conn.items():
        for i in range(0, len(items), AUTO_DELETE_BATCH_SIZE):
            chunk = items[i:i + AUTO_DELETE_BATCH_SIZE]
            ids = [c["message_id"] for c in chunk]
            try:
                await delete_fn(business_connection_id=bcid, message_ids=ids)
            except Exception as exc:
                logger.warning("លុបសារស្វ័យប្រវត្តិមិនបានលុប (%s) — ប្រហែលគ្មានសិទ្ធិ Delete sent messages",
                                type(exc).__name__)
                for c in chunk:
                    c["attempts"] = c.get("attempts", 0) + 1
                    if c["attempts"] < AUTO_DELETE_MAX_ATTEMPTS:
                        failed.append(c)

    state.pending_deletes = [d for d in state.pending_deletes if id(d) not in due_ids] + failed
    state.save()


# ───────────────────────────── Public commands ─────────────────────────────


@authorized_only
async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if update.message:
        await update.message.reply_text(
            f"សួស្តី! ខ្ញុំគឺ {BOT_NAME} ({BOT_USERNAME})។\n"
            "ខ្ញុំជួយតបសារស្វ័យប្រវត្តិតាម Telegram Business និងពិនិត្យ link គ្រោះថ្នាក់។"
        )


@authorized_only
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
            "/unblock <chat_id> — ដោះចេញ\n/blocked — បញ្ជីទប់ស្កាត់\n"
            "/allow <id> — អនុញ្ញាតអ្នកប្រើថ្មី\n/deny <id> — ដកសិទ្ធិ\n/allowed — បញ្ជីអ្នកដែលអនុញ្ញាត\n"
            "/dnd on|off — បើក/បិទម៉ូដសម្រាក (Do Not Disturb)\n"
            "/autodelete <ម៉ោង>|off — គ្រប់គ្រងលុបសារស្វ័យប្រវត្តិ\n/security — ណែនាំការពារគណនី"
        )
    await update.message.reply_text(text)


async def scan_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg, user = update.message, update.effective_user
    if not msg or not user:
        return
    if not is_authorized(user.id) and not PUBLIC_SCAN:
        await request_access(update, context)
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
    """ផ្ញើ link ដោយផ្ទាល់មក Bot → scan ភ្លាម (អ្នកដែលមានសិទ្ធិ ឬ PUBLIC_SCAN)។"""
    msg, user = update.message, update.effective_user
    if not msg or not user:
        return
    refs = extract_links(msg)
    if not refs:
        return
    if not is_authorized(user.id) and not PUBLIC_SCAN:
        await request_access(update, context)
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
        f"VirusTotal: {'បើក' if VT_API_KEY else 'បិទ'}\n"
        f"🌙 ម៉ូដសម្រាក: {'កំពុងបើក' if dnd_active() else 'បិទ'}\n"
        f"🗑 លុបសារស្វ័យប្រវត្តិ: {(str(state.auto_delete_hours) + ' ម៉ោង') if state.auto_delete_hours > 0 else 'បិទ'} "
        f"| កំពុងរង់ចាំ: {len(state.pending_deletes)}"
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


def _parse_user_id(context: ContextTypes.DEFAULT_TYPE) -> int | None:
    try:
        return int(context.args[0])
    except (IndexError, ValueError):
        return None


@owner_only
async def allow_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """ម្ចាស់អនុញ្ញាតអ្នកប្រើថ្មីឱ្យហៅ Bot បាន (ចម្លង ID ពីសារជូនដំណឹងដែល Bot ផ្ញើពេលគេព្យាយាមប្រើ)។"""
    uid = _parse_user_id(context)
    if uid is None:
        await update.message.reply_text("ប្រើ: /allow <user_id>")
        return
    state.allowed.add(uid)
    state.blocked.discard(uid)
    state.save()
    await update.message.reply_text(f"✅ បានអនុញ្ញាត {uid} ឱ្យប្រើ Bot ហើយ។")
    try:
        await context.bot.send_message(uid, "✅ ម្ចាស់បានអនុញ្ញាតឱ្យអ្នកប្រើ Bot នេះហើយ។ សាកល្បង /start វិញបាន។")
    except Exception:
        pass


@owner_only
async def deny_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    uid = _parse_user_id(context)
    if uid is None:
        await update.message.reply_text("ប្រើ: /deny <user_id>")
        return
    state.allowed.discard(uid)
    state.save()
    await update.message.reply_text(f"🚫 បានដកសិទ្ធិ {uid}")


@owner_only
async def allowed_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    ids = sorted(ALLOWED_USER_IDS | state.allowed)
    await update.message.reply_text(
        "✅ បញ្ជីអ្នកដែលមានសិទ្ធិប្រើ Bot:\n" + ("\n".join(map(str, ids)) if ids else "(ទទេ)")
    )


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
            f"{user_profile_line(conn.user)}\n\n"
            f"⚠️ គណនីខាងលើ "
            "ព្យាយាមភ្ជាប់ Bot នេះ ប៉ុន្តែមិនមានសិទ្ធិ — Bot នឹងមិនឆ្លើយតបឡើយ។",
            key=("conn", conn.user.id),
        )


# ───────────────────────────── ច្រើនភាសា (i18n) ─────────────────────────────

SUPPORTED_LANGS = {"km", "en", "th", "vi", "lo", "zh", "ja", "ko", "ru", "id"}
DEFAULT_LANG = os.environ.get("DEFAULT_LANG", "km").lower()
if DEFAULT_LANG not in SUPPORTED_LANGS:
    DEFAULT_LANG = "km"

LANG_CODE_MAP = {"km": "km", "en": "en", "th": "th", "vi": "vi", "lo": "lo", "zh": "zh",
                 "ja": "ja", "ko": "ko", "ru": "ru", "id": "id", "in": "id"}
DIAL_CODES = {
    "855": "km", "66": "th", "84": "vi", "856": "lo", "86": "zh", "852": "zh", "853": "zh",
    "886": "zh", "81": "ja", "82": "ko", "7": "ru", "62": "id",
    "1": "en", "44": "en", "61": "en", "65": "en", "63": "en", "60": "en", "91": "en",
}
VI_RE = re.compile(r"[đơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹă]")
ID_WORDS = {"apa", "kabar", "terima", "kasih", "selamat", "saya", "kamu", "tidak", "aku",
            "bagaimana", "halo", "makasih", "lagi", "dimana", "gimana"}

REPLIES: dict[str, dict[str, list[str]]] = {
    "km": {
        "greet": [
            "អេ {name}! មានការអីហ្នឹង? ឥឡូវរវល់បន្តិច ចាំបន្តិចទៀតតបវិញណា! 😎",
            "សួស្តី {name}! ទើបឃើញសារ ឥឡូវជាប់ការបន្តិច តិចទៀតខ្ញុំទាក់ទងទៅវិញ 🙌",
            "ហេ {name}~ មានអីអត់? ចាំបន្តិចណា ទំនេរភ្លាមតបភ្លាម ✌️",
        ],
        "where": [
            "កំពុងរវល់ការងារបន្តិច {name} មានការអីសំខាន់ផ្ញើទុកមកសិន ចាំទំនេរឆែកមើលភ្លាម!",
            "ឥឡូវនៅជាប់ដៃបន្តិចហើយ {name} សរសេរទុកមកសិនចុះ ចាំខ្ញុំតបពេលទំនេរ 📝",
            "អត់ទាន់ទំនេរទេ {name} ចាំមួយភ្លែតណា ការអីប្រញាប់ប្រាប់មកបានតែម្តង ⏳",
        ],
        "plan": [
            "ចាំមើលម៉ោងទំនេរសិន {name}! ផ្ញើទីតាំង ឬម៉ោងមកទុកសិន តិចទៀតតបវិញ។ ☕🍻",
            "ស្តាប់ទៅល្អណា {name}! ទុកម៉ោង និងកន្លែងមកសិន ទំនេរភ្លាមខ្ញុំឆែកឱ្យ 😄",
            "ចាប់អារម្មណ៍ហើយ {name} ប៉ុន្តែចាំមើលកាលវិភាគសិនមួយភ្លែតណា 🍜",
        ],
        "general": [
            "អូខេ {name} បានឃើញសារហើយ! ឥឡូវកំពុងជាប់ដៃបន្តិច ចាំទំនេរតបទៅវិញណា។ 👍",
            "បានទទួលហើយ {name}! ចាំខ្ញុំបើកអានឱ្យច្បាស់ រួចតបទៅវិញណា 📩",
            "ទទួលបានសាររួចហើយ {name} សូមរង់ចាំបន្តិច តិចទៀតខ្ញុំត្រឡប់មកវិញ 🙏",
        ],
        "media": [
            "បានទទួលហើយ {name}! ចាំទំនេរបន្តិចបើកមើលណា។ 👀",
            "អរគុណដែលផ្ញើមក {name}! ចាំខ្ញុំបើកមើលពេលទំនេរ 📎",
            "ឃើញហើយ {name}~ ចាំមួយភ្លែតខ្ញុំបើកមើល 😊",
        ],
    },
    "en": {
        "greet": ["Hey {name}! I'm a bit busy right now, will get back to you shortly 😎",
                  "Hi {name}! Just saw your message — give me a moment and I'll reply 🙌"],
        "busy": ["Got your message, {name}! I'm tied up for a bit, I'll reply as soon as I'm free 👍",
                 "Thanks {name}, I'll read this properly and get back to you soon 📩"],
        "plan": ["Sounds good {name}! Send me the time and place and I'll check my schedule ☕",
                 "Nice idea {name}! Let me check what my day looks like and I'll confirm 😄"],
        "media": ["Received, {name}! I'll take a look when I'm free 👀",
                  "Thanks for sending that, {name} — I'll check it shortly 📎"],
    },
    "th": {
        "greet": ["หวัดดี {name}! ตอนนี้ติดงานนิดหน่อย เดี๋ยวตอบกลับนะ 😎",
                  "สวัสดี {name}! เห็นข้อความแล้ว รอแป๊บนึงนะ เดี๋ยวตอบ 🙌"],
        "busy": ["ได้รับข้อความแล้วนะ {name} ตอนนี้ยังไม่ว่าง ว่างแล้วจะตอบทันที 👍",
                 "ขอบคุณนะ {name} เดี๋ยวขออ่านดีๆ แล้วตอบกลับนะ 📩"],
        "plan": ["ฟังดูดีเลย {name}! ส่งเวลากับสถานที่มาก่อนนะ เดี๋ยวเช็กตารางแล้วบอก ☕",
                 "ไอเดียดีนะ {name} ขอดูเวลาว่างก่อน เดี๋ยวยืนยันให้ 😄"],
        "media": ["ได้รับแล้วนะ {name}! ว่างแล้วจะเปิดดู 👀",
                  "ขอบคุณที่ส่งมานะ {name} เดี๋ยวขอเปิดดูก่อน 📎"],
    },
    "vi": {
        "greet": ["Chào {name}! Mình đang hơi bận, lát nữa mình trả lời nhé 😎",
                  "Hi {name}! Mình thấy tin nhắn rồi, đợi mình chút nhé 🙌"],
        "busy": ["Mình nhận được tin nhắn rồi {name}, đang bận chút, rảnh mình trả lời ngay 👍",
                 "Cảm ơn {name}, để mình đọc kỹ rồi phản hồi sớm nhé 📩"],
        "plan": ["Nghe hay đó {name}! Gửi mình thời gian và địa điểm, mình xem lịch rồi báo nhé ☕",
                 "Ý hay đó {name}! Để mình xem lịch rồi xác nhận nhé 😄"],
        "media": ["Mình nhận được rồi {name}! Rảnh mình sẽ xem nhé 👀",
                  "Cảm ơn bạn đã gửi {name}, lát mình mở xem nhé 📎"],
    },
    "lo": {
        "greet": ["ສະບາຍດີ {name}! ດຽວນີ້ຕິດວຽກໜ້ອຍໜຶ່ງ ເດີ່ວຕອບກັບເດີ 😎",
                  "ສະບາຍດີ {name}! ເຫັນຂໍ້ຄວາມແລ້ວ ລໍຖ້າແດ່ເດີ ເດີ່ວຕອບ 🙌"],
        "busy": ["ໄດ້ຮັບຂໍ້ຄວາມແລ້ວເດີ {name} ດຽວນີ້ຍັງບໍ່ຫວ່າງ ຫວ່າງແລ້ວຈະຕອບທັນທີ 👍",
                 "ຂອບໃຈເດີ {name} ເດີ່ວຂໍອ່ານດີໆ ແລ້ວຕອບກັບເດີ 📩"],
        "plan": ["ຟັງແລ້ວດີເດີ {name}! ສົ່ງເວລາ ແລະ ສະຖານທີ່ມາກ່ອນ ເດີ່ວກວດຕາຕະລາງແລ້ວບອກ ☕",
                 "ຄວາມຄິດດີເດີ {name} ຂໍເບິ່ງເວລາຫວ່າງກ່ອນ ເດີ່ວຢືນຢັນໃຫ້ 😄"],
        "media": ["ໄດ້ຮັບແລ້ວເດີ {name}! ຫວ່າງແລ້ວຈະເປີດເບິ່ງ 👀",
                  "ຂອບໃຈທີ່ສົ່ງມາເດີ {name} ເດີ່ວຂໍເປີດເບິ່ງກ່ອນ 📎"],
    },
    "zh": {
        "greet": ["嗨 {name}！我现在有点忙，稍后回复你 😎",
                  "你好 {name}！消息我看到了，稍等一下我就回 🙌"],
        "busy": ["收到消息了 {name}，我现在手上有事，有空马上回复 👍",
                 "谢谢 {name}，我先仔细看看，很快回复你 📩"],
        "plan": ["听起来不错 {name}！先把时间和地点发我，我看看日程再告诉你 ☕",
                 "好主意 {name}！我看一下时间安排，稍后确认 😄"],
        "media": ["收到了 {name}！有空我就打开看 👀", "谢谢发来 {name}，我稍后查看 📎"],
    },
    "ja": {
        "greet": ["やあ {name}！今ちょっと忙しいので、あとで返信するね 😎",
                  "こんにちは {name}！メッセージ見たよ。少し待ってね、すぐ返信するよ 🙌"],
        "busy": ["メッセージ受け取ったよ {name}。今手が離せないので、空いたらすぐ返すね 👍",
                 "ありがとう {name}、ちゃんと読んでから返信するね 📩"],
        "plan": ["いいね {name}！時間と場所を送ってくれたら、予定を確認するよ ☕",
                 "いい案だね {name}！予定を見てから連絡するね 😄"],
        "media": ["受け取ったよ {name}！空いたら見るね 👀", "送ってくれてありがとう {name}、あとで確認するね 📎"],
    },
    "ko": {
        "greet": ["안녕 {name}! 지금 좀 바빠서 조금 이따가 답장할게 😎",
                  "안녕하세요 {name}! 메시지 봤어요. 잠시만 기다려 주세요, 곧 답할게요 🙌"],
        "busy": ["메시지 받았어 {name}, 지금은 바쁘지만 시간 나면 바로 답장할게 👍",
                 "고마워 {name}, 제대로 읽어보고 곧 답장할게 📩"],
        "plan": ["좋은데 {name}! 시간이랑 장소 보내주면 일정 확인해볼게 ☕",
                 "좋은 생각이야 {name}! 일정 확인하고 알려줄게 😄"],
        "media": ["받았어 {name}! 시간 나면 열어볼게 👀", "보내줘서 고마워 {name}, 이따가 확인할게 📎"],
    },
    "ru": {
        "greet": ["Привет, {name}! Сейчас немного занят, скоро отвечу 😎",
                  "Здравствуй, {name}! Сообщение увидел, подожди чуть-чуть, отвечу 🙌"],
        "busy": ["Получил сообщение, {name}. Сейчас занят, освобожусь — сразу отвечу 👍",
                 "Спасибо, {name}, прочту внимательно и скоро отвечу 📩"],
        "plan": ["Звучит здорово, {name}! Пришли время и место, я проверю расписание ☕",
                 "Хорошая идея, {name}! Посмотрю свой график и подтвержу 😄"],
        "media": ["Получил, {name}! Посмотрю, как освобожусь 👀", "Спасибо, что прислал, {name}, скоро посмотрю 📎"],
    },
    "id": {
        "greet": ["Halo {name}! Aku lagi agak sibuk, nanti aku balas ya 😎",
                  "Hai {name}! Pesanmu sudah kulihat, tunggu sebentar ya 🙌"],
        "busy": ["Pesanmu sudah masuk, {name}. Aku lagi sibuk, begitu senggang langsung kubalas 👍",
                 "Makasih {name}, nanti kubaca dulu dan segera kubalas 📩"],
        "plan": ["Kedengarannya seru, {name}! Kirim waktu dan tempatnya dulu, nanti kucek jadwalku ☕",
                 "Ide bagus, {name}! Kucek jadwal dulu ya, nanti kukonfirmasi 😄"],
        "media": ["Sudah kuterima, {name}! Nanti kulihat kalau sudah senggang 👀",
                  "Makasih sudah mengirim, {name}, sebentar lagi kulihat 📎"],
    },
}
CAT_FALLBACK = {"where": "busy", "general": "busy"}

DND_REPLIES: dict[str, list[str]] = {
    "km": ["👋 {name} ឥឡូវម្ចាស់កំពុងសម្រាក មិនទាន់អានសារបានទេ ពេលភ្ញាក់/ទំនេរនឹងឆ្លើយតបវិញភ្លាម 🌙",
           "🌙 {name} ម្ចាស់កំពុងសម្រាក (Do Not Disturb)។ សារត្រូវបានរក្សាទុក ពេលបើកមកវិញនឹងឆ្លើយតប។",
           "😴 {name} ឥឡូវម្ចាស់មិនទាន់ឆ្លើយបានទេ កំពុងសម្រាក។ នឹងឆ្លើយតបវិញពេលទំនេរ។"],
    "en": ["👋 {name} I'm resting right now and not checking messages. I'll reply once I'm back 🌙",
           "🌙 {name} Do Not Disturb is on — your message is saved, I'll reply when I'm free."],
    "th": ["👋 {name} ตอนนี้กำลังพักผ่อนอยู่ ยังไม่ได้เช็กข้อความ เดี๋ยวตื่น/ว่างแล้วจะตอบนะ 🌙",
           "🌙 {name} ตอนนี้เปิดโหมดห้ามรบกวนอยู่ ข้อความถูกบันทึกไว้แล้ว เดี๋ยวตอบกลับนะ"],
    "vi": ["👋 {name} Mình đang nghỉ ngơi, chưa xem tin nhắn. Lúc rảnh mình sẽ trả lời nhé 🌙",
           "🌙 {name} Đang bật chế độ không làm phiền, tin nhắn đã được lưu, lát mình trả lời."],
    "lo": ["👋 {name} ດຽວນີ້ກຳລັງພັກຜ່ອນ ຍັງບໍ່ທັນເຫັນຂໍ້ຄວາມ ຫວ່າງແລ້ວຈະຕອບກັບເດີ 🌙",
           "🌙 {name} ກຳລັງເປີດໂໝດຫ້າມລົບກວນ ຂໍ້ຄວາມຖືກບັນທຶກໄວ້ແລ້ວ ເດີ່ວຕອບກັບ"],
    "zh": ["👋 {name} 我现在在休息，还没看消息，稍后会回复你 🌙", "🌙 {name} 勿扰模式开启中，消息已保存，有空会回复。"],
    "ja": ["👋 {name} 今休んでいて、まだメッセージを見ていません。あとで返信するね 🌙",
           "🌙 {name} おやすみモード中です。メッセージは保存されています、後で返信します。"],
    "ko": ["👋 {name} 지금 쉬고 있어서 메시지를 못 봤어요. 나중에 답장할게요 🌙",
           "🌙 {name} 방해 금지 모드예요. 메시지는 저장되어 있으니 나중에 답장할게요."],
    "ru": ["👋 {name} Сейчас отдыхаю, ещё не видел(а) сообщение. Отвечу позже 🌙",
           "🌙 {name} Включён режим «не беспокоить». Сообщение сохранено, отвечу позже."],
    "id": ["👋 {name} Aku lagi istirahat, belum cek pesan. Nanti kubalas ya 🌙",
           "🌙 {name} Mode jangan ganggu aktif. Pesanmu tersimpan, nanti kubalas."],
}

DND_DURATION_RE = re.compile(r"^(\d+)\s*([mhd])$", re.I)
DND_UNITS = {"m": 60, "h": 3600, "d": 86400}

GREET_LATIN = {"hello", "hi", "hey", "bro", "halo", "hai", "sawasdee", "sabaidee", "yo"}
GREET_OTHER = ("សួស្តី", "អាឡូ", "ហេឡូ", "ប្រូ", "ពួកម៉ាក", "สวัสดี", "หวัดดี", "xin chào", "chào",
               "你好", "您好", "哈喽", "嗨", "こんにちは", "やあ", "もしもし", "안녕", "привет",
               "здравствуй", "ສະບາຍດີ")
WHERE_LATIN = {"where", "dimana"}
WHERE_OTHER = ("នៅណា", "ធ្វើអី", "រវល់អត់", "อยู่ไหน", "ทำอะไร", "ở đâu", "đang làm gì", "在哪", "在干嘛",
               "在做什么", "どこ", "何してる", "어디", "뭐해", "где", "что делаешь", "lagi apa", "ຢູ່ໃສ")
PLAN_LATIN = {"coffee", "lunch", "dinner", "hangout", "ngopi", "makan"}
PLAN_OTHER = ("ផឹក", "កាហ្វេ", "បាយ", "ដើរលេង", "ជុំគ្នា", "กาแฟ", "กินข้าว", "ไปเที่ยว", "cà phê",
              "ăn cơm", "đi chơi", "咖啡", "吃饭", "出去玩", "コーヒー", "ご飯", "遊び", "커피", "밥",
              "놀러", "кофе", "поесть", "погулять", "ກາເຟ")

chat_lang: dict[int, str] = {}  # ចងចាំភាសាចុងក្រោយរបស់ chat នីមួយៗ
_last_choice: dict[tuple, list[int]] = {}
_dnd_last_choice: dict[tuple, list[int]] = {}
dnd_seen_chats: set[int] = set()  # chat ដែលសរសេរមកកំឡុងពេលសម្រាក (សម្រាប់សង្ខេបពេលបើកវិញ)


def dnd_active() -> bool:
    """True ពេលកំពុងសម្រាក។ ប្រសិនបើផុតកំណត់ ដោះស្វ័យប្រវត្តិ (ឆែកជារៀងរាល់សារចូលមក)។"""
    if not state.dnd_enabled:
        return False
    if state.dnd_until and time.time() >= state.dnd_until:
        state.dnd_enabled = False
        state.dnd_until = 0.0
        state.save()
        return False
    return True


def choose_dnd_reply(chat_id: int, lang: str, name: str) -> str:
    pool = DND_REPLIES.get(lang) or DND_REPLIES["en"]
    key = (chat_id, lang)
    recent = _dnd_last_choice.get(key, [])[-(len(pool) - 1):] if len(pool) > 1 else []
    options = [i for i in range(len(pool)) if i not in recent] or list(range(len(pool)))
    idx = random.choice(options)
    if len(_dnd_last_choice) > 5000:
        _dnd_last_choice.clear()
    _dnd_last_choice[key] = (_dnd_last_choice.get(key, []) + [idx])[-2:]
    return pool[idx].format(name=name)


def lang_from_phone(phone: str) -> str | None:
    digits = re.sub(r"\D", "", phone).lstrip("0") if phone.startswith("00") else re.sub(r"\D", "", phone)
    for n in (3, 2, 1):
        if digits[:n] in DIAL_CODES:
            return DIAL_CODES[digits[:n]]
    return None


def detect_lang_from_text(text: str) -> str | None:
    counts: dict[str, int] = defaultdict(int)
    for ch in text[:500]:
        cp = ord(ch)
        if 0x1780 <= cp <= 0x17FF or 0x19E0 <= cp <= 0x19FF:
            counts["km"] += 1
        elif 0x0E00 <= cp <= 0x0E7F:
            counts["th"] += 1
        elif 0x0E80 <= cp <= 0x0EFF:
            counts["lo"] += 1
        elif 0xAC00 <= cp <= 0xD7AF or 0x1100 <= cp <= 0x11FF:
            counts["ko"] += 1
        elif 0x3040 <= cp <= 0x30FF:
            counts["ja"] += 1
        elif 0x4E00 <= cp <= 0x9FFF:
            counts["han"] += 1
        elif 0x0400 <= cp <= 0x04FF:
            counts["ru"] += 1
    if counts:
        if counts.get("ja"):
            return "ja"
        top = max(counts, key=counts.get)
        return "zh" if top == "han" else top
    low = text.lower()
    if VI_RE.search(low):
        return "vi"
    if len(set(re.findall(r"[a-z]+", low)) & ID_WORDS) >= 1:
        return "id"
    return None


def resolve_lang(chat_id: int, user, text: str, contact_phone: str | None = None) -> str:
    """លំដាប់: លេខទូរស័ព្ទ contact → អក្សរក្នុងសារ → ភាសាដែលចងចាំ → ភាសា app Telegram → DEFAULT_LANG។"""
    lang = (lang_from_phone(contact_phone) if contact_phone else None) or detect_lang_from_text(text)
    if lang:
        if len(chat_lang) > 2000:
            chat_lang.clear()
        chat_lang[chat_id] = lang
        return lang
    code = (getattr(user, "language_code", None) or "").lower().split("-")[0]
    return chat_lang.get(chat_id) or LANG_CODE_MAP.get(code) or DEFAULT_LANG


def classify(text: str) -> str:
    t = text.lower()
    tokens = set(re.findall(r"\w+", t))
    if tokens & GREET_LATIN or any(w in t for w in GREET_OTHER):
        return "greet"
    if tokens & WHERE_LATIN or any(w in t for w in WHERE_OTHER):
        return "where"
    if tokens & PLAN_LATIN or any(w in t for w in PLAN_OTHER):
        return "plan"
    return "general"


def choose_reply(chat_id: int, lang: str, name: str, text: str) -> str:
    cat = classify(text) if text else "media"
    pools = REPLIES.get(lang) or REPLIES["en"]
    pool = pools.get(cat) or pools.get(CAT_FALLBACK.get(cat, "")) or REPLIES["en"]["busy"]
    key = (chat_id, lang, cat)
    recent = _last_choice.get(key, [])[-(len(pool) - 1):] if len(pool) > 1 else []
    options = [i for i in range(len(pool)) if i not in recent] or list(range(len(pool)))
    idx = random.choice(options)  # មិនយកពាក្យដែលទើបប្រើហើយ
    if len(_last_choice) > 5000:
        _last_choice.clear()
    _last_choice[key] = (_last_choice.get(key, []) + [idx])[-2:]
    return pool[idx].format(name=name)


async def authorize_business(context: ContextTypes.DEFAULT_TYPE, msg) -> int | None:
    """ត្រឡប់ owner_id ប្រសិនបើសារនេះអាចដំណើរការបាន។"""
    if not msg or not msg.from_user:
        return None
    owner_id = await get_connection_owner(context, msg.business_connection_id)
    if owner_id is None or not is_authorized(owner_id):
        return None  # អ្នកណាក៏អាចភ្ជាប់ Bot សាធារណៈបាន → ទុកចិត្តតែអ្នកមានសិទ្ធិ (env ឬ /allow)
    if msg.from_user.id == owner_id or msg.from_user.is_bot:
        return None  # មិនតបសាររបស់ម្ចាស់ ឬ Bot ផ្សេង
    if msg.chat.id in state.blocked or msg.from_user.id in state.blocked:
        return None
    return owner_id


async def rate_ok(context: ContextTypes.DEFAULT_TYPE, owner_id: int, msg) -> bool:
    if chat_limiter.allow(msg.chat.id):
        return True
    state.stats["rate_limited"] += 1
    if not dnd_active():  # ពេលសម្រាក កុំរំខានម្ចាស់ដោយ alert ប្រភេទនេះ
        await notify(
            context, owner_id,
            f"{user_profile_line(msg.from_user)}\n\n"
            f"⚠️ chat <code>{msg.chat.id}</code> ផ្ញើសារញឹកញាប់ពេក។\n"
            f"ទប់ស្កាត់៖ <code>/block {msg.chat.id}</code>",
            key=("rate", msg.chat.id),
        )
    return False


async def process_links(context: ContextTypes.DEFAULT_TYPE, msg, owner_id: int, friend: str,
                        chat_id: int, edited: bool = False) -> bool:
    """Scan link ស្វ័យប្រវត្តិ។ ត្រឡប់ True បើមាន link គួរឱ្យសង្ស័យ។"""
    flagged = False
    for ref in extract_links(msg):
        v = await scan_link(ref)
        head = "✏️ សារត្រូវបានកែ ហើយមាន link" if edited else "🔗 Link ក្នុងសារ"
        if v.level != "safe":
            flagged = True
            await notify(
                context, owner_id,
                f"{user_profile_line(msg.from_user)}\n\n"
                f"{head} (<code>{chat_id}</code>)\n\n{format_verdict(v)}\n\n"
                f"ទប់ស្កាត់៖ <code>/block {chat_id}</code>",
            )
        elif ALERT_SAFE_LINKS and not dnd_active():  # Link គ្រោះថ្នាក់/សង្ស័យ នៅតែជូនដំណឹងទោះសម្រាកក៏ដោយ
            await notify(
                context, owner_id,
                f"{user_profile_line(msg.from_user)}\n\n"
                f"{head} (<code>{chat_id}</code>)\n\n{format_verdict(v)}",
            )
    return flagged


async def handle_business_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.business_message
    owner_id = await authorize_business(context, msg)
    if owner_id is None or not await rate_ok(context, owner_id, msg):
        return

    state.stats["business_messages"] += 1
    chat_id = msg.chat.id
    friend = safe_name(msg.from_user)
    text = (msg.text or msg.caption or "")[:MAX_TEXT_LEN].strip()
    if LOG_MESSAGE_CONTENT:
        logger.info("[%s] %s (%s): %s", BOT_NAME, friend, chat_id, text)
    else:
        logger.info("[%s] សារថ្មីពី chat %s (%d តួអក្សរ)", BOT_NAME, chat_id, len(text))

    # Scan link ស្វ័យប្រវត្តិ → ជូនដំណឹងម្ចាស់ (មិនតបមិត្តភក្តិ ព្រោះគណនីគាត់អាចត្រូវគេលួច)
    if await process_links(context, msg, owner_id, friend, chat_id):
        return  # កុំលុបសារដែលមាន link គួរឱ្យសង្ស័យ — ទុកជាភស្តុតាង

    if AUTO_DELETE_SCOPE == "all":
        queue_delete(msg.business_connection_id, chat_id, msg.message_id)

    # ភាសា៖ លេខ contact (បើជារបស់គាត់ផ្ទាល់) → អក្សរក្នុងសារ → ភាសា app → default
    phone = None
    if msg.contact and msg.contact.user_id == msg.from_user.id:
        phone = msg.contact.phone_number
    lang = resolve_lang(chat_id, msg.from_user, text, phone)

    now = time.time()
    if now - last_autoreply.get(chat_id, 0) < AUTOREPLY_COOLDOWN:
        return
    last_autoreply[chat_id] = now
    resting = dnd_active()
    if resting:
        dnd_seen_chats.add(chat_id)
        state.stats["dnd_messages"] += 1
        reply_text = choose_dnd_reply(chat_id, lang, friend)
    else:
        reply_text = choose_reply(chat_id, lang, friend, text)
    try:
        sent = await context.bot.send_message(
            chat_id=chat_id, text=reply_text, business_connection_id=msg.business_connection_id
        )
        queue_delete(msg.business_connection_id, chat_id, sent.message_id)
        state.stats["auto_replies"] += 1
    except Exception:
        logger.warning("តបសារ Business មិនបាន")


async def handle_edited_business_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """អ្នកវាយប្រហារអាចផ្ញើសារស្អាត រួចកែដាក់ link ក្រោយ → scan សារដែលបានកែផងដែរ។"""
    msg = update.edited_business_message
    owner_id = await authorize_business(context, msg)
    if owner_id is None or not await rate_ok(context, owner_id, msg):
        return
    await process_links(context, msg, owner_id, safe_name(msg.from_user), msg.chat.id, edited=True)


@owner_only
async def security_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "🔐 ការពារគណនី Telegram របស់អ្នក\n"
        "(Bot មិនអាចមើល ឬទប់ការ login របស់គណនីអ្នកបានទេ — ត្រូវកំណត់ក្នុង Telegram ផ្ទាល់៖)\n\n"
        "១. Settings > Privacy and Security > Two-Step Verification → បើក ហើយដាក់ password ខ្លាំង + email សង្គ្រោះ។ "
        "អ្នកផ្សេង login ត្រូវការ password នេះបន្ថែមពី code ទើបចូលបាន។\n"
        "២. បើមាន «Login Email» ក្នុង Privacy and Security សូមបើក។\n"
        "៣. Settings > Devices៖ ពិនិត្យ device ចម្លែក ហើយចុច Terminate។ "
        "កំណត់ «Automatically Terminate Old Sessions» ឱ្យខ្លី (ឧ. 1 សប្តាហ៍)។\n"
        "៤. កុំផ្តល់ code login ឱ្យនរណា (រួមទាំងអ្នកអះអាងថាជា Telegram support)។\n"
        "៥. បើក Passcode Lock/Face ID ក្នុង Telegram និងលើទូរស័ព្ទ។\n"
        "៦. Privacy > Phone Number > ដាក់ Nobody។\n\n"
        "បើទទួលបាន code login ដែលអ្នកមិនបានស្នើ = មានគេកំពុងព្យាយាម។ កុំប្រាប់ code ហើយបើក 2FA ភ្លាម។"
    )


@owner_only
async def dnd_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """/dnd on [រយៈពេល ឧ. 30m, 2h, 1d] | /dnd off | /dnd (មើលស្ថានភាព)"""
    args = context.args or []
    sub = (args[0].lower() if args else "")

    if sub == "off":
        was_on = state.dnd_enabled
        state.dnd_enabled, state.dnd_until = False, 0.0
        state.save()
        if was_on and dnd_seen_chats:
            await update.message.reply_text(
                f"🌞 បានបិទការសម្រាកហើយ! មានសារចូលមកពី {len(dnd_seen_chats)} ទំនាក់ទំនង កំឡុងពេលសម្រាក "
                f"({state.stats.get('dnd_messages', 0)} សារសរុប) ហើយ Bot បានឆ្លើយតបខ្លីៗជំនួសរួចហើយ។"
            )
            dnd_seen_chats.clear()
        else:
            await update.message.reply_text("🌞 បានបិទការសម្រាក។ Bot នឹងឆ្លើយតបធម្មតាវិញ។")
        return

    if sub == "on":
        state.dnd_until = 0.0
        if len(args) > 1:
            m = DND_DURATION_RE.match(args[1].strip())
            if not m:
                await update.message.reply_text("ប្រើ: /dnd on [រយៈពេល ឧ. 30m, 2h, 1d] — ឬ /dnd on ទទេ ដើម្បីបិទដោយដៃ")
                return
            seconds = int(m.group(1)) * DND_UNITS[m.group(2).lower()]
            state.dnd_until = time.time() + seconds
        state.dnd_enabled = True
        dnd_seen_chats.clear()
        state.stats["dnd_messages"] = 0
        state.save()
        until_txt = f" រហូតដល់ម៉ោង {time.strftime('%H:%M %d/%m', time.localtime(state.dnd_until))}" if state.dnd_until else " (រហូតដល់អ្នកបិទដោយដៃ /dnd off)"
        await update.message.reply_text(
            f"🌙 បានបើកការសម្រាកហើយ{until_txt}។\n"
            "ក្នុងពេលនេះ Bot នឹងឆ្លើយតបខ្លីៗថាអ្នកកំពុងសម្រាក ហើយនឹងមិនជូនដំណឹងញឹកញាប់ដល់អ្នកទេ "
            "(ប៉ុន្តែ link គ្រោះថ្នាក់ធ្ងន់ធ្ងរនៅតែជូនដំណឹងភ្លាម ដើម្បីសុវត្ថិភាពគណនីអ្នក)។\n\n"
            "⚠️ សូមចំណាំ៖ Bot នេះគ្រប់គ្រងបានតែសារតាម Telegram Business ប៉ុណ្ណោះ។ "
            "Telegram Bot API មិនអាចទប់ការ Call (សំឡេង/វីដេអូ) ឬសារធម្មតាផ្ញើផ្ទាល់ (មិនមែនសារ Business) បានទេ។ "
            "ដើម្បីទប់ Call ផងដែរ សូមទៅ Telegram Settings > Privacy and Security > Calls ហើយកំណត់ជា "
            "«Nobody» ឬ «My Contacts» ផ្ទាល់ខ្លួនអ្នក។"
        )
        return

    status = (
        f"🌙 កំពុងសម្រាក (ផុតកំណត់ {time.strftime('%H:%M %d/%m', time.localtime(state.dnd_until))})"
        if dnd_active() and state.dnd_until
        else ("🌙 កំពុងសម្រាក (មិនកំណត់ពេល)" if dnd_active() else "🌞 មិនកំពុងសម្រាក")
    )
    await update.message.reply_text(
        f"{status}\n\nប្រើ:\n/dnd on — បើកការសម្រាក (ត្រូវបិទដោយដៃ)\n"
        "/dnd on 2h — បើកការសម្រាករយៈពេល 2 ម៉ោង (បិទដោយស្វ័យប្រវត្តិ)\n/dnd off — បិទការសម្រាក"
    )


@owner_only
async def autodelete_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """/autodelete — មើលស្ថានភាព | /autodelete off | /autodelete <ម៉ោង>"""
    args = context.args or []
    if not args:
        pending = len(state.pending_deletes)
        support = "✅" if _delete_support else ("❌ (ឆែកមិនទាន់ ឬគ្មានក្នុង library)" if _delete_support is None else "❌")
        await update.message.reply_text(
            f"🗑 លុបសារស្វ័យប្រវត្តិ: {'បើក ' + str(state.auto_delete_hours) + ' ម៉ោង' if state.auto_delete_hours > 0 else 'បិទ'}\n"
            f"វិសាលភាព (AUTO_DELETE_SCOPE): {AUTO_DELETE_SCOPE}\n"
            f"កំពុងរង់ចាំលុប: {pending} សារ\n"
            f"គាំទ្រដោយ library: {support}\n\n"
            "ប្រើ: /autodelete <ម៉ោង> (ឧ. 24) ឬ /autodelete off"
        )
        return
    if args[0].lower() == "off":
        state.auto_delete_hours = 0
        state.save()
        await update.message.reply_text("🗑 បានបិទការលុបសារស្វ័យប្រវត្តិ។")
        return
    try:
        hours = float(args[0])
        if hours <= 0:
            raise ValueError
    except ValueError:
        await update.message.reply_text("ប្រើ: /autodelete <ម៉ោង> (ឧ. 24) ឬ /autodelete off")
        return
    state.auto_delete_hours = hours
    state.save()
    await update.message.reply_text(f"🗑 សារថ្មីៗនឹងត្រូវលុបក្រោយ {hours} ម៉ោង ដោយស្វ័យប្រវត្តិ។")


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
    app.add_handler(CommandHandler("allow", allow_command))
    app.add_handler(CommandHandler("deny", deny_command))
    app.add_handler(CommandHandler("allowed", allowed_command))
    app.add_handler(CommandHandler("security", security_command))
    app.add_handler(CommandHandler("dnd", dnd_command))
    app.add_handler(CommandHandler("autodelete", autodelete_command))

    app.add_handler(BusinessConnectionHandler(on_business_connection))
    app.add_handler(
        MessageHandler(filters.UpdateType.BUSINESS_MESSAGE & ~filters.COMMAND, handle_business_message)
    )
    app.add_handler(
        MessageHandler(filters.UpdateType.EDITED_BUSINESS_MESSAGE, handle_edited_business_message)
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

    if app.job_queue is not None:
        app.job_queue.run_repeating(sweep_pending_deletes, interval=AUTO_DELETE_SWEEP_SECONDS, first=15)
    else:
        logger.warning(
            "JobQueue មិនមានទេ — មុខងារលុបសារស្វ័យប្រវត្តិនឹងមិនដំណើរការទេ។ "
            "សូម pip install \"python-telegram-bot[job-queue]\" ។"
        )

    logger.info("%s (%s) កំពុងដំណើរការ...", BOT_NAME, BOT_USERNAME)
    # ទទួលតែ update ដែលត្រូវការ (least privilege) ជំនួស ALL_TYPES
    app.run_polling(allowed_updates=["message", "business_connection", "business_message",
                                     "edited_business_message"],
                    drop_pending_updates=True)


if __name__ == "__main__":
    main()
