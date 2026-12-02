import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Dict, List, Optional, Tuple

import eventlet
from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from flask_socketio import SocketIO, disconnect, emit, join_room, leave_room

# ==============================================================================
# 1. ИНИЦИАЛИЗАЦИЯ ПРИЛОЖЕНИЯ И КОНФИГУРАЦИЯ ДЛЯ RENDER (512MB RAM / EVENTLET)
# ==============================================================================

app = Flask(__name__, static_folder="static", template_folder="templates")

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY", "my-mssngr-enterprise-secret-key-2026-render"
)
app.config["SESSION_COOKIE_NAME"] = "mymssngr_session"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("FLASK_ENV") == "production"
app.config["PERMANENT_SESSION_LIFETIME"] = 60 * 60 * 24 * 14  # 14 дней
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB лимит запроса

DATA_STORE_PATH = os.environ.get("MYMSSNGR_DATA_FILE", "")
MAX_MESSAGES_PER_CHAT = int(os.environ.get("MAX_MESSAGES_PER_CHAT", "600"))
MAX_CALL_HISTORY = int(os.environ.get("MAX_CALL_HISTORY", "200"))
MAX_AUDIT_EVENTS = int(os.environ.get("MAX_AUDIT_EVENTS", "500"))
SPAM_WINDOW_SECONDS = int(os.environ.get("SPAM_WINDOW_SECONDS", "10"))
SPAM_MAX_MESSAGES = int(os.environ.get("SPAM_MAX_MESSAGES", "12"))

socketio = SocketIO(
    app,
    async_mode="eventlet",
    cors_allowed_origins="*",
    ping_timeout=25,
    ping_interval=12,
    max_http_buffer_size=4 * 1024 * 1024,
    logger=False,
    engineio_logger=False,
)

STATE_LOCK = threading.RLock()

# ==============================================================================
# 2. СТРУКТУРЫ ДАННЫХ В ПАМЯТИ И ОПЦИОНАЛЬНЫЙ СНАПШОТ НА ДИСК
# ==============================================================================

USERS_BY_ID: Dict[str, Dict[str, Any]] = {}
USERS_BY_USERNAME: Dict[str, Dict[str, Any]] = {}
USERS_BY_LOGIN: Dict[str, Dict[str, Any]] = {}
RECOVERY_KEY_INDEX: Dict[str, str] = {}

CHATS: Dict[str, Dict[str, Any]] = {}
MESSAGES_BY_CHAT: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
FOLDERS_BY_USER: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
CALL_HISTORY: List[Dict[str, Any]] = []
ACTIVE_CALLS: Dict[str, Dict[str, Any]] = {}
AUDIT_LOG: List[Dict[str, Any]] = []

# Сокеты и присутствие: sid -> info, user_id -> set(sid), user_id -> set(typing_chat_ids)
SID_TO_SESSION: Dict[str, Dict[str, Any]] = {}
USER_TO_SIDS: Dict[str, set] = defaultdict(set)
USER_TYPING_CHATS: Dict[str, set] = defaultdict(set)
RATE_LIMIT_BUCKETS: Dict[str, deque] = defaultdict(deque)

ALLOWED_THEMES = ("light", "dark", "ocean", "cyberpunk")
ALLOWED_WALLPAPERS = (
    "default",
    "midnight",
    "ocean-wave",
    "neon-grid",
    "soft-dots",
    "minimal-paper",
)
ALLOWED_LANGUAGES = ("ru", "en", "kk", "de", "es")
ALLOWED_SOUNDS = ("pop", "chime", "pulse", "glass", "none")
ALLOWED_VISIBILITY = ("everyone", "contacts", "nobody")

HTML_TAG_RE = re.compile(r"<[^>]+>")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,24}$")
PHONE_RE = re.compile(r"^\+?[0-9\s\-\(\)]{7,20}$")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def utc_now_ts() -> float:
    return time.time()


def sanitize_text(value: Any, max_len: int = 4000, allow_newlines: bool = True) -> str:
    """Строгая очистка строк от HTML/XSS и управляющих символов."""
    if value is None:
        return ""
    text = str(value)
    text = HTML_TAG_RE.sub("", text)
    text = text.replace("\x00", "")
    if not allow_newlines:
        text = re.sub(r"[\r\n]+", " ", text)
    text = text.strip()
    if len(text) > max_len:
        text = text[:max_len]
    return text


def normalize_username(raw: Any) -> str:
    cleaned = sanitize_text(raw, max_len=25, allow_newlines=False).lstrip("@").lower()
    return cleaned


def hash_secret(secret_val: str, salt: Optional[str] = None) -> Tuple[str, str]:
    """Генерация соли и безопасного хеша PBKDF2-HMAC-SHA256."""
    actual_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        (secret_val or "").encode("utf-8"),
        actual_salt.encode("utf-8"),
        120_000,
    ).hex()
    return actual_salt, digest


def verify_secret(secret_val: str, salt: str, expected_hash: str) -> bool:
    if not secret_val or not salt or not expected_hash:
        return False
    _, candidate = hash_secret(secret_val, salt=salt)
    return hmac.compare_digest(candidate, expected_hash)


def generate_recovery_key() -> str:
    """Читаемый резервный ключ доступа формата MM-XXXX-XXXX-XXXX-XXXX."""
    parts = [secrets.token_hex(2).upper() for _ in range(4)]
    return f"MM-{'-'.join(parts)}"


def record_audit(actor_id: Optional[str], action: str, meta: Optional[Dict[str, Any]] = None) -> None:
    entry = {
        "id": f"aud_{uuid.uuid4().hex[:10]}",
        "actorId": actor_id or "system",
        "action": action,
        "meta": meta or {},
        "timestamp": utc_now_iso(),
    }
    AUDIT_LOG.append(entry)
    if len(AUDIT_LOG) > MAX_AUDIT_EVENTS:
        del AUDIT_LOG[: len(AUDIT_LOG) - MAX_AUDIT_EVENTS]


def save_snapshot_to_disk() -> None:
    """При заданной переменной MYMSSNGR_DATA_FILE сохраняет компактный снимок состояния."""
    if not DATA_STORE_PATH:
        return
    try:
        payload = {
            "savedAt": utc_now_iso(),
            "users": list(USERS_BY_ID.values()),
            "chats": list(CHATS.values()),
            "messages": {k: v[-200:] for k, v in MESSAGES_BY_CHAT.items()},
            "folders": {uid: list(fmap.values()) for uid, fmap in FOLDERS_BY_USER.items()},
            "callHistory": CALL_HISTORY[-100:],
        }
        parent = os.path.dirname(DATA_STORE_PATH)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp_path = f"{DATA_STORE_PATH}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
        os.replace(tmp_path, DATA_STORE_PATH)
    except Exception as exc:
        record_audit(None, "snapshot_save_error", {"error": str(exc)})


# ==============================================================================
# 3. МОДЕЛИ ПОЛЬЗОВАТЕЛЯ, НАСТРОЕК, ПРИВАТНОСТИ И ЧАТОВ
# ==============================================================================


def default_user_settings() -> Dict[str, Any]:
    return {
        "notifications": {
            "privateEnabled": True,
            "groupsEnabled": True,
            "channelsEnabled": True,
            "sound": "pop",
            "volume": 0.75,
            "popupsEnabled": True,
            "previewInPopup": True,
        },
        "privacy": {
            "phoneVisibility": "contacts",
            "lastSeenVisibility": "everyone",
            "photoVisibility": "everyone",
            "twoFactorEnabled": False,
            "twoFactorHint": "",
            "blockedUserIds": [],
            "sessions": [],
        },
        "chatSettings": {
            "theme": "light",
            "wallpaper": "default",
            "fontSize": 15,
            "sendByEnter": True,
            "bubbleRadius": 16,
            "showTimestamps": True,
        },
        "advanced": {
            "cacheSizeMb": 48,
            "autoDownloadPhotos": True,
            "autoDownloadVideos": False,
            "autoDownloadFiles": False,
            "proxyEnabled": False,
            "proxyHost": "",
            "proxyPort": "",
            "proxyType": "socks5",
            "hardwareAcceleration": True,
        },
        "mediaDevices": {
            "audioInputId": "default",
            "audioOutputId": "default",
            "videoInputId": "default",
            "micGain": 1.0,
            "noiseSuppression": True,
            "echoCancellation": True,
        },
        "battery": {
            "reduceAnimations": False,
            "disableAutoplayGif": False,
            "disableStickersMotion": False,
            "powerSaverMode": False,
        },
        "language": "ru",
        "uiScale": 100,
    }


def _build_user_record(
    *,
    user_id: str,
    login: str,
    username: str,
    display_name: str,
    phone: str,
    password: str,
    bio: str = "",
    birth_date: str = "",
    avatar_url: str = "/static/icon.png",
    recovery_key: Optional[str] = None,
    custom_settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    salt, pwd_hash = hash_secret(password)
    key = recovery_key or generate_recovery_key()
    key_hash = hashlib.sha256(key.encode("utf-8")).hexdigest()
    settings = default_user_settings()
    if custom_settings:
        _deep_merge(settings, custom_settings)

    now_str = utc_now_iso()
    if not settings["privacy"]["sessions"]:
        settings["privacy"]["sessions"] = [
            {
                "sessionId": f"ses_{uuid.uuid4().hex[:8]}",
                "device": "Web Browser · Render Cloud",
                "location": "Активная сессия",
                "ipMask": "185.22.***.***",
                "lastActive": now_str,
                "current": True,
            }
        ]

    return {
        "userId": user_id,
        "login": login.lower(),
        "username": username.lower(),
        "displayName": display_name,
        "phone": phone,
        "bio": bio,
        "birthDate": birth_date,
        "avatarUrl": avatar_url,
        "passwordSalt": salt,
        "passwordHash": pwd_hash,
        "twoFactorSalt": "",
        "twoFactorHash": "",
        "recoveryKey": key,
        "recoveryKeyHash": key_hash,
        "online": False,
        "lastSeen": now_str,
        "createdAt": now_str,
        "settings": settings,
    }


def _deep_merge(target: Dict[str, Any], patch: Dict[str, Any]) -> Dict[str, Any]:
    for k, v in patch.items():
        if isinstance(v, dict) and isinstance(target.get(k), dict):
            _deep_merge(target[k], v)
        else:
            target[k] = v
    return target


def serialize_user_private(user: Dict[str, Any]) -> Dict[str, Any]:
    """Полный профиль текущего пользователя для экрана настроек и клиента."""
    return {
        "userId": user["userId"],
        "login": user["login"],
        "username": user["username"],
        "displayName": user["displayName"],
        "phone": user["phone"],
        "bio": user["bio"],
        "birthDate": user["birthDate"],
        "avatarUrl": user["avatarUrl"],
        "recoveryKey": user["recoveryKey"],
        "online": bool(user.get("online")) or len(USER_TO_SIDS.get(user["userId"], set())) > 0,
        "lastSeen": user["lastSeen"],
        "createdAt": user["createdAt"],
        "settings": user["settings"],
    }


def serialize_user_public(user: Dict[str, Any], viewer_id: Optional[str] = None) -> Dict[str, Any]:
    """Публичный профиль собеседника с учетом настроек приватности."""
    privacy = user.get("settings", {}).get("privacy", {})
    is_self = viewer_id == user["userId"]
    is_blocked = user["userId"] in (
        USERS_BY_ID.get(viewer_id, {}).get("settings", {}).get("privacy", {}).get("blockedUserIds", [])
    )

    def _allowed(rule: str) -> bool:
        if is_self:
            return True
        if is_blocked:
            return False
        if rule == "everyone":
            return True
        if rule == "contacts":
            return True
        return False

    is_online = (bool(user.get("online")) or len(USER_TO_SIDS.get(user["userId"], set())) > 0) and _allowed(
        privacy.get("lastSeenVisibility", "everyone")
    )

    return {
        "userId": user["userId"],
        "username": user["username"],
        "displayName": user["displayName"],
        "phone": user["phone"] if _allowed(privacy.get("phoneVisibility", "contacts")) else "Скрыто настройками приватности",
        "bio": user["bio"],
        "avatarUrl": user["avatarUrl"] if _allowed(privacy.get("photoVisibility", "everyone")) else "/static/icon.png",
        "online": is_online,
        "lastSeen": user["lastSeen"] if _allowed(privacy.get("lastSeenVisibility", "everyone")) else "недавно",
    }


def serialize_chat(chat: Dict[str, Any], user_id: str) -> Dict[str, Any]:
    msgs = MESSAGES_BY_CHAT.get(chat["chatId"], [])
    visible_msgs = [
        m for m in msgs if user_id not in m.get("deletedFor", []) and not m.get("deletedForEveryone", False)
    ]
    last_msg = visible_msgs[-1] if visible_msgs else None
    unread = 0
    for m in visible_msgs:
        if m.get("senderId") != user_id and user_id not in m.get("readBy", []):
            unread += 1

    members_info = []
    for mid in chat.get("memberIds", []):
        u = USERS_BY_ID.get(mid)
        if u:
            members_info.append(serialize_user_public(u, viewer_id=user_id))

    return {
        "chatId": chat["chatId"],
        "title": chat["title"],
        "chatType": chat.get("chatType", "group"),
        "folderId": chat.get("folderId", "all"),
        "description": chat.get("description", ""),
        "avatarUrl": chat.get("avatarUrl", "/static/icon.png"),
        "ownerId": chat.get("ownerId"),
        "memberIds": list(chat.get("memberIds", [])),
        "members": members_info,
        "unreadCount": unread,
        "lastMessage": last_msg,
        "createdAt": chat.get("createdAt"),
        "updatedAt": chat.get("updatedAt"),
    }


def seed_initial_workspace() -> None:
    """Создает базовых пользователей, папки, чаты и историю вызовов при старте."""
    if USERS_BY_ID:
        return

    demo_user = _build_user_record(
        user_id="usr_hrty5143",
        login="hrty5143",
        username="hrty5143",
        display_name=".",
        phone="+7 (701) 555-0143",
        password="Password123!",
        bio="Создаю my-mssngr · WebRTC · PWA · Render",
        birth_date="1998-05-14",
        avatar_url="/static/icon.png",
        recovery_key="MM-7A9C-4E12-88B0-3F19",
    )

    alex_user = _build_user_record(
        user_id="usr_alex_dev",
        login="alex_dev",
        username="alex_dev",
        display_name="Алексей Волков",
        phone="+7 (702) 555-0188",
        password="Password123!",
        bio="Backend & Real-Time Systems Engineer",
        birth_date="1996-11-02",
        avatar_url="/static/icon.png",
        recovery_key="MM-11D4-90C2-55A1-6E80",
    )

    elena_user = _build_user_record(
        user_id="usr_elena_ui",
        login="elena_ui",
        username="elena_ui",
        display_name="Елена Смирнова",
        phone="+7 (705) 555-0192",
        password="Password123!",
        bio="Product Designer · Design Systems",
        birth_date="1999-03-21",
        avatar_url="/static/icon.png",
        recovery_key="MM-44B8-22F9-71C3-9A04",
    )

    for u in (demo_user, alex_user, elena_user):
        USERS_BY_ID[u["userId"]] = u
        USERS_BY_USERNAME[u["username"]] = u
        USERS_BY_LOGIN[u["login"]] = u
        RECOVERY_KEY_INDEX[u["recoveryKey"]] = u["userId"]

    for u in (demo_user, alex_user, elena_user):
        uid = u["userId"]
        FOLDERS_BY_USER[uid] = {
            "work": {
                "folderId": "work",
                "name": "Работа",
                "icon": "💼",
                "includeTypes": ["group", "channel"],
            },
            "personal": {
                "folderId": "personal",
                "name": "Личное",
                "icon": "💬",
                "includeTypes": ["direct"],
            },
            "channels": {
                "folderId": "channels",
                "name": "Каналы",
                "icon": "📢",
                "includeTypes": ["channel"],
            },
        }

    now_str = utc_now_iso()

    chat_general = {
        "chatId": "chat_general",
        "title": "my-mssngr · Команда и запуск",
        "chatType": "group",
        "folderId": "work",
        "description": "Основной рабочий чат команды my-mssngr",
        "avatarUrl": "/static/icon.png",
        "ownerId": demo_user["userId"],
        "memberIds": [demo_user["userId"], alex_user["userId"], elena_user["userId"]],
        "createdAt": now_str,
        "updatedAt": now_str,
    }

    chat_direct_alex = {
        "chatId": "chat_dm_alex",
        "title": "Алексей Волков",
        "chatType": "direct",
        "folderId": "personal",
        "description": "Личный чат с @alex_dev",
        "avatarUrl": "/static/icon.png",
        "ownerId": demo_user["userId"],
        "memberIds": [demo_user["userId"], alex_user["userId"]],
        "createdAt": now_str,
        "updatedAt": now_str,
    }

    chat_updates = {
        "chatId": "chat_releases",
        "title": "my-mssngr Releases",
        "chatType": "channel",
        "folderId": "channels",
        "description": "Обновления архитектуры, WebRTC звонков и PWA-клиента",
        "avatarUrl": "/static/icon.png",
        "ownerId": demo_user["userId"],
        "memberIds": [demo_user["userId"], alex_user["userId"], elena_user["userId"]],
        "createdAt": now_str,
        "updatedAt": now_str,
    }

    for c in (chat_general, chat_direct_alex, chat_updates):
        CHATS[c["chatId"]] = c

    MESSAGES_BY_CHAT["chat_general"] = [
        {
            "messageId": "msg_seed_1",
            "chatId": "chat_general",
            "senderId": alex_user["userId"],
            "senderName": alex_user["displayName"],
            "senderUsername": alex_user["username"],
            "content": "Сокеты, реакции, ответы и WebRTC-сигналинг уже подключены. Проверим звонки и папки?",
            "replyTo": None,
            "reactions": {"🔥": [demo_user["userId"], elena_user["userId"]], "👍": [alex_user["userId"]]},
            "readBy": [alex_user["userId"], demo_user["userId"]],
            "deletedFor": [],
            "deletedForEveryone": False,
            "edited": False,
            "createdAt": now_str,
            "updatedAt": now_str,
        },
        {
            "messageId": "msg_seed_2",
            "chatId": "chat_general",
            "senderId": elena_user["userId"],
            "senderName": elena_user["displayName"],
            "senderUsername": elena_user["username"],
            "content": "Верхняя панель в стиле Facebook и окно настроек в духе Telegram Desktop выглядят чисто и удобно.",
            "replyTo": {
                "messageId": "msg_seed_1",
                "senderName": alex_user["displayName"],
                "content": "Сокеты, реакции, ответы и WebRTC-сигналинг уже подключены.",
            },
            "reactions": {"❤️": [demo_user["userId"], alex_user["userId"]]},
            "readBy": [elena_user["userId"], demo_user["userId"]],
            "deletedFor": [],
            "deletedForEveryone": False,
            "edited": False,
            "createdAt": now_str,
            "updatedAt": now_str,
        },
    ]

    MESSAGES_BY_CHAT["chat_dm_alex"] = [
        {
            "messageId": "msg_dm_1",
            "chatId": "chat_dm_alex",
            "senderId": alex_user["userId"],
            "senderName": alex_user["displayName"],
            "senderUsername": alex_user["username"],
            "content": "Привет! Нажми на иконку видеозвонка или аудиозвонка сверху, чтобы протестировать окно вызова.",
            "replyTo": None,
            "reactions": {},
            "readBy": [alex_user["userId"]],
            "deletedFor": [],
            "deletedForEveryone": False,
            "edited": False,
            "createdAt": now_str,
            "updatedAt": now_str,
        }
    ]

    MESSAGES_BY_CHAT["chat_releases"] = [
        {
            "messageId": "msg_rel_1",
            "chatId": "chat_releases",
            "senderId": demo_user["userId"],
            "senderName": demo_user["displayName"],
            "senderUsername": demo_user["username"],
            "content": "v2.0: PWA Service Worker, оффлайн-экран пробуждения Render, папки чатов, 9 разделов настроек и масштаб 80%–150%.",
            "replyTo": None,
            "reactions": {"🚀": [demo_user["userId"], alex_user["userId"], elena_user["userId"]]},
            "readBy": [demo_user["userId"]],
            "deletedFor": [],
            "deletedForEveryone": False,
            "edited": False,
            "createdAt": now_str,
            "updatedAt": now_str,
        }
    ]

    CALL_HISTORY.extend(
        [
            {
                "callId": "call_init_1",
                "chatId": "chat_dm_alex",
                "callerId": alex_user["userId"],
                "callerName": alex_user["displayName"],
                "calleeId": demo_user["userId"],
                "calleeName": demo_user["displayName"],
                "callType": "video",
                "status": "completed",
                "durationSec": 214,
                "timestamp": now_str,
            },
            {
                "callId": "call_init_2",
                "chatId": "chat_general",
                "callerId": demo_user["userId"],
                "callerName": demo_user["displayName"],
                "calleeId": alex_user["userId"],
                "calleeName": alex_user["displayName"],
                "callType": "audio",
                "status": "completed",
                "durationSec": 92,
                "timestamp": now_str,
            },
        ]
    )


with STATE_LOCK:
    seed_initial_workspace()


# ==============================================================================
# 4. ПОМОЩНИКИ СЕССИЙ, ЗАЩИТЫ ОТ СПАМА И ДЕКОРАТОРЫ АВТОРИЗАЦИИ
# ==============================================================================


def get_session_user() -> Optional[Dict[str, Any]]:
    uid = session.get("user_id")
    if not uid:
        return None
    return USERS_BY_ID.get(uid)


def login_required_json(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_session_user()
        if not user:
            return jsonify({"ok": False, "error": "Требуется авторизация"}), 401
        return fn(user, *args, **kwargs)

    return wrapper


def check_rate_limit(bucket_key: str, max_events: int = SPAM_MAX_MESSAGES, window_sec: int = SPAM_WINDOW_SECONDS) -> bool:
    now_t = utc_now_ts()
    dq = RATE_LIMIT_BUCKETS[bucket_key]
    while dq and (now_t - dq[0]) > window_sec:
        dq.popleft()
    if len(dq) >= max_events:
        return False
    dq.append(now_t)
    return True


def is_blocked_between(user_a_id: str, user_b_id: str) -> bool:
    u_a = USERS_BY_ID.get(user_a_id)
    u_b = USERS_BY_ID.get(user_b_id)
    if not u_a or not u_b:
        return False
    blocked_a = u_a.get("settings", {}).get("privacy", {}).get("blockedUserIds", [])
    blocked_b = u_b.get("settings", {}).get("privacy", {}).get("blockedUserIds", [])
    return (user_b_id in blocked_a) or (user_a_id in blocked_b)


def emit_to_user(user_id: str, event_name: str, payload: Dict[str, Any]) -> None:
    sids = list(USER_TO_SIDS.get(user_id, set()))
    for sid in sids:
        socketio.emit(event_name, payload, room=sid)


def broadcast_presence(user_id: str, online: bool) -> None:
    user = USERS_BY_ID.get(user_id)
    if not user:
        return
    user["online"] = online
    user["lastSeen"] = utc_now_iso()
    pub = serialize_user_public(user)
    socketio.emit("presence_update", {"userId": user_id, "online": pub["online"], "lastSeen": pub["lastSeen"]})


# ==============================================================================
# 5. МАРШРУТЫ СТРАНИЦ, PWA И HEALTHCHECK ДЛЯ RENDER
# ==============================================================================


@app.get("/health")
def health_check():
    with STATE_LOCK:
        return jsonify(
            {
                "ok": True,
                "service": "my-mssngr",
                "status": "awake",
                "usersCount": len(USERS_BY_ID),
                "chatsCount": len(CHATS),
                "activeCallsCount": len(ACTIVE_CALLS),
                "timestamp": utc_now_iso(),
            }
        )


@app.get("/manifest.json")
def serve_manifest():
    return send_from_directory("static", "manifest.json", mimetype="application/manifest+json")


@app.get("/sw.js")
def serve_service_worker():
    resp = send_from_directory("static", "sw.js", mimetype="application/javascript")
    resp.headers["Service-Worker-Allowed"] = "/"
    resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.get("/")
def root_route():
    if get_session_user():
        return redirect(url_for("chat_page"))
    return redirect(url_for("login_page"))


@app.get("/login")
def login_page():
    if get_session_user():
        return redirect(url_for("chat_page"))
    return render_template("login.html")


@app.get("/chat")
def chat_page():
    user = get_session_user()
    if not user:
        return redirect(url_for("login_page"))
    return render_template("chat.html", current_user=serialize_user_private(user))


# ==============================================================================
# 6. REST API: РЕГИСТРАЦИЯ, ВХОД, ВОССТАНОВЛЕНИЕ КЛЮЧА, 2FA И ВЫХОД
# ==============================================================================


@app.post("/api/auth/register")
def api_register():
    payload = request.get_json(silent=True) or {}
    login_val = sanitize_text(payload.get("login"), max_len=32, allow_newlines=False).lower()
    username_val = normalize_username(payload.get("username") or login_val)
    display_name = sanitize_text(payload.get("displayName"), max_len=64, allow_newlines=False)
    phone_val = sanitize_text(payload.get("phone"), max_len=24, allow_newlines=False)
    password_val = str(payload.get("password") or "")
    bio_val = sanitize_text(payload.get("bio"), max_len=220, allow_newlines=True)

    if len(login_val) < 3:
        return jsonify({"ok": False, "error": "Логин должен содержать минимум 3 символа"}), 400
    if not USERNAME_RE.match(username_val):
        return jsonify(
            {"ok": False, "error": "Юзернейм должен содержать от 3 до 24 символов (латиница, цифры, _)"}
        ), 400
    if not display_name:
        display_name = username_val
    if phone_val and not PHONE_RE.match(phone_val):
        return jsonify({"ok": False, "error": "Некорректный формат номера телефона"}), 400
    if len(password_val) < 6:
        return jsonify({"ok": False, "error": "Пароль должен быть не короче 6 символов"}), 400

    with STATE_LOCK:
        if login_val in USERS_BY_LOGIN or username_val in USERS_BY_LOGIN:
            return jsonify({"ok": False, "error": "Этот логин уже занят"}), 409
        if username_val in USERS_BY_USERNAME:
            return jsonify({"ok": False, "error": f"Юзернейм @{username_val} уже занят"}), 409

        user_id = f"usr_{uuid.uuid4().hex[:10]}"
        user = _build_user_record(
            user_id=user_id,
            login=login_val,
            username=username_val,
            display_name=display_name,
            phone=phone_val or "+7 (700) 000-0000",
            password=password_val,
            bio=bio_val or "Новый пользователь my-mssngr",
        )
        USERS_BY_ID[user_id] = user
        USERS_BY_USERNAME[username_val] = user
        USERS_BY_LOGIN[login_val] = user
        USERS_BY_LOGIN[username_val] = user
        RECOVERY_KEY_INDEX[user["recoveryKey"]] = user_id

        FOLDERS_BY_USER[user_id] = {
            "work": {"folderId": "work", "name": "Работа", "icon": "💼", "includeTypes": ["group", "channel"]},
            "personal": {"folderId": "personal", "name": "Личное", "icon": "💬", "includeTypes": ["direct"]},
            "channels": {"folderId": "channels", "name": "Каналы", "icon": "📢", "includeTypes": ["channel"]},
        }

        for cid in ("chat_general", "chat_releases"):
            if cid in CHATS and user_id not in CHATS[cid]["memberIds"]:
                CHATS[cid]["memberIds"].append(user_id)

        session.permanent = True
        session["user_id"] = user_id
        record_audit(user_id, "user_registered", {"username": username_val})
        save_snapshot_to_disk()

        return jsonify(
            {
                "ok": True,
                "user": serialize_user_private(user),
                "recoveryKey": user["recoveryKey"],
            }
        )


@app.post("/api/auth/login")
def api_login():
    payload = request.get_json(silent=True) or {}
    identifier = sanitize_text(payload.get("identifier") or payload.get("login"), max_len=64, allow_newlines=False)
    password_val = str(payload.get("password") or "")
    two_factor_code = str(payload.get("twoFactorCode") or "").strip()

    if not identifier or not password_val:
        return jsonify({"ok": False, "error": "Введите логин или @юзернейм и пароль"}), 400

    clean_id = identifier.lstrip("@").lower()
    with STATE_LOCK:
        user = USERS_BY_LOGIN.get(clean_id) or USERS_BY_USERNAME.get(clean_id)
        if not user or not verify_secret(password_val, user["passwordSalt"], user["passwordHash"]):
            record_audit(None, "login_failed", {"identifier": clean_id})
            return jsonify({"ok": False, "error": "Неверный логин/юзернейм или пароль"}), 401

        if user.get("settings", {}).get("privacy", {}).get("twoFactorEnabled"):
            if not two_factor_code:
                return jsonify(
                    {
                        "ok": False,
                        "requires2FA": True,
                        "twoFactorHint": user["settings"]["privacy"].get("twoFactorHint", ""),
                        "error": "Требуется облачный пароль 2FA",
                    }
                ), 403
            if not verify_secret(two_factor_code, user["twoFactorSalt"], user["twoFactorHash"]):
                return jsonify({"ok": False, "error": "Неверный облачный пароль 2FA"}), 403

        ses_entry = {
            "sessionId": f"ses_{uuid.uuid4().hex[:8]}",
            "device": sanitize_text(request.headers.get("User-Agent", "Web Client"), max_len=80, allow_newlines=False),
            "location": "Render Cloud Web",
            "ipMask": _mask_ip(request.remote_addr),
            "lastActive": utc_now_iso(),
            "current": True,
        }
        sessions_list = user["settings"]["privacy"].setdefault("sessions", [])
        for s in sessions_list:
            s["current"] = False
        sessions_list.insert(0, ses_entry)
        user["settings"]["privacy"]["sessions"] = sessions_list[:15]

        user["online"] = True
        user["lastSeen"] = utc_now_iso()
        session.permanent = True
        session["user_id"] = user["userId"]
        record_audit(user["userId"], "user_logged_in", {"sessionId": ses_entry["sessionId"]})
        save_snapshot_to_disk()

        return jsonify({"ok": True, "user": serialize_user_private(user)})


@app.post("/api/auth/recover")
def api_recover_by_key():
    """Вход и сброс пароля по резервному ключу доступа MM-XXXX-..."""
    payload = request.get_json(silent=True) or {}
    recovery_key = sanitize_text(payload.get("recoveryKey"), max_len=32, allow_newlines=False).upper()
    new_password = str(payload.get("newPassword") or "")

    if not recovery_key:
        return jsonify({"ok": False, "error": "Укажите резервный ключ доступа"}), 400

    with STATE_LOCK:
        key_hash = hashlib.sha256(recovery_key.encode("utf-8")).hexdigest()
        matched_uid = None
        for uid, u in USERS_BY_ID.items():
            if hmac.compare_digest(u.get("recoveryKeyHash", ""), key_hash):
                matched_uid = uid
                break

        if not matched_uid:
            return jsonify({"ok": False, "error": "Резервный ключ не найден"}), 404

        user = USERS_BY_ID[matched_uid]
        if len(new_password) >= 6:
            salt, digest = hash_secret(new_password)
            user["passwordSalt"] = salt
            user["passwordHash"] = digest

        # Выдаем новый ключ после использования старого для безопасности
        fresh_key = generate_recovery_key()
        user["recoveryKey"] = fresh_key
        user["recoveryKeyHash"] = hashlib.sha256(fresh_key.encode("utf-8")).hexdigest()
        user["online"] = True
        user["lastSeen"] = utc_now_iso()

        session.permanent = True
        session["user_id"] = matched_uid
        record_audit(matched_uid, "account_recovered_with_key", {})
        save_snapshot_to_disk()

        return jsonify(
            {
                "ok": True,
                "user": serialize_user_private(user),
                "newRecoveryKey": fresh_key,
            }
        )


@app.post("/api/auth/logout")
def api_logout():
    user = get_session_user()
    with STATE_LOCK:
        if user:
            uid = user["userId"]
            user["online"] = False
            user["lastSeen"] = utc_now_iso()
            for sid in list(USER_TO_SIDS.get(uid, set())):
                SID_TO_SESSION.pop(sid, None)
            USER_TO_SIDS[uid].clear()
            record_audit(uid, "user_logged_out", {})
            broadcast_presence(uid, False)
        session.clear()
    return jsonify({"ok": True})


@app.get("/api/auth/me")
def api_me():
    user = get_session_user()
    if not user:
        return jsonify({"ok": False, "authenticated": False}), 401
    with STATE_LOCK:
        return jsonify({"ok": True, "authenticated": True, "user": serialize_user_private(user)})


def _mask_ip(ip_addr: Optional[str]) -> str:
    if not ip_addr:
        return "0.0.***.***"
    parts = ip_addr.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.***.***"
    return "IPv6-masked"


# ==============================================================================
# 7. REST API: ПРОФИЛЬ, ВСЕ 9 РАЗДЕЛОВ НАСТРОЕК, ПАПКИ И ЧАТЫ
# ==============================================================================


@app.get("/api/bootstrap")
@login_required_json
def api_bootstrap(user: Dict[str, Any]):
    uid = user["userId"]
    with STATE_LOCK:
        user_chats = [
            serialize_chat(c, uid)
            for c in CHATS.values()
            if uid in c.get("memberIds", [])
        ]
        user_chats.sort(
            key=lambda c: (c.get("lastMessage") or {}).get("createdAt") or c.get("updatedAt") or "",
            reverse=True,
        )
        folders = list(FOLDERS_BY_USER.get(uid, {}).values())
        users_directory = [
            serialize_user_public(u, viewer_id=uid)
            for u in USERS_BY_ID.values()
            if u["userId"] != uid
        ]
        calls = [
            cl for cl in reversed(CALL_HISTORY)
            if uid in (cl.get("callerId"), cl.get("calleeId"))
        ][:60]

        return jsonify(
            {
                "ok": True,
                "currentUser": serialize_user_private(user),
                "chats": user_chats,
                "folders": folders,
                "users": users_directory,
                "calls": calls,
            }
        )


@app.put("/api/profile")
@login_required_json
def api_update_profile(user: Dict[str, Any]):
    payload = request.get_json(silent=True) or {}
    uid = user["userId"]

    with STATE_LOCK:
        if "displayName" in payload:
            name_val = sanitize_text(payload.get("displayName"), max_len=64, allow_newlines=False)
            if name_val:
                user["displayName"] = name_val

        if "username" in payload:
            uname_val = normalize_username(payload.get("username"))
            if not USERNAME_RE.match(uname_val):
                return jsonify({"ok": False, "error": "Некорректный @юзернейм (3–24 латинских символа/цифры/_)"}), 400
            owner_of_uname = USERS_BY_USERNAME.get(uname_val)
            if owner_of_uname and owner_of_uname["userId"] != uid:
                return jsonify({"ok": False, "error": f"Юзернейм @{uname_val} уже занят"}), 409
            old_uname = user["username"]
            if old_uname in USERS_BY_USERNAME and USERS_BY_USERNAME[old_uname]["userId"] == uid:
                del USERS_BY_USERNAME[old_uname]
            user["username"] = uname_val
            USERS_BY_USERNAME[uname_val] = user
            USERS_BY_LOGIN[uname_val] = user

        if "phone" in payload:
            phone_val = sanitize_text(payload.get("phone"), max_len=24, allow_newlines=False)
            if phone_val and not PHONE_RE.match(phone_val):
                return jsonify({"ok": False, "error": "Некорректный номер телефона"}), 400
            if phone_val:
                user["phone"] = phone_val

        if "bio" in payload:
            user["bio"] = sanitize_text(payload.get("bio"), max_len=250, allow_newlines=True)

        if "birthDate" in payload:
            user["birthDate"] = sanitize_text(payload.get("birthDate"), max_len=20, allow_newlines=False)

        if "avatarUrl" in payload:
            av = sanitize_text(payload.get("avatarUrl"), max_len=400_000, allow_newlines=False)
            if av.startswith(("http://", "https://", "/", "data:image/")):
                user["avatarUrl"] = av

        record_audit(uid, "profile_updated", {"username": user["username"]})
        save_snapshot_to_disk()
        socketio.emit("profile_updated", {"user": serialize_user_public(user)})
        return jsonify({"ok": True, "user": serialize_user_private(user)})


@app.post("/api/profile/regenerate-key")
@login_required_json
def api_regenerate_recovery_key(user: Dict[str, Any]):
    with STATE_LOCK:
        old_key = user.get("recoveryKey")
        if old_key and old_key in RECOVERY_KEY_INDEX:
            del RECOVERY_KEY_INDEX[old_key]
        new_key = generate_recovery_key()
        user["recoveryKey"] = new_key
        user["recoveryKeyHash"] = hashlib.sha256(new_key.encode("utf-8")).hexdigest()
        RECOVERY_KEY_INDEX[new_key] = user["userId"]
        record_audit(user["userId"], "recovery_key_regenerated", {})
        save_snapshot_to_disk()
        return jsonify({"ok": True, "recoveryKey": new_key, "user": serialize_user_private(user)})


@app.put("/api/settings")
@login_required_json
def api_update_settings(user: Dict[str, Any]):
    """Обновление всех разделов настроек (уведомления, приватность, 2FA, чаты, звук/камера, батарея, язык, масштаб)."""
    payload = request.get_json(silent=True) or {}
    uid = user["userId"]
    settings = user.setdefault("settings", default_user_settings())

    with STATE_LOCK:
        # 2. Уведомления и звуки
        if isinstance(payload.get("notifications"), dict):
            n_in = payload["notifications"]
            n_st = settings.setdefault("notifications", default_user_settings()["notifications"])
            for flag in ("privateEnabled", "groupsEnabled", "channelsEnabled", "popupsEnabled", "previewInPopup"):
                if flag in n_in:
                    n_st[flag] = bool(n_in[flag])
            if n_in.get("sound") in ALLOWED_SOUNDS:
                n_st["sound"] = n_in["sound"]
            if "volume" in n_in:
                try:
                    n_st["volume"] = max(0.0, min(1.0, float(n_in["volume"])))
                except (TypeError, ValueError):
                    pass

        # 3. Конфиденциальность и 2FA
        if isinstance(payload.get("privacy"), dict):
            p_in = payload["privacy"]
            p_st = settings.setdefault("privacy", default_user_settings()["privacy"])
            for vis_key in ("phoneVisibility", "lastSeenVisibility", "photoVisibility"):
                if p_in.get(vis_key) in ALLOWED_VISIBILITY:
                    p_st[vis_key] = p_in[vis_key]

            if "twoFactorEnabled" in p_in:
                enable_2fa = bool(p_in["twoFactorEnabled"])
                p_st["twoFactorEnabled"] = enable_2fa
                if enable_2fa:
                    pwd_2fa = str(p_in.get("twoFactorPassword") or "").strip()
                    if pwd_2fa:
                        s_2fa, h_2fa = hash_secret(pwd_2fa)
                        user["twoFactorSalt"] = s_2fa
                        user["twoFactorHash"] = h_2fa
                    elif not user.get("twoFactorHash"):
                        s_2fa, h_2fa = hash_secret("0000")
                        user["twoFactorSalt"] = s_2fa
                        user["twoFactorHash"] = h_2fa
                else:
                    user["twoFactorSalt"] = ""
                    user["twoFactorHash"] = ""

            if "twoFactorHint" in p_in:
                p_st["twoFactorHint"] = sanitize_text(p_in.get("twoFactorHint"), max_len=80, allow_newlines=False)

            if isinstance(p_in.get("blockedUserIds"), list):
                cleaned_ids = [
                    sanitize_text(x, max_len=40, allow_newlines=False)
                    for x in p_in["blockedUserIds"]
                    if x and x != uid
                ]
                p_st["blockedUserIds"] = list(dict.fromkeys(cleaned_ids))

        # 4. Настройки чатов
        if isinstance(payload.get("chatSettings"), dict):
            c_in = payload["chatSettings"]
            c_st = settings.setdefault("chatSettings", default_user_settings()["chatSettings"])
            if c_in.get("theme") in ALLOWED_THEMES:
                c_st["theme"] = c_in["theme"]
            if c_in.get("wallpaper") in ALLOWED_WALLPAPERS:
                c_st["wallpaper"] = c_in["wallpaper"]
            if "fontSize" in c_in:
                try:
                    c_st["fontSize"] = max(12, min(22, int(c_in["fontSize"])))
                except (TypeError, ValueError):
                    pass
            if "bubbleRadius" in c_in:
                try:
                    c_st["bubbleRadius"] = max(6, min(24, int(c_in["bubbleRadius"])))
                except (TypeError, ValueError):
                    pass
            if "sendByEnter" in c_in:
                c_st["sendByEnter"] = bool(c_in["sendByEnter"])
            if "showTimestamps" in c_in:
                c_st["showTimestamps"] = bool(c_in["showTimestamps"])

        # 6. Продвинутые настройки
        if isinstance(payload.get("advanced"), dict):
            a_in = payload["advanced"]
            a_st = settings.setdefault("advanced", default_user_settings()["advanced"])
            for b_key in ("autoDownloadPhotos", "autoDownloadVideos", "autoDownloadFiles", "proxyEnabled", "hardwareAcceleration"):
                if b_key in a_in:
                    a_st[b_key] = bool(a_in[b_key])
            if "proxyHost" in a_in:
                a_st["proxyHost"] = sanitize_text(a_in.get("proxyHost"), max_len=120, allow_newlines=False)
            if "proxyPort" in a_in:
                a_st["proxyPort"] = sanitize_text(a_in.get("proxyPort"), max_len=10, allow_newlines=False)
            if a_in.get("proxyType") in ("socks5", "http", "https"):
                a_st["proxyType"] = a_in["proxyType"]
            if "cacheSizeMb" in a_in:
                try:
                    a_st["cacheSizeMb"] = max(0, min(2048, int(a_in["cacheSizeMb"])))
                except (TypeError, ValueError):
                    pass

        # 7. Звук и камера
        if isinstance(payload.get("mediaDevices"), dict):
            m_in = payload["mediaDevices"]
            m_st = settings.setdefault("mediaDevices", default_user_settings()["mediaDevices"])
            for dev_key in ("audioInputId", "audioOutputId", "videoInputId"):
                if dev_key in m_in:
                    m_st[dev_key] = sanitize_text(m_in.get(dev_key), max_len=160, allow_newlines=False) or "default"
            if "micGain" in m_in:
                try:
                    m_st["micGain"] = max(0.0, min(2.0, float(m_in["micGain"])))
                except (TypeError, ValueError):
                    pass
            if "noiseSuppression" in m_in:
                m_st["noiseSuppression"] = bool(m_in["noiseSuppression"])
            if "echoCancellation" in m_in:
                m_st["echoCancellation"] = bool(m_in["echoCancellation"])

        # 8. Заряд батареи и анимация
        if isinstance(payload.get("battery"), dict):
            b_in = payload["battery"]
            b_st = settings.setdefault("battery", default_user_settings()["battery"])
            for b_flag in ("reduceAnimations", "disableAutoplayGif", "disableStickersMotion", "powerSaverMode"):
                if b_flag in b_in:
                    b_st[b_flag] = bool(b_in[b_flag])

        # 9. Язык и масштаб интерфейса
        if payload.get("language") in ALLOWED_LANGUAGES:
            settings["language"] = payload["language"]

        if "uiScale" in payload:
            try:
                settings["uiScale"] = max(80, min(150, int(payload["uiScale"])))
            except (TypeError, ValueError):
                pass

        record_audit(uid, "settings_updated", {"keys": list(payload.keys())})
        save_snapshot_to_disk()
        return jsonify({"ok": True, "settings": settings, "user": serialize_user_private(user)})


@app.post("/api/settings/block")
@login_required_json
def api_toggle_block_user(user: Dict[str, Any]):
    payload = request.get_json(silent=True) or {}
    target_id = sanitize_text(payload.get("targetUserId"), max_len=40, allow_newlines=False)
    block_flag = bool(payload.get("blocked", True))
    uid = user["userId"]

    if not target_id or target_id == uid:
        return jsonify({"ok": False, "error": "Некорректный targetUserId"}), 400

    with STATE_LOCK:
        blocked = set(user["settings"]["privacy"].get("blockedUserIds", []))
        if block_flag:
            blocked.add(target_id)
        else:
            blocked.discard(target_id)
        user["settings"]["privacy"]["blockedUserIds"] = list(blocked)
        save_snapshot_to_disk()
        return jsonify({"ok": True, "blockedUserIds": user["settings"]["privacy"]["blockedUserIds"]})


@app.post("/api/settings/terminate-session")
@login_required_json
def api_terminate_session(user: Dict[str, Any]):
    payload = request.get_json(silent=True) or {}
    session_id = sanitize_text(payload.get("sessionId"), max_len=40, allow_newlines=False)
    with STATE_LOCK:
        sessions_list = user["settings"]["privacy"].get("sessions", [])
        user["settings"]["privacy"]["sessions"] = [
            s for s in sessions_list if s.get("sessionId") != session_id or s.get("current")
        ]
        save_snapshot_to_disk()
        return jsonify({"ok": True, "sessions": user["settings"]["privacy"]["sessions"]})


@app.post("/api/settings/clear-cache")
@login_required_json
def api_clear_cache(user: Dict[str, Any]):
    with STATE_LOCK:
        user["settings"]["advanced"]["cacheSizeMb"] = 0
        save_snapshot_to_disk()
        return jsonify({"ok": True, "cacheSizeMb": 0})


@app.get("/api/export")
@login_required_json
def api_export_data(user: Dict[str, Any]):
    uid = user["userId"]
    with STATE_LOCK:
        exported_chats = []
        for c in CHATS.values():
            if uid in c.get("memberIds", []):
                msgs = [
                    m for m in MESSAGES_BY_CHAT.get(c["chatId"], [])
                    if not m.get("deletedForEveryone") and uid not in m.get("deletedFor", [])
                ]
                exported_chats.append({"chat": serialize_chat(c, uid), "messages": msgs})

        export_bundle = {
            "exportedAt": utc_now_iso(),
            "platform": "my-mssngr",
            "profile": serialize_user_private(user),
            "folders": list(FOLDERS_BY_USER.get(uid, {}).values()),
            "chats": exported_chats,
            "calls": [cl for cl in CALL_HISTORY if uid in (cl.get("callerId"), cl.get("calleeId"))],
        }
        return jsonify({"ok": True, "export": export_bundle})


# ==============================================================================
# 8. REST API: ПАПКИ ЧАТОВ, СОЗДАНИЕ ЧАТОВ И ИСТОРИЯ СООБЩЕНИЙ
# ==============================================================================


@app.get("/api/folders")
@login_required_json
def api_list_folders(user: Dict[str, Any]):
    with STATE_LOCK:
        return jsonify({"ok": True, "folders": list(FOLDERS_BY_USER.get(user["userId"], {}).values())})


@app.post("/api/folders")
@login_required_json
def api_create_folder(user: Dict[str, Any]):
    payload = request.get_json(silent=True) or {}
    name = sanitize_text(payload.get("name"), max_len=28, allow_newlines=False)
    icon = sanitize_text(payload.get("icon") or "📁", max_len=8, allow_newlines=False) or "📁"
    include_types = payload.get("includeTypes")
    if not isinstance(include_types, list) or not include_types:
        include_types = ["direct", "group", "channel"]
    valid_types = [t for t in include_types if t in ("direct", "group", "channel")] or ["direct", "group", "channel"]

    if not name:
        return jsonify({"ok": False, "error": "Введите название папки"}), 400

    uid = user["userId"]
    folder_id = f"fld_{uuid.uuid4().hex[:8]}"
    folder_obj = {
        "folderId": folder_id,
        "name": name,
        "icon": icon,
        "includeTypes": valid_types,
    }
    with STATE_LOCK:
        FOLDERS_BY_USER[uid][folder_id] = folder_obj
        save_snapshot_to_disk()
        return jsonify({"ok": True, "folder": folder_obj, "folders": list(FOLDERS_BY_USER[uid].values())})


@app.delete("/api/folders/<folder_id>")
@login_required_json
def api_delete_folder(user: Dict[str, Any], folder_id: str):
    uid = user["userId"]
    clean_fid = sanitize_text(folder_id, max_len=32, allow_newlines=False)
    if clean_fid in ("work", "personal", "channels"):
        return jsonify({"ok": False, "error": "Базовую папку нельзя удалить"}), 400
    with STATE_LOCK:
        if clean_fid not in FOLDERS_BY_USER.get(uid, {}):
            return jsonify({"ok": False, "error": "Папка не найдена"}), 404
        del FOLDERS_BY_USER[uid][clean_fid]
        for c in CHATS.values():
            if uid in c.get("memberIds", []) and c.get("folderId") == clean_fid:
                c["folderId"] = "all"
        save_snapshot_to_disk()
        return jsonify({"ok": True, "folders": list(FOLDERS_BY_USER[uid].values())})


@app.post("/api/chats")
@login_required_json
def api_create_chat(user: Dict[str, Any]):
    payload = request.get_json(silent=True) or {}
    uid = user["userId"]
    chat_type = sanitize_text(payload.get("chatType") or "group", max_len=16, allow_newlines=False)
    if chat_type not in ("direct", "group", "channel"):
        chat_type = "group"

    title = sanitize_text(payload.get("title"), max_len=80, allow_newlines=False)
    description = sanitize_text(payload.get("description"), max_len=240, allow_newlines=True)
    folder_id = sanitize_text(payload.get("folderId") or "all", max_len=32, allow_newlines=False)

    raw_members = payload.get("memberUsernames") or payload.get("memberIds") or []
    if isinstance(raw_members, str):
        raw_members = [x.strip() for x in raw_members.split(",") if x.strip()]

    with STATE_LOCK:
        member_ids = [uid]
        for item in raw_members:
            clean_item = sanitize_text(item, max_len=40, allow_newlines=False).lstrip("@").lower()
            target = USERS_BY_USERNAME.get(clean_item) or USERS_BY_ID.get(clean_item)
            if target and target["userId"] != uid and not is_blocked_between(uid, target["userId"]):
                if target["userId"] not in member_ids:
                    member_ids.append(target["userId"])

        if chat_type == "direct" and len(member_ids) >= 2:
            other_user = USERS_BY_ID.get(member_ids[1])
            # Проверяем существующий личный чат между этими двумя участниками
            for existing_chat in CHATS.values():
                if existing_chat.get("chatType") == "direct" and set(existing_chat.get("memberIds", [])) == {uid, member_ids[1]}:
                    return jsonify({"ok": True, "chat": serialize_chat(existing_chat, uid), "existed": True})
            if not title and other_user:
                title = other_user["displayName"]

        if not title:
            title = "Новый канал" if chat_type == "channel" else "Новая группа"

        if folder_id == "all":
            if chat_type == "direct":
                folder_id = "personal"
            elif chat_type == "channel":
                folder_id = "channels"
            else:
                folder_id = "work"

        chat_id = f"chat_{uuid.uuid4().hex[:10]}"
        now_str = utc_now_iso()
        chat_record = {
            "chatId": chat_id,
            "title": title,
            "chatType": chat_type,
            "folderId": folder_id,
            "description": description,
            "avatarUrl": "/static/icon.png",
            "ownerId": uid,
            "memberIds": member_ids,
            "createdAt": now_str,
            "updatedAt": now_str,
        }
        CHATS[chat_id] = chat_record
        MESSAGES_BY_CHAT[chat_id] = []
        record_audit(uid, "chat_created", {"chatId": chat_id, "chatType": chat_type})
        save_snapshot_to_disk()

        serialized = serialize_chat(chat_record, uid)
        for mid in member_ids:
            emit_to_user(mid, "chat_created", {"chat": serialize_chat(chat_record, mid)})

        return jsonify({"ok": True, "chat": serialized})


@app.get("/api/chats/<chat_id>/messages")
@login_required_json
def api_get_messages(user: Dict[str, Any], chat_id: str):
    uid = user["userId"]
    clean_cid = sanitize_text(chat_id, max_len=40, allow_newlines=False)
    limit = min(200, max(1, int(request.args.get("limit", 100))))

    with STATE_LOCK:
        chat = CHATS.get(clean_cid)
        if not chat or uid not in chat.get("memberIds", []):
            return jsonify({"ok": False, "error": "Чат не найден или доступ закрыт"}), 404

        msgs = [
            m for m in MESSAGES_BY_CHAT.get(clean_cid, [])
            if not m.get("deletedForEveryone") and uid not in m.get("deletedFor", [])
        ]
        # Помечаем входящие сообщения прочитанными
        for m in msgs:
            if m.get("senderId") != uid and uid not in m.get("readBy", []):
                m.setdefault("readBy", []).append(uid)

        return jsonify({"ok": True, "messages": msgs[-limit:]})


@app.get("/api/calls")
@login_required_json
def api_call_history(user: Dict[str, Any]):
    uid = user["userId"]
    with STATE_LOCK:
        items = [cl for cl in reversed(CALL_HISTORY) if uid in (cl.get("callerId"), cl.get("calleeId"))][:100]
        return jsonify({"ok": True, "calls": items})


# ==============================================================================
# 9. СОБЫТИЯ SOCKET.IO: СООБЩЕНИЯ, РЕАКЦИИ, СТАТУСЫ И WEBRTC-ЗВОНКИ
# ==============================================================================


@socketio.on("connect")
def handle_socket_connect(auth=None):
    user = get_session_user()
    if not user:
        return False

    uid = user["userId"]
    sid = request.sid

    with STATE_LOCK:
        SID_TO_SESSION[sid] = {"userId": uid, "connectedAt": utc_now_iso()}
        USER_TO_SIDS[uid].add(sid)
        for cid, chat in CHATS.items():
            if uid in chat.get("memberIds", []):
                join_room(cid, sid=sid)
        join_room(f"user_{uid}", sid=sid)
        broadcast_presence(uid, True)

    emit("socket_ready", {"ok": True, "userId": uid, "sid": sid, "timestamp": utc_now_iso()})


@socketio.on("disconnect")
def handle_socket_disconnect():
    sid = request.sid
    with STATE_LOCK:
        info = SID_TO_SESSION.pop(sid, None)
        if not info:
            return
        uid = info["userId"]
        USER_TO_SIDS[uid].discard(sid)
        if not USER_TO_SIDS[uid]:
            for cid in list(USER_TYPING_CHATS.get(uid, set())):
                socketio.emit("typing_status", {"chatId": cid, "userId": uid, "username": USERS_BY_ID.get(uid, {}).get("username", ""), "isTyping": False}, room=cid)
            USER_TYPING_CHATS[uid].clear()
            broadcast_presence(uid, False)


@socketio.on("join_chat")
def handle_join_chat(data):
    user = get_session_user()
    if not user:
        disconnect()
        return
    uid = user["userId"]
    cid = sanitize_text((data or {}).get("chatId"), max_len=40, allow_newlines=False)
    with STATE_LOCK:
        chat = CHATS.get(cid)
        if not chat or uid not in chat.get("memberIds", []):
            emit("error_event", {"error": "Нельзя войти в чат"})
            return
        join_room(cid, sid=request.sid)
        emit("joined_chat", {"chatId": cid})


@socketio.on("typing_start")
def handle_typing_start(data):
    user = get_session_user()
    if not user:
        return
    uid = user["userId"]
    cid = sanitize_text((data or {}).get("chatId"), max_len=40, allow_newlines=False)
    with STATE_LOCK:
        chat = CHATS.get(cid)
        if not chat or uid not in chat.get("memberIds", []):
            return
        USER_TYPING_CHATS[uid].add(cid)
        socketio.emit(
            "typing_status",
            {
                "chatId": cid,
                "userId": uid,
                "displayName": user["displayName"],
                "username": user["username"],
                "isTyping": True,
            },
            room=cid,
        )


@socketio.on("typing_stop")
def handle_typing_stop(data):
    user = get_session_user()
    if not user:
        return
    uid = user["userId"]
    cid = sanitize_text((data or {}).get("chatId"), max_len=40, allow_newlines=False)
    with STATE_LOCK:
        USER_TYPING_CHATS[uid].discard(cid)
        socketio.emit(
            "typing_status",
            {
                "chatId": cid,
                "userId": uid,
                "displayName": user["displayName"],
                "username": user["username"],
                "isTyping": False,
            },
            room=cid,
        )


@socketio.on("send_message")
def handle_send_message(data):
    user = get_session_user()
    if not user:
        disconnect()
        return

    uid = user["userId"]
    if not check_rate_limit(f"msg:{uid}"):
        emit("error_event", {"error": "Слишком много сообщений за короткое время. Подождите пару секунд."})
        return

    payload = data or {}
    cid = sanitize_text(payload.get("chatId"), max_len=40, allow_newlines=False)
    content = sanitize_text(payload.get("content"), max_len=4000, allow_newlines=True)
    client_temp_id = sanitize_text(payload.get("tempId"), max_len=64, allow_newlines=False)
    reply_raw = payload.get("replyTo")

    if not cid or not content:
        emit("error_event", {"error": "Пустое сообщение или не указан чат"})
        return

    with STATE_LOCK:
        chat = CHATS.get(cid)
        if not chat or uid not in chat.get("memberIds", []):
            emit("error_event", {"error": "Нет доступа к чату"})
            return

        if chat.get("chatType") == "channel" and chat.get("ownerId") != uid:
            emit("error_event", {"error": "Публиковать в этот канал может только владелец"})
            return

        for mid in chat.get("memberIds", []):
            if mid != uid and is_blocked_between(uid, mid):
                emit("error_event", {"error": "Отправка заблокирована настройками приватности"})
                return

        reply_obj = None
        if isinstance(reply_raw, dict) and reply_raw.get("content"):
            reply_obj = {
                "messageId": sanitize_text(reply_raw.get("messageId"), max_len=40, allow_newlines=False),
                "senderName": sanitize_text(reply_raw.get("senderName") or "Участник", max_len=64, allow_newlines=False),
                "content": sanitize_text(reply_raw.get("content"), max_len=240, allow_newlines=True),
            }

        now_str = utc_now_iso()
        msg_record = {
            "messageId": f"msg_{uuid.uuid4().hex[:12]}",
            "tempId": client_temp_id,
            "chatId": cid,
            "senderId": uid,
            "senderName": user["displayName"],
            "senderUsername": user["username"],
            "content": content,
            "replyTo": reply_obj,
            "reactions": {},
            "readBy": [uid],
            "deletedFor": [],
            "deletedForEveryone": False,
            "edited": False,
            "createdAt": now_str,
            "updatedAt": now_str,
        }

        bucket = MESSAGES_BY_CHAT[cid]
        bucket.append(msg_record)
        if len(bucket) > MAX_MESSAGES_PER_CHAT:
            del bucket[: len(bucket) - MAX_MESSAGES_PER_CHAT]

        chat["updatedAt"] = now_str
        USER_TYPING_CHATS[uid].discard(cid)
        save_snapshot_to_disk()

        socketio.emit("new_message", {"chatId": cid, "message": msg_record}, room=cid)
        socketio.emit(
            "typing_status",
            {"chatId": cid, "userId": uid, "username": user["username"], "isTyping": False},
            room=cid,
        )


@socketio.on("edit_message")
def handle_edit_message(data):
    user = get_session_user()
    if not user:
        return
    uid = user["userId"]
    payload = data or {}
    cid = sanitize_text(payload.get("chatId"), max_len=40, allow_newlines=False)
    mid = sanitize_text(payload.get("messageId"), max_len=40, allow_newlines=False)
    new_content = sanitize_text(payload.get("content"), max_len=4000, allow_newlines=True)

    if not new_content:
        emit("error_event", {"error": "Текст сообщения не может быть пустым"})
        return

    with STATE_LOCK:
        for m in MESSAGES_BY_CHAT.get(cid, []):
            if m["messageId"] == mid:
                if m["senderId"] != uid:
                    emit("error_event", {"error": "Редактировать можно только свои сообщения"})
                    return
                if m.get("deletedForEveryone"):
                    emit("error_event", {"error": "Удаленное сообщение нельзя отредактировать"})
                    return
                m["content"] = new_content
                m["edited"] = True
                m["updatedAt"] = utc_now_iso()
                save_snapshot_to_disk()
                socketio.emit("message_edited", {"chatId": cid, "message": m}, room=cid)
                return


@socketio.on("delete_message")
def handle_delete_message(data):
    user = get_session_user()
    if not user:
        return
    uid = user["userId"]
    payload = data or {}
    cid = sanitize_text(payload.get("chatId"), max_len=40, allow_newlines=False)
    mid = sanitize_text(payload.get("messageId"), max_len=40, allow_newlines=False)
    scope = sanitize_text(payload.get("scope") or "for_me", max_len=20, allow_newlines=False)

    with STATE_LOCK:
        chat = CHATS.get(cid)
        for m in MESSAGES_BY_CHAT.get(cid, []):
            if m["messageId"] == mid:
                if scope == "everyone":
                    can_delete_all = (m["senderId"] == uid) or (chat and chat.get("ownerId") == uid)
                    if not can_delete_all:
                        emit("error_event", {"error": "Удалить у всех может только автор или владелец чата"})
                        return
                    m["deletedForEveryone"] = True
                    m["content"] = "Сообщение удалено"
                    m["updatedAt"] = utc_now_iso()
                    save_snapshot_to_disk()
                    socketio.emit(
                        "message_deleted",
                        {"chatId": cid, "messageId": mid, "scope": "everyone"},
                        room=cid,
                    )
                else:
                    if uid not in m.setdefault("deletedFor", []):
                        m["deletedFor"].append(uid)
                    save_snapshot_to_disk()
                    emit("message_deleted", {"chatId": cid, "messageId": mid, "scope": "for_me"})
                return


@socketio.on("toggle_reaction")
def handle_toggle_reaction(data):
    user = get_session_user()
    if not user:
        return
    uid = user["userId"]
    payload = data or {}
    cid = sanitize_text(payload.get("chatId"), max_len=40, allow_newlines=False)
    mid = sanitize_text(payload.get("messageId"), max_len=40, allow_newlines=False)
    emoji = sanitize_text(payload.get("emoji"), max_len=12, allow_newlines=False)

    if not emoji:
        return

    with STATE_LOCK:
        for m in MESSAGES_BY_CHAT.get(cid, []):
            if m["messageId"] == mid and not m.get("deletedForEveryone"):
                reactions = m.setdefault("reactions", {})
                users_list = reactions.setdefault(emoji, [])
                if uid in users_list:
                    users_list.remove(uid)
                    if not users_list:
                        del reactions[emoji]
                else:
                    users_list.append(uid)
                m["updatedAt"] = utc_now_iso()
                save_snapshot_to_disk()
                socketio.emit(
                    "reaction_updated",
                    {"chatId": cid, "messageId": mid, "reactions": reactions},
                    room=cid,
                )
                return


@socketio.on("mark_read")
def handle_mark_read(data):
    user = get_session_user()
    if not user:
        return
    uid = user["userId"]
    cid = sanitize_text((data or {}).get("chatId"), max_len=40, allow_newlines=False)
    with STATE_LOCK:
        for m in MESSAGES_BY_CHAT.get(cid, []):
            if uid not in m.setdefault("readBy", []):
                m["readBy"].append(uid)
        socketio.emit("messages_read", {"chatId": cid, "readerId": uid}, room=cid)


# ==============================================================================
# 10. СИГНАЛИНГ WEBRTC ДЛЯ АУДИО- И ВИДЕОЗВОНКОВ + ИСТОРИЯ ВЫЗОВОВ
# ==============================================================================


@socketio.on("call_initiate")
def handle_call_initiate(data):
    user = get_session_user()
    if not user:
        return
    caller_id = user["userId"]
    payload = data or {}
    call_id = sanitize_text(payload.get("callId") or f"call_{uuid.uuid4().hex[:10]}", max_len=40, allow_newlines=False)
    cid = sanitize_text(payload.get("chatId"), max_len=40, allow_newlines=False)
    target_id = sanitize_text(payload.get("targetUserId"), max_len=40, allow_newlines=False)
    call_type = "video" if payload.get("callType") == "video" else "audio"

    with STATE_LOCK:
        chat = CHATS.get(cid)
        if not target_id and chat:
            others = [m for m in chat.get("memberIds", []) if m != caller_id]
            if others:
                target_id = others[0]

        if not target_id or target_id not in USERS_BY_ID:
            emit("error_event", {"error": "Не найден собеседник для звонка"})
            return

        if is_blocked_between(caller_id, target_id):
            emit("error_event", {"error": "Звонок недоступен из-за настроек приватности"})
            return

        callee = USERS_BY_ID[target_id]
        call_rec = {
            "callId": call_id,
            "chatId": cid,
            "callerId": caller_id,
            "callerName": user["displayName"],
            "callerUsername": user["username"],
            "calleeId": target_id,
            "calleeName": callee["displayName"],
            "calleeUsername": callee["username"],
            "callType": call_type,
            "status": "ringing",
            "startedAtTs": utc_now_ts(),
            "answeredAtTs": None,
            "durationSec": 0,
            "timestamp": utc_now_iso(),
        }
        ACTIVE_CALLS[call_id] = call_rec

        emit_to_user(
            target_id,
            "incoming_call",
            {
                "callId": call_id,
                "chatId": cid,
                "fromUserId": caller_id,
                "fromName": user["displayName"],
                "fromUsername": user["username"],
                "callType": call_type,
            },
        )
        emit("call_ringing", {"callId": call_id, "targetUserId": target_id, "callType": call_type})


@socketio.on("call_offer")
def handle_call_offer(data):
    user = get_session_user()
    if not user:
        return
    payload = data or {}
    call_id = sanitize_text(payload.get("callId"), max_len=40, allow_newlines=False)
    target_id = sanitize_text(payload.get("targetUserId"), max_len=40, allow_newlines=False)
    sdp = payload.get("sdp")
    call_type = "video" if payload.get("callType") == "video" else "audio"

    with STATE_LOCK:
        if call_id in ACTIVE_CALLS:
            ACTIVE_CALLS[call_id]["offer"] = sdp
        if target_id:
            emit_to_user(
                target_id,
                "call_offer",
                {
                    "callId": call_id,
                    "fromUserId": user["userId"],
                    "fromName": user["displayName"],
                    "callType": call_type,
                    "sdp": sdp,
                },
            )


@socketio.on("call_answer")
def handle_call_answer(data):
    user = get_session_user()
    if not user:
        return
    payload = data or {}
    call_id = sanitize_text(payload.get("callId"), max_len=40, allow_newlines=False)
    target_id = sanitize_text(payload.get("targetUserId"), max_len=40, allow_newlines=False)
    sdp = payload.get("sdp")

    with STATE_LOCK:
        call_rec = ACTIVE_CALLS.get(call_id)
        if call_rec:
            call_rec["status"] = "active"
            if not call_rec.get("answeredAtTs"):
                call_rec["answeredAtTs"] = utc_now_ts()
        if target_id:
            emit_to_user(
                target_id,
                "call_answer",
                {
                    "callId": call_id,
                    "fromUserId": user["userId"],
                    "sdp": sdp,
                },
            )


@socketio.on("ice_candidate")
def handle_ice_candidate(data):
    user = get_session_user()
    if not user:
        return
    payload = data or {}
    call_id = sanitize_text(payload.get("callId"), max_len=40, allow_newlines=False)
    target_id = sanitize_text(payload.get("targetUserId"), max_len=40, allow_newlines=False)
    candidate = payload.get("candidate")

    if target_id and candidate is not None:
        emit_to_user(
            target_id,
            "ice_candidate",
            {
                "callId": call_id,
                "fromUserId": user["userId"],
                "candidate": candidate,
            },
        )


@socketio.on("call_end")
def handle_call_end(data):
    user = get_session_user()
    if not user:
        return
    uid = user["userId"]
    payload = data or {}
    call_id = sanitize_text(payload.get("callId"), max_len=40, allow_newlines=False)
    target_id = sanitize_text(payload.get("targetUserId"), max_len=40, allow_newlines=False)
    reason = sanitize_text(payload.get("reason") or "ended", max_len=32, allow_newlines=False)

    with STATE_LOCK:
        call_rec = ACTIVE_CALLS.pop(call_id, None)
        now_t = utc_now_ts()
        if call_rec:
            answered_ts = call_rec.get("answeredAtTs")
            duration = int(max(0, now_t - answered_ts)) if answered_ts else 0
            final_status = "completed" if answered_ts else ("declined" if reason == "declined" else "missed")
            history_item = {
                "callId": call_rec["callId"],
                "chatId": call_rec.get("chatId", ""),
                "callerId": call_rec["callerId"],
                "callerName": call_rec["callerName"],
                "calleeId": call_rec["calleeId"],
                "calleeName": call_rec["calleeName"],
                "callType": call_rec["callType"],
                "status": final_status,
                "durationSec": duration,
                "timestamp": utc_now_iso(),
            }
            CALL_HISTORY.append(history_item)
            if len(CALL_HISTORY) > MAX_CALL_HISTORY:
                del CALL_HISTORY[: len(CALL_HISTORY) - MAX_CALL_HISTORY]
            save_snapshot_to_disk()

            peer_id = target_id or (
                call_rec["calleeId"] if call_rec["callerId"] == uid else call_rec["callerId"]
            )
            if peer_id:
                emit_to_user(
                    peer_id,
                    "call_end",
                    {
                        "callId": call_id,
                        "fromUserId": uid,
                        "reason": reason,
                        "durationSec": duration,
                        "historyItem": history_item,
                    },
                )
            emit("call_ended", {"callId": call_id, "durationSec": duration, "historyItem": history_item})
        elif target_id:
            emit_to_user(target_id, "call_end", {"callId": call_id, "fromUserId": uid, "reason": reason})


# ==============================================================================
# 11. ТОЧКА ЗАПУСКА ДЛЯ GUNICCERN + EVENTLET НА RENDER И ЛОКАЛЬНОЙ РАЗРАБОТКИ
# ==============================================================================

if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "5000"))
    eventlet.monkey_patch()
    socketio.run(app, host=host, port=port, debug=False)
