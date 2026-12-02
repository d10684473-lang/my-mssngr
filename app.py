import hashlib
import os
import secrets
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone

from flask import (
    Flask,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "ramplez-prod-secret-change-in-render")

# Настройки для Render / прокси
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# --- In-memory хранилище (для мгновенного старта на Render; при подключении DB легко выносится) ---
USERS = {}          # username -> user_dict
USERS_BY_ID = {}    # user_id -> user_dict
CHATS = {}          # chat_id -> chat_dict
MESSAGES = defaultdict(list)   # chat_id -> list[msg_dict]
FOLDERS = defaultdict(dict)    # user_id -> {folder_id: folder_dict}
NOTES = defaultdict(list)      # chat_id -> list[note_dict]
QR_SESSIONS = {}    # qr_id -> qr_dict
RATE_BUCKETS = defaultdict(deque)  # (user_id, chat_id) -> timestamps

DEFAULT_THEMES = [
    "light",
    "dark",
    "oled",
    "cyberpunk",
    "ocean",
    "emerald",
    "neon",
    "retro",
]

DICTIONARY_RU_EN = {
    "привет": "hello",
    "как дела": "how are you",
    "спасибо": "thank you",
    "пока": "bye",
    "секрет": "secret",
    "важно": "important",
    "задача": "task",
}

DICTIONARY_EN_RU = {v: k for k, v in DICTIONARY_RU_EN.items()}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_value(val: str) -> str:
    return hashlib.sha256((val or "").strip().encode("utf-8")).hexdigest()


def ensure_demo_seed():
    if "ramplez_hq" in USERS:
        return
    hq_id = "usr_ramplez_hq"
    hq = {
        "userId": hq_id,
        "username": "ramplez_hq",
        "displayName": "Ramplez Core",
        "seedHash": hash_value("ramplez-core-seed-key-2026"),
        "twoFactorPinHash": hash_value("2026"),
        "stealthMode": False,
        "status": "online",
        "lastSeen": now_iso(),
        "blockedUsers": [],
        "settings": {
            "theme": "light",
            "fontSize": "md",
            "wallpaper": "clean",
            "compactMode": False,
            "soundEnabled": True,
        },
    }
    USERS[hq["username"]] = hq
    USERS_BY_ID[hq_id] = hq

    welcome_chat_id = "chat_ramplez_lobby"
    CHATS[welcome_chat_id] = {
        "chatId": welcome_chat_id,
        "type": "group",
        "title": "Ramplez Общий Hub",
        "description": "Треды, теги, заметки, To-Do, переводчик и антиспам в одном месте",
        "avatarColor": "#234d55",
        "ownerId": hq_id,
        "members": [
            {
                "userId": hq_id,
                "username": "ramplez_hq",
                "displayName": "Ramplez Core",
                "role": "owner",
                "mutedUntil": 0,
                "permissions": {
                    "canPin": True,
                    "canDelete": True,
                    "canModerate": True,
                    "canChangeSettings": True,
                },
            }
        ],
        "selfDestructSec": 0,
        "preventForward": False,
        "antiSpamEnabled": True,
        "pinnedMessageIds": [],
        "archivedBy": [],
        "pinnedBy": [],
        "updatedAt": now_iso(),
    }

    welcome_msg = {
        "messageId": "msg_welcome_1",
        "chatId": welcome_chat_id,
        "senderId": hq_id,
        "senderUsername": "ramplez_hq",
        "senderDisplayName": "Ramplez Core",
        "parentMessageId": None,
        "threadCount": 0,
        "content": (
            "Добро пожаловать в **Ramplez**!\n"
            "Попробуй ||скрытый спойлер||, `inline code` или блок:\n"
            "```js\nconsole.log('Ramplez ready on Render');\n```"
        ),
        "type": "text",
        "voiceDurationSec": 0,
        "tags": ["welcome", "ramplez"],
        "reactions": {"🚀": [hq_id], "💎": [hq_id]},
        "editHistory": [],
        "scheduledFor": None,
        "expiresAt": None,
        "deletedFor": [],
        "isDeletedGlobal": False,
        "createdAt": now_iso(),
        "updatedAt": now_iso(),
    }
    MESSAGES[welcome_chat_id].append(welcome_msg)

    NOTES[welcome_chat_id].append(
        {
            "noteId": "note_init_1",
            "chatId": welcome_chat_id,
            "authorId": hq_id,
            "kind": "todo",
            "title": "Проверить вход по сид-фразе, QR и 8 тем",
            "body": "Переключи тему в настройках на Ramplez Light / OLED / Cyberpunk",
            "completed": False,
            "priority": "high",
            "updatedAt": now_iso(),
        }
    )


ensure_demo_seed()


def get_current_user():
    uid = session.get("userId")
    if not uid:
        return None
    return USERS_BY_ID.get(uid)


def cleanup_expired_messages():
    now_ts = time.time()
    for chat_id, msgs in list(MESSAGES.items()):
        kept = []
        for m in msgs:
            exp = m.get("expiresAtTs")
            if exp and now_ts >= exp:
                continue
            kept.append(m)
        MESSAGES[chat_id] = kept


def check_antispam(user_id: str, chat: dict, content: str) -> tuple[bool, str]:
    if not chat.get("antiSpamEnabled", True):
        return True, ""
    key = (user_id, chat["chatId"])
    bucket = RATE_BUCKETS[key]
    now_ts = time.time()
    while bucket and now_ts - bucket[0] > 10:
        bucket.popleft()
    bucket.append(now_ts)
    if len(bucket) > 8:
        return False, "Слишком частая отправка (антиспам: >8 сообщений за 10 сек)"
    if len(content) > 4000:
        return False, "Сообщение превышает лимит 4000 символов"
    return True, ""


def get_member_record(chat: dict, user_id: str):
    for m in chat.get("members", []):
        if m["userId"] == user_id:
            return m
    return None


def ensure_user_in_chat(chat: dict, user: dict, role: str = "member"):
    existing = get_member_record(chat, user["userId"])
    if existing:
        return existing
    rec = {
        "userId": user["userId"],
        "username": user["username"],
        "displayName": user["displayName"],
        "role": role,
        "mutedUntil": 0,
        "permissions": {
            "canPin": role in ("owner", "admin"),
            "canDelete": role in ("owner", "admin", "moderator"),
            "canModerate": role in ("owner", "admin"),
            "canChangeSettings": role in ("owner", "admin"),
        },
    }
    chat["members"].append(rec)
    return rec


def simple_translate(text: str, target_lang: str) -> str:
    clean = (text or "").strip()
    low = clean.lower()
    if target_lang == "en":
        if low in DICTIONARY_RU_EN:
            return DICTIONARY_RU_EN[low]
        words = [DICTIONARY_RU_EN.get(w.strip(".,!?"), w) for w in clean.split()]
        return f"[EN] {' '.join(words)}"
    if low in DICTIONARY_EN_RU:
        return DICTIONARY_EN_RU[low]
    words = [DICTIONARY_EN_RU.get(w.strip(".,!?").lower(), w) for w in clean.split()]
    return f"[RU] {' '.join(words)}"


# --- Маршруты страниц ---
@app.route("/health")
def health():
    return jsonify({"ok": True, "service": "ramplez", "status": "awake", "ts": now_iso()})


@app.route("/")
def index():
    if get_current_user():
        return redirect(url_for("chat_page"))
    return redirect(url_for("login_page"))


@app.route("/login")
def login_page():
    return render_template("login.html")


@app.route("/chat")
def chat_page():
    user = get_current_user()
    if not user:
        return redirect(url_for("login_page"))
    return render_template("chat.html", current_user=user)


# --- REST API Авторизации ---
@app.post("/api/auth/register")
def api_register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lstrip("@").lower()
    display_name = (data.get("displayName") or username).strip()
    seed_phrase = (data.get("seedPhrase") or "").strip()
    two_fa_pin = (data.get("twoFactorPin") or "").strip()

    if len(username) < 3 or not username.replace("_", "").isalnum():
        return jsonify({"ok": False, "error": "Никнейм: минимум 3 символа (буквы, цифры, _)"}), 400
    if len(seed_phrase.split()) < 6:
        return jsonify({"ok": False, "error": "Сид-фраза должна содержать минимум 6 слов"}), 400
    if username in USERS:
        return jsonify({"ok": False, "error": "Этот @никнейм уже занят"}), 409

    user_id = f"usr_{uuid.uuid4().hex[:10]}"
    user = {
        "userId": user_id,
        "username": username,
        "displayName": display_name or username,
        "seedHash": hash_value(seed_phrase),
        "twoFactorPinHash": hash_value(two_fa_pin) if two_fa_pin else None,
        "stealthMode": False,
        "status": "online",
        "lastSeen": now_iso(),
        "blockedUsers": [],
        "settings": {
            "theme": "light",
            "fontSize": "md",
            "wallpaper": "clean",
            "compactMode": False,
            "soundEnabled": True,
        },
    }
    USERS[username] = user
    USERS_BY_ID[user_id] = user

    # Добавляем нового пользователя в общий хаб
    lobby = CHATS.get("chat_ramplez_lobby")
    if lobby:
        ensure_user_in_chat(lobby, user, role="member")

    session["userId"] = user_id
    return jsonify({"ok": True, "user": _public_user(user)})


@app.post("/api/auth/login")
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lstrip("@").lower()
    seed_phrase = (data.get("seedPhrase") or "").strip()
    two_fa_pin = (data.get("twoFactorPin") or "").strip()

    user = USERS.get(username)
    if not user or user["seedHash"] != hash_value(seed_phrase):
        return jsonify({"ok": False, "error": "Неверный @никнейм или сид-фраза"}), 401

    if user.get("twoFactorPinHash"):
        if not two_fa_pin or user["twoFactorPinHash"] != hash_value(two_fa_pin):
            return jsonify({"ok": False, "error": "Требуется корректный 2FA PIN-код"}), 401

    user["status"] = "online"
    user["lastSeen"] = now_iso()
    session["userId"] = user["userId"]
    return jsonify({"ok": True, "user": _public_user(user)})


@app.post("/api/auth/qr/init")
def api_qr_init():
    qr_id = f"QR-{secrets.token_hex(4).upper()}"
    QR_SESSIONS[qr_id] = {
        "qrId": qr_id,
        "createdAt": time.time(),
        "approvedByUserId": None,
    }
    return jsonify({"ok": True, "qrSessionId": qr_id, "expiresInSec": 180})


@app.post("/api/auth/qr/approve")
def api_qr_approve():
    user = get_current_user()
    if not user:
        return jsonify({"ok": False, "error": "Сначала войдите в аккаунт"}), 401
    data = request.get_json(silent=True) or {}
    qr_id = (data.get("qrSessionId") or "").strip().upper()
    if qr_id not in QR_SESSIONS:
        return jsonify({"ok": False, "error": "QR-сессия не найдена или истекла"}), 404
    QR_SESSIONS[qr_id]["approvedByUserId"] = user["userId"]
    return jsonify({"ok": True, "approved": True})


@app.post("/api/auth/qr/poll")
def api_qr_poll():
    data = request.get_json(silent=True) or {}
    qr_id = (data.get("qrSessionId") or "").strip().upper()
    qr = QR_SESSIONS.get(qr_id)
    if not qr:
        return jsonify({"ok": False, "error": "QR-сессия не найдена"}), 404
    uid = qr.get("approvedByUserId")
    if uid and uid in USERS_BY_ID:
        user = USERS_BY_ID[uid]
        session["userId"] = user["userId"]
        return jsonify({"ok": True, "status": "approved", "user": _public_user(user)})
    return jsonify({"ok": True, "status": "pending"})


@app.post("/api/auth/logout")
def api_logout():
    user = get_current_user()
    if user:
        user["status"] = "offline"
        user["lastSeen"] = now_iso()
    session.clear()
    return jsonify({"ok": True})


def _public_user(u: dict) -> dict:
    stealth = bool(u.get("stealthMode"))
    return {
        "userId": u["userId"],
        "username": u["username"],
        "displayName": u["displayName"],
        "twoFactorEnabled": bool(u.get("twoFactorPinHash")),
        "stealthMode": stealth,
        "status": "offline" if stealth else u.get("status", "online"),
        "lastSeen": "давно" if stealth else u.get("lastSeen"),
        "blockedUsers": u.get("blockedUsers", []),
        "settings": u.get("settings", {}),
    }


# --- Единый шлюз событий (совместим с Socket.io / event-bus клиентом) ---
@app.post("/api/event")
def api_event():
    user = get_current_user()
    if not user:
        return jsonify({"ok": False, "error": "Не авторизован"}), 401

    cleanup_expired_messages()
    payload = request.get_json(silent=True) or {}
    event_name = payload.get("event")
    data = payload.get("data") or {}

    try:
        result = _dispatch_event(user, event_name, data)
        return jsonify({"ok": True, "event": event_name, "data": result})
    except PermissionError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 403
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"ok": False, "error": f"Внутренняя ошибка: {exc}"}), 500


def _dispatch_event(user: dict, event: str, data: dict):
    uid = user["userId"]

    if event == "system:ping":
        return {"serverTs": now_iso(), "clientTs": data.get("clientTs"), "brand": "Ramplez"}

    if event == "user:syncState":
        user_chats = []
        for c in CHATS.values():
            if any(m["userId"] == uid for m in c["members"]) or c["type"] == "channel":
                msgs = [m for m in MESSAGES[c["chatId"]] if uid not in m.get("deletedFor", []) and not m.get("isDeletedGlobal")]
                last_msg = msgs[-1] if msgs else None
                user_chats.append({
                    **c,
                    "isArchived": uid in c.get("archivedBy", []),
                    "isPinned": uid in c.get("pinnedBy", []),
                    "lastMessage": last_msg,
                })
        return {
            "user": _public_user(user),
            "chats": user_chats,
            "folders": list(FOLDERS[uid].values()),
            "onlineUsers": [_public_user(u) for u in USERS_BY_ID.values() if not u.get("stealthMode")],
        }

    if event == "presence:update":
        if "stealthMode" in data:
            user["stealthMode"] = bool(data["stealthMode"])
        if data.get("status") in ("online", "away", "dnd", "invisible"):
            user["status"] = data["status"]
        user["lastSeen"] = now_iso()
        return {"presence": _public_user(user)}

    if event == "chat:create":
        ctype = data.get("type", "group")
        if ctype not in ("private", "group", "channel", "secret"):
            ctype = "group"
        title = (data.get("title") or "").strip()
        if not title:
            title = "Секретный диалог" if ctype == "secret" else "Новый чат Ramplez"

        chat_id = f"chat_{uuid.uuid4().hex[:10]}"
        ttl = int(data.get("selfDestructSec") or (30 if ctype == "secret" else 0))
        chat = {
            "chatId": chat_id,
            "type": ctype,
            "title": title,
            "description": (data.get("description") or "").strip(),
            "avatarColor": "#234d55",
            "ownerId": uid,
            "members": [],
            "selfDestructSec": max(0, ttl),
            "preventForward": bool(data.get("preventForward") or ctype == "secret"),
            "antiSpamEnabled": data.get("antiSpamEnabled", True) is not False,
            "pinnedMessageIds": [],
            "archivedBy": [],
            "pinnedBy": [],
            "updatedAt": now_iso(),
        }
        ensure_user_in_chat(chat, user, role="owner")

        raw_members = data.get("participantUsernames") or []
        if isinstance(raw_members, str):
            raw_members = [x.strip().lstrip("@").lower() for x in raw_members.split(",") if x.strip()]
        for uname in raw_members:
            target = USERS.get(uname)
            if target and target["userId"] != uid and uid not in target.get("blockedUsers", []):
                ensure_user_in_chat(chat, target, role="member")

        CHATS[chat_id] = chat
        return {"chat": chat}

    if event == "chat:join":
        chat_id = data.get("chatId")
        chat = CHATS.get(chat_id)
        if not chat:
            raise ValueError("Чат не найден")
        if chat["type"] == "channel" and not get_member_record(chat, uid):
            ensure_user_in_chat(chat, user, role="member")
        if not get_member_record(chat, uid):
            raise PermissionError("Нет доступа к чату")
        msgs = [
            m for m in MESSAGES[chat_id]
            if not m.get("parentMessageId")
            and uid not in m.get("deletedFor", [])
            and not m.get("isDeletedGlobal")
            and m["senderId"] not in user.get("blockedUsers", [])
        ]
        return {"chat": chat, "messages": msgs, "notes": NOTES[chat_id]}

    if event == "chat:updateSettings":
        chat = CHATS.get(data.get("chatId"))
        if not chat:
            raise ValueError("Чат не найден")
        rec = get_member_record(chat, uid)
        if not rec or (rec["role"] not in ("owner", "admin") and not rec["permissions"].get("canChangeSettings")):
            raise PermissionError("Недостаточно прав для изменения настроек чата")
        if "title" in data and (data["title"] or "").strip():
            chat["title"] = data["title"].strip()
        if "description" in data:
            chat["description"] = (data["description"] or "").strip()
        if "selfDestructSec" in data:
            chat["selfDestructSec"] = max(0, int(data["selfDestructSec"] or 0))
        if "preventForward" in data:
            chat["preventForward"] = bool(data["preventForward"])
        if "antiSpamEnabled" in data:
            chat["antiSpamEnabled"] = bool(data["antiSpamEnabled"])
        chat["updatedAt"] = now_iso()
        return {"chat": chat}

    if event == "chat:pinMessage":
        chat = CHATS.get(data.get("chatId"))
        if not chat:
            raise ValueError("Чат не найден")
        mid = data.get("messageId")
        unpin = bool(data.get("unpin"))
        pins = chat["pinnedMessageIds"]
        if unpin and mid in pins:
            pins.remove(mid)
        elif not unpin and mid and mid not in pins:
            pins.append(mid)
        return {"chatId": chat["chatId"], "pinnedMessageIds": pins}

    if event == "folder:upsert":
        name = (data.get("name") or "").strip()
        if not name:
            raise ValueError("Название папки обязательно")
        fid = data.get("folderId") or f"fld_{uuid.uuid4().hex[:8]}"
        folder = {
            "folderId": fid,
            "ownerId": uid,
            "name": name,
            "icon": data.get("icon") or "📁",
            "filters": data.get("filters") or {},
            "pinnedChatIds": data.get("pinnedChatIds") or [],
            "order": int(data.get("order") or len(FOLDERS[uid]) + 1),
        }
        FOLDERS[uid][fid] = folder
        return {"folders": list(FOLDERS[uid].values())}

    if event == "folder:delete":
        fid = data.get("folderId")
        FOLDERS[uid].pop(fid, None)
        return {"folders": list(FOLDERS[uid].values())}

    if event == "message:send":
        chat_id = data.get("chatId")
        chat = CHATS.get(chat_id)
        if not chat:
            raise ValueError("Чат не найден")
        rec = get_member_record(chat, uid)
        if not rec:
            raise PermissionError("Вы не состоите в этом чате")
        if rec.get("mutedUntil", 0) > time.time():
            raise PermissionError("Вы временно замучены в этом чате")
        if chat["type"] == "channel" and rec["role"] not in ("owner", "admin"):
            raise PermissionError("В канале писать могут только администраторы")

        content = (data.get("content") or "").strip()
        mtype = data.get("type") or "text"
        if not content and mtype == "text":
            raise ValueError("Пустое сообщение")

        allowed, reason = check_antispam(uid, chat, content)
        if not allowed:
            raise PermissionError(reason)

        ttl_sec = int(data.get("selfDestructSec") or chat.get("selfDestructSec") or 0)
        expires_at_ts = (time.time() + ttl_sec) if ttl_sec > 0 else None

        parent_id = data.get("parentMessageId")
        msg = {
            "messageId": f"msg_{uuid.uuid4().hex[:10]}",
            "chatId": chat_id,
            "senderId": uid,
            "senderUsername": user["username"],
            "senderDisplayName": user["displayName"],
            "parentMessageId": parent_id,
            "threadCount": 0,
            "content": content,
            "type": mtype,
            "voiceDurationSec": int(data.get("voiceDurationSec") or 0),
            "tags": [t.strip().lstrip("#").lower() for t in (data.get("tags") or []) if str(t).strip()],
            "reactions": {},
            "editHistory": [],
            "scheduledFor": data.get("scheduledFor") or None,
            "expiresAt": datetime.fromtimestamp(expires_at_ts, tz=timezone.utc).isoformat() if expires_at_ts else None,
            "expiresAtTs": expires_at_ts,
            "deletedFor": [],
            "isDeletedGlobal": False,
            "createdAt": now_iso(),
            "updatedAt": now_iso(),
        }
        MESSAGES[chat_id].append(msg)
        chat["updatedAt"] = now_iso()

        if parent_id:
            for root in MESSAGES[chat_id]:
                if root["messageId"] == parent_id:
                    root["threadCount"] = int(root.get("threadCount", 0)) + 1
                    break

        return {"tempId": data.get("tempId"), "message": msg, "chatId": chat_id}

    if event == "message:edit":
        chat_id = data.get("chatId")
        mid = data.get("messageId")
        new_text = (data.get("content") or "").strip()
        if not new_text:
            raise ValueError("Текст сообщения не может быть пустым")
        for m in MESSAGES.get(chat_id, []):
            if m["messageId"] == mid:
                if m["senderId"] != uid:
                    raise PermissionError("Редактировать можно только свои сообщения")
                m["editHistory"].append({"content": m["content"], "editedAt": now_iso()})
                m["content"] = new_text
                m["updatedAt"] = now_iso()
                return {"message": m}
        raise ValueError("Сообщение не найдено")

    if event == "message:delete":
        chat_id = data.get("chatId")
        mid = data.get("messageId")
        scope = data.get("scope", "self")
        chat = CHATS.get(chat_id)
        rec = get_member_record(chat, uid) if chat else None
        for m in MESSAGES.get(chat_id, []):
            if m["messageId"] == mid:
                if scope == "global":
                    can_global = m["senderId"] == uid or (
                        rec and (rec["role"] in ("owner", "admin") or rec["permissions"].get("canDelete"))
                    )
                    if not can_global:
                        raise PermissionError("Нет прав на удаление у всех")
                    m["isDeletedGlobal"] = True
                    m["content"] = "Сообщение удалено"
                else:
                    if uid not in m["deletedFor"]:
                        m["deletedFor"].append(uid)
                return {"messageId": mid, "scope": scope}
        raise ValueError("Сообщение не найдено")

    if event == "message:reactionToggle":
        chat_id = data.get("chatId")
        mid = data.get("messageId")
        emoji = (data.get("emoji") or "👍").strip()
        for m in MESSAGES.get(chat_id, []):
            if m["messageId"] == mid:
                users_list = m["reactions"].setdefault(emoji, [])
                if uid in users_list:
                    users_list.remove(uid)
                    if not users_list:
                        m["reactions"].pop(emoji, None)
                else:
                    users_list.append(uid)
                return {"messageId": mid, "reactions": m["reactions"]}
        raise ValueError("Сообщение не найдено")

    if event == "message:tagUpdate":
        chat_id = data.get("chatId")
        mid = data.get("messageId")
        tags = [t.strip().lstrip("#").lower() for t in (data.get("tags") or []) if str(t).strip()]
        for m in MESSAGES.get(chat_id, []):
            if m["messageId"] == mid:
                m["tags"] = tags
                return {"messageId": mid, "tags": tags}
        raise ValueError("Сообщение не найдено")

    if event == "message:translate":
        chat_id = data.get("chatId")
        mid = data.get("messageId")
        target_lang = data.get("targetLang", "en")
        for m in MESSAGES.get(chat_id, []):
            if m["messageId"] == mid:
                return {"messageId": mid, "translated": simple_translate(m["content"], target_lang), "lang": target_lang}
        raise ValueError("Сообщение не найдено")

    if event == "thread:open":
        chat_id = data.get("chatId")
        root_id = data.get("rootMessageId")
        all_msgs = MESSAGES.get(chat_id, [])
        root = next((m for m in all_msgs if m["messageId"] == root_id), None)
        if not root:
            raise ValueError("Корневое сообщение треда не найдено")
        replies = [m for m in all_msgs if m.get("parentMessageId") == root_id and not m.get("isDeletedGlobal")]
        return {"rootMessage": root, "replies": replies}

    if event == "note:list":
        chat_id = data.get("chatId")
        kind = data.get("kind", "all")
        items = NOTES.get(chat_id, [])
        if kind in ("note", "todo"):
            items = [n for n in items if n["kind"] == kind]
        return {"notes": items}

    if event == "note:upsert":
        chat_id = data.get("chatId")
        if chat_id not in CHATS:
            raise ValueError("Чат не найден")
        kind = data.get("kind") if data.get("kind") in ("note", "todo") else "note"
        title = (data.get("title") or "").strip()
        body = (data.get("body") or "").strip()
        if not title and not body:
            raise ValueError("Заполните заголовок или текст заметки/задачи")
        nid = data.get("noteId")
        existing = next((n for n in NOTES[chat_id] if n["noteId"] == nid), None)
        if existing:
            if "title" in data and title:
                existing["title"] = title
            if "body" in data:
                existing["body"] = body
            if "completed" in data:
                existing["completed"] = bool(data["completed"])
            if "priority" in data:
                existing["priority"] = data["priority"]
            existing["updatedAt"] = now_iso()
            return {"note": existing, "notes": NOTES[chat_id]}
        note = {
            "noteId": f"note_{uuid.uuid4().hex[:8]}",
            "chatId": chat_id,
            "authorId": uid,
            "kind": kind,
            "title": title or "Задача",
            "body": body,
            "completed": bool(data.get("completed", False)),
            "priority": data.get("priority") or "normal",
            "updatedAt": now_iso(),
        }
        NOTES[chat_id].insert(0, note)
        return {"note": note, "notes": NOTES[chat_id]}

    if event == "note:delete":
        chat_id = data.get("chatId")
        nid = data.get("noteId")
        NOTES[chat_id] = [n for n in NOTES.get(chat_id, []) if n["noteId"] != nid]
        return {"notes": NOTES[chat_id]}

    if event == "search:global":
        q = (data.get("query") or "").strip().lower()
        scope = data.get("scope", "all")
        found_chats = []
        found_messages = []
        found_notes = []

        if scope in ("all", "chats"):
            for c in CHATS.values():
                if not q or q in c["title"].lower() or q in c.get("description", "").lower():
                    found_chats.append(c)

        if scope in ("all", "messages", "tags"):
            for cid, msgs in MESSAGES.items():
                chat = CHATS.get(cid)
                for m in msgs:
                    if m.get("isDeletedGlobal") or uid in m.get("deletedFor", []):
                        continue
                    in_tags = any(q in t for t in m.get("tags", []))
                    in_text = q in m.get("content", "").lower()
                    if not q or (in_tags if scope == "tags" else (in_text or in_tags)):
                        found_messages.append({**m, "chatTitle": chat["title"] if chat else cid})

        if scope in ("all", "notes"):
            for cid, nlist in NOTES.items():
                for n in nlist:
                    if not q or q in n["title"].lower() or q in n["body"].lower():
                        found_notes.append(n)

        return {"chats": found_chats[:30], "messages": found_messages[:50], "notes": found_notes[:30]}

    if event == "member:roleUpdate":
        chat = CHATS.get(data.get("chatId"))
        if not chat:
            raise ValueError("Чат не найден")
        actor = get_member_record(chat, uid)
        if not actor or actor["role"] != "owner":
            raise PermissionError("Менять роли может только владелец чата")
        target = get_member_record(chat, data.get("targetUserId"))
        if not target:
            raise ValueError("Участник не найден")
        new_role = data.get("role")
        if new_role in ("owner", "admin", "moderator", "member"):
            target["role"] = new_role
            target["permissions"] = {
                "canPin": new_role in ("owner", "admin"),
                "canDelete": new_role in ("owner", "admin", "moderator"),
                "canModerate": new_role in ("owner", "admin"),
                "canChangeSettings": new_role in ("owner", "admin"),
            }
        return {"chat": chat}

    if event == "member:moderate":
        chat = CHATS.get(data.get("chatId"))
        if not chat:
            raise ValueError("Чат не найден")
        actor = get_member_record(chat, uid)
        if not actor or actor["role"] not in ("owner", "admin"):
            raise PermissionError("Недостаточно прав для модерации")
        target_id = data.get("targetUserId")
        action = data.get("action")
        dur = int(data.get("durationSec") or 300)
        target = get_member_record(chat, target_id)
        if action == "mute" and target:
            target["mutedUntil"] = time.time() + max(10, dur)
        elif action == "unmute" and target:
            target["mutedUntil"] = 0
        elif action == "kick":
            chat["members"] = [m for m in chat["members"] if m["userId"] != target_id]
        elif action == "ban":
            chat["members"] = [m for m in chat["members"] if m["userId"] != target_id]
            user["blockedUsers"] = list(set(user.get("blockedUsers", []) + [target_id]))
        return {"chat": chat}

    if event == "privacy:blockUser":
        target_id = data.get("targetUserId")
        block = bool(data.get("block", True))
        blocked = set(user.get("blockedUsers", []))
        if target_id:
            if block:
                blocked.add(target_id)
            else:
                blocked.discard(target_id)
        user["blockedUsers"] = list(blocked)
        return {"blockedUsers": user["blockedUsers"]}

    if event == "settings:updateTheme":
        s = user.setdefault("settings", {})
        if data.get("theme") in DEFAULT_THEMES:
            s["theme"] = data["theme"]
        if data.get("fontSize") in ("sm", "md", "lg", "xl"):
            s["fontSize"] = data["fontSize"]
        if data.get("wallpaper") in ("clean", "grid", "dots", "aurora"):
            s["wallpaper"] = data["wallpaper"]
        if "compactMode" in data:
            s["compactMode"] = bool(data["compactMode"])
        if "soundEnabled" in data:
            s["soundEnabled"] = bool(data["soundEnabled"])
        return {"settings": s}

    if event == "export:chatData":
        chat_id = data.get("chatId")
        chat = CHATS.get(chat_id)
        if not chat:
            raise ValueError("Чат не найден")
        msgs = [m for m in MESSAGES.get(chat_id, []) if not m.get("isDeletedGlobal")]
        return {
            "chat": chat,
            "messages": msgs,
            "notes": NOTES.get(chat_id, []),
            "exportedAt": now_iso(),
        }

    raise ValueError(f"Неизвестное событие: {event}")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
