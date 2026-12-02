import hashlib
import os
import uuid
from datetime import datetime, timezone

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

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "ramplez-simple-secret-key")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

USERS = {}
USERS_BY_ID = {}
CHATS = {}
MESSAGES = {}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_pwd(pwd: str) -> str:
    return hashlib.sha256((pwd or "").strip().encode("utf-8")).hexdigest()


def public_user(user: dict) -> dict:
    return {
        "userId": user["userId"],
        "username": user["username"],
        "displayName": user["displayName"],
        "theme": user.get("theme", "light"),
    }


def seed_data():
    if "ramplez" in USERS:
        return

    bot_id = "usr_ramplez"
    bot = {
        "userId": bot_id,
        "username": "ramplez",
        "displayName": "ramplez",
        "passwordHash": hash_pwd("123456"),
        "theme": "light",
    }
    USERS[bot["username"]] = bot
    USERS_BY_ID[bot_id] = bot

    main_chat_id = "chat_main"
    CHATS[main_chat_id] = {
        "chatId": main_chat_id,
        "title": "Общий чат",
        "subtitle": "Пишем по делу и без лишних заморочек",
        "members": [bot_id],
        "updatedAt": now_iso(),
    }

    MESSAGES[main_chat_id] = [
        {
            "messageId": "msg_1",
            "chatId": main_chat_id,
            "senderId": bot_id,
            "senderUsername": "ramplez",
            "senderName": "ramplez",
            "replyTo": None,
            "content": "Привет! Сделали проще: никаких кодов и лишних кнопок. Просто пишем, ставим реакции и общаемся.",
            "reactions": {"🔥": [bot_id], "👍": [bot_id]},
            "edited": False,
            "createdAt": now_iso(),
        }
    ]


seed_data()


def current_user():
    uid = session.get("userId")
    if not uid:
        return None
    return USERS_BY_ID.get(uid)


@app.route("/sw.js")
def sw():
    resp = send_from_directory("static", "sw.js", mimetype="application/javascript")
    resp.headers["Service-Worker-Allowed"] = "/"
    return resp


@app.route("/manifest.json")
def manifest():
    return send_from_directory("static", "manifest.json", mimetype="application/manifest+json")


@app.route("/health")
def health():
    return jsonify({"ok": True, "service": "ramplez"})


@app.route("/")
def index():
    if current_user():
        return redirect(url_for("chat_page"))
    return redirect(url_for("login_page"))


@app.route("/login")
def login_page():
    return render_template("login.html")


@app.route("/chat")
def chat_page():
    user = current_user()
    if not user:
        return redirect(url_for("login_page"))
    return render_template("chat.html", current_user=public_user(user))


@app.post("/api/register")
def api_register():
    data = request.get_json(silent=True) or {}
    name = (data.get("displayName") or "").strip()
    username = (data.get("username") or "").strip().lstrip("@").lower()
    password = (data.get("password") or "").strip()

    if len(username) < 2 or not username.replace("_", "").isalnum():
        return jsonify({"ok": False, "error": "Никнейм: от 2 символов (буквы, цифры или _)"}), 400
    if len(password) < 3:
        return jsonify({"ok": False, "error": "Пароль: от 3 символов"}), 400
    if username in USERS:
        return jsonify({"ok": False, "error": "Такой @никнейм уже занят"}), 409

    uid = f"usr_{uuid.uuid4().hex[:8]}"
    user = {
        "userId": uid,
        "username": username,
        "displayName": name or username,
        "passwordHash": hash_pwd(password),
        "theme": "light",
    }
    USERS[username] = user
    USERS_BY_ID[uid] = user

    main_chat = CHATS.get("chat_main")
    if main_chat and uid not in main_chat["members"]:
        main_chat["members"].append(uid)

    session["userId"] = uid
    return jsonify({"ok": True, "user": public_user(user)})


@app.post("/api/login")
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lstrip("@").lower()
    password = (data.get("password") or "").strip()

    user = USERS.get(username)
    if not user or user["passwordHash"] != hash_pwd(password):
        return jsonify({"ok": False, "error": "Неверный никнейм или пароль"}), 401

    session["userId"] = user["userId"]
    return jsonify({"ok": True, "user": public_user(user)})


@app.post("/api/logout")
def api_logout():
    session.clear()
    return jsonify({"ok": True})


@app.get("/api/state")
def api_state():
    user = current_user()
    if not user:
        return jsonify({"ok": False, "error": "Войдите в аккаунт"}), 401

    uid = user["userId"]
    chat_id = request.args.get("chatId") or "chat_main"
    search = (request.args.get("q") or "").strip().lower()

    user_chats = []
    for c in CHATS.values():
        if uid in c["members"] or c["chatId"] == "chat_main":
            if search and search not in c["title"].lower():
                continue
            msgs = MESSAGES.get(c["chatId"], [])
            last = msgs[-1] if msgs else None
            user_chats.append({
                "chatId": c["chatId"],
                "title": c["title"],
                "subtitle": c["subtitle"],
                "membersCount": len(c["members"]),
                "lastMessage": last["content"] if last else "Пока тишина",
            })

    if chat_id not in CHATS:
        chat_id = user_chats[0]["chatId"] if user_chats else "chat_main"

    active_chat = CHATS.get(chat_id)
    chat_msgs = MESSAGES.get(chat_id, [])
    if search:
        chat_msgs = [m for m in chat_msgs if search in m["content"].lower() or search in m["senderName"].lower()]

    return jsonify({
        "ok": True,
        "user": public_user(user),
        "chats": user_chats,
        "activeChat": active_chat,
        "messages": chat_msgs,
    })


@app.post("/api/chats/create")
def api_create_chat():
    user = current_user()
    if not user:
        return jsonify({"ok": False, "error": "Войдите в аккаунт"}), 401

    data = request.get_json(silent=True) or {}
    title = (data.get("title") or "").strip()
    target_username = (data.get("username") or "").strip().lstrip("@").lower()

    members = [user["userId"]]
    target_user = USERS.get(target_username)
    if target_user and target_user["userId"] not in members:
        members.append(target_user["userId"])

    if not title:
        title = target_user["displayName"] if target_user else "Новый чат"

    cid = f"chat_{uuid.uuid4().hex[:8]}"
    chat = {
        "chatId": cid,
        "title": title,
        "subtitle": f"Участников: {len(members)}",
        "members": members,
        "updatedAt": now_iso(),
    }
    CHATS[cid] = chat
    MESSAGES[cid] = []
    return jsonify({"ok": True, "chat": chat})


@app.post("/api/messages/send")
def api_send_message():
    user = current_user()
    if not user:
        return jsonify({"ok": False, "error": "Войдите в аккаунт"}), 401

    data = request.get_json(silent=True) or {}
    chat_id = data.get("chatId") or "chat_main"
    content = (data.get("content") or "").strip()
    reply_to = data.get("replyTo")

    if chat_id not in CHATS:
        return jsonify({"ok": False, "error": "Чат не найден"}), 404
    if not content:
        return jsonify({"ok": False, "error": "Напишите сообщение"}), 400

    chat = CHATS[chat_id]
    if user["userId"] not in chat["members"]:
        chat["members"].append(user["userId"])

    msg = {
        "messageId": f"msg_{uuid.uuid4().hex[:8]}",
        "chatId": chat_id,
        "senderId": user["userId"],
        "senderUsername": user["username"],
        "senderName": user["displayName"],
        "replyTo": reply_to,
        "content": content,
        "reactions": {},
        "edited": False,
        "createdAt": now_iso(),
    }
    MESSAGES.setdefault(chat_id, []).append(msg)
    chat["updatedAt"] = now_iso()
    return jsonify({"ok": True, "message": msg})


@app.post("/api/messages/edit")
def api_edit_message():
    user = current_user()
    if not user:
        return jsonify({"ok": False, "error": "Войдите в аккаунт"}), 401

    data = request.get_json(silent=True) or {}
    chat_id = data.get("chatId") or "chat_main"
    mid = data.get("messageId")
    content = (data.get("content") or "").strip()

    for m in MESSAGES.get(chat_id, []):
        if m["messageId"] == mid:
            if m["senderId"] != user["userId"]:
                return jsonify({"ok": False, "error": "Можно менять только свои сообщения"}), 403
            if content:
                m["content"] = content
                m["edited"] = True
            return jsonify({"ok": True, "message": m})

    return jsonify({"ok": False, "error": "Сообщение не найдено"}), 404


@app.post("/api/messages/delete")
def api_delete_message():
    user = current_user()
    if not user:
        return jsonify({"ok": False, "error": "Войдите в аккаунт"}), 401

    data = request.get_json(silent=True) or {}
    chat_id = data.get("chatId") or "chat_main"
    mid = data.get("messageId")

    msgs = MESSAGES.get(chat_id, [])
    for idx, m in enumerate(msgs):
        if m["messageId"] == mid:
            if m["senderId"] != user["userId"]:
                return jsonify({"ok": False, "error": "Можно удалять только свои сообщения"}), 403
            msgs.pop(idx)
            return jsonify({"ok": True})

    return jsonify({"ok": False, "error": "Сообщение не найдено"}), 404


@app.post("/api/messages/react")
def api_react_message():
    user = current_user()
    if not user:
        return jsonify({"ok": False, "error": "Войдите в аккаунт"}), 401

    data = request.get_json(silent=True) or {}
    chat_id = data.get("chatId") or "chat_main"
    mid = data.get("messageId")
    emoji = (data.get("emoji") or "👍").strip()
    uid = user["userId"]

    for m in MESSAGES.get(chat_id, []):
        if m["messageId"] == mid:
            users = m["reactions"].setdefault(emoji, [])
            if uid in users:
                users.remove(uid)
                if not users:
                    m["reactions"].pop(emoji, None)
            else:
                users.append(uid)
            return jsonify({"ok": True, "reactions": m["reactions"]})

    return jsonify({"ok": False, "error": "Сообщение не найдено"}), 404


@app.post("/api/theme")
def api_theme():
    user = current_user()
    if not user:
        return jsonify({"ok": False, "error": "Войдите в аккаунт"}), 401

    data = request.get_json(silent=True) or {}
    theme = data.get("theme")
    if theme in ("light", "dark", "mint"):
        user["theme"] = theme
    return jsonify({"ok": True, "theme": user["theme"]})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
