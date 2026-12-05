import base64, io, json, os, re, sqlite3, threading, time
from flask import (Flask, request, session, jsonify, render_template, redirect,
                   send_file, send_from_directory, render_template_string)
from flask_socketio import SocketIO, join_room, emit
from werkzeug.security import generate_password_hash, check_password_hash

try:
    from pywebpush import webpush, WebPushException
except Exception:  # без библиотеки всё работает, просто без push
    webpush = None
    WebPushException = Exception

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32)
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024
MAX_FILE = 10 * 1024 * 1024
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")
DB = os.environ.get("DB_PATH", "ramplez.db")
USER_RE = re.compile(r"^[a-z0-9_]{3,20}$")
ADMIN_USERNAME = (os.environ.get("ADMIN_USERNAME") or "ramplez").strip().lower()
PENDING = {}  # звонки, которые пришли, пока человек был не в сети


def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


with db() as c:
    c.execute("""CREATE TABLE IF NOT EXISTS users(
        username TEXT PRIMARY KEY, name TEXT, pw TEXT, bio TEXT DEFAULT '', av INTEGER DEFAULT 0)""")
    for col in ("bio TEXT DEFAULT ''", "av INTEGER DEFAULT 0", "accent TEXT DEFAULT '#2f6672'"):
        try:
            c.execute("ALTER TABLE users ADD COLUMN " + col)
        except sqlite3.OperationalError:
            pass
    c.execute("""CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT, receiver TEXT, text TEXT, ts INTEGER,
        kind TEXT, file_id INTEGER, mime TEXT)""")
    for col in ("kind TEXT", "file_id INTEGER", "mime TEXT"):
        try:
            c.execute("ALTER TABLE messages ADD COLUMN " + col)
        except sqlite3.OperationalError:
            pass
    c.execute("CREATE TABLE IF NOT EXISTS contacts(owner TEXT, username TEXT, alias TEXT, PRIMARY KEY(owner, username))")
    c.execute("CREATE TABLE IF NOT EXISTS blocks(owner TEXT, username TEXT, PRIMARY KEY(owner, username))")
    c.execute("CREATE TABLE IF NOT EXISTS chat_groups(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, owner TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS members(gid INTEGER, username TEXT, PRIMARY KEY(gid, username))")
    c.execute("CREATE TABLE IF NOT EXISTS reads(username TEXT, chat TEXT, last_id INTEGER, PRIMARY KEY(username, chat))")
    c.execute("CREATE TABLE IF NOT EXISTS cleared(owner TEXT, chat TEXT, last_id INTEGER, PRIMARY KEY(owner, chat))")
    c.execute("""CREATE TABLE IF NOT EXISTS files(
        id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT, chat TEXT, name TEXT, mime TEXT, data BLOB)""")
    c.execute("CREATE TABLE IF NOT EXISTS avatars(username TEXT PRIMARY KEY, mime TEXT, data BLOB)")
    c.execute("CREATE TABLE IF NOT EXISTS push_subs(endpoint TEXT PRIMARY KEY, username TEXT, sub TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT)")
    c.execute("""CREATE TABLE IF NOT EXISTS user_bans(
        username TEXT PRIMARY KEY, reason TEXT DEFAULT '', created_by TEXT NOT NULL,
        created_at INTEGER NOT NULL, expires_at INTEGER)""")
    c.execute("""CREATE TABLE IF NOT EXISTS admin_audit(
        id INTEGER PRIMARY KEY AUTOINCREMENT, admin TEXT NOT NULL, action TEXT NOT NULL,
        target TEXT NOT NULL, details TEXT DEFAULT '', ts INTEGER NOT NULL)""")
    for col in ("reply_to INTEGER", "edited INTEGER DEFAULT 0", "deleted INTEGER DEFAULT 0"):
        try: c.execute("ALTER TABLE messages ADD COLUMN " + col)
        except sqlite3.OperationalError: pass
    c.execute("CREATE TABLE IF NOT EXISTS reactions(message_id INTEGER, username TEXT, emoji TEXT, PRIMARY KEY(message_id, username, emoji))")
    c.execute("CREATE TABLE IF NOT EXISTS pins(chat TEXT, message_id INTEGER, owner TEXT, ts INTEGER, PRIMARY KEY(chat,message_id,owner))")
    # Indexes speed up loading direct and group conversations without changing stored data.
    c.execute("CREATE INDEX IF NOT EXISTS idx_messages_sender_receiver_id ON messages(sender, receiver, id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_messages_receiver_id ON messages(receiver, id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_messages_receiver_sender_id ON messages(receiver, sender, id)")

MSG_COLS = "id, sender, receiver, text, ts, kind, file_id, mime, reply_to, edited, deleted"


# ---------------------------------------------------------------- helpers
def me():
    return session.get("u")


def exists(u):
    with db() as c:
        return c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone() is not None


def is_admin(u=None):
    return bool(u and u == ADMIN_USERNAME)


def active_ban(c, u):
    row = c.execute("SELECT * FROM user_bans WHERE username=?", (u,)).fetchone()
    if not row:
        return None
    if row["expires_at"] is not None and row["expires_at"] <= int(time.time()):
        c.execute("DELETE FROM user_bans WHERE username=?", (u,))
        return None
    return row


@app.before_request
def enforce_account_ban():
    u = me()
    if not u or request.endpoint in ("login_page", "login", "register", "logout", "static", "sw", "index", "ban_status"):
        return None
    with db() as c:
        ban = active_ban(c, u)
    if ban:
        if request.path.startswith("/api/"):
            return jsonify(ok=False, banned=True, error="Аккаунт заблокирован", reason=ban["reason"] or "Не указана", expires_at=ban["expires_at"]), 403
        return redirect("/")
    return None


def parse_gid(k):
    return int(k[2:]) if re.fullmatch(r"g:\d+", k or "") else None


def is_member(c, gid, u):
    return c.execute("SELECT 1 FROM members WHERE gid=? AND username=?", (gid, u)).fetchone() is not None


def members_of(c, gid):
    return [r["username"] for r in c.execute("SELECT username FROM members WHERE gid=?", (gid,))]


def is_blocked(c, owner, u):
    return c.execute("SELECT 1 FROM blocks WHERE owner=? AND username=?", (owner, u)).fetchone() is not None


def cleared(c, m, k):
    r = c.execute("SELECT last_id FROM cleared WHERE owner=? AND chat=?", (m, k)).fetchone()
    return r["last_id"] if r else 0


def display(c, owner, u):
    r = c.execute("SELECT alias FROM contacts WHERE owner=? AND username=?", (owner, u)).fetchone()
    if r and r["alias"]:
        return r["alias"]
    r = c.execute("SELECT name FROM users WHERE username=?", (u,)).fetchone()
    return r["name"] if r else u


def av_of(c, u):
    r = c.execute("SELECT av FROM users WHERE username=?", (u,)).fetchone()
    return (r["av"] or 0) if r else 0


def unread(c, m, k, group):
    r = c.execute("SELECT last_id FROM reads WHERE username=? AND chat=?", (m, k)).fetchone()
    lr = max(r["last_id"] if r else 0, cleared(c, m, k))
    if group:
        q = "SELECT COUNT(*) FROM messages WHERE receiver=? AND sender!=? AND id>?"
    else:
        q = "SELECT COUNT(*) FROM messages WHERE sender=? AND receiver=? AND id>?"
    return c.execute(q, (k, m, lr)).fetchone()[0]


# ---------------------------------------------------------------- push-уведомления
def vapid_keys():
    pub, priv = os.environ.get("VAPID_PUBLIC_KEY"), os.environ.get("VAPID_PRIVATE_KEY")
    if pub and priv:
        return pub, priv
    try:
        with db() as c:
            r = {x["k"]: x["v"] for x in c.execute("SELECT k, v FROM kv WHERE k IN ('vapid_pub','vapid_priv')")}
            if len(r) == 2:
                return r["vapid_pub"], r["vapid_priv"]
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives import serialization
            key = ec.generate_private_key(ec.SECP256R1())
            priv = base64.urlsafe_b64encode(
                key.private_numbers().private_value.to_bytes(32, "big")).rstrip(b"=").decode()
            pub = base64.urlsafe_b64encode(key.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)).rstrip(b"=").decode()
            c.execute("INSERT OR REPLACE INTO kv VALUES('vapid_pub',?)", (pub,))
            c.execute("INSERT OR REPLACE INTO kv VALUES('vapid_priv',?)", (priv,))
            return pub, priv
    except Exception:
        return None, None


def push_to(users, payload):
    if webpush is None:
        return
    _, priv = vapid_keys()
    if not priv:
        return
    with db() as c:
        subs = []
        for u in users:
            subs += [(r["endpoint"], r["sub"]) for r in
                     c.execute("SELECT endpoint, sub FROM push_subs WHERE username=?", (u,))]
    if not subs:
        return
    subject = os.environ.get("VAPID_SUBJECT", "mailto:admin@ramplez.onrender.com")

    def run():
        dead = []
        for ep, s in subs:
            try:
                webpush(subscription_info=json.loads(s), data=json.dumps(payload),
                        vapid_private_key=priv, vapid_claims={"sub": subject}, ttl=120)
            except WebPushException as e:
                code = getattr(getattr(e, "response", None), "status_code", None)
                if code in (404, 410):
                    dead.append(ep)
            except Exception:
                pass
        if dead:
            with db() as c:
                for ep in dead:
                    c.execute("DELETE FROM push_subs WHERE endpoint=?", (ep,))

    threading.Thread(target=run, daemon=True).start()


# ---------------------------------------------------------------- отправка сообщений
def deliver(m, to, text, kind="text", mime=None, data=None, fname=None, reply_to=None):
    """Сохраняет сообщение и рассылает его. Возвращает None или текст ошибки."""
    ts = int(time.time())
    out, pushes = [], []
    with db() as c:
        gid = parse_gid(to)
        gname = None
        if gid is not None:
            if not is_member(c, gid, m):
                return "Нет доступа"
            recipients = members_of(c, gid)
            gname = c.execute("SELECT name FROM chat_groups WHERE id=?", (gid,)).fetchone()["name"]
        else:
            if not c.execute("SELECT 1 FROM users WHERE username=?", (to,)).fetchone():
                return "Пользователь не найден"
            if is_blocked(c, to, m) or is_blocked(c, m, to):
                return "blocked"
            recipients = [m] if to == m else [m, to]
        fid = None
        if data is not None:
            fid = c.execute("INSERT INTO files(owner, chat, name, mime, data) VALUES(?,?,?,?,?)",
                            (m, to, fname, mime, data)).lastrowid
        if reply_to:
            rr = c.execute("SELECT id FROM messages WHERE id=?", (int(reply_to),)).fetchone()
            if not rr: reply_to = None
        mid = c.execute("INSERT INTO messages(sender, receiver, text, ts, kind, file_id, mime, reply_to) VALUES(?,?,?,?,?,?,?,?)",
                        (m, to, text, ts, kind, fid, mime, reply_to)).lastrowid
        reply_info = None
        if reply_to:
            rr = c.execute("SELECT id,sender,text,deleted FROM messages WHERE id=?", (reply_to,)).fetchone()
            if rr:
                reply_info = {"id": rr["id"], "sender": rr["sender"], "text": "Сообщение удалено" if rr["deleted"] else (rr["text"] or "")[:160]}
        for u in recipients:
            nm = display(c, u, m)
            out.append((u, {"id": mid, "sender": m, "receiver": to, "text": text, "ts": ts,
                            "kind": kind, "file_id": fid, "mime": mime, "reply_to": reply_to, "reply": reply_info, "name": nm}))
            if u != m:
                key = to if gname else m
                pushes.append((u, {"kind": "msg", "title": gname or nm,
                                   "body": ((nm + ": ") if gname else "") + text[:140],
                                   "tag": key, "url": "/?open=" + key}))
    for u, p in out:
        socketio.emit("message", p, room=u)
    for u, p in pushes:
        push_to([u], p)
    return None


# ---------------------------------------------------------------- message feature helpers
def chat_recipients(c, chat, sender):
    gid = parse_gid(chat)
    if gid is not None:
        return members_of(c, gid) if is_member(c, gid, sender) else []
    return [sender, chat] if exists(chat) else [sender]

def decorate_messages(c, rows, chat, viewer):
    items = [dict(r) for r in rows]
    ids = [x["id"] for x in items]
    if not ids: return items
    marks = ",".join("?" for _ in ids)
    reacts = {}
    for r in c.execute(f"SELECT message_id, emoji, COUNT(*) n, MAX(CASE WHEN username=? THEN 1 ELSE 0 END) mine FROM reactions WHERE message_id IN ({marks}) GROUP BY message_id,emoji", [viewer]+ids):
        reacts.setdefault(r["message_id"], []).append({"emoji":r["emoji"],"count":r["n"],"mine":bool(r["mine"])})
    pins = {r["message_id"] for r in c.execute(f"SELECT message_id FROM pins WHERE chat=? AND owner=? AND message_id IN ({marks})", [chat,viewer]+ids)}
    for x in items:
        x["reactions"] = reacts.get(x["id"], [])
        x["pinned"] = x["id"] in pins
        if x.get("deleted"):
            x["text"] = "Сообщение удалено"
            x["kind"] = "text"; x["file_id"] = None
        if x.get("reply_to"):
            rr = c.execute("SELECT id,sender,text,deleted FROM messages WHERE id=?", (x["reply_to"],)).fetchone()
            x["reply"] = ({"id":rr["id"],"sender":rr["sender"],"text":"Сообщение удалено" if rr["deleted"] else rr["text"][:160]} if rr else None)
    return items

def can_access_message(c, mid, user):
    r = c.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not r: return None
    gid = parse_gid(r["receiver"])
    if gid is not None:
        if not is_member(c,gid,user): return None
    elif user not in (r["sender"],r["receiver"]): return None
    return r

# ---------------------------------------------------------------- страницы
@app.route("/")
def index():
    if not me():
        return redirect("/login")
    with db() as c:
        r = c.execute("SELECT name, av FROM users WHERE username=?", (me(),)).fetchone()
    if not r:
        session.clear()
        return redirect("/login")
    with db() as c:
        ban = active_ban(c, me())
        ban_info = ({"reason": ban["reason"] or "Причина не указана", "expires_at": ban["expires_at"]} if ban else None)
    return render_template("chat.html", username=me(), name=r["name"], av=r["av"] or 0, ban_info=ban_info)


@app.route("/api/ban_status")
def ban_status():
    if not me():
        return jsonify(ok=False), 401
    with db() as c:
        ban = active_ban(c, me())
        if not ban:
            return jsonify(ok=True, banned=False)
        return jsonify(ok=True, banned=True, reason=ban["reason"] or "Причина не указана", expires_at=ban["expires_at"])


@app.route("/login")
def login_page():
    if me():
        return redirect("/")
    return render_template("login.html")


@app.route("/sw.js")
def sw():
    r = send_from_directory(app.static_folder, "sw.js")
    r.headers["Service-Worker-Allowed"] = "/"
    r.headers["Cache-Control"] = "no-cache"
    return r


# ---------------------------------------------------------------- аккаунт
@app.route("/api/check")
def check():
    u = request.args.get("u", "").strip().lower()
    valid = bool(USER_RE.match(u))
    return jsonify(valid=valid, free=valid and not exists(u), same=(u == me()))


@app.route("/api/register", methods=["POST"])
def register():
    d = request.get_json(force=True)
    u = (d.get("username") or "").strip().lower()
    name = (d.get("name") or "").strip()[:40] or u
    pw = d.get("password") or ""
    if not USER_RE.match(u):
        return jsonify(ok=False, error="Юзернейм: 3–20 символов, a-z, 0-9, _")
    if len(pw) < 6:
        return jsonify(ok=False, error="Пароль минимум 6 символов")
    if exists(u):
        return jsonify(ok=False, error="Юзернейм занят")
    with db() as c:
        c.execute("INSERT INTO users(username, name, pw) VALUES(?,?,?)", (u, name, generate_password_hash(pw)))
    session["u"] = u
    return jsonify(ok=True)


@app.route("/api/login", methods=["POST"])
def login():
    d = request.get_json(force=True)
    u = (d.get("username") or "").strip().lower()
    with db() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
    if not row or not check_password_hash(row["pw"], d.get("password") or ""):
        return jsonify(ok=False, error="Неверный юзернейм или пароль")
    session["u"] = u
    with db() as c:
        ban = active_ban(c, u)
    if ban:
        return jsonify(ok=True, banned=True, reason=ban["reason"] or "Причина не указана", expires_at=ban["expires_at"])
    return jsonify(ok=True)


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify(ok=True)


@app.route("/api/me")
def api_me():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    with db() as c:
        r = c.execute("SELECT name, bio, av, accent FROM users WHERE username=?", (m,)).fetchone()
    return jsonify(ok=True, username=m, name=r["name"], bio=r["bio"] or "", av=r["av"] or 0, accent=r["accent"] or "#2f6672")


@app.route("/api/profile", methods=["POST"])
def profile():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    d = request.get_json(force=True)
    name = (d.get("name") or "").strip()[:40] or m
    bio = (d.get("bio") or "").strip()[:200]
    accent = (d.get("accent") or "#2f6672").strip()
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", accent): accent = "#2f6672"
    with db() as c:
        c.execute("UPDATE users SET name=?, bio=?, accent=? WHERE username=?", (name, bio, accent, m))
    return jsonify(ok=True)


@app.route("/api/avatar", methods=["POST"])
def set_avatar():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    f = request.files.get("file")
    data = f.read() if f else b""
    mime = (f.mimetype if f else "") or ""
    if not data or len(data) > 600 * 1024 or mime not in ("image/jpeg", "image/png", "image/webp"):
        return jsonify(ok=False, error="Нужна картинка JPG/PNG/WebP")
    av = int(time.time())
    with db() as c:
        c.execute("INSERT OR REPLACE INTO avatars VALUES(?,?,?)", (m, mime, data))
        c.execute("UPDATE users SET av=? WHERE username=?", (av, m))
    return jsonify(ok=True, av=av)


@app.route("/api/avatar/delete", methods=["POST"])
def del_avatar():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    with db() as c:
        c.execute("DELETE FROM avatars WHERE username=?", (m,))
        c.execute("UPDATE users SET av=0 WHERE username=?", (m,))
    return jsonify(ok=True)


@app.route("/avatar/<u>")
def avatar(u):
    if not me():
        return "", 401
    with db() as c:
        r = c.execute("SELECT mime, data FROM avatars WHERE username=?", (u.lower(),)).fetchone()
    if not r:
        return "", 404
    resp = send_file(io.BytesIO(r["data"]), mimetype=r["mime"], conditional=True)
    resp.headers["Cache-Control"] = "private, max-age=31536000"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.route("/api/username", methods=["POST"])
def change_username():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    new = (request.get_json(force=True).get("username") or "").strip().lower()
    if is_admin(m) and new != ADMIN_USERNAME:
        return jsonify(ok=False, error="Юзернейм главного аккаунта создателя нельзя менять")
    if not USER_RE.match(new):
        return jsonify(ok=False, error="Юзернейм: 3–20 символов, a-z, 0-9, _")
    if new == m:
        return jsonify(ok=True)
    if exists(new):
        return jsonify(ok=False, error="Юзернейм занят")
    with db() as c:
        c.execute("UPDATE users SET username=? WHERE username=?", (new, m))
        for tbl, col in (("messages", "sender"), ("messages", "receiver"), ("contacts", "owner"),
                         ("contacts", "username"), ("blocks", "owner"), ("blocks", "username"),
                         ("members", "username"), ("reads", "username"), ("reads", "chat"),
                         ("cleared", "owner"), ("cleared", "chat"), ("files", "owner"),
                         ("files", "chat"), ("avatars", "username"), ("push_subs", "username"),
                         ("chat_groups", "owner")):
            c.execute("UPDATE OR REPLACE %s SET %s=? WHERE %s=?" % (tbl, col, col), (new, m))
    session["u"] = new
    return jsonify(ok=True)


@app.route("/api/delete_account", methods=["POST"])
def delete_account():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    if is_admin(m):
        return jsonify(ok=False, error="Главный аккаунт создателя нельзя удалить")
    pw = request.get_json(force=True).get("password") or ""
    with db() as c:
        row = c.execute("SELECT pw FROM users WHERE username=?", (m,)).fetchone()
        if not row or not check_password_hash(row["pw"], pw):
            return jsonify(ok=False, error="Неверный пароль")
        peers = {r["k"] for r in c.execute(
            "SELECT CASE WHEN sender=? THEN receiver ELSE sender END AS k FROM messages "
            "WHERE (sender=? OR receiver=?) AND receiver NOT LIKE 'g:%'", (m, m, m))}
        gids = [r["gid"] for r in c.execute("SELECT gid FROM members WHERE username=?", (m,))]
        c.execute("DELETE FROM members WHERE username=?", (m,))
        notify = set(peers)
        for gid in gids:
            mem = members_of(c, gid)
            key = "g:%d" % gid
            if not mem:
                c.execute("DELETE FROM chat_groups WHERE id=?", (gid,))
                c.execute("DELETE FROM messages WHERE receiver=?", (key,))
                c.execute("DELETE FROM files WHERE chat=?", (key,))
            else:
                notify.update(mem)
                g = c.execute("SELECT owner FROM chat_groups WHERE id=?", (gid,)).fetchone()
                if g and g["owner"] == m:
                    c.execute("UPDATE chat_groups SET owner=? WHERE id=?", (mem[0], gid))
        c.execute("DELETE FROM files WHERE owner=? OR chat=?", (m, m))
        c.execute("DELETE FROM messages WHERE sender=? OR receiver=?", (m, m))
        c.execute("DELETE FROM contacts WHERE owner=? OR username=?", (m, m))
        c.execute("DELETE FROM blocks WHERE owner=? OR username=?", (m, m))
        c.execute("DELETE FROM reads WHERE username=? OR chat=?", (m, m))
        c.execute("DELETE FROM cleared WHERE owner=? OR chat=?", (m, m))
        c.execute("DELETE FROM avatars WHERE username=?", (m,))
        c.execute("DELETE FROM push_subs WHERE username=?", (m,))
        c.execute("DELETE FROM users WHERE username=?", (m,))
    session.clear()
    for u in notify:
        socketio.emit("refresh", {}, room=u)
    return jsonify(ok=True)


@app.route("/api/vapid")
def api_vapid():
    pub, _ = vapid_keys()
    return jsonify(key=pub)


@app.route("/api/push/subscribe", methods=["POST"])
def push_subscribe():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    sub = request.get_json(force=True).get("sub") or {}
    ep = sub.get("endpoint")
    if not ep:
        return jsonify(ok=False)
    with db() as c:
        c.execute("INSERT OR REPLACE INTO push_subs VALUES(?,?,?)", (ep, m, json.dumps(sub)))
    return jsonify(ok=True)


# ---------------------------------------------------------------- чаты
@app.route("/api/search")
def search():
    m = me()
    if not m:
        return jsonify([]), 401
    q = request.args.get("q", "").strip().lower().lstrip("@")
    if not q:
        return jsonify([])
    with db() as c:
        rows = c.execute("SELECT username FROM users WHERE username LIKE ? AND username!=? LIMIT 15",
                         (q + "%", m)).fetchall()
        out = [{"username": r["username"], "name": display(c, m, r["username"]),
                "av": av_of(c, r["username"])} for r in rows]
    return jsonify(out)


@app.route("/api/chats")
def chats():
    m = me()
    if not m:
        return jsonify([]), 401
    out = []
    with db() as c:
        rows = c.execute("""
            SELECT CASE WHEN sender=? THEN receiver ELSE sender END AS k, MAX(id) AS mid
            FROM messages WHERE receiver NOT LIKE 'g:%' AND (sender=? OR receiver=?)
            GROUP BY k""", (m, m, m)).fetchall()
        for r in rows:
            k = r["k"]
            if r["mid"] <= cleared(c, m, k):
                continue
            last = c.execute("SELECT text, ts FROM messages WHERE id=?", (r["mid"],)).fetchone()
            out.append({"key": k, "type": "dm", "name": display(c, m, k), "av": av_of(c, k),
                        "text": last["text"], "ts": last["ts"],
                        "unread": unread(c, m, k, False), "mid": r["mid"]})
        for g in c.execute("""SELECT g.id, g.name FROM chat_groups g
                              JOIN members mb ON mb.gid=g.id WHERE mb.username=?""", (m,)).fetchall():
            k = "g:%d" % g["id"]
            last = c.execute("SELECT id, text, ts FROM messages WHERE receiver=? ORDER BY id DESC LIMIT 1",
                             (k,)).fetchone()
            out.append({"key": k, "type": "group", "name": g["name"], "av": 0,
                        "text": last["text"] if last else "", "ts": last["ts"] if last else 0,
                        "unread": unread(c, m, k, True), "mid": last["id"] if last else 0})
    out.sort(key=lambda x: -x["mid"])
    return jsonify(out)


@app.route("/api/messages/<path:k>")
def messages(k):
    m = me()
    if not m:
        return jsonify([]), 401
    k = k.lower()
    with db() as c:
        gid = parse_gid(k)
        if gid is not None:
            if not is_member(c, gid, m):
                return jsonify([]), 403
            rows = c.execute("SELECT * FROM (SELECT " + MSG_COLS + """ FROM messages
                WHERE receiver=? ORDER BY id DESC LIMIT 500) ORDER BY id""", (k,)).fetchall()
            out = decorate_messages(c, rows, k, m)
            for x in out: x["name"] = display(c, m, x["sender"]) if x["sender"] else ""
            return jsonify(out)
        rows = c.execute("SELECT * FROM (SELECT " + MSG_COLS + """ FROM messages
            WHERE id>? AND ((sender=? AND receiver=?) OR (sender=? AND receiver=?))
            ORDER BY id DESC LIMIT 500) ORDER BY id""", (cleared(c, m, k), m, k, k, m)).fetchall()
    return jsonify(decorate_messages(c, rows, k, m))


@app.route("/api/read/<path:k>", methods=["POST"])
def mark_read(k):
    m = me()
    if not m:
        return jsonify(ok=False), 401
    k = k.lower()
    with db() as c:
        if parse_gid(k) is not None:
            mid = c.execute("SELECT MAX(id) FROM messages WHERE receiver=?", (k,)).fetchone()[0]
        else:
            mid = c.execute("""SELECT MAX(id) FROM messages
                WHERE (sender=? AND receiver=?) OR (sender=? AND receiver=?)""", (m, k, k, m)).fetchone()[0]
        if mid:
            c.execute("INSERT OR REPLACE INTO reads VALUES(?,?,?)", (m, k, mid))
    return jsonify(ok=True)


@app.route("/api/clear/<path:k>", methods=["POST"])
def clear_chat(k):
    m = me()
    if not m:
        return jsonify(ok=False), 401
    k = k.lower()
    if parse_gid(k) is not None:
        return jsonify(ok=False)
    with db() as c:
        mid = c.execute("""SELECT MAX(id) FROM messages
            WHERE (sender=? AND receiver=?) OR (sender=? AND receiver=?)""", (m, k, k, m)).fetchone()[0]
        if mid:
            c.execute("INSERT OR REPLACE INTO cleared VALUES(?,?,?)", (m, k, mid))
    return jsonify(ok=True)


@app.route("/api/peer/<u>")
def peer(u):
    m = me()
    if not m:
        return jsonify(ok=False), 401
    u = u.lower()
    with db() as c:
        r = c.execute("SELECT name, bio, av, accent FROM users WHERE username=?", (u,)).fetchone()
        if not r:
            return jsonify(ok=False), 404
        saved = c.execute("SELECT 1 FROM contacts WHERE owner=? AND username=?", (m, u)).fetchone() is not None
        return jsonify(ok=True, username=u, real=r["name"], name=display(c, m, u), saved=saved,
                       bio=r["bio"] or "", av=r["av"] or 0, accent=r["accent"] or "#2f6672",
                       blocked=is_blocked(c, m, u), blocked_me=is_blocked(c, u, m))


@app.route("/api/contacts", methods=["GET", "POST"])
def contacts():
    m = me()
    if not m:
        return jsonify([]), 401
    with db() as c:
        if request.method == "POST":
            d = request.get_json(force=True)
            u = (d.get("username") or "").lower()
            alias = (d.get("alias") or "").strip()[:40]
            if u == m or not c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
                return jsonify(ok=False)
            c.execute("INSERT OR REPLACE INTO contacts VALUES(?,?,?)", (m, u, alias))
            return jsonify(ok=True)
        rows = c.execute("SELECT username FROM contacts WHERE owner=?", (m,)).fetchall()
        out = [{"username": r["username"], "name": display(c, m, r["username"]),
                "av": av_of(c, r["username"])} for r in rows]
    out.sort(key=lambda x: x["name"].lower())
    return jsonify(out)


@app.route("/api/block", methods=["POST"])
def block():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    d = request.get_json(force=True)
    u = (d.get("username") or "").lower()
    with db() as c:
        if d.get("block"):
            c.execute("INSERT OR REPLACE INTO blocks VALUES(?,?)", (m, u))
        else:
            c.execute("DELETE FROM blocks WHERE owner=? AND username=?", (m, u))
    socketio.emit("peer", {"u": m}, room=u)
    return jsonify(ok=True)


@app.route("/api/groups", methods=["POST"])
def create_group():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    d = request.get_json(force=True)
    name = (d.get("name") or "").strip()[:40]
    if not name:
        return jsonify(ok=False, error="Введите название группы")
    wanted = {str(x).lower() for x in (d.get("members") or [])[:200]}
    with db() as c:
        mem = {m}
        for u in wanted:
            if c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
                mem.add(u)
        gid = c.execute("INSERT INTO chat_groups(name, owner) VALUES(?,?)", (name, m)).lastrowid
        for u in mem:
            c.execute("INSERT INTO members VALUES(?,?)", (gid, u))
        key = "g:%d" % gid
        mid = c.execute("INSERT INTO messages(sender, receiver, text, ts) VALUES('',?,?,?)",
                        (key, "Группа создана", int(time.time()))).lastrowid
        for u in mem:
            c.execute("INSERT OR REPLACE INTO reads VALUES(?,?,?)", (u, key, mid))
    for u in mem:
        socketio.emit("refresh", {}, room=u)
    return jsonify(ok=True, key=key)


@app.route("/api/group/<int:gid>")
def group_info(gid):
    m = me()
    if not m:
        return jsonify(ok=False), 401
    with db() as c:
        if not is_member(c, gid, m):
            return jsonify(ok=False), 403
        g = c.execute("SELECT name, owner FROM chat_groups WHERE id=?", (gid,)).fetchone()
        mem = [{"username": u, "name": display(c, m, u), "av": av_of(c, u)} for u in members_of(c, gid)]
    return jsonify(ok=True, name=g["name"], owner=g["owner"], count=len(mem), members=mem)


@app.route("/api/group/<int:gid>/rename", methods=["POST"])
def group_rename(gid):
    m = me()
    if not m:
        return jsonify(ok=False), 401
    name = ((request.get_json(force=True).get("name")) or "").strip()[:40]
    if not name:
        return jsonify(ok=False, error="Введите название")
    with db() as c:
        g = c.execute("SELECT owner FROM chat_groups WHERE id=?", (gid,)).fetchone()
        if not g or g["owner"] != m:
            return jsonify(ok=False, error="Менять название может только создатель")
        c.execute("UPDATE chat_groups SET name=? WHERE id=?", (name, gid))
        mem = members_of(c, gid)
    for u in mem:
        socketio.emit("refresh", {}, room=u)
    return jsonify(ok=True)


@app.route("/api/group/<int:gid>/leave", methods=["POST"])
def group_leave(gid):
    m = me()
    if not m:
        return jsonify(ok=False), 401
    with db() as c:
        if not is_member(c, gid, m):
            return jsonify(ok=False)
        c.execute("DELETE FROM members WHERE gid=? AND username=?", (gid, m))
        mem = members_of(c, gid)
        g = c.execute("SELECT owner FROM chat_groups WHERE id=?", (gid,)).fetchone()
        if mem and g and g["owner"] == m:
            c.execute("UPDATE chat_groups SET owner=? WHERE id=?", (mem[0], gid))
    for u in mem:
        socketio.emit("refresh", {}, room=u)
    return jsonify(ok=True)


@app.route("/api/message/<int:mid>", methods=["PATCH","DELETE"])
def message_modify(mid):
    m=me()
    if not m: return jsonify(ok=False),401
    with db() as c:
        r=can_access_message(c,mid,m)
        if not r: return jsonify(ok=False,error="Сообщение не найдено"),404
        if r["sender"]!=m: return jsonify(ok=False,error="Можно менять только свои сообщения"),403
        if request.method=="DELETE":
            c.execute("UPDATE messages SET text='Сообщение удалено',kind='text',file_id=NULL,mime=NULL,deleted=1 WHERE id=?",(mid,))
        else:
            text=(request.get_json(force=True).get("text") or "").strip()[:4000]
            if not text: return jsonify(ok=False,error="Пустое сообщение"),400
            if r["kind"] not in (None,"text"): return jsonify(ok=False,error="Можно редактировать только текстовые сообщения"),400
            c.execute("UPDATE messages SET text=?,edited=1 WHERE id=?",(text,mid))
        chat=r["receiver"]
        recipients=chat_recipients(c,chat,m)
        row=c.execute("SELECT * FROM messages WHERE id=?",(mid,)).fetchall()
        payloads={u:decorate_messages(c,row,chat,u)[0] for u in recipients}
    for u,payload in payloads.items(): socketio.emit("message_update",payload,room=u)
    return jsonify(ok=True)

@app.route("/api/react",methods=["POST"])
def react_message():
    m=me();d=request.get_json(force=True)
    if not m:return jsonify(ok=False),401
    try: mid=int(d.get("id")); emoji=str(d.get("emoji") or "")
    except Exception:return jsonify(ok=False),400
    if emoji not in ("👍","❤️","😂","😮","😢","🔥","👏"):return jsonify(ok=False,error="Недопустимая реакция"),400
    with db() as c:
        r=can_access_message(c,mid,m)
        if not r:return jsonify(ok=False),404
        old=c.execute("SELECT 1 FROM reactions WHERE message_id=? AND username=? AND emoji=?",(mid,m,emoji)).fetchone()
        if old:c.execute("DELETE FROM reactions WHERE message_id=? AND username=? AND emoji=?",(mid,m,emoji))
        else:c.execute("INSERT INTO reactions VALUES(?,?,?)",(mid,m,emoji))
        chat=r["receiver"];recipients=chat_recipients(c,chat,m)
        rows=c.execute("SELECT * FROM messages WHERE id=?",(mid,)).fetchall()
        payloads={u:decorate_messages(c,rows,chat,u)[0] for u in recipients}
        payload=payloads.get(m)
    for u,item in payloads.items():socketio.emit("message_update",item,room=u)
    return jsonify(ok=True,message=payload)

@app.route("/api/pin",methods=["POST"])
def pin_message():
    m=me();d=request.get_json(force=True)
    if not m:return jsonify(ok=False),401
    try:mid=int(d.get("id"))
    except Exception:return jsonify(ok=False),400
    with db() as c:
        r=can_access_message(c,mid,m)
        if not r:return jsonify(ok=False),404
        chat=r["receiver"]
        exists_pin=c.execute("SELECT 1 FROM pins WHERE chat=? AND message_id=? AND owner=?",(chat,mid,m)).fetchone()
        if exists_pin:c.execute("DELETE FROM pins WHERE chat=? AND message_id=? AND owner=?",(chat,mid,m))
        else:c.execute("INSERT INTO pins VALUES(?,?,?,?)",(chat,mid,m,int(time.time())))
    return jsonify(ok=True,pinned=not bool(exists_pin))

@app.route("/api/pins/<path:chat>")
def get_pins(chat):
    m=me()
    if not m:return jsonify([]),401
    with db() as c:
        gid=parse_gid(chat)
        if gid is not None and not is_member(c,gid,m):return jsonify([]),403
        if gid is None and not exists(chat):return jsonify([]),404
        rows=c.execute("SELECT m.* FROM pins p JOIN messages m ON m.id=p.message_id WHERE p.chat=? AND p.owner=? ORDER BY p.ts DESC LIMIT 30",(chat,m)).fetchall()
        return jsonify(decorate_messages(c,rows,chat,m))

@app.route("/api/chat-search/<path:chat>")
def search_chat(chat):
    m=me();q=(request.args.get("q") or "").strip()[:100]
    if not m:return jsonify([]),401
    if len(q)<2:return jsonify([])
    with db() as c:
        gid=parse_gid(chat)
        if gid is not None:
            if not is_member(c,gid,m):return jsonify([]),403
            rows=c.execute("SELECT * FROM messages WHERE receiver=? AND text LIKE ? AND deleted=0 ORDER BY id DESC LIMIT 50",(chat,"%"+q+"%")).fetchall()
        else:
            if not exists(chat):return jsonify([]),404
            rows=c.execute("SELECT * FROM messages WHERE ((sender=? AND receiver=?) OR (sender=? AND receiver=?)) AND text LIKE ? AND deleted=0 ORDER BY id DESC LIMIT 50",(m,chat,chat,m,"%"+q+"%")).fetchall()
        return jsonify(decorate_messages(c,rows,chat,m))

@app.route("/api/upload", methods=["POST"])
def upload():
    m = me()
    if not m:
        return jsonify(ok=False, error="Войдите заново"), 401
    f = request.files.get("file")
    to = (request.form.get("to") or "").lower()
    kind = request.form.get("kind")
    if not f or kind not in ("file", "voice"):
        return jsonify(ok=False, error="Нет файла")
    data = f.read()
    if not data or len(data) > MAX_FILE:
        return jsonify(ok=False, error="Файл пустой или больше 10 МБ")
    name = os.path.basename(f.filename or "file")[:80] or "file"
    mime = (f.mimetype or "application/octet-stream")[:100]
    text = "🎤 Голосовое сообщение" if kind == "voice" else "📎 " + name
    err = deliver(m, to, text, kind, mime, data, name)
    if err == "blocked":
        return jsonify(ok=False, error="Пользователь заблокирован")
    if err:
        return jsonify(ok=False, error=err)
    return jsonify(ok=True)


@app.route("/f/<int:fid>")
def get_file(fid):
    m = me()
    if not m:
        return "", 401
    with db() as c:
        r = c.execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
        if not r:
            return "", 404
        gid = parse_gid(r["chat"])
        allowed = is_member(c, gid, m) if gid is not None else m in (r["owner"], r["chat"])
    if not allowed:
        return "", 403
    mime = r["mime"] or "application/octet-stream"
    inline = mime.startswith(("image/", "audio/", "video/")) and "svg" not in mime
    resp = send_file(io.BytesIO(r["data"]), mimetype=mime, as_attachment=not inline,
                     download_name=r["name"] or "file", conditional=True)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "private, max-age=86400"
    return resp


# ---------------------------------------------------------------- админ-панель создателя
ADMIN_PAGE = r"""<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Ramplez · Админ-панель</title>
<style>
:root{color-scheme:dark;font-family:Inter,system-ui,Arial;background:#0b1117;color:#edf3f7}*{box-sizing:border-box}body{margin:0;padding:28px;background:radial-gradient(circle at 10% 0,#173b43 0,transparent 35%),#0b1117}.wrap{max-width:1050px;margin:auto}.top{display:flex;align-items:center;justify-content:space-between;gap:15px;margin-bottom:24px}.brand{font-size:24px;font-weight:800}.tag{color:#6db7ff;font-size:13px}.panel{background:#111c25;border:1px solid #263946;border-radius:20px;padding:22px;margin:16px 0;box-shadow:0 12px 40px #0003}h1{font-size:27px;margin:0 0 5px}h2{font-size:18px;margin:0 0 16px}.muted{color:#91a5b3;font-size:13px}label{display:block;font-size:13px;color:#b6c7d1;margin:12px 0 6px}input,select,button{font:inherit;border-radius:11px;border:1px solid #344b59;padding:12px;background:#0c151c;color:#f3f7fa}input,select{width:100%}.grid{display:grid;grid-template-columns:1.3fr 1fr 1fr;gap:12px}.btn{cursor:pointer;background:#1769aa;border:0;font-weight:700}.btn.red{background:#b93845}.btn.gray{background:#263946}.row{display:grid;grid-template-columns:1fr auto;gap:12px;align-items:center;padding:14px 0;border-bottom:1px solid #263946}.row:last-child{border:0}.who{font-weight:700}.reason{font-size:13px;color:#9eb1bd;margin-top:4px}.actions{display:flex;gap:7px;flex-wrap:wrap}.actions button{padding:8px 10px;font-size:12px;cursor:pointer}.empty{color:#91a5b3;padding:18px 0}.notice{padding:12px;border-radius:12px;background:#102c3b;color:#a9dcff;margin-top:12px}#status{min-height:20px;color:#91c8ee;font-size:13px;margin-top:10px}@media(max-width:680px){body{padding:14px}.panel{padding:16px}.grid{grid-template-columns:1fr}.row{grid-template-columns:1fr}.top{align-items:flex-start}}
</style><div class="wrap"><div class="top"><div><div class="brand">Ramplez <span class="tag">CREATOR CONSOLE</span></div><div class="muted">Панель управления аккаунтами</div></div><button class="btn gray" onclick="location.href='/'">Вернуться в мессенджер</button></div>
<div class="panel"><h1>Админ-панель</h1><div class="muted">Вы вошли как @{{ admin }}. Управление доступно только главному аккаунту создателя.</div></div>
<div class="panel"><h2>Заблокировать аккаунт</h2><div class="grid"><div><label>Юзернейм</label><input id="user" placeholder="например, username" maxlength="20"></div><div><label>Срок блокировки</label><select id="duration"><option value="1">1 день</option><option value="30">1 месяц (30 дней)</option><option value="custom">Указать дни</option><option value="permanent">Навсегда</option></select></div><div><label>Количество дней</label><input id="days" type="number" min="1" max="36500" placeholder="Например, 14" disabled></div></div><label>Причина блокировки</label><input id="reason" maxlength="300" placeholder="Причина (необязательно)"><div style="margin-top:14px"><button class="btn red" onclick="banUser()">Подтвердить блокировку</button></div><div id="status"></div></div>
<div class="panel"><h2>Активные блокировки</h2><div id="bans" class="empty">Загрузка…</div></div><div class="panel"><h2>Последние действия</h2><div id="audit" class="empty">Загрузка…</div></div></div>
<script>
const $=s=>document.querySelector(s);const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
$('#duration').onchange=()=>{$('#days').disabled=$('#duration').value!=='custom'};
async function api(url,body){const r=await fetch(url,{method:body?'POST':'GET',headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined,credentials:'same-origin'});const d=await r.json().catch(()=>({}));if(!r.ok||!d.ok)throw Error(d.error||'Ошибка запроса');return d}
function fmt(t){return t?new Date(t*1000).toLocaleString('ru-RU'):'Навсегда'}
async function load(){try{const d=await api('/api/admin/data');$('#bans').innerHTML=d.bans.length?d.bans.map(x=>`<div class="row"><div><div class="who">@${esc(x.username)}</div><div class="reason">До: ${fmt(x.expires_at)} · Причина: ${esc(x.reason||'не указана')}</div></div><div class="actions"><button class="btn gray" onclick="unban('${esc(x.username)}')">Снять бан</button></div></div>`).join(''):'<div class="empty">Активных блокировок нет</div>';
$('#audit').innerHTML=d.audit.length?d.audit.map(x=>`<div class="row"><div><div class="who">${esc(x.action)} · @${esc(x.target)}</div><div class="reason">${esc(x.details)} · ${fmt(x.ts)} · @${esc(x.admin)}</div></div></div>`).join(''):'<div class="empty">История пока пуста</div>';}catch(e){$('#status').textContent=e.message}}
async function banUser(){const username=$('#user').value.trim().toLowerCase(),v=$('#duration').value;let days=v==='custom'?Number($('#days').value):v==='permanent'?null:Number(v);if(!username){$('#status').textContent='Укажи юзернейм';return}if(v==='custom'&&(!Number.isInteger(days)||days<1||days>36500)){$('#status').textContent='Укажи от 1 до 36500 дней';return}try{await api('/api/admin/ban',{username,days,reason:$('#reason').value.trim()});$('#status').textContent='Блокировка применена';$('#user').value='';$('#reason').value='';await load()}catch(e){$('#status').textContent=e.message}}
async function unban(username){if(!confirm('Снять блокировку с @'+username+'?'))return;try{await api('/api/admin/unban',{username});$('#status').textContent='Блокировка снята';await load()}catch(e){$('#status').textContent=e.message}}
load();
</script></html>"""


def require_admin():
    if not me():
        return jsonify(ok=False, error="Требуется вход"), 401
    if not is_admin(me()):
        return jsonify(ok=False, error="Доступ запрещён"), 403
    return None


@app.route("/admin")
def admin_page():
    if not me():
        return redirect("/login")
    if not is_admin(me()):
        return "Доступ запрещён", 403
    return render_template_string(ADMIN_PAGE, admin=me())


@app.route("/api/admin/data")
def admin_data():
    denied = require_admin()
    if denied: return denied
    now = int(time.time())
    with db() as c:
        c.execute("DELETE FROM user_bans WHERE expires_at IS NOT NULL AND expires_at<=?", (now,))
        bans = [dict(r) for r in c.execute("SELECT username,reason,created_by,created_at,expires_at FROM user_bans ORDER BY created_at DESC")]
        audit = [dict(r) for r in c.execute("SELECT admin,action,target,details,ts FROM admin_audit ORDER BY id DESC LIMIT 30")]
    return jsonify(ok=True, bans=bans, audit=audit)


@app.route("/api/admin/ban", methods=["POST"])
def admin_ban():
    denied = require_admin()
    if denied: return denied
    d = request.get_json(silent=True) or {}
    target = (d.get("username") or "").strip().lower()
    if not USER_RE.fullmatch(target): return jsonify(ok=False, error="Некорректный юзернейм"), 400
    if target == ADMIN_USERNAME: return jsonify(ok=False, error="Нельзя заблокировать главный аккаунт создателя"), 400
    days = d.get("days")
    if days is None:
        expires = None
        label = "навсегда"
    else:
        try: days = int(days)
        except (TypeError, ValueError): return jsonify(ok=False, error="Количество дней должно быть целым числом"), 400
        if days < 1 or days > 36500: return jsonify(ok=False, error="Допустимо от 1 до 36500 дней"), 400
        expires = int(time.time()) + days * 86400
        label = f"{days} дн."
    reason = str(d.get("reason") or "").strip()[:300]
    now = int(time.time())
    with db() as c:
        if not c.execute("SELECT 1 FROM users WHERE username=?", (target,)).fetchone():
            return jsonify(ok=False, error="Пользователь не найден"), 404
        c.execute("INSERT OR REPLACE INTO user_bans(username,reason,created_by,created_at,expires_at) VALUES(?,?,?,?,?)", (target, reason, me(), now, expires))
        c.execute("INSERT INTO admin_audit(admin,action,target,details,ts) VALUES(?,?,?,?,?)", (me(), "Блокировка", target, f"Срок: {label}. Причина: {reason or 'не указана'}", now))
    socketio.emit("account_banned", {"reason": reason or "Нарушение правил Ramplez", "expires_at": expires}, room=target)
    return jsonify(ok=True)


@app.route("/api/admin/unban", methods=["POST"])
def admin_unban():
    denied = require_admin()
    if denied: return denied
    d = request.get_json(silent=True) or {}
    target = (d.get("username") or "").strip().lower()
    if not USER_RE.fullmatch(target): return jsonify(ok=False, error="Некорректный юзернейм"), 400
    now = int(time.time())
    with db() as c:
        cur = c.execute("DELETE FROM user_bans WHERE username=?", (target,))
        if not cur.rowcount: return jsonify(ok=False, error="Активная блокировка не найдена"), 404
        c.execute("INSERT INTO admin_audit(admin,action,target,details,ts) VALUES(?,?,?,?,?)", (me(), "Разблокировка", target, "Блокировка снята вручную", now))
    # Notify an already-open banned session immediately; the client also polls
    # /api/ban_status in case its socket was disconnected while the ban was active.
    socketio.emit("account_unbanned", {"username": target}, room=target)
    return jsonify(ok=True)


# ---------------------------------------------------------------- сокеты
@socketio.on("connect")
def on_connect():
    m = me()
    if not m:
        return False
    with db() as c:
        if active_ban(c, m):
            return False
    join_room(m)
    p = PENDING.get(m)  # звонок, пришедший, пока человек был не в сети
    if p and time.time() - p["ts"] < 40:
        emit("call", p["offer"])
        for x in p["ice"]:
            emit("call", x)


@socketio.on("send")
def on_send(d):
    m = me()
    if not m:
        return
    with db() as c:
        if active_ban(c, m):
            return
    to = (d.get("to") or "").lower()
    text = (d.get("text") or "").strip()[:4000]
    if not m or not text:
        return
    if deliver(m, to, text, reply_to=d.get("reply_to")) == "blocked":
        emit("blocked", {"key": to})


@socketio.on("call")
def on_call(d):
    m = me()
    if not m:
        return
    with db() as c:
        if active_ban(c, m):
            return
    to = (d.get("to") or "").lower()
    kind = d.get("kind")
    if not m or to == m or kind not in ("offer", "answer", "ice", "end", "decline"):
        return
    with db() as c:
        if not c.execute("SELECT 1 FROM users WHERE username=?", (to,)).fetchone():
            return
        if is_blocked(c, to, m) or is_blocked(c, m, to):
            emit("call", {"kind": "decline", "from": to, "reason": "blocked"})
            return
        name = display(c, to, m)
        av = av_of(c, m)
    payload = {"kind": kind, "from": m, "name": name, "av": av, "data": d.get("data"),
               "video": bool(d.get("video")), "reason": d.get("reason")}
    if kind == "offer":
        PENDING[to] = {"ts": time.time(), "from": m, "offer": payload, "ice": []}
        push_to([to], {"kind": "call", "title": name, "tag": "call", "url": "/?open=" + m,
                       "body": "Входящий видеозвонок" if payload["video"] else "Входящий звонок"})
    elif kind == "ice":
        p = PENDING.get(to)
        if p and p["from"] == m and len(p["ice"]) < 60:
            p["ice"].append(payload)
    elif kind == "end":
        p = PENDING.get(to)
        if p and p["from"] == m:
            PENDING.pop(to, None)
    else:  # answer / decline
        p = PENDING.get(m)
        if p and p["from"] == to:
            PENDING.pop(m, None)
    emit("call", payload, room=to)


if __name__ == "__main__":
    socketio.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)),
                 allow_unsafe_werkzeug=True)
