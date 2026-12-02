import os, re, sqlite3, time
from flask import Flask, request, session, jsonify, render_template, redirect
from flask_socketio import SocketIO, join_room, emit
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-please")
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")
DB = os.environ.get("DB_PATH", "ramplez.db")
USER_RE = re.compile(r"^[a-z0-9_]{3,20}$")


def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


with db() as c:
    c.execute("CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, name TEXT, pw TEXT)")
    c.execute("""CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT, receiver TEXT, text TEXT, ts INTEGER)""")
    c.execute("CREATE TABLE IF NOT EXISTS contacts(owner TEXT, username TEXT, alias TEXT, PRIMARY KEY(owner, username))")
    c.execute("CREATE TABLE IF NOT EXISTS blocks(owner TEXT, username TEXT, PRIMARY KEY(owner, username))")
    c.execute("CREATE TABLE IF NOT EXISTS chat_groups(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, owner TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS members(gid INTEGER, username TEXT, PRIMARY KEY(gid, username))")
    c.execute("CREATE TABLE IF NOT EXISTS reads(username TEXT, chat TEXT, last_id INTEGER, PRIMARY KEY(username, chat))")


def me():
    return session.get("u")


def exists(u):
    with db() as c:
        return c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone() is not None


def parse_gid(k):
    return int(k[2:]) if re.fullmatch(r"g:\d+", k or "") else None


def is_member(c, gid, u):
    return c.execute("SELECT 1 FROM members WHERE gid=? AND username=?", (gid, u)).fetchone() is not None


def members_of(c, gid):
    return [r["username"] for r in c.execute("SELECT username FROM members WHERE gid=?", (gid,))]


def display(c, owner, u):
    """Имя, под которым owner видит пользователя u: своё название из сохранённых или настоящее имя."""
    r = c.execute("SELECT alias FROM contacts WHERE owner=? AND username=?", (owner, u)).fetchone()
    if r and r["alias"]:
        return r["alias"]
    r = c.execute("SELECT name FROM users WHERE username=?", (u,)).fetchone()
    return r["name"] if r else u


def unread(c, m, k, group):
    r = c.execute("SELECT last_id FROM reads WHERE username=? AND chat=?", (m, k)).fetchone()
    lr = r["last_id"] if r else 0
    if group:
        q = "SELECT COUNT(*) FROM messages WHERE receiver=? AND sender!=? AND id>?"
    else:
        q = "SELECT COUNT(*) FROM messages WHERE sender=? AND receiver=? AND id>?"
    return c.execute(q, (k, m, lr)).fetchone()[0]


@app.route("/")
def index():
    if not me():
        return redirect("/login")
    with db() as c:
        r = c.execute("SELECT name FROM users WHERE username=?", (me(),)).fetchone()
    if not r:  # cookie осталась, а база была очищена
        session.clear()
        return redirect("/login")
    return render_template("chat.html", username=me(), name=r["name"])


@app.route("/login")
def login_page():
    if me():
        return redirect("/")
    return render_template("login.html")


@app.route("/api/check")
def check():
    u = request.args.get("u", "").strip().lower()
    valid = bool(USER_RE.match(u))
    return jsonify(valid=valid, free=valid and not exists(u))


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
        c.execute("INSERT INTO users VALUES(?,?,?)", (u, name, generate_password_hash(pw)))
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
    return jsonify(ok=True)


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify(ok=True)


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
        out = [{"username": r["username"], "name": display(c, m, r["username"])} for r in rows]
    return jsonify(out)


@app.route("/api/chats")
def chats():
    m = me()
    if not m:
        return jsonify([]), 401
    out = []
    with db() as c:
        blocked = {r["username"] for r in c.execute("SELECT username FROM blocks WHERE owner=?", (m,))}
        rows = c.execute("""
            SELECT CASE WHEN sender=? THEN receiver ELSE sender END AS k, MAX(id) AS mid
            FROM messages WHERE receiver NOT LIKE 'g:%' AND (sender=? OR receiver=?)
            GROUP BY k""", (m, m, m)).fetchall()
        for r in rows:
            k = r["k"]
            if k in blocked:
                continue
            last = c.execute("SELECT text FROM messages WHERE id=?", (r["mid"],)).fetchone()
            out.append({"key": k, "type": "dm", "name": display(c, m, k), "text": last["text"],
                        "unread": unread(c, m, k, False), "mid": r["mid"]})
        for g in c.execute("""SELECT g.id, g.name FROM chat_groups g
                              JOIN members mb ON mb.gid=g.id WHERE mb.username=?""", (m,)).fetchall():
            k = "g:%d" % g["id"]
            last = c.execute("SELECT id, text FROM messages WHERE receiver=? ORDER BY id DESC LIMIT 1", (k,)).fetchone()
            out.append({"key": k, "type": "group", "name": g["name"],
                        "text": last["text"] if last else "", "unread": unread(c, m, k, True),
                        "mid": last["id"] if last else 0})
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
            rows = c.execute("""SELECT * FROM (SELECT id, sender, receiver, text, ts FROM messages
                WHERE receiver=? ORDER BY id DESC LIMIT 500) ORDER BY id""", (k,)).fetchall()
            out = []
            for r in rows:
                x = dict(r)
                x["name"] = display(c, m, r["sender"]) if r["sender"] else ""
                out.append(x)
            return jsonify(out)
        rows = c.execute("""SELECT * FROM (SELECT id, sender, receiver, text, ts FROM messages
            WHERE (sender=? AND receiver=?) OR (sender=? AND receiver=?)
            ORDER BY id DESC LIMIT 500) ORDER BY id""", (m, k, k, m)).fetchall()
    return jsonify([dict(r) for r in rows])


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


@app.route("/api/peer/<u>")
def peer(u):
    m = me()
    if not m:
        return jsonify(ok=False), 401
    u = u.lower()
    with db() as c:
        r = c.execute("SELECT name FROM users WHERE username=?", (u,)).fetchone()
        if not r:
            return jsonify(ok=False), 404
        saved = c.execute("SELECT 1 FROM contacts WHERE owner=? AND username=?", (m, u)).fetchone() is not None
        blocked = c.execute("SELECT 1 FROM blocks WHERE owner=? AND username=?", (m, u)).fetchone() is not None
        return jsonify(ok=True, username=u, real=r["name"], name=display(c, m, u), saved=saved, blocked=blocked)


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
        out = [{"username": r["username"], "name": display(c, m, r["username"])} for r in rows]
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
        g = c.execute("SELECT name FROM chat_groups WHERE id=?", (gid,)).fetchone()
        return jsonify(ok=True, name=g["name"], count=len(members_of(c, gid)))


@socketio.on("connect")
def on_connect():
    if me():
        join_room(me())


@socketio.on("send")
def on_send(d):
    m = me()
    to = (d.get("to") or "").lower()
    text = (d.get("text") or "").strip()[:4000]
    if not m or not text:
        return
    ts = int(time.time())
    q = "INSERT INTO messages(sender, receiver, text, ts) VALUES(?,?,?,?)"
    out = []
    with db() as c:
        gid = parse_gid(to)
        if gid is not None:
            if not is_member(c, gid, m):
                return
            mid = c.execute(q, (m, to, text, ts)).lastrowid
            for u in members_of(c, gid):
                out.append((u, {"id": mid, "sender": m, "receiver": to, "text": text, "ts": ts,
                                "name": display(c, u, m)}))
        else:
            if not c.execute("SELECT 1 FROM users WHERE username=?", (to,)).fetchone():
                return
            p = {"sender": m, "receiver": to, "text": text, "ts": ts}
            if c.execute("SELECT 1 FROM blocks WHERE owner=? AND username=?", (to, m)).fetchone():
                out.append((m, p))  # заблокировал — собеседнику не доставляем
            else:
                p["id"] = c.execute(q, (m, to, text, ts)).lastrowid
                out.append((m, p))
                if to != m:
                    out.append((to, p))
    for room, p in out:
        emit("message", p, room=room)


if __name__ == "__main__":
    socketio.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)),
                 allow_unsafe_werkzeug=True)
