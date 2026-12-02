import io, os, re, sqlite3, time
from flask import Flask, request, session, jsonify, render_template, redirect, send_file
from flask_socketio import SocketIO, join_room, emit
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me-please")
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024
MAX_FILE = 10 * 1024 * 1024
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
        id INTEGER PRIMARY KEY AUTOINCREMENT, sender TEXT, receiver TEXT, text TEXT, ts INTEGER,
        kind TEXT, file_id INTEGER, mime TEXT)""")
    for col in ("kind TEXT", "file_id INTEGER", "mime TEXT"):  # для старых баз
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

MSG_COLS = "id, sender, receiver, text, ts, kind, file_id, mime"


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


def is_blocked(c, owner, u):
    return c.execute("SELECT 1 FROM blocks WHERE owner=? AND username=?", (owner, u)).fetchone() is not None


def cleared(c, m, k):
    r = c.execute("SELECT last_id FROM cleared WHERE owner=? AND chat=?", (m, k)).fetchone()
    return r["last_id"] if r else 0


def display(c, owner, u):
    """Имя, под которым owner видит пользователя u."""
    r = c.execute("SELECT alias FROM contacts WHERE owner=? AND username=?", (owner, u)).fetchone()
    if r and r["alias"]:
        return r["alias"]
    r = c.execute("SELECT name FROM users WHERE username=?", (u,)).fetchone()
    return r["name"] if r else u


def unread(c, m, k, group):
    r = c.execute("SELECT last_id FROM reads WHERE username=? AND chat=?", (m, k)).fetchone()
    lr = max(r["last_id"] if r else 0, cleared(c, m, k))
    if group:
        q = "SELECT COUNT(*) FROM messages WHERE receiver=? AND sender!=? AND id>?"
    else:
        q = "SELECT COUNT(*) FROM messages WHERE sender=? AND receiver=? AND id>?"
    return c.execute(q, (k, m, lr)).fetchone()[0]


def deliver(m, to, text, kind="text", mime=None, data=None, fname=None):
    """Сохраняет сообщение и рассылает его. Возвращает None или текст ошибки."""
    ts = int(time.time())
    out = []
    with db() as c:
        gid = parse_gid(to)
        if gid is not None:
            if not is_member(c, gid, m):
                return "Нет доступа"
            recipients = members_of(c, gid)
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
        mid = c.execute("INSERT INTO messages(sender, receiver, text, ts, kind, file_id, mime) VALUES(?,?,?,?,?,?,?)",
                        (m, to, text, ts, kind, fid, mime)).lastrowid
        for u in recipients:
            out.append((u, {"id": mid, "sender": m, "receiver": to, "text": text, "ts": ts,
                            "kind": kind, "file_id": fid, "mime": mime, "name": display(c, u, m)}))
    for u, p in out:
        socketio.emit("message", p, room=u)
    return None


@app.route("/")
def index():
    if not me():
        return redirect("/login")
    with db() as c:
        r = c.execute("SELECT name FROM users WHERE username=?", (me(),)).fetchone()
    if not r:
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
        rows = c.execute("""
            SELECT CASE WHEN sender=? THEN receiver ELSE sender END AS k, MAX(id) AS mid
            FROM messages WHERE receiver NOT LIKE 'g:%' AND (sender=? OR receiver=?)
            GROUP BY k""", (m, m, m)).fetchall()
        for r in rows:
            k = r["k"]
            if r["mid"] <= cleared(c, m, k):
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
            rows = c.execute("SELECT * FROM (SELECT " + MSG_COLS + """ FROM messages
                WHERE receiver=? ORDER BY id DESC LIMIT 500) ORDER BY id""", (k,)).fetchall()
            out = []
            for r in rows:
                x = dict(r)
                x["name"] = display(c, m, r["sender"]) if r["sender"] else ""
                out.append(x)
            return jsonify(out)
        rows = c.execute("SELECT * FROM (SELECT " + MSG_COLS + """ FROM messages
            WHERE id>? AND ((sender=? AND receiver=?) OR (sender=? AND receiver=?))
            ORDER BY id DESC LIMIT 500) ORDER BY id""", (cleared(c, m, k), m, k, k, m)).fetchall()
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


@app.route("/api/clear/<path:k>", methods=["POST"])
def clear_chat(k):
    """Удалить переписку только у себя."""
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
        r = c.execute("SELECT name FROM users WHERE username=?", (u,)).fetchone()
        if not r:
            return jsonify(ok=False), 404
        saved = c.execute("SELECT 1 FROM contacts WHERE owner=? AND username=?", (m, u)).fetchone() is not None
        return jsonify(ok=True, username=u, real=r["name"], name=display(c, m, u), saved=saved,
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
    socketio.emit("peer", {"u": m}, room=u)  # собеседник сразу увидит изменение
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
        mem = [{"username": u, "name": display(c, m, u)} for u in members_of(c, gid)]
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
        if gid is not None:
            allowed = is_member(c, gid, m)
        else:
            allowed = m in (r["owner"], r["chat"])
    if not allowed:
        return "", 403
    mime = r["mime"] or "application/octet-stream"
    inline = mime.startswith(("image/", "audio/", "video/")) and "svg" not in mime
    resp = send_file(io.BytesIO(r["data"]), mimetype=mime, as_attachment=not inline,
                     download_name=r["name"] or "file", conditional=True)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Cache-Control"] = "private, max-age=86400"
    return resp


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
    if deliver(m, to, text) == "blocked":
        emit("blocked", {"key": to})


@socketio.on("call")
def on_call(d):
    """Передача сигналов WebRTC между двумя пользователями."""
    m = me()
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
    emit("call", {"kind": kind, "from": m, "name": name, "data": d.get("data"),
                  "video": bool(d.get("video")), "reason": d.get("reason")}, room=to)


if __name__ == "__main__":
    socketio.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)),
                 allow_unsafe_werkzeug=True)
