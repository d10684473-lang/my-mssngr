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


def me():
    return session.get("u")


def exists(u):
    with db() as c:
        return c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone() is not None


@app.route("/")
def index():
    if not me():
        return redirect("/login")
    return render_template("chat.html", username=me())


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
    if not me():
        return jsonify([]), 401
    q = request.args.get("q", "").strip().lower().lstrip("@")
    if not q:
        return jsonify([])
    with db() as c:
        rows = c.execute(
            "SELECT username, name FROM users WHERE username LIKE ? AND username!=? LIMIT 15",
            (q + "%", me())).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/chats")
def chats():
    if not me():
        return jsonify([]), 401
    m = me()
    with db() as c:
        rows = c.execute("""
            SELECT CASE WHEN sender=? THEN receiver ELSE sender END AS other, text
            FROM messages WHERE id IN (
                SELECT MAX(id) FROM messages WHERE sender=? OR receiver=?
                GROUP BY CASE WHEN sender=? THEN receiver ELSE sender END)
            ORDER BY id DESC""", (m, m, m, m)).fetchall()
        out = []
        for r in rows:
            u = c.execute("SELECT name FROM users WHERE username=?", (r["other"],)).fetchone()
            out.append({"username": r["other"], "name": u["name"] if u else r["other"], "text": r["text"]})
    return jsonify(out)


@app.route("/api/messages/<other>")
def messages(other):
    if not me():
        return jsonify([]), 401
    m = me()
    with db() as c:
        rows = c.execute("""SELECT sender, receiver, text, ts FROM messages
            WHERE (sender=? AND receiver=?) OR (sender=? AND receiver=?)
            ORDER BY id LIMIT 500""", (m, other, other, m)).fetchall()
    return jsonify([dict(r) for r in rows])


@socketio.on("connect")
def on_connect():
    if me():
        join_room(me())


@socketio.on("send")
def on_send(d):
    m = me()
    to = (d.get("to") or "").lower()
    text = (d.get("text") or "").strip()[:4000]
    if not m or not text or not exists(to):
        return
    msg = {"sender": m, "receiver": to, "text": text, "ts": int(time.time())}
    with db() as c:
        c.execute("INSERT INTO messages(sender,receiver,text,ts) VALUES(?,?,?,?)",
                  (m, to, text, msg["ts"]))
    emit("message", msg, room=to)
    if to != m:
        emit("message", msg, room=m)


if __name__ == "__main__":
    socketio.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)),
                 allow_unsafe_werkzeug=True)
