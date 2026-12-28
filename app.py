import base64, hashlib, hmac, io, json, os, re, secrets, sqlite3, threading, time
from urllib.parse import urlsplit
from flask import g
from flask import (Flask, request, session, jsonify, render_template, redirect,
                   send_file, send_from_directory, render_template_string)
from flask_socketio import SocketIO, join_room, emit
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash

try:
    from pywebpush import webpush, WebPushException
except Exception:  # без библиотеки всё работает, просто без push
    webpush = None
    WebPushException = Exception

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, template_folder=os.path.join(BASE_DIR, "templates"), static_folder=os.path.join(BASE_DIR, "static"))
# Render стоит за прокси: без этого request.remote_addr всегда один и тот же адрес прокси
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(os.environ.get("COOKIE_SECURE", "1" if os.environ.get("RENDER") else "0").strip().lower() in ("1", "true", "yes")),
    PERMANENT_SESSION_LIFETIME=90 * 86400,
)
MAX_FILE = 10 * 1024 * 1024
# Разрешённые источники для Socket.IO. По умолчанию только свой домен.
# Если за прокси вебсокет не подключается, задайте ALLOWED_ORIGINS=https://ваш-домен.onrender.com
_origins = [x.strip() for x in os.environ.get("ALLOWED_ORIGINS", "").split(",") if x.strip()]
socketio = SocketIO(app, async_mode="threading", cors_allowed_origins=_origins or None)
DB_CONFIGURED = os.environ.get("DB_PATH", "").strip()
DB = os.path.abspath(DB_CONFIGURED) if DB_CONFIGURED else os.path.join(BASE_DIR, "ramplez.db")
os.makedirs(os.path.dirname(DB), exist_ok=True)
USER_RE = re.compile(r"^[a-z0-9_]{3,20}$")
ADMIN_USERNAME = (os.environ.get("ADMIN_USERNAME") or "ramplez").strip().lower()
PENDING = {}  # звонки, которые пришли, пока человек был не в сети


class _Conn(sqlite3.Connection):
    # "with db() as c" теперь не только коммитит, но и закрывает соединение
    def __exit__(self, *exc):
        try:
            return super().__exit__(*exc)
        finally:
            self.close()


def db():
    c = sqlite3.connect(DB, timeout=10, factory=_Conn)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=10000")
    c.execute("PRAGMA foreign_keys=ON")
    return c


with db() as c:
    try:
        c.execute("PRAGMA journal_mode=WAL")  # чтение не блокируется записью
    except sqlite3.OperationalError:
        pass
    c.execute("""CREATE TABLE IF NOT EXISTS users(
        username TEXT PRIMARY KEY, name TEXT, pw TEXT, bio TEXT DEFAULT '', av INTEGER DEFAULT 0)""")
    for col in ("bio TEXT DEFAULT ''", "av INTEGER DEFAULT 0", "accent TEXT DEFAULT '#2f6672'",
                "birthday TEXT DEFAULT ''", "sk TEXT"):
        try:
            c.execute("ALTER TABLE users ADD COLUMN " + col)
        except sqlite3.OperationalError:
            pass
    try:
        c.execute("ALTER TABLE users ADD COLUMN status_text TEXT DEFAULT ''")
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
    c.execute("""CREATE TABLE IF NOT EXISTS auth_attempts(
        bucket TEXT NOT NULL, username TEXT NOT NULL, action TEXT NOT NULL, ts INTEGER NOT NULL)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_auth_attempts_lookup ON auth_attempts(bucket,username,action,ts)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_auth_attempts_user ON auth_attempts(username,action,ts)")
    c.execute("""CREATE TABLE IF NOT EXISTS device_registry(
        device_hash TEXT NOT NULL, username TEXT NOT NULL, first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL, PRIMARY KEY(device_hash,username))""")
    c.execute("""CREATE TABLE IF NOT EXISTS device_bans(
        device_hash TEXT PRIMARY KEY, blocked_until INTEGER NOT NULL, banned_username TEXT NOT NULL,
        created_at INTEGER NOT NULL, reason TEXT DEFAULT '')""")
    c.execute("""CREATE TABLE IF NOT EXISTS chat_settings(
        owner TEXT NOT NULL, chat TEXT NOT NULL, pinned INTEGER DEFAULT 0,
        archived INTEGER DEFAULT 0, updated_at INTEGER NOT NULL,
        expire_after INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(owner,chat))""")
    # Upgrade databases created before per-chat disappearing-message timers.
    try:
        c.execute("ALTER TABLE chat_settings ADD COLUMN expire_after INTEGER NOT NULL DEFAULT 0")
    except sqlite3.OperationalError as error:
        if "duplicate column name" not in str(error).lower():
            raise
    c.execute("""CREATE TABLE IF NOT EXISTS reports(
        id INTEGER PRIMARY KEY AUTOINCREMENT, reporter TEXT NOT NULL, target TEXT NOT NULL,
        reason TEXT NOT NULL, created_at INTEGER NOT NULL, status TEXT DEFAULT 'new')""")
    try:
        c.execute("ALTER TABLE users ADD COLUMN recovery_hash TEXT")
    except sqlite3.OperationalError:
        pass
    for col in ("reply_to INTEGER", "edited INTEGER DEFAULT 0", "deleted INTEGER DEFAULT 0",
                "delivered INTEGER DEFAULT 0", "client_id TEXT", "expires_at INTEGER"):
        try: c.execute("ALTER TABLE messages ADD COLUMN " + col)
        except sqlite3.OperationalError: pass
    c.execute("CREATE INDEX IF NOT EXISTS idx_messages_expiry ON messages(expires_at) WHERE expires_at IS NOT NULL")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_sender_client_id ON messages(sender, client_id) WHERE client_id IS NOT NULL")
    c.execute("CREATE INDEX IF NOT EXISTS idx_messages_chat_order ON messages(receiver, id DESC)")
    c.execute("CREATE TABLE IF NOT EXISTS reactions(message_id INTEGER, username TEXT, emoji TEXT, PRIMARY KEY(message_id, username, emoji))")
    c.execute("""CREATE TABLE IF NOT EXISTS polls(
        id INTEGER PRIMARY KEY AUTOINCREMENT, message_id INTEGER UNIQUE,
        creator TEXT NOT NULL, chat TEXT NOT NULL, question TEXT NOT NULL,
        options TEXT NOT NULL, created_at INTEGER NOT NULL,
        closed_at INTEGER)""")
    c.execute("""CREATE TABLE IF NOT EXISTS poll_votes(
        poll_id INTEGER NOT NULL, username TEXT NOT NULL,
        option_index INTEGER NOT NULL, voted_at INTEGER NOT NULL,
        PRIMARY KEY(poll_id, username),
        FOREIGN KEY(poll_id) REFERENCES polls(id) ON DELETE CASCADE)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_polls_chat ON polls(chat,created_at DESC)")
    c.execute("CREATE TABLE IF NOT EXISTS pins(chat TEXT, message_id INTEGER, owner TEXT, ts INTEGER, PRIMARY KEY(chat,message_id,owner))")
    c.execute("CREATE TABLE IF NOT EXISTS saved_messages(owner TEXT, message_id INTEGER, ts INTEGER, PRIMARY KEY(owner,message_id))")

    c.execute("""CREATE TABLE IF NOT EXISTS stories(
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, text TEXT NOT NULL,
        created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_stories_expiry ON stories(expires_at)")
    c.execute("""CREATE TABLE IF NOT EXISTS channels(
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, description TEXT DEFAULT '',
        owner TEXT NOT NULL, created_at INTEGER NOT NULL)""")
    c.execute("""CREATE TABLE IF NOT EXISTS channel_members(
        channel_id INTEGER NOT NULL, username TEXT NOT NULL, joined_at INTEGER NOT NULL,
        PRIMARY KEY(channel_id, username))""")
    c.execute("""CREATE TABLE IF NOT EXISTS channel_posts(
        id INTEGER PRIMARY KEY AUTOINCREMENT, channel_id INTEGER NOT NULL,
        author TEXT NOT NULL, text TEXT NOT NULL, created_at INTEGER NOT NULL)""")
    c.execute("CREATE TABLE IF NOT EXISTS privacy_settings(username TEXT PRIMARY KEY, last_seen TEXT DEFAULT 'everyone', profile TEXT DEFAULT 'everyone', calls TEXT DEFAULT 'everyone')")
    c.execute("""CREATE TABLE IF NOT EXISTS support_tickets(
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'Другое', message TEXT NOT NULL,
        created_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'new', admin_reply TEXT DEFAULT '')""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_channel_posts_channel ON channel_posts(channel_id, id)")
    # Ramplez social layer: public posts, reactions and per-user Lab preferences.
    c.execute("""CREATE TABLE IF NOT EXISTS social_posts(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )""")
    try:
        c.execute("ALTER TABLE social_posts ADD COLUMN repost_of INTEGER")
    except sqlite3.OperationalError:
        pass
    c.execute("CREATE INDEX IF NOT EXISTS idx_social_posts_created ON social_posts(created_at DESC)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_social_posts_user_id ON social_posts(username,id DESC)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_social_posts_repost ON social_posts(repost_of)")
    c.execute("""CREATE TABLE IF NOT EXISTS social_media(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER NOT NULL,
        username TEXT NOT NULL,
        filename TEXT NOT NULL,
        mime TEXT NOT NULL,
        media_kind TEXT NOT NULL,
        data BLOB NOT NULL,
        created_at INTEGER NOT NULL
    )""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_social_media_post ON social_media(post_id, id)")
    c.execute("""CREATE TABLE IF NOT EXISTS social_comments(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER NOT NULL,
        username TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_social_comments_post ON social_comments(post_id, id)")
    c.execute("""CREATE TABLE IF NOT EXISTS social_reposts(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER NOT NULL,
        username TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        UNIQUE(post_id, username)
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS social_likes(
        post_id INTEGER NOT NULL,
        username TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY(post_id, username)
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS social_lab(
        username TEXT NOT NULL,
        feature TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY(username, feature)
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS follows(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        follower_id TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
        following_id TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE ON UPDATE CASCADE,
        created_at INTEGER NOT NULL,
        UNIQUE(follower_id, following_id),
        CHECK(follower_id <> following_id)
    )""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_follows_following_created ON follows(following_id, created_at DESC, id DESC)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_follows_follower_created ON follows(follower_id, created_at DESC, id DESC)")
    # Indexes speed up loading direct and group conversations without changing stored data.
    c.execute("CREATE INDEX IF NOT EXISTS idx_messages_sender_receiver_id ON messages(sender, receiver, id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_messages_receiver_id ON messages(receiver, id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_messages_receiver_sender_id ON messages(receiver, sender, id)")


def _persistent_secret():
    """Если SECRET_KEY не задан в Render, ключ создаётся один раз и хранится в базе,
    иначе после каждого деплоя все выходят из аккаунтов, а блокировки устройств сбрасываются."""
    with db() as c:
        r = c.execute("SELECT v FROM kv WHERE k='secret_key'").fetchone()
        if r:
            return r["v"]
        v = secrets.token_hex(32)
        c.execute("INSERT INTO kv VALUES('secret_key',?)", (v,))
        return v


@app.errorhandler(413)
def handle_request_too_large(error):
    if request.path.startswith("/api/"):
        return jsonify(ok=False, error="Файл слишком большой. Максимальный размер запроса — 12 МБ."), 413
    return "Размер запроса превышает допустимый лимит (12 МБ).", 413


@app.errorhandler(sqlite3.OperationalError)
def handle_sqlite_operational_error(error):
    app.logger.exception("SQLite operational error")
    if request.path.startswith("/api/"):
        return jsonify(ok=False, error="База данных временно занята или недоступна. Попробуйте ещё раз."), 503
    return "Сервис временно недоступен", 503


app.secret_key = os.environ.get("SECRET_KEY") or _persistent_secret()
if not os.environ.get("SECRET_KEY"):
    print("[ramplez] ВНИМАНИЕ: SECRET_KEY не задан в переменных окружения, ключ хранится в базе. "
          "Любая копия базы (бэкап) содержит секрет сессий. Задайте SECRET_KEY (и VAPID-ключи) через env.")

MSG_COLS = "id, sender, receiver, text, ts, kind, file_id, mime, reply_to, edited, deleted, delivered, expires_at"

_BACKUP_LOCK = threading.Lock()
def backup_database_to_disk():
    folder = os.environ.get("DB_BACKUP_DIR", "").strip()
    if not folder:
        return
    os.makedirs(folder, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    target_path = os.path.join(folder, f"ramplez-{stamp}.db")
    with _BACKUP_LOCK:
        source = sqlite3.connect(DB)
        target = sqlite3.connect(target_path)
        try:
            source.backup(target)
        finally:
            target.close(); source.close()
    backups = sorted((os.path.join(folder, x) for x in os.listdir(folder) if x.endswith(".db")), key=os.path.getmtime)
    for old in backups[:-10]:
        try: os.remove(old)
        except OSError: pass


def _backup_loop():
    # Make one snapshot at startup, then every six hours; keep the most recent ten.
    try: backup_database_to_disk()
    except Exception: pass
    while True:
        time.sleep(6 * 3600)
        try: backup_database_to_disk()
        except Exception: pass

if os.environ.get("DB_BACKUP_DIR", "").strip():
    threading.Thread(target=_backup_loop, daemon=True, name="ramplez-db-backups").start()


# ---------------------------------------------------------------- helpers
def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.before_request
def reject_cross_site_mutations():
    """Reject browser-originated cross-site writes to prevent CSRF."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    fetch_site = (request.headers.get("Sec-Fetch-Site") or "").lower()
    if fetch_site == "cross-site":
        return jsonify(ok=False, error="Cross-site request blocked"), 403
    origin = request.headers.get("Origin")
    if not origin:
        return None
    try:
        parsed = urlsplit(origin)
        origin_host = (parsed.netloc or "").lower()
        origin_scheme = (parsed.scheme or "").lower()
    except ValueError:
        return jsonify(ok=False, error="Invalid request origin"), 403
    if not origin_host or origin_host != request.host.lower() or origin_scheme not in ("http", "https"):
        return jsonify(ok=False, error="Cross-origin request blocked"), 403
    if request.is_secure and origin_scheme != "https":
        return jsonify(ok=False, error="Insecure request origin blocked"), 403
    return None


@app.before_request
def protect_follow_csrf():
    if request.path.startswith("/api/follow/") and request.method in ("POST", "DELETE"):
        expected = session.get("_csrf_token")
        supplied = request.headers.get("X-CSRF-Token", "")
        if not expected or not supplied or not hmac.compare_digest(str(expected), str(supplied)):
            return jsonify(ok=False, error="Проверка безопасности не пройдена. Обновите страницу."), 403


def me():
    """Текущий пользователь. Сессия хранит юзернейм И ключ сессии (users.sk).
    Если юзернейм сменили/удалили или ключ сменился (пароль, "выйти на других
    устройствах", восстановление) - старые куки перестают действовать, и их
    нельзя "переиспользовать" на новом аккаунте с тем же именем."""
    try:
        return g._me
    except AttributeError:
        pass
    u = session.get("u")
    k = session.get("k")
    res = None
    if u and k:
        with db() as c:
            r = c.execute("SELECT sk FROM users WHERE username=?", (u,)).fetchone()
        if r and r["sk"] and hmac.compare_digest(str(r["sk"]), str(k)):
            res = u
    g._me = res
    return res


def issue_session(u, rotate=False):
    """Выдать сессию пользователю. rotate=True меняет ключ: все остальные сессии
    этого аккаунта становятся недействительными."""
    with db() as c:
        r = c.execute("SELECT sk FROM users WHERE username=?", (u,)).fetchone()
        sk = None if rotate else (r["sk"] if r else None)
        if not sk:
            sk = secrets.token_hex(16)
            c.execute("UPDATE users SET sk=? WHERE username=?", (sk, u))
    session.clear()
    session.permanent = True
    session["u"] = u
    session["k"] = sk
    g._me = u


# ---------- простой лимитер в памяти (на один процесс) ----------
_RATE = {}
_RATE_LOCK = threading.Lock()


def rate_ok(key, limit, window):
    now = time.time()
    with _RATE_LOCK:
        q = [t for t in _RATE.get(key, ()) if now - t < window]
        if len(q) >= limit:
            _RATE[key] = q
            return False
        q.append(now)
        _RATE[key] = q
        if len(_RATE) > 20000:
            for k in [k for k, v in _RATE.items() if not v or now - v[-1] > 3600]:
                _RATE.pop(k, None)
    return True


def like_escape(s_):
    return str(s_).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _img_ok(data, mime):
    if mime == "image/jpeg":
        return data[:3] == b"\xff\xd8\xff"
    if mime == "image/png":
        return data[:8] == b"\x89PNG\r\n\x1a\n"
    if mime == "image/webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


# ---------- файлы: в БД (по умолчанию) или на диске (если задан UPLOAD_DIR) ----------
UPLOAD_CONFIGURED = os.environ.get("UPLOAD_DIR", "").strip()
UPLOAD_DIR = (os.path.abspath(UPLOAD_CONFIGURED) if UPLOAD_CONFIGURED
              else os.path.join(BASE_DIR, "uploads") if os.environ.get("USE_LOCAL_UPLOAD_DIR") == "1" else "")
if UPLOAD_DIR:
    os.makedirs(UPLOAD_DIR, exist_ok=True)


def _upload_path(fid):
    return os.path.join(UPLOAD_DIR, str(int(fid)))


def _write_upload(fid, data):
    with open(_upload_path(fid), "wb") as f:
        f.write(data)


def _drop_upload(fid):
    if UPLOAD_DIR and fid:
        try:
            os.remove(_upload_path(fid))
        except OSError:
            pass


def drop_files(c, where, params):
    if UPLOAD_DIR:
        for r in c.execute("SELECT id FROM files WHERE " + where, params).fetchall():
            _drop_upload(r["id"])
    c.execute("DELETE FROM files WHERE " + where, params)


# ---------- активные сокеты: чтобы отключать старые сессии ----------
SOCK_SK = {}


def revoke_stale_sockets(u):
    with db() as c:
        r = c.execute("SELECT sk FROM users WHERE username=?", (u,)).fetchone()
    cur = r["sk"] if r else None
    for sid, (uu, k) in list(SOCK_SK.items()):
        if uu == u and k != cur:
            SOCK_SK.pop(sid, None)
            try:
                socketio.server.disconnect(sid)
            except Exception:
                pass


DUMMY_HASH = generate_password_hash(secrets.token_hex(8))

CSP = ("default-src 'self'; "
       "script-src 'self' 'unsafe-inline' https://cdn.socket.io; "
       "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src 'self' https://fonts.gstatic.com data:; "
       "img-src 'self' data: blob:; media-src 'self' blob: data:; "
       "connect-src 'self' ws: wss: blob: data:; worker-src 'self'; manifest-src 'self'; "
       "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")



def exists(u):
    with db() as c:
        return c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone() is not None


def is_admin(u=None):
    return bool(u and u == ADMIN_USERNAME)


def admin_code_ok(code):
    """Аккаунт создателя (@ramplez) можно создать только с секретным кодом из переменной
    ADMIN_SETUP_CODE в Render. Без кода его не займёт никто посторонний, даже если база была очищена."""
    expected = os.environ.get("ADMIN_SETUP_CODE", "")
    if len(expected) < 8 or not code:
        return False
    return hmac.compare_digest(str(code).encode("utf-8"), expected.encode("utf-8"))


def active_ban(c, u):
    row = c.execute("SELECT * FROM user_bans WHERE username=?", (u,)).fetchone()
    if not row:
        return None
    if row["expires_at"] is not None and row["expires_at"] <= int(time.time()):
        c.execute("DELETE FROM user_bans WHERE username=?", (u,))
        return None
    return row


def device_token():
    token = getattr(g, "ramplez_device_token", None) or request.cookies.get("ramplez_device", "")
    if not token:
        token = secrets.token_urlsafe(32)
        g.ramplez_device_token = token
    return token


def _secret_bytes():
    return app.secret_key if isinstance(app.secret_key, bytes) else str(app.secret_key).encode("utf-8")


def device_hash():
    token = device_token()
    return hashlib.sha256(_secret_bytes() + b"|device|" + token.encode("utf-8")).hexdigest()


@app.before_request
def prepare_device_cookie():
    token = request.cookies.get("ramplez_device", "")
    if not token or not re.fullmatch(r"[A-Za-z0-9_-]{32,100}", token):
        token = secrets.token_urlsafe(32)
        g.ramplez_device_token = token


@app.after_request
def persist_device_cookie(response):
    token = getattr(g, "ramplez_device_token", None)
    if token:
        secure = request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https"
        response.set_cookie("ramplez_device", token, max_age=365*86400, httponly=True,
                            secure=secure, samesite="Lax", path="/")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
    response.headers.setdefault("Permissions-Policy", "camera=(self), microphone=(self), geolocation=()")
    if (response.mimetype or "") == "text/html" and not os.environ.get("DISABLE_CSP"):
        response.headers.setdefault("Content-Security-Policy", CSP)
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=15552000")
    return response


def auth_bucket():
    # Считаем попытки по IP. Раньше в ключ входила кука устройства, и её можно было стереть
    # перед каждой попыткой, обходя ограничение. IP берём из ProxyFix.
    ip = request.remote_addr or "unknown"
    return hashlib.sha256(_secret_bytes() + b"|ip|" + ip.encode("utf-8")).hexdigest()


def auth_blocked(action, username, limit, window):
    now = int(time.time())
    bucket = auth_bucket()
    with db() as c:
        c.execute("DELETE FROM auth_attempts WHERE ts<?", (now-86400,))
        count = c.execute("SELECT COUNT(*) FROM auth_attempts WHERE bucket=? AND username=? AND action=? AND ts>=?",
                          (bucket, username[:64], action, now-window)).fetchone()[0]
        if count >= limit:
            return True
        if username != "*":
            global_count = c.execute("SELECT COUNT(*) FROM auth_attempts WHERE bucket=? AND username='*' AND action=? AND ts>=?",
                                     (bucket, action, now-window)).fetchone()[0]
            if global_count >= (30 if action == "login" else limit):
                return True
            if action in ("login", "recover"):
                # общий потолок на один аккаунт с любых адресов: защита от подбора пароля с разных IP
                wide = c.execute("SELECT COUNT(*) FROM auth_attempts WHERE username=? AND action=? AND ts>=?",
                                 (username[:64], action, now-window)).fetchone()[0]
                if wide >= 40:
                    return True
    return False


def note_auth_attempt(action, username):
    with db() as c:
        now = int(time.time()); bucket = auth_bucket()
        c.execute("INSERT INTO auth_attempts(bucket,username,action,ts) VALUES(?,?,?,?)",
                  (bucket, username[:64], action, now))
        if action == "login" and username != "*":
            c.execute("INSERT INTO auth_attempts(bucket,username,action,ts) VALUES(?,?,?,?)",
                      (bucket, "*", action, now))


def link_device(c, username):
    now = int(time.time())
    dh = device_hash()
    c.execute("INSERT INTO device_registry(device_hash,username,first_seen,last_seen) VALUES(?,?,?,?) "
              "ON CONFLICT(device_hash,username) DO UPDATE SET last_seen=excluded.last_seen",
              (dh, username, now, now))
    return dh


def device_registration_lock(c):
    now = int(time.time())
    dh = device_hash()
    row = c.execute("SELECT blocked_until,banned_username,reason FROM device_bans WHERE device_hash=?", (dh,)).fetchone()
    if not row:
        return None
    if row["blocked_until"] <= now:
        c.execute("DELETE FROM device_bans WHERE device_hash=?", (dh,))
        return None
    return dict(row)


def lock_devices_for_banned_user(c, username, reason):
    now = int(time.time())
    until = now + 40 * 86400
    devices = c.execute("SELECT device_hash FROM device_registry WHERE username=?", (username,)).fetchall()
    for row in devices:
        dh = row["device_hash"]
        existing = c.execute("SELECT blocked_until FROM device_bans WHERE device_hash=?", (dh,)).fetchone()
        final_until = max(until, int(existing["blocked_until"]) if existing else 0)
        c.execute("INSERT OR REPLACE INTO device_bans(device_hash,blocked_until,banned_username,created_at,reason) VALUES(?,?,?,?,?)",
                  (dh, final_until, username, now, (reason or "Нарушение правил Ramplez")[:300]))


def create_recovery_code():
    return secrets.token_hex(8).upper()


def store_recovery_code(c, username):
    code = create_recovery_code()
    c.execute("UPDATE users SET recovery_hash=? WHERE username=?", (generate_password_hash(code), username))
    return code


def ice_server_config():
    servers = [
        {"urls": "stun:stun.l.google.com:19302"},
        {"urls": "stun:stun1.l.google.com:19302"},
    ]
    urls = [x.strip() for x in os.environ.get("TURN_URL", "").split(",") if x.strip()]
    shared_secret = os.environ.get("TURN_SHARED_SECRET", "")
    if urls and shared_secret:
        try:
            ttl = int(os.environ.get("TURN_TTL_SECONDS", "600"))
        except (TypeError, ValueError):
            ttl = 600
        ttl = max(60, min(ttl, 3600))
        expiry = int(time.time()) + ttl
        username = f"{expiry}:{me() or 'ramplez'}"
        digest = hmac.new(shared_secret.encode("utf-8"), username.encode("utf-8"), hashlib.sha1).digest()
        credential = base64.b64encode(digest).decode("ascii")
        servers.append({"urls": urls, "username": username, "credential": credential})
    elif urls:
        # Never send a permanent TURN password to the browser. Configure coturn's
        # REST shared-secret mode and TURN_SHARED_SECRET to enable relay credentials.
        servers.append({"urls": urls})
    return servers


@app.before_request
def enforce_account_ban():
    u = me()
    if not u or request.endpoint in ("login_page", "login", "register", "recover_account", "logout", "static", "sw", "index", "ban_status"):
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


def delete_group_data(c, gid):
    """Delete an empty group and every row keyed to its conversation."""
    chat = f"g:{int(gid)}"
    message_ids = "SELECT id FROM messages WHERE receiver=?"
    c.execute(f"UPDATE messages SET reply_to=NULL WHERE reply_to IN ({message_ids})", (chat,))
    c.execute(f"DELETE FROM polls WHERE chat=? OR message_id IN ({message_ids})", (chat, chat))
    c.execute(f"DELETE FROM reactions WHERE message_id IN ({message_ids})", (chat,))
    c.execute(f"DELETE FROM pins WHERE chat=? OR message_id IN ({message_ids})", (chat, chat))
    c.execute(f"DELETE FROM saved_messages WHERE message_id IN ({message_ids})", (chat,))
    c.execute("DELETE FROM messages WHERE receiver=?", (chat,))
    drop_files(c, "chat=?", (chat,))
    c.execute("DELETE FROM reads WHERE chat=?", (chat,))
    c.execute("DELETE FROM cleared WHERE chat=?", (chat,))
    c.execute("DELETE FROM chat_settings WHERE chat=?", (chat,))
    c.execute("DELETE FROM members WHERE gid=?", (gid,))
    c.execute("DELETE FROM chat_groups WHERE id=?", (gid,))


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


def chat_key(r, viewer):
    """Ключ чата глазами viewer: для группы g:N, для личного чата имя собеседника."""
    if parse_gid(r["receiver"]) is not None:
        return r["receiver"]
    return r["sender"] if r["receiver"] == viewer else r["receiver"]


def message_recipients(c, r):
    gid = parse_gid(r["receiver"])
    if gid is not None:
        return members_of(c, gid)
    return list({r["sender"], r["receiver"]})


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
def deliver(m, to, text, kind="text", mime=None, data=None, fname=None, reply_to=None, client_id=None):
    """Persist and fan out a message. client_id makes text sends idempotent across retries."""
    ts = int(time.time())
    out, pushes = [], []
    client_id = str(client_id or "").strip()[:80] or None
    if client_id and not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", client_id):
        client_id = None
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
        duplicate = c.execute("SELECT id, receiver, ts, text, kind, file_id, mime, reply_to, expires_at FROM messages WHERE sender=? AND client_id=?", (m, client_id)).fetchone() if client_id else None
        if duplicate and duplicate["receiver"] != to:
            return "Идентификатор отправки уже использован для другого чата"
        if duplicate:
            mid, ts = duplicate["id"], duplicate["ts"]
            text, kind, fid, mime, reply_to = duplicate["text"], duplicate["kind"], duplicate["file_id"], duplicate["mime"], duplicate["reply_to"]
            expires_at = duplicate["expires_at"]
        else:
            fid = None
            expires_at = None
        if data is not None and not duplicate:
            if UPLOAD_DIR:
                fid = c.execute("INSERT INTO files(owner, chat, name, mime, data) VALUES(?,?,?,?,NULL)",
                                (m, to, fname, mime)).lastrowid
                _write_upload(fid, data)
            else:
                fid = c.execute("INSERT INTO files(owner, chat, name, mime, data) VALUES(?,?,?,?,?)",
                                (m, to, fname, mime, data)).lastrowid
        if reply_to:
            # отвечать можно только на сообщение из ЭТОГО ЖЕ чата (иначе утечка чужого текста)
            try:
                rr = c.execute("SELECT id, sender, receiver FROM messages WHERE id=?", (int(reply_to),)).fetchone()
            except (TypeError, ValueError):
                rr = None
            if rr:
                if gid is not None:
                    same_chat = rr["receiver"] == to
                else:
                    same_chat = {rr["sender"], rr["receiver"]} == {m, to}
                if not same_chat:
                    rr = None
            reply_to = rr["id"] if rr else None
        if not duplicate:
            expiry_row = c.execute("SELECT expire_after FROM chat_settings WHERE owner=? AND chat=?", (m, to)).fetchone()
            expire_after = int(expiry_row["expire_after"] or 0) if expiry_row else 0
            expires_at = ts + expire_after if expire_after > 0 else None
            try:
                cur = c.execute("INSERT INTO messages(sender, receiver, text, ts, kind, file_id, mime, reply_to, client_id, expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                                (m, to, text, ts, kind, fid, mime, reply_to, client_id, expires_at))
                mid = cur.lastrowid
            except sqlite3.IntegrityError:
                if not client_id:
                    raise
                duplicate = c.execute("SELECT id, receiver, ts, text, kind, file_id, mime, reply_to, expires_at FROM messages WHERE sender=? AND client_id=?", (m, client_id)).fetchone()
                if not duplicate or duplicate["receiver"] != to:
                    raise
                mid, ts = duplicate["id"], duplicate["ts"]
                text, kind, fid, mime, reply_to = duplicate["text"], duplicate["kind"], duplicate["file_id"], duplicate["mime"], duplicate["reply_to"]
                expires_at = duplicate["expires_at"]
        reply_info = None
        if reply_to:
            rr = c.execute("SELECT id,sender,text,deleted FROM messages WHERE id=?", (reply_to,)).fetchone()
            if rr:
                reply_info = {"id": rr["id"], "sender": rr["sender"], "text": "Сообщение удалено" if rr["deleted"] else (rr["text"] or "")[:160]}
        for u in recipients:
            nm = display(c, u, m)
            out.append((u, {"id": mid, "sender": m, "receiver": to, "text": text, "ts": ts,
                            "kind": kind, "file_id": fid, "mime": mime, "reply_to": reply_to, "reply": reply_info, "name": nm, "client_id": client_id, "expires_at": expires_at}))
            if u != m and not duplicate:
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
def decorate_messages(c, rows, chat, viewer):
    items = [dict(r) for r in rows]
    ids = [x["id"] for x in items]
    if not ids: return items
    marks = ",".join("?" for _ in ids)
    reacts = {}
    for r in c.execute(f"SELECT message_id, emoji, COUNT(*) n, MAX(CASE WHEN username=? THEN 1 ELSE 0 END) mine FROM reactions WHERE message_id IN ({marks}) GROUP BY message_id,emoji", [viewer]+ids):
        reacts.setdefault(r["message_id"], []).append({"emoji":r["emoji"],"count":r["n"],"mine":bool(r["mine"])})
    pins = {r["message_id"] for r in c.execute(f"SELECT message_id FROM pins WHERE chat=? AND owner=? AND message_id IN ({marks})", [chat,viewer]+ids)}
    # галочки: сообщение прочитано, если собеседник открыл чат после него
    peer_read = 0
    is_dm = parse_gid(chat) is None and chat != viewer
    if is_dm:
        row = c.execute("SELECT last_id FROM reads WHERE username=? AND chat=?", (chat, viewer)).fetchone()
        peer_read = row["last_id"] if row else 0
    poll_rows = c.execute(
        f"SELECT p.*, (SELECT COUNT(*) FROM poll_votes v WHERE v.poll_id=p.id) AS total_votes "
        f"FROM polls p WHERE p.message_id IN ({marks})", ids
    ).fetchall()
    poll_by_message = {r["message_id"]: r for r in poll_rows}
    for x in items:
        x["reactions"] = reacts.get(x["id"], [])
        poll = poll_by_message.get(x["id"])
        if poll:
            options = json.loads(poll["options"])
            counts = [0] * len(options)
            for vote in c.execute("SELECT option_index,COUNT(*) n FROM poll_votes WHERE poll_id=? GROUP BY option_index", (poll["id"],)):
                if 0 <= vote["option_index"] < len(counts):
                    counts[vote["option_index"]] = vote["n"]
            mine = c.execute("SELECT option_index FROM poll_votes WHERE poll_id=? AND username=?", (poll["id"], viewer)).fetchone()
            x["poll"] = {"id": poll["id"], "question": poll["question"],
                          "options": options, "counts": counts,
                          "total": int(poll["total_votes"] or 0),
                          "my_vote": mine["option_index"] if mine else None,
                          "closed": bool(poll["closed_at"]),
                          "creator": poll["creator"]}
        x["pinned"] = x["id"] in pins
        if is_dm and x.get("sender") == viewer:
            x["read"] = x["id"] <= peer_read
            x["delivered"] = bool(x.get("delivered")) or x["read"]
        if x.get("deleted"):
            x["text"] = "Сообщение удалено"
            x["kind"] = "text"; x["file_id"] = None
        if x.get("reply_to"):
            rr = c.execute("SELECT id,sender,text,deleted FROM messages WHERE id=?", (x["reply_to"],)).fetchone()
            x["reply"] = ({"id":rr["id"],"sender":rr["sender"],"text":"Сообщение удалено" if rr["deleted"] else (rr["text"] or "")[:160]} if rr else None)
    return items

def can_access_message(c, mid, user):
    purge_expired_messages(c)
    r = c.execute("SELECT * FROM messages WHERE id=?", (mid,)).fetchone()
    if not r: return None
    gid = parse_gid(r["receiver"])
    if gid is not None:
        if not is_member(c,gid,user): return None
    elif user not in (r["sender"],r["receiver"]): return None
    return r



# ---------------------------------------------------------------- сообщества: истории и публичные каналы
@app.route("/api/community")
def community_home():
    user = me()
    if not user:
        return jsonify(ok=False), 401
    now = int(time.time())
    with db() as c:
        c.execute("DELETE FROM stories WHERE expires_at<=?", (now,))
        story_rows = c.execute("""SELECT s.id,s.username,s.text,s.created_at,u.name
            FROM stories s JOIN users u ON u.username=s.username
            WHERE s.expires_at>?
              AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.owner=s.username AND b.username=?)
                              OR (b.owner=? AND b.username=s.username))
              AND (s.username=? OR COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=s.username),'everyone')='everyone'
                   OR (COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=s.username),'everyone')='contacts'
                       AND EXISTS(SELECT 1 FROM contacts ct WHERE ct.owner=s.username AND ct.username=?)))
            ORDER BY s.created_at DESC LIMIT 100""", (now, user, user, user, user)).fetchall()
        channel_rows = c.execute("""SELECT ch.id,ch.name,ch.description,ch.owner,ch.created_at,
            (SELECT COUNT(*) FROM channel_members cm WHERE cm.channel_id=ch.id) AS subscribers,
            EXISTS(SELECT 1 FROM channel_members cm WHERE cm.channel_id=ch.id AND cm.username=?) AS joined,
            (SELECT COUNT(*) FROM channel_posts cp WHERE cp.channel_id=ch.id) AS posts
            FROM channels ch ORDER BY ch.created_at DESC LIMIT 100""", (user,)).fetchall()
        own_channels = c.execute("SELECT id FROM channels WHERE owner=?", (user,)).fetchall()
    return jsonify(ok=True, stories=[dict(x) for x in story_rows],
                   channels=[dict(x) for x in channel_rows],
                   my_channels=[x["id"] for x in own_channels])


@app.route("/api/stories", methods=["POST"])
def create_story():
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    if not rate_ok("story:" + user, 10, 3600):
        return jsonify(ok=False, error="Слишком много историй. Попробуйте позже."), 429
    data = request.get_json(silent=True) or {}
    text = (data.get("text") or "").strip()
    if not text or len(text) > 500:
        return jsonify(ok=False, error="История должна содержать от 1 до 500 символов"), 400
    now = int(time.time())
    with db() as c:
        c.execute("DELETE FROM stories WHERE expires_at<=?", (now,))
        c.execute("INSERT INTO stories(username,text,created_at,expires_at) VALUES(?,?,?,?)",
                  (user, text, now, now + 24 * 3600))
    return jsonify(ok=True, expires_at=now + 24 * 3600)


@app.route("/api/channels", methods=["POST"])
def create_channel():
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    data = request.get_json(silent=True) or {}
    if not rate_ok("chan:" + user, 5, 86400):
        return jsonify(ok=False, error="Можно создать не больше 5 каналов в сутки"), 429
    name = (data.get("name") or "").strip()[:48]
    description = (data.get("description") or "").strip()[:240]
    if len(name) < 3:
        return jsonify(ok=False, error="Название канала должно быть не короче 3 символов"), 400
    with db() as c:
        cur = c.execute("INSERT INTO channels(name,description,owner,created_at) VALUES(?,?,?,?)",
                        (name, description, user, int(time.time())))
        cid = cur.lastrowid
        c.execute("INSERT INTO channel_members(channel_id,username,joined_at) VALUES(?,?,?)",
                  (cid, user, int(time.time())))
    return jsonify(ok=True, id=cid)


@app.route("/api/channels/<int:cid>/subscribe", methods=["POST"])
def channel_subscribe(cid):
    user = me()
    if not user:
        return jsonify(ok=False), 401
    if not rate_ok("sub:" + user, 60, 60):
        return jsonify(ok=False, error="Слишком часто"), 429
    with db() as c:
        channel = c.execute("SELECT id,owner FROM channels WHERE id=?", (cid,)).fetchone()
        if not channel:
            return jsonify(ok=False, error="Канал не найден"), 404
        existing = c.execute("SELECT 1 FROM channel_members WHERE channel_id=? AND username=?",
                             (cid, user)).fetchone()
        if existing and channel["owner"] != user:
            c.execute("DELETE FROM channel_members WHERE channel_id=? AND username=?", (cid, user))
            joined = False
        else:
            c.execute("INSERT OR IGNORE INTO channel_members(channel_id,username,joined_at) VALUES(?,?,?)",
                      (cid, user, int(time.time())))
            joined = True
    return jsonify(ok=True, joined=joined)


@app.route("/api/channels/<int:cid>/posts", methods=["GET", "POST"])
def channel_posts(cid):
    user = me()
    if not user:
        return jsonify(ok=False), 401
    with db() as c:
        channel = c.execute("SELECT id,name,owner FROM channels WHERE id=?", (cid,)).fetchone()
        if not channel:
            return jsonify(ok=False, error="Канал не найден"), 404
        member = c.execute("SELECT 1 FROM channel_members WHERE channel_id=? AND username=?",
                           (cid, user)).fetchone()
        if request.method == "GET":
            if not member:
                return jsonify(ok=False, error="Сначала подпишитесь на канал"), 403
            rows = c.execute("""SELECT p.id,p.text,p.created_at,p.author,u.name
                FROM channel_posts p JOIN users u ON u.username=p.author
                WHERE p.channel_id=? ORDER BY p.id DESC LIMIT 100""", (cid,)).fetchall()
            return jsonify(ok=True, channel=dict(channel), posts=[dict(x) for x in rows])
        if channel["owner"] != user:
            return jsonify(ok=False, error="Публиковать может только владелец канала"), 403
        if not rate_ok("post:" + user, 30, 60):
            return jsonify(ok=False, error="Слишком часто. Подождите минуту."), 429
        data = request.get_json(silent=True) or {}
        text = (data.get("text") or "").strip()
        if not text or len(text) > 4000:
            return jsonify(ok=False, error="Публикация должна содержать от 1 до 4000 символов"), 400
        c.execute("INSERT INTO channel_posts(channel_id,author,text,created_at) VALUES(?,?,?,?)",
                  (cid, user, text, int(time.time())))
    return jsonify(ok=True)


# ---------------------------------------------------------------- Ramplez social platform
SOCIAL_MEDIA_TYPES = {
    ".jpg": ("image/jpeg", "image"), ".jpeg": ("image/jpeg", "image"),
    ".png": ("image/png", "image"), ".webp": ("image/webp", "image"),
    ".gif": ("image/gif", "image"),
    ".mp4": ("video/mp4", "video"), ".m4v": ("video/mp4", "video"),
    ".mov": ("video/quicktime", "video"), ".webm": ("video/webm", "video"),
    ".pdf": ("application/pdf", "file"), ".txt": ("text/plain", "file"),
    ".zip": ("application/zip", "file"),
}
SOCIAL_MEDIA_MAX_FILES = 4
SOCIAL_MEDIA_MAX_TOTAL = 10 * 1024 * 1024


def _social_media_kind(filename, data):
    ext = os.path.splitext((filename or "").lower())[1]
    spec = SOCIAL_MEDIA_TYPES.get(ext)
    if not spec:
        return None
    mime, kind = spec
    if mime == "image/jpeg" and not data.startswith(b"\xff\xd8\xff"):
        return None
    if mime == "image/png" and not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    if mime == "image/webp" and not (data[:4] == b"RIFF" and data[8:12] == b"WEBP"):
        return None
    if mime == "image/gif" and not data.startswith((b"GIF87a", b"GIF89a")):
        return None
    if mime == "application/pdf" and not data.startswith(b"%PDF-"):
        return None
    if mime == "application/zip" and not data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return None
    if mime in ("video/mp4", "video/quicktime") and b"ftyp" not in data[:32]:
        return None
    if mime == "video/webm" and not data.startswith(b"\x1aE\xdf\xa3"):
        return None
    return mime, kind


def _social_media_payload(c, post_id):
    rows = c.execute("SELECT id,filename,mime,media_kind FROM social_media WHERE post_id=? ORDER BY id", (post_id,)).fetchall()
    return [dict(id=row["id"], filename=row["filename"], mime=row["mime"], kind=row["media_kind"], url="/api/social/media/" + str(row["id"])) for row in rows]


def _follow_counts(c, username):
    row = c.execute("""SELECT
        (SELECT COUNT(*) FROM follows WHERE following_id=?) AS followers,
        (SELECT COUNT(*) FROM follows WHERE follower_id=?) AS following""", (username, username)).fetchone()
    return {"followers": int(row["followers"]), "following": int(row["following"])}


def _follow_target(c, viewer, raw_username):
    username = (raw_username or "").strip().lower()
    if not USER_RE.fullmatch(username):
        return None, (jsonify(ok=False, error="Некорректный username"), 400)
    target = c.execute("SELECT username FROM users WHERE username=?", (username,)).fetchone()
    if not target:
        return None, (jsonify(ok=False, error="Пользователь не найден"), 404)
    if username != viewer and not profile_visible(c, viewer, username):
        return None, (jsonify(ok=False, error="Профиль недоступен"), 404)
    if username != viewer and (is_blocked(c, viewer, username) or is_blocked(c, username, viewer)):
        return None, (jsonify(ok=False, error="Пользователь недоступен"), 404)
    return username, None


def _social_media_payloads(c, post_ids):
    ids = [int(value) for value in post_ids]
    if not ids:
        return {}
    placeholders = ",".join("?" for _ in ids)
    rows = c.execute(
        f"SELECT id,post_id,filename,mime,media_kind FROM social_media WHERE post_id IN ({placeholders}) ORDER BY post_id,id",
        ids,
    ).fetchall()
    grouped = {post_id: [] for post_id in ids}
    for row in rows:
        grouped[row["post_id"]].append({
            "id": row["id"], "filename": row["filename"], "mime": row["mime"],
            "kind": row["media_kind"], "url": "/api/social/media/" + str(row["id"]),
        })
    return grouped


@app.route("/api/follow/<user_id>", methods=["POST", "DELETE"])
def follow_user(user_id):
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    if not rate_ok("follow:" + user, 90, 60):
        return jsonify(ok=False, error="Слишком много действий. Попробуйте позже."), 429
    try:
        with db() as c:
            c.execute("BEGIN IMMEDIATE")
            target, error = _follow_target(c, user, user_id)
            if error:
                return error
            if target == user:
                return jsonify(ok=False, error="Нельзя подписаться на самого себя"), 400
            if request.method == "POST":
                cur = c.execute(
                    "INSERT OR IGNORE INTO follows(follower_id,following_id,created_at) VALUES(?,?,?)",
                    (user, target, int(time.time())),
                )
                changed = cur.rowcount == 1
                following = True
            else:
                cur = c.execute("DELETE FROM follows WHERE follower_id=? AND following_id=?", (user, target))
                changed = cur.rowcount == 1
                following = False
            counts = _follow_counts(c, target)
            own_counts = _follow_counts(c, user)
    except sqlite3.IntegrityError:
        return jsonify(ok=False, error="Пользователь больше недоступен"), 404
    except sqlite3.OperationalError:
        return jsonify(ok=False, error="База данных временно занята. Попробуйте ещё раз."), 503
    return jsonify(ok=True, following=following, changed=changed,
                   followers=counts["followers"], following_count=counts["following"],
                   my_followers=own_counts["followers"], my_following=own_counts["following"])


@app.route("/api/follow-status/<user_id>")
def follow_status(user_id):
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    with db() as c:
        target, error = _follow_target(c, user, user_id)
        if error:
            return error
        counts = _follow_counts(c, target)
        following = bool(target != user and c.execute(
            "SELECT 1 FROM follows WHERE follower_id=? AND following_id=?", (user, target)
        ).fetchone())
    return jsonify(ok=True, username=target, following=following,
                   followers=counts["followers"], following_count=counts["following"])


def _follow_list_response(target, direction):
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    try:
        limit = max(1, min(int(request.args.get("limit", 30)), 50))
        offset = max(0, int(request.args.get("offset", 0)))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Некорректная пагинация"), 400
    with db() as c:
        username, error = _follow_target(c, user, target)
        if error:
            return error
        block_filter = "NOT EXISTS(SELECT 1 FROM blocks b WHERE (b.owner=u.username AND b.username=?) OR (b.owner=? AND b.username=u.username))"
        if direction == "followers":
            total = c.execute(f"SELECT COUNT(*) FROM follows f JOIN users u ON u.username=f.follower_id WHERE f.following_id=? AND {block_filter}",
                              (username, user, user)).fetchone()[0]
            rows = c.execute(f"""SELECT u.username,u.name,u.av,f.created_at,
                EXISTS(SELECT 1 FROM follows mine WHERE mine.follower_id=? AND mine.following_id=u.username) AS is_following
                FROM follows f JOIN users u ON u.username=f.follower_id
                WHERE f.following_id=? AND {block_filter} ORDER BY f.created_at DESC,f.id DESC LIMIT ? OFFSET ?""",
                (user, username, user, user, limit, offset)).fetchall()
        else:
            total = c.execute(f"SELECT COUNT(*) FROM follows f JOIN users u ON u.username=f.following_id WHERE f.follower_id=? AND {block_filter}",
                              (username, user, user)).fetchone()[0]
            rows = c.execute(f"""SELECT u.username,u.name,u.av,f.created_at,
                EXISTS(SELECT 1 FROM follows mine WHERE mine.follower_id=? AND mine.following_id=u.username) AS is_following
                FROM follows f JOIN users u ON u.username=f.following_id
                WHERE f.follower_id=? AND {block_filter} ORDER BY f.created_at DESC,f.id DESC LIMIT ? OFFSET ?""",
                (user, username, user, user, limit, offset)).fetchall()
    return jsonify(ok=True, users=[dict(row) for row in rows], total=int(total),
                   limit=limit, offset=offset, has_more=offset + len(rows) < total)


@app.route("/api/followers/<user_id>")
def get_followers(user_id):
    return _follow_list_response(user_id, "followers")


@app.route("/api/following/<user_id>")
def get_following(user_id):
    return _follow_list_response(user_id, "following")


@app.route("/api/social/following-feed")
def social_following_feed():
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    try:
        limit = max(1, min(int(request.args.get("limit", 30)), 50))
        before_id = max(0, int(request.args.get("before_id", 0)))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Некорректная пагинация"), 400
    with db() as c:
        rows = c.execute("""SELECT p.id,p.username,p.body,p.created_at,u.name,u.av,p.repost_of,
            op.username AS original_username,op.body AS original_body,ou.name AS original_name,ou.av AS original_av,
            (SELECT COUNT(*) FROM social_likes l WHERE l.post_id=p.id) AS likes,
            EXISTS(SELECT 1 FROM social_likes l WHERE l.post_id=p.id AND l.username=?) AS liked,
            (SELECT COUNT(*) FROM social_comments cm WHERE cm.post_id=p.id) AS comments,
            EXISTS(SELECT 1 FROM social_posts rp WHERE rp.repost_of=COALESCE(p.repost_of,p.id) AND rp.username=?) AS reposted
            FROM social_posts p JOIN users u ON u.username=p.username
            LEFT JOIN social_posts op ON op.id=p.repost_of
            LEFT JOIN users ou ON ou.username=op.username
            WHERE EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=? AND f.following_id=p.username)
              AND (?=0 OR p.id<?)
              AND NOT EXISTS(SELECT 1 FROM blocks b WHERE (b.owner=p.username AND b.username=?) OR (b.owner=? AND b.username=p.username))
              AND (COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=p.username),'everyone')='everyone'
                   OR (COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=p.username),'everyone')='contacts'
                       AND EXISTS(SELECT 1 FROM contacts ct WHERE ct.owner=p.username AND ct.username=?)))
              AND (p.repost_of IS NULL OR EXISTS(SELECT 1 FROM social_posts source
                   WHERE source.id=p.repost_of
                     AND (source.username=? OR COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=source.username),'everyone')='everyone'
                          OR (COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=source.username),'everyone')='contacts'
                              AND EXISTS(SELECT 1 FROM contacts ct WHERE ct.owner=source.username AND ct.username=?)))
                     AND NOT EXISTS(SELECT 1 FROM blocks b WHERE (b.owner=source.username AND b.username=?) OR (b.owner=? AND b.username=source.username))))
            ORDER BY p.id DESC LIMIT ?""",
            (user, user, user, before_id, before_id, user, user, user, user, user, user, user, limit + 1)).fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        post_ids = [row["id"] for row in rows]
        media_ids = post_ids + [row["repost_of"] for row in rows if row["repost_of"]]
        media_by_post = _social_media_payloads(c, media_ids)
        posts = []
        for row in rows:
            item = dict(row)
            item["media"] = media_by_post.get(item["id"], [])
            item["original_media"] = media_by_post.get(item["repost_of"], []) if item.get("repost_of") else []
            posts.append(item)
    next_cursor = posts[-1]["id"] if posts and has_more else None
    return jsonify(ok=True, posts=posts, next_cursor=next_cursor)

@app.route("/api/social/feed", methods=["GET", "POST"])
def social_feed():
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    if request.method == "POST":
        if request.content_type and request.content_type.startswith("multipart/form-data"):
            body = (request.form.get("body") or "").strip()
            uploaded = [item for item in request.files.getlist("media") if item and item.filename]
        else:
            data = request.get_json(silent=True) or {}
            body = str(data.get("body") or "").strip()
            uploaded = []
        if len(body) > 1200:
            return jsonify(ok=False, error="Текст публикации не должен превышать 1200 символов"), 400
        if not body and not uploaded:
            return jsonify(ok=False, error="Добавь текст, фото, видео или файл"), 400
        if len(uploaded) > SOCIAL_MEDIA_MAX_FILES:
            return jsonify(ok=False, error="Можно прикрепить не более 4 файлов"), 400
        if not rate_ok("social_post:" + user, 12, 3600):
            return jsonify(ok=False, error="Слишком много публикаций. Попробуйте позже."), 429
        prepared = []
        total_size = 0
        for item in uploaded:
            filename = os.path.basename(item.filename or "file").replace("\x00", "")[:120] or "file"
            blob = item.read(SOCIAL_MEDIA_MAX_TOTAL + 1)
            total_size += len(blob)
            if not blob or total_size > SOCIAL_MEDIA_MAX_TOTAL:
                return jsonify(ok=False, error="Файлы пустые или общий размер превышает 10 МБ"), 400
            detected = _social_media_kind(filename, blob)
            if not detected:
                return jsonify(ok=False, error="Формат файла не поддерживается или содержимое не соответствует расширению: " + filename), 400
            mime, media_kind = detected
            prepared.append((filename, mime, media_kind, blob))
        now = int(time.time())
        with db() as c:
            cur = c.execute("INSERT INTO social_posts(username,body,created_at) VALUES(?,?,?)", (user, body, now))
            post_id = cur.lastrowid
            for filename, mime, media_kind, blob in prepared:
                c.execute("INSERT INTO social_media(post_id,username,filename,mime,media_kind,data,created_at) VALUES(?,?,?,?,?,?,?)",
                          (post_id, user, filename, mime, media_kind, sqlite3.Binary(blob), now))
        return jsonify(ok=True, id=post_id, created_at=now)

    try:
        limit = max(1, min(int(request.args.get("limit", 60)), 100))
    except (TypeError, ValueError):
        limit = 60
    target = (request.args.get("user") or "").strip().lower()
    try:
        before_id = max(0, int(request.args.get("before_id", 0)))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Некорректная пагинация"), 400
    if target and not USER_RE.fullmatch(target):
        return jsonify(ok=False, error="Некорректный пользователь"), 400
    with db() as c:
        params = [user, user]
        where = "NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.owner=p.username AND b.username=?) OR (b.owner=? AND b.username=p.username))"
        if target:
            where += " AND p.username=?"
            params.append(target)
        where += " AND (p.username=? OR COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=p.username),'everyone')='everyone' OR (COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=p.username),'everyone')='contacts' AND EXISTS(SELECT 1 FROM contacts ct WHERE ct.owner=p.username AND ct.username=?)))"
        where += " AND (p.repost_of IS NULL OR EXISTS(SELECT 1 FROM social_posts source WHERE source.id=p.repost_of AND (source.username=? OR COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=source.username),'everyone')='everyone' OR (COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=source.username),'everyone')='contacts' AND EXISTS(SELECT 1 FROM contacts ct WHERE ct.owner=source.username AND ct.username=?))) AND NOT EXISTS(SELECT 1 FROM blocks b WHERE (b.owner=source.username AND b.username=?) OR (b.owner=? AND b.username=source.username))))"
        params.extend([user, user, user, user])
        where += " AND (?=0 OR p.id<?)"
        params.extend([user, user, before_id, before_id, limit + 1])
        rows = c.execute(f"""SELECT p.id,p.username,p.body,p.created_at,u.name,u.av,p.repost_of,
            op.username AS original_username, op.body AS original_body, ou.name AS original_name, ou.av AS original_av,
            (SELECT COUNT(*) FROM social_likes l WHERE l.post_id=p.id) AS likes,
            EXISTS(SELECT 1 FROM social_likes l WHERE l.post_id=p.id AND l.username=?) AS liked,
            (SELECT COUNT(*) FROM social_comments cm WHERE cm.post_id=p.id) AS comments,
            EXISTS(SELECT 1 FROM social_posts rp WHERE rp.repost_of=COALESCE(p.repost_of,p.id) AND rp.username=?) AS reposted
            FROM social_posts p JOIN users u ON u.username=p.username
            LEFT JOIN social_posts op ON op.id=p.repost_of
            LEFT JOIN users ou ON ou.username=op.username
            WHERE {where} ORDER BY p.id DESC LIMIT ?""", [user, user] + params).fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        media_ids = [row["id"] for row in rows] + [row["repost_of"] for row in rows if row["repost_of"]]
        media_by_post = _social_media_payloads(c, media_ids)
        posts = []
        for row in rows:
            item = dict(row)
            item["media"] = media_by_post.get(item["id"], [])
            item["original_media"] = media_by_post.get(item["repost_of"], []) if item.get("repost_of") else []
            posts.append(item)
    next_cursor = posts[-1]["id"] if posts and has_more else None
    return jsonify(ok=True, posts=posts, next_cursor=next_cursor)


@app.route("/api/social/worlds")
def social_worlds():
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    try:
        limit = max(1, min(int(request.args.get("limit", 20)), 50))
        offset = max(0, int(request.args.get("offset", 0)))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Некорректная пагинация"), 400
    visibility = "(COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=u.username),'everyone')='everyone' OR (COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=u.username),'everyone')='contacts' AND EXISTS(SELECT 1 FROM contacts ct WHERE ct.owner=u.username AND ct.username=?)))"
    blocked = "NOT EXISTS(SELECT 1 FROM blocks b WHERE (b.owner=u.username AND b.username=?) OR (b.owner=? AND b.username=u.username))"
    with db() as c:
        total = c.execute(f"""SELECT COUNT(*) FROM (
            SELECT u.username FROM users u JOIN social_posts p ON p.username=u.username
            WHERE u.username<>? AND {visibility} AND {blocked}
            GROUP BY u.username
        )""", (user, user, user, user)).fetchone()[0]
        rows = c.execute(f"""SELECT u.username,u.name,u.av,COUNT(p.id) AS posts,MAX(p.created_at) AS last_post,
            (SELECT COUNT(*) FROM follows f WHERE f.following_id=u.username) AS followers,
            EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=? AND f.following_id=u.username) AS is_following
            FROM users u JOIN social_posts p ON p.username=u.username
            WHERE u.username<>? AND {visibility} AND {blocked}
            GROUP BY u.username,u.name,u.av ORDER BY last_post DESC,followers DESC LIMIT ? OFFSET ?""",
            (user, user, user, user, user, limit, offset)).fetchall()
    return jsonify(ok=True, people=[dict(row) for row in rows], total=int(total),
                   limit=limit, offset=offset, has_more=offset + len(rows) < total)


@app.route("/api/social/like/<int:post_id>", methods=["POST"])
def social_like(post_id):
    user = me()
    if not user:
        return jsonify(ok=False), 401
    if not rate_ok("social_like:" + user, 120, 60):
        return jsonify(ok=False, error="Слишком часто"), 429
    now = int(time.time())
    with db() as c:
        post = c.execute("SELECT username,repost_of FROM social_posts WHERE id=?", (post_id,)).fetchone()
        if not post:
            return jsonify(ok=False, error="Публикация не найдена"), 404
        if not social_content_visible(c, user, post):
            return jsonify(ok=False, error="Публикация недоступна"), 403
        existing = c.execute("SELECT 1 FROM social_likes WHERE post_id=? AND username=?", (post_id, user)).fetchone()
        if existing:
            c.execute("DELETE FROM social_likes WHERE post_id=? AND username=?", (post_id, user))
            liked = False
        else:
            c.execute("INSERT OR IGNORE INTO social_likes(post_id,username,created_at) VALUES(?,?,?)", (post_id, user, now))
            liked = True
        count = c.execute("SELECT COUNT(*) FROM social_likes WHERE post_id=?", (post_id,)).fetchone()[0]
    return jsonify(ok=True, liked=liked, likes=count)


@app.route("/api/social/post/<int:post_id>", methods=["DELETE"])
def social_delete_post(post_id):
    user = me()
    if not user:
        return jsonify(ok=False), 401
    with db() as c:
        row = c.execute("SELECT username FROM social_posts WHERE id=?", (post_id,)).fetchone()
        if not row:
            return jsonify(ok=False, error="Публикация не найдена"), 404
        if row["username"] != user and not is_admin(user):
            return jsonify(ok=False, error="Можно удалить только свою публикацию"), 403
        child_posts = "SELECT id FROM social_posts WHERE repost_of=?"
        for table in ("social_likes", "social_comments", "social_media", "social_reposts"):
            c.execute(f"DELETE FROM {table} WHERE post_id=? OR post_id IN ({child_posts})", (post_id, post_id))
        c.execute("DELETE FROM social_posts WHERE repost_of=?", (post_id,))
        c.execute("DELETE FROM social_posts WHERE id=?", (post_id,))
    return jsonify(ok=True)


@app.route("/api/social/media/<int:media_id>")
def social_media_file(media_id):
    user = me()
    if not user:
        return "", 401
    with db() as c:
        row = c.execute("""SELECT sm.filename,sm.mime,sm.media_kind,sm.data,p.username,p.repost_of,p.id AS post_id,
            COALESCE(ps.profile,'everyone') AS profile
            FROM social_media sm JOIN social_posts p ON p.id=sm.post_id
            LEFT JOIN privacy_settings ps ON ps.username=p.username WHERE sm.id=?""", (media_id,)).fetchone()
        if not row:
            return "", 404
        owner = row["username"]
        if not social_content_visible(c, user, {"username": owner, "repost_of": row["repost_of"]}):
            return "", 403
        blob = row["data"]
        filename = row["filename"]
        mime = row["mime"]
        media_kind = row["media_kind"]
    inline = media_kind in ("image", "video")
    response = send_file(io.BytesIO(blob), mimetype=mime, as_attachment=not inline,
                         download_name=filename, conditional=True)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "private, max-age=86400"
    if inline:
        response.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    return response


@app.route("/api/social/comments/<int:post_id>", methods=["GET", "POST"])
def social_comments(post_id):
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    with db() as c:
        post = c.execute("SELECT username,repost_of FROM social_posts WHERE id=?", (post_id,)).fetchone()
        if not post:
            return jsonify(ok=False, error="Публикация не найдена"), 404
        if not social_content_visible(c, user, post):
            return jsonify(ok=False, error="Обсуждение недоступно"), 403
        if request.method == "POST":
            if not rate_ok("social_comment:" + user, 40, 3600):
                return jsonify(ok=False, error="Слишком много комментариев. Попробуйте позже."), 429
            data = request.get_json(silent=True) or {}
            body = str(data.get("body") or "").strip()
            if not body or len(body) > 600:
                return jsonify(ok=False, error="Комментарий должен содержать от 1 до 600 символов"), 400
            now = int(time.time())
            cur = c.execute("INSERT INTO social_comments(post_id,username,body,created_at) VALUES(?,?,?,?)", (post_id,user,body,now))
            return jsonify(ok=True, id=cur.lastrowid, created_at=now)
        rows = c.execute("""SELECT cm.id,cm.username,cm.body,cm.created_at,u.name,u.av
            FROM social_comments cm JOIN users u ON u.username=cm.username
            WHERE cm.post_id=? AND NOT EXISTS(SELECT 1 FROM blocks b WHERE (b.owner=cm.username AND b.username=?) OR (b.owner=? AND b.username=cm.username))
            ORDER BY cm.id ASC LIMIT 100""", (post_id,user,user)).fetchall()
    return jsonify(ok=True, comments=[dict(row) for row in rows])


@app.route("/api/social/repost/<int:post_id>", methods=["POST"])
def social_repost(post_id):
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    if not rate_ok("social_repost:" + user, 30, 3600):
        return jsonify(ok=False, error="Слишком много репостов. Попробуйте позже."), 429
    now = int(time.time())
    with db() as c:
        original = c.execute("""SELECT p.id,p.username,p.repost_of
            FROM social_posts p LEFT JOIN privacy_settings ps ON ps.username=p.username WHERE p.id=?""", (post_id,)).fetchone()
        if not original:
            return jsonify(ok=False, error="Публикация не найдена"), 404
        if not social_content_visible(c, user, original):
            return jsonify(ok=False, error="Эту публикацию нельзя репостнуть"), 403
        root_id = original["repost_of"] or original["id"]
        existing = c.execute("SELECT id FROM social_posts WHERE username=? AND repost_of=?", (user,root_id)).fetchone()
        if existing:
            c.execute("DELETE FROM social_posts WHERE id=?", (existing["id"],))
            return jsonify(ok=True, reposted=False)
        c.execute("INSERT INTO social_posts(username,body,created_at,repost_of) VALUES(?,?,?,?)", (user,"",now,root_id))
    return jsonify(ok=True, reposted=True)


@app.route("/api/social/comment/<int:comment_id>", methods=["DELETE"])
def social_delete_comment(comment_id):
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    with db() as c:
        row = c.execute("SELECT username FROM social_comments WHERE id=?", (comment_id,)).fetchone()
        if not row:
            return jsonify(ok=False, error="Комментарий не найден"), 404
        if row["username"] != user and not is_admin(user):
            return jsonify(ok=False, error="Можно удалить только свой комментарий"), 403
        c.execute("DELETE FROM social_comments WHERE id=?", (comment_id,))
    return jsonify(ok=True)


@app.route("/api/social/pulse")
def social_pulse():
    user = me()
    if not user:
        return jsonify(ok=False), 401
    since = int(time.time()) - 7 * 86400
    with db() as c:
        rows = c.execute("""SELECT p.username,u.name,u.av,COUNT(*) AS activity,MAX(p.created_at) AS last_activity,
            (SELECT COUNT(*) FROM follows f WHERE f.following_id=p.username) AS followers,
            EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=? AND f.following_id=p.username) AS is_following
            FROM social_posts p JOIN users u ON u.username=p.username
            WHERE p.created_at>=? AND p.username<>?
              AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.owner=p.username AND b.username=?) OR (b.owner=? AND b.username=p.username))
              AND (COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=p.username),'everyone')='everyone' OR (COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=p.username),'everyone')='contacts' AND EXISTS(SELECT 1 FROM contacts ct WHERE ct.owner=p.username AND ct.username=?)))
            GROUP BY p.username,u.name,u.av ORDER BY activity DESC,last_activity DESC LIMIT 12""", (user,since,user,user,user,user)).fetchall()
        popular_rows = c.execute("""SELECT p.id,p.username,p.body,p.created_at,u.name,u.av,p.repost_of,
            op.username AS original_username,op.body AS original_body,ou.name AS original_name,ou.av AS original_av,
            (SELECT COUNT(*) FROM social_likes l WHERE l.post_id=p.id) AS likes,
            EXISTS(SELECT 1 FROM social_likes l WHERE l.post_id=p.id AND l.username=?) AS liked,
            (SELECT COUNT(*) FROM social_comments cm WHERE cm.post_id=p.id) AS comments,
            EXISTS(SELECT 1 FROM social_posts rp WHERE rp.repost_of=COALESCE(p.repost_of,p.id) AND rp.username=?) AS reposted
            FROM social_posts p JOIN users u ON u.username=p.username
            LEFT JOIN social_posts op ON op.id=p.repost_of LEFT JOIN users ou ON ou.username=op.username
            WHERE p.created_at>=?
              AND NOT EXISTS(SELECT 1 FROM blocks b WHERE (b.owner=p.username AND b.username=?) OR (b.owner=? AND b.username=p.username))
              AND (p.username=? OR COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=p.username),'everyone')='everyone'
                   OR (COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=p.username),'everyone')='contacts'
                       AND EXISTS(SELECT 1 FROM contacts ct WHERE ct.owner=p.username AND ct.username=?)))
              AND (p.repost_of IS NULL OR EXISTS(SELECT 1 FROM social_posts source
                   WHERE source.id=p.repost_of
                     AND (source.username=? OR COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=source.username),'everyone')='everyone'
                          OR (COALESCE((SELECT ps.profile FROM privacy_settings ps WHERE ps.username=source.username),'everyone')='contacts'
                              AND EXISTS(SELECT 1 FROM contacts ct WHERE ct.owner=source.username AND ct.username=?)))
                     AND NOT EXISTS(SELECT 1 FROM blocks b WHERE (b.owner=source.username AND b.username=?) OR (b.owner=? AND b.username=source.username))))
            ORDER BY ((SELECT COUNT(*) FROM social_likes l WHERE l.post_id=p.id)*2 +
                      (SELECT COUNT(*) FROM social_comments cm WHERE cm.post_id=p.id)*3) DESC,p.id DESC LIMIT 8""",
            (user,user,since,user,user,user,user,user,user,user,user)).fetchall()
        media_ids = [row["id"] for row in popular_rows] + [row["repost_of"] for row in popular_rows if row["repost_of"]]
        media_by_post = _social_media_payloads(c, media_ids)
        popular_posts = []
        for row in popular_rows:
            item = dict(row)
            item["media"] = media_by_post.get(item["id"], [])
            item["original_media"] = media_by_post.get(item["repost_of"], []) if item.get("repost_of") else []
            popular_posts.append(item)
    return jsonify(ok=True, people=[dict(row) for row in rows], posts=popular_posts)


@app.route("/api/social/lab", methods=["GET", "POST"])
def social_lab():
    user = me()
    if not user:
        return jsonify(ok=False), 401
    features = {"worlds_preview", "pulse_preview", "profile_cards"}
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        feature = str(data.get("feature") or "")
        enabled = bool(data.get("enabled"))
        if feature not in features:
            return jsonify(ok=False, error="Неизвестный эксперимент"), 400
        with db() as c:
            c.execute("""INSERT INTO social_lab(username,feature,enabled,updated_at) VALUES(?,?,?,?)
                ON CONFLICT(username,feature) DO UPDATE SET enabled=excluded.enabled,updated_at=excluded.updated_at""",
                (user,feature,int(enabled),int(time.time())))
        return jsonify(ok=True, feature=feature, enabled=enabled)
    with db() as c:
        rows = c.execute("SELECT feature,enabled FROM social_lab WHERE username=?", (user,)).fetchall()
    return jsonify(ok=True, flags={row["feature"]: bool(row["enabled"]) for row in rows})


@app.route("/api/forward", methods=["POST"])
def forward_message():
    user = me()
    if not user:
        return jsonify(ok=False, error="Войдите в аккаунт"), 401
    if not rate_ok("fwd:" + user, 30, 60):
        return jsonify(ok=False, error="Слишком часто. Подождите минуту."), 429
    data = request.get_json(silent=True) or {}
    try:
        mid = int(data.get("id"))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Некорректное сообщение"), 400
    target = str(data.get("to") or "").strip().lower()
    with db() as c:
        source = can_access_message(c, mid, user)
        if not source or source["deleted"]:
            return jsonify(ok=False, error="Сообщение недоступно"), 404
        text, kind, mime, fname, blob = source["text"], source["kind"] or "text", source["mime"], None, None
        if source["file_id"]:
            f = c.execute("SELECT name,mime,data FROM files WHERE id=?", (source["file_id"],)).fetchone()
            if f:
                fname, mime, blob = f["name"], f["mime"], f["data"]
                if blob is None and UPLOAD_DIR:
                    try:
                        with open(_upload_path(source["file_id"]), "rb") as fh:
                            blob = fh.read()
                    except OSError:
                        blob = None
            if blob is None:
                return jsonify(ok=False, error="Файл недоступен"), 404
    if not target or target == (source["receiver"] if source["sender"] == user else source["sender"]):
        # Пересылка в тот же диалог не имеет смысла, но переслать самому себе можно.
        if not target:
            return jsonify(ok=False, error="Выберите чат"), 400
    error = deliver(user, target, text, kind, mime, blob, fname)
    if error:
        return jsonify(ok=False, error="Нельзя переслать в этот чат: " + error), 400
    return jsonify(ok=True)


# ---------------------------------------------------------------- страницы
@app.route("/")
def index():
    invite = (request.args.get("invite") or "").strip().lower()
    if invite and USER_RE.fullmatch(invite) and not me():
        session["pending_invite"] = invite
    if not me():
        return redirect("/login")
    pending_invite = session.pop("pending_invite", None)
    if pending_invite and not invite:
        return redirect("/?invite=" + pending_invite)
    with db() as c:
        r = c.execute("SELECT name, av FROM users WHERE username=?", (me(),)).fetchone()
    if not r:
        session.clear()
        return redirect("/login")
    with db() as c:
        link_device(c, me())
        ban = active_ban(c, me())
        ban_info = ({"reason": ban["reason"] or "Причина не указана", "expires_at": ban["expires_at"]} if ban else None)
    return render_template("chat.html", username=me(), name=r["name"], av=r["av"] or 0,
                           ban_info=ban_info, ice_servers=ice_server_config(), csrf_token=csrf_token())


@app.route("/api/ban_status")
def ban_status():
    if not me():
        return jsonify(ok=False), 401
    with db() as c:
        ban = active_ban(c, me())
        if not ban:
            return jsonify(ok=True, banned=False)
        return jsonify(ok=True, banned=True, reason=ban["reason"] or "Причина не указана", expires_at=ban["expires_at"])


@app.route("/health")
def health_check():
    """Readiness check for the web process, templates and database connection."""
    template_dir = app.template_folder
    templates = {
        "login": os.path.isfile(os.path.join(template_dir, "login.html")),
        "chat": os.path.isfile(os.path.join(template_dir, "chat.html")),
    }
    database = False
    try:
        with db() as c:
            c.execute("SELECT 1").fetchone()
            database = True
    except sqlite3.Error:
        app.logger.exception("Health check database probe failed")
    ready = all(templates.values()) and database
    return jsonify(ok=ready, app="Ramplez", database=database, templates=templates), (200 if ready else 503)


@app.route("/login")
def login_page():
    if me():
        return redirect("/")
    return render_template("login.html")


@app.route("/favicon.ico")
def favicon():
    return send_from_directory(app.static_folder, "favicon.ico", mimetype="image/vnd.microsoft.icon")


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
    free = valid and not exists(u)
    return jsonify(valid=valid, free=free, same=(u == me()),
                   admin_code_required=(valid and u == ADMIN_USERNAME and free))


@app.route("/api/register", methods=["POST"])
def register():
    d = request.get_json(silent=True) or {}
    u = (d.get("username") or "").strip().lower()
    name = (d.get("name") or "").strip()[:40] or u
    pw = d.get("password") or ""
    if not USER_RE.fullmatch(u):
        return jsonify(ok=False, error="Юзернейм: 3–20 символов, a-z, 0-9, _"), 400
    if len(pw) < 8:
        return jsonify(ok=False, error="Пароль должен содержать минимум 8 символов"), 400
    if u == ADMIN_USERNAME and not exists(u):
        if auth_blocked("admin_code", "*", 5, 3600):
            return jsonify(ok=False, need_admin_code=True, error="Слишком много попыток. Попробуйте позже."), 429
        if not admin_code_ok(d.get("admin_code")):
            note_auth_attempt("admin_code", "*")
            return jsonify(ok=False, need_admin_code=True,
                           error="Для этого юзернейма нужен код создателя. Введите его в появившемся поле."), 403
    if auth_blocked("register", "*", 5, 3600):
        return jsonify(ok=False, error="Слишком много попыток регистрации. Попробуйте позже."), 429
    with db() as c:
        device_lock = device_registration_lock(c)
        if device_lock:
            unlock_date = time.strftime("%d.%m.%Y %H:%M", time.localtime(device_lock["blocked_until"]))
            return jsonify(ok=False, device_blocked=True, retry_at=device_lock["blocked_until"],
                           error=f"Регистрация с этого устройства временно запрещена после блокировки аккаунта. Повторная попытка доступна после {unlock_date} (минимум 40 дней)."), 403
        if c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
            return jsonify(ok=False, error="Юзернейм занят"), 409
        c.execute("INSERT INTO users(username, name, pw) VALUES(?,?,?)", (u, name, generate_password_hash(pw)))
        link_device(c, u)
        recovery_code = store_recovery_code(c, u)
    note_auth_attempt("register", "*")  # считаем только успешные регистрации
    issue_session(u)
    return jsonify(ok=True, recovery_code=recovery_code)


@app.route("/api/login", methods=["POST"])
def login():
    d = request.get_json(silent=True) or {}
    u = (d.get("username") or "").strip().lower()
    if auth_blocked("login", u or "*", 8, 900):
        return jsonify(ok=False, error="Слишком много неудачных попыток входа. Подождите 15 минут."), 429
    with db() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
    pw_ok = check_password_hash(row["pw"] if row else DUMMY_HASH, d.get("password") or "")
    if not row or not pw_ok:
        note_auth_attempt("login", u or "*")
        return jsonify(ok=False, error="Неверный юзернейм или пароль"), 401
    with db() as c:
        c.execute("DELETE FROM auth_attempts WHERE bucket=? AND username IN (?, '*') AND action='login'", (auth_bucket(), u))
        link_device(c, u)
        ban = active_ban(c, u)
        recovery_code = None
        if not row["recovery_hash"]:
            recovery_code = store_recovery_code(c, u)
        if ban:
            lock_devices_for_banned_user(c, u, ban["reason"])
    issue_session(u)
    if ban:
        return jsonify(ok=True, banned=True, reason=ban["reason"] or "Причина не указана", expires_at=ban["expires_at"], recovery_code=recovery_code)
    return jsonify(ok=True, recovery_code=recovery_code)


@app.route("/api/recover", methods=["POST"])
def recover_account():
    d = request.get_json(silent=True) or {}
    u = (d.get("username") or "").strip().lower()
    code = re.sub(r"[^A-Fa-f0-9]", "", str(d.get("recovery_code") or "")).upper()
    new_password = d.get("new_password") or ""
    if not USER_RE.fullmatch(u) or len(code) != 16 or len(new_password) < 8:
        return jsonify(ok=False, error="Проверьте юзернейм, код восстановления и новый пароль (от 8 символов)."), 400
    if auth_blocked("recover", u, 5, 3600):
        return jsonify(ok=False, error="Слишком много попыток восстановления. Попробуйте позже."), 429
    with db() as c:
        row = c.execute("SELECT recovery_hash FROM users WHERE username=?", (u,)).fetchone()
        if not row or not row["recovery_hash"] or not check_password_hash(row["recovery_hash"], code):
            note_auth_attempt("recover", u)
            return jsonify(ok=False, error="Неверный юзернейм или код восстановления."), 403
        c.execute("UPDATE users SET pw=? WHERE username=?", (generate_password_hash(new_password), u))
        new_code = store_recovery_code(c, u)
        c.execute("UPDATE users SET sk=? WHERE username=?", (secrets.token_hex(16), u))  # все старые сессии недействительны
        c.execute("DELETE FROM auth_attempts WHERE bucket=? AND username=? AND action='recover'", (auth_bucket(), u))
    revoke_stale_sockets(u)
    return jsonify(ok=True, recovery_code=new_code)


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()
    g._me = None
    return jsonify(ok=True)


@app.route("/api/password", methods=["POST"])
def change_password():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    d = request.get_json(silent=True) or {}
    old, new = d.get("old") or "", d.get("new") or ""
    if len(new) < 8:
        return jsonify(ok=False, error="Пароль должен содержать минимум 8 символов"), 400
    if auth_blocked("pwchange", m, 5, 900):
        return jsonify(ok=False, error="Слишком много попыток. Подождите 15 минут."), 429
    with db() as c:
        row = c.execute("SELECT pw FROM users WHERE username=?", (m,)).fetchone()
    if not row or not check_password_hash(row["pw"], old):
        note_auth_attempt("pwchange", m)
        return jsonify(ok=False, error="Текущий пароль неверный"), 403
    with db() as c:
        c.execute("UPDATE users SET pw=? WHERE username=?", (generate_password_hash(new), m))
    issue_session(m, rotate=True)  # остальные устройства выходят из аккаунта
    revoke_stale_sockets(m)
    return jsonify(ok=True)


@app.route("/api/logout_others", methods=["POST"])
def logout_others():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    issue_session(m, rotate=True)
    revoke_stale_sockets(m)
    return jsonify(ok=True)


@app.route("/api/me")
def api_me():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    with db() as c:
        r = c.execute("SELECT name, bio, av, accent, birthday, status_text FROM users WHERE username=?", (m,)).fetchone()
        sent_count = c.execute("SELECT COUNT(*) FROM messages WHERE sender=? AND COALESCE(deleted,0)=0", (m,)).fetchone()[0]
        contacts_count = c.execute("SELECT COUNT(*) FROM contacts WHERE owner=?", (m,)).fetchone()[0]
        groups_count = c.execute("SELECT COUNT(*) FROM members WHERE username=?", (m,)).fetchone()[0]
        follow_counts = _follow_counts(c, m)
    return jsonify(ok=True, username=m, name=r["name"], bio=r["bio"] or "", av=r["av"] or 0,
                   accent=r["accent"] or "#2f6672", birthday=r["birthday"] or "",
                   status=r["status_text"] or "", stats={"messages":sent_count,"contacts":contacts_count,"groups":groups_count,
                   "followers":follow_counts["followers"],"following":follow_counts["following"]})


@app.route("/api/profile", methods=["POST"])
def profile():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    d = request.get_json(force=True)
    name = (d.get("name") or "").strip()[:40] or m
    bio = (d.get("bio") or "").strip()[:200]
    accent = (d.get("accent") or "#2f6672").strip()
    birthday = (d.get("birthday") or "").strip()[:10]
    status_text = (d.get("status") or "").strip()[:60]
    if birthday and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", birthday): birthday = ""
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", accent): accent = "#2f6672"
    with db() as c:
        c.execute("UPDATE users SET name=?, bio=?, accent=?, birthday=?, status_text=? WHERE username=?", (name, bio, accent, birthday, status_text, m))
    return jsonify(ok=True)


@app.route("/api/avatar", methods=["POST"])
def set_avatar():
    m = me()
    if not m:
        return jsonify(ok=False), 401
    f = request.files.get("file")
    data = f.read() if f else b""
    mime = (f.mimetype if f else "") or ""
    if not data or len(data) > 600 * 1024 or mime not in ("image/jpeg", "image/png", "image/webp") or not _img_ok(data, mime):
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


def privacy_visible(c, viewer, target, setting):
    """Check a user's privacy rule for another account."""
    if viewer == target:
        return True
    row = c.execute(f"SELECT {setting} FROM privacy_settings WHERE username=?", (target,)).fetchone()
    visibility = row[setting] if row else "everyone"
    if visibility == "everyone":
        return True
    if visibility == "contacts":
        return bool(c.execute(
            "SELECT 1 FROM contacts WHERE owner=? AND username=?", (target, viewer)
        ).fetchone())
    return False


def profile_visible(c, viewer, target):
    """Настройка «Кто видит мой профиль»: everyone / contacts / nobody."""
    return privacy_visible(c, viewer, target, "profile")


def last_seen_visible(c, viewer, target):
    """Настройка «Кто видит время последнего посещения»."""
    return privacy_visible(c, viewer, target, "last_seen")


def social_post_visible(c, viewer, owner):
    """Apply profile visibility and block rules consistently to social content."""
    if viewer == owner:
        return True
    if is_blocked(c, viewer, owner) or is_blocked(c, owner, viewer):
        return False
    return profile_visible(c, viewer, owner)


def social_content_visible(c, viewer, post):
    """A repost is visible only while both the reposter and source post are visible."""
    if not social_post_visible(c, viewer, post["username"]):
        return False
    source_id = post["repost_of"]
    if source_id:
        source = c.execute("SELECT username FROM social_posts WHERE id=?", (source_id,)).fetchone()
        if not source or not social_post_visible(c, viewer, source["username"]):
            return False
    return True


def active_account_required(username):
    """Return an API response when the current account is actively banned."""
    with db() as conn:
        ban = active_ban(conn, username)
    if not ban:
        return None
    return jsonify(ok=False, banned=True, error="Аккаунт заблокирован",
                   reason=ban["reason"] or "Не указана", expires_at=ban["expires_at"]), 403


@app.route("/avatar/<u>")
def avatar(u):
    viewer = me()
    if not viewer:
        return "", 401
    with db() as c:
        if not profile_visible(c, viewer, u.lower()):
            return "", 404
        r = c.execute("SELECT mime, data FROM avatars WHERE username=?", (u.lower(),)).fetchone()
    if not r:
        return "", 404
    resp = send_file(io.BytesIO(r["data"]), mimetype=r["mime"], conditional=True)
    resp.headers["Cache-Control"] = "private, max-age=31536000"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.route("/api/username", methods=["POST"])
def change_username():
    current = me()
    if not current:
        return jsonify(ok=False), 401
    new = (request.get_json(force=True).get("username") or "").strip().lower()
    if is_admin(current) and new != ADMIN_USERNAME:
        return jsonify(ok=False, error="Юзернейм главного аккаунта создателя нельзя менять")
    if new == ADMIN_USERNAME and not is_admin(current):
        return jsonify(ok=False, error="Юзернейм зарезервирован за создателем Ramplez"), 403
    if not USER_RE.fullmatch(new):
        return jsonify(ok=False, error="Юзернейм: 3–20 символов, a-z, 0-9, _"), 400
    if new == current:
        return jsonify(ok=True)
    if not rate_ok("uname:" + current, 3, 3600):
        return jsonify(ok=False, error="Юзернейм можно менять не чаще 3 раз в час"), 429

    notify = set()
    try:
        with db() as c:
            c.execute("BEGIN IMMEDIATE")
            if c.execute("SELECT 1 FROM users WHERE username=?", (new,)).fetchone():
                return jsonify(ok=False, error="Юзернейм занят"), 409
            notify = {row["k"] for row in c.execute(
                "SELECT CASE WHEN sender=? THEN receiver ELSE sender END AS k FROM messages "
                "WHERE (sender=? OR receiver=?) AND receiver NOT LIKE 'g:%'",
                (current, current, current))}
            notify.update(row["username"] for row in c.execute(
                "SELECT DISTINCT username FROM members WHERE gid IN (SELECT gid FROM members WHERE username=?)",
                (current,)))
            notify.discard("")

            # The follows table uses ON UPDATE CASCADE; all other username references
            # are migrated explicitly so profiles, channels and social history survive.
            c.execute("UPDATE users SET username=? WHERE username=?", (new, current))
            references = (
                ("messages", "sender"), ("messages", "receiver"),
                ("contacts", "owner"), ("contacts", "username"),
                ("blocks", "owner"), ("blocks", "username"),
                ("members", "username"), ("reads", "username"), ("reads", "chat"),
                ("cleared", "owner"), ("cleared", "chat"),
                ("files", "owner"), ("files", "chat"), ("avatars", "username"),
                ("push_subs", "username"), ("chat_groups", "owner"),
                ("reactions", "username"), ("pins", "owner"), ("pins", "chat"),
                ("saved_messages", "owner"), ("chat_settings", "owner"),
                ("chat_settings", "chat"), ("device_registry", "username"),
                ("reports", "reporter"), ("reports", "target"),
                ("stories", "username"), ("channels", "owner"),
                ("channel_members", "username"), ("channel_posts", "author"),
                ("privacy_settings", "username"), ("support_tickets", "username"),
                ("social_posts", "username"), ("social_media", "username"),
                ("social_comments", "username"), ("social_reposts", "username"),
                ("social_likes", "username"), ("social_lab", "username"),
                ("polls", "creator"), ("polls", "chat"), ("poll_votes", "username"),
                ("user_bans", "username"), ("auth_attempts", "username"),
                ("device_bans", "banned_username"), ("admin_audit", "admin"),
                ("admin_audit", "target"),
            )
            for table, column in references:
                c.execute(f"UPDATE OR REPLACE {table} SET {column}=? WHERE {column}=?", (new, current))
    except sqlite3.IntegrityError:
        return jsonify(ok=False, error="Не удалось сменить username: конфликт связанных данных"), 409
    except sqlite3.OperationalError:
        app.logger.exception("Username migration failed for %s", current)
        return jsonify(ok=False, error="Не удалось обновить данные аккаунта. Попробуйте позже."), 503

    issue_session(new, rotate=True)
    revoke_stale_sockets(current)
    for username in notify | {new}:
        socketio.emit("refresh", {}, room=username if username != current else new)
    return jsonify(ok=True)


@app.route("/api/delete_account", methods=["POST"])
def delete_account():
    username = me()
    if not username:
        return jsonify(ok=False), 401
    if is_admin(username):
        return jsonify(ok=False, error="Главный аккаунт создателя нельзя удалить")
    password = (request.get_json(silent=True) or {}).get("password") or ""
    notify = set()
    with db() as c:
        row = c.execute("SELECT pw FROM users WHERE username=?", (username,)).fetchone()
        if not row or not check_password_hash(row["pw"], password):
            return jsonify(ok=False, error="Неверный пароль"), 400

        # Preserve group membership continuity while removing the departing account.
        peers = {r["k"] for r in c.execute(
            "SELECT CASE WHEN sender=? THEN receiver ELSE sender END AS k FROM messages "
            "WHERE (sender=? OR receiver=?) AND receiver NOT LIKE 'g:%'",
            (username, username, username))}
        group_ids = [r["gid"] for r in c.execute(
            "SELECT gid FROM members WHERE username=?", (username,))]
        c.execute("DELETE FROM members WHERE username=?", (username,))
        notify.update(peers)
        for group_id in group_ids:
            members = members_of(c, group_id)
            group_key = f"g:{group_id}"
            if not members:
                delete_group_data(c, group_id)
            else:
                notify.update(members)
                group = c.execute("SELECT owner FROM chat_groups WHERE id=?", (group_id,)).fetchone()
                if group and group["owner"] == username:
                    c.execute("UPDATE chat_groups SET owner=? WHERE id=?", (members[0], group_id))

        # Remove messages authored by the account (including group messages) and
        # all direct messages in its inbox/outbox, together with dependent records.
        message_subquery = "SELECT id FROM messages WHERE sender=? OR receiver=?"
        c.execute(
            f"UPDATE messages SET reply_to=NULL WHERE reply_to IN ({message_subquery})",
            (username, username),
        )
        c.execute(
            f"DELETE FROM polls WHERE message_id IN ({message_subquery}) OR creator=? OR chat=?",
            (username, username, username, username),
        )
        c.execute(
            f"DELETE FROM reactions WHERE username=? OR message_id IN ({message_subquery})",
            (username, username, username),
        )
        c.execute(
            f"DELETE FROM pins WHERE owner=? OR message_id IN ({message_subquery})",
            (username, username, username),
        )
        c.execute(
            f"DELETE FROM saved_messages WHERE owner=? OR message_id IN ({message_subquery})",
            (username, username, username),
        )
        c.execute("DELETE FROM messages WHERE sender=? OR receiver=?", (username, username))
        drop_files(c, "owner=? OR chat=?", (username, username))

        # Remove all social content and secondary records belonging to this account.
        owned_posts = "SELECT id FROM social_posts WHERE username=?"
        removed_posts = (
            "SELECT id FROM social_posts WHERE username=? "
            "OR repost_of IN (SELECT id FROM social_posts WHERE username=?)"
        )
        c.execute(
            f"DELETE FROM social_media WHERE username=? OR post_id IN ({removed_posts})",
            (username, username, username),
        )
        c.execute(
            f"DELETE FROM social_comments WHERE username=? OR post_id IN ({removed_posts})",
            (username, username, username),
        )
        c.execute(
            f"DELETE FROM social_likes WHERE username=? OR post_id IN ({removed_posts})",
            (username, username, username),
        )
        c.execute(
            f"DELETE FROM social_reposts WHERE username=? OR post_id IN ({owned_posts})",
            (username, username),
        )
        c.execute(
            f"DELETE FROM social_posts WHERE id IN ({removed_posts})",
            (username, username),
        )
        c.execute("DELETE FROM social_lab WHERE username=?", (username,))

        # Delete owned channels and their content; unsubscribe from other channels.
        owned_channel_ids = [r["id"] for r in c.execute(
            "SELECT id FROM channels WHERE owner=?", (username,))]
        if owned_channel_ids:
            marks = ",".join("?" for _ in owned_channel_ids)
            c.execute(f"DELETE FROM channel_posts WHERE channel_id IN ({marks})", owned_channel_ids)
            c.execute(f"DELETE FROM channel_members WHERE channel_id IN ({marks})", owned_channel_ids)
            c.execute(f"DELETE FROM channels WHERE id IN ({marks})", owned_channel_ids)
        c.execute("DELETE FROM channel_members WHERE username=?", (username,))
        c.execute("DELETE FROM channel_posts WHERE author=?", (username,))
        c.execute("DELETE FROM stories WHERE username=?", (username,))

        c.execute("DELETE FROM contacts WHERE owner=? OR username=?", (username, username))
        c.execute("DELETE FROM blocks WHERE owner=? OR username=?", (username, username))
        c.execute("DELETE FROM reads WHERE username=? OR chat=?", (username, username))
        c.execute("DELETE FROM cleared WHERE owner=? OR chat=?", (username, username))
        c.execute("DELETE FROM avatars WHERE username=?", (username,))
        c.execute("DELETE FROM push_subs WHERE username=?", (username,))
        c.execute("DELETE FROM follows WHERE follower_id=? OR following_id=?", (username, username))
        c.execute("DELETE FROM poll_votes WHERE username=?", (username,))
        c.execute("DELETE FROM chat_settings WHERE owner=? OR chat=?", (username, username))
        c.execute("DELETE FROM privacy_settings WHERE username=?", (username,))
        c.execute("DELETE FROM support_tickets WHERE username=?", (username,))
        c.execute("DELETE FROM reports WHERE reporter=? OR target=?", (username, username))
        c.execute("DELETE FROM user_bans WHERE username=?", (username,))
        c.execute("DELETE FROM device_registry WHERE username=?", (username,))
        c.execute("DELETE FROM auth_attempts WHERE username=?", (username,))
        c.execute("DELETE FROM users WHERE username=?", (username,))

    session.clear()
    g._me = None
    revoke_stale_sockets(username)
    for recipient in notify:
        socketio.emit("refresh", {}, room=recipient)
    return jsonify(ok=True)


@app.route("/api/export")
def export_account_data():
    """Download a portable copy of the signed-in user's own account data."""
    u = me()
    if not u:
        return jsonify(ok=False, error="Требуется вход"), 401
    with db() as c:
        purge_expired_messages(c)
        user = c.execute("SELECT username,name,bio,birthday,status_text,accent FROM users WHERE username=?", (u,)).fetchone()
        contacts = c.execute("SELECT username,alias FROM contacts WHERE owner=? ORDER BY username", (u,)).fetchall()
        group_rows = c.execute("""SELECT g.id,g.name,g.owner FROM chat_groups g
            INNER JOIN members mine ON mine.gid=g.id
            WHERE mine.username=? ORDER BY g.id""", (u,)).fetchall()
        direct_messages = c.execute("""SELECT id,sender,receiver,text,ts,kind,file_id,reply_to,edited,deleted
            FROM messages WHERE sender=? OR receiver=?""", (u, u)).fetchall()
        group_messages = c.execute("""SELECT id,sender,receiver,text,ts,kind,file_id,reply_to,edited,deleted
            FROM messages WHERE receiver IN (
                SELECT 'g:' || gid FROM members WHERE username=?
            )""", (u,)).fetchall()
        messages_by_id = {row["id"]: row for row in [*direct_messages, *group_messages]}
        messages = sorted(messages_by_id.values(), key=lambda row: row["id"])
        privacy = c.execute("SELECT last_seen,profile,calls FROM privacy_settings WHERE username=?", (u,)).fetchone()
        settings = c.execute("SELECT chat,pinned,archived,updated_at,expire_after FROM chat_settings WHERE owner=?", (u,)).fetchall()
    payload = {"exported_at": int(time.time()), "account": dict(user) if user else {},
               "contacts": [dict(x) for x in contacts], "groups": [dict(x) for x in group_rows],
               "messages": [dict(x) for x in messages],
               "privacy": dict(privacy) if privacy else {}, "chat_settings": [dict(x) for x in settings],
               "note": "Пароли, хеши паролей, коды восстановления и содержимое файлов не включены."}
    return app.response_class(json.dumps(payload, ensure_ascii=False, indent=2), mimetype="application/json",
                              headers={"Content-Disposition": "attachment; filename=ramplez-data.json", "Cache-Control":"no-store"})


@app.route("/api/privacy", methods=["GET", "POST"])
def privacy_settings():
    u = me()
    if not u: return jsonify(ok=False, error="Требуется вход"), 401
    allowed = {"everyone", "nobody", "contacts"}
    with db() as c:
        row = c.execute("SELECT * FROM privacy_settings WHERE username=?", (u,)).fetchone()
        if request.method == "GET":
            if not row: return jsonify(ok=True, last_seen="everyone", profile="everyone", calls="everyone")
            return jsonify(ok=True, last_seen=row["last_seen"], profile=row["profile"], calls=row["calls"])
        d = request.get_json(silent=True) or {}
        old = dict(row) if row else {"last_seen":"everyone", "profile":"everyone", "calls":"everyone"}
        vals = {k: str(d.get(k, old[k])) for k in ("last_seen", "profile", "calls")}
        if any(v not in allowed for v in vals.values()): return jsonify(ok=False, error="Недопустимое значение настройки"), 400
        c.execute("INSERT INTO privacy_settings(username,last_seen,profile,calls) VALUES(?,?,?,?) ON CONFLICT(username) DO UPDATE SET last_seen=excluded.last_seen,profile=excluded.profile,calls=excluded.calls",
                  (u, vals["last_seen"], vals["profile"], vals["calls"]))
    return jsonify(ok=True, **vals)

@app.route("/updates")
def updates_page():
    return render_template("updates.html")

@app.errorhandler(404)
def page_not_found(_error):
    if request.path.startswith("/api/"):
        return jsonify(ok=False, error="Не найдено"), 404
    return render_template("404.html"), 404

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
        rows = c.execute("SELECT username FROM users WHERE username LIKE ? ESCAPE '\\' AND username!=? LIMIT 15",
                         (like_escape(q) + "%", m)).fetchall()
        out = []
        for r in rows:
            vis = profile_visible(c, m, r["username"])
            out.append({"username": r["username"],
                        "name": display(c, m, r["username"]) if vis else r["username"],
                        "av": av_of(c, r["username"]) if vis else 0})
    return jsonify(out)


@app.route("/api/chats")
def chats():
    m = me()
    if not m:
        return jsonify([]), 401

    # Два пакетных запроса вместо N+1: число SQL-запросов больше не растёт
    # пропорционально количеству личных и групповых переписок.
    with db() as c:
        direct = c.execute("""
            WITH latest AS (
                SELECT CASE WHEN sender=? THEN receiver ELSE sender END AS peer,
                       MAX(id) AS mid
                FROM messages
                WHERE receiver NOT LIKE 'g:%' AND (sender=? OR receiver=?)
                GROUP BY peer
            )
            SELECT latest.peer AS key, 'dm' AS type,
                   COALESCE(NULLIF(ct.alias,''), NULLIF(u.name,''), latest.peer) AS name,
                   COALESCE(u.av,0) AS av, msg.text AS text, msg.ts AS ts,
                   msg.id AS mid,
                   (SELECT COUNT(*) FROM messages unread_msg
                    WHERE unread_msg.sender=latest.peer AND unread_msg.receiver=?
                      AND unread_msg.id>MAX(COALESCE(rd.last_id,0),COALESCE(cl.last_id,0))) AS unread,
                   COALESCE(cs.pinned,0) AS pinned,
                   COALESCE(cs.archived,0) AS archived
            FROM latest
            JOIN messages msg ON msg.id=latest.mid
            LEFT JOIN users u ON u.username=latest.peer
            LEFT JOIN contacts ct ON ct.owner=? AND ct.username=latest.peer
            LEFT JOIN reads rd ON rd.username=? AND rd.chat=latest.peer
            LEFT JOIN cleared cl ON cl.owner=? AND cl.chat=latest.peer
            LEFT JOIN chat_settings cs ON cs.owner=? AND cs.chat=latest.peer
            WHERE latest.mid>COALESCE(cl.last_id,0)
            ORDER BY pinned DESC, mid DESC
        """, (m, m, m, m, m, m, m, m)).fetchall()

        groups = c.execute("""
            SELECT 'g:' || g.id AS key, 'group' AS type, g.name AS name,
                   0 AS av, COALESCE(msg.text,'') AS text,
                   COALESCE(msg.ts,0) AS ts, COALESCE(msg.id,0) AS mid,
                   (SELECT COUNT(*) FROM messages unread_msg
                    WHERE unread_msg.receiver='g:' || g.id AND unread_msg.sender!=?
                      AND unread_msg.id>MAX(COALESCE(rd.last_id,0),COALESCE(cl.last_id,0))) AS unread,
                   COALESCE(cs.pinned,0) AS pinned,
                   COALESCE(cs.archived,0) AS archived
            FROM chat_groups g
            JOIN members mb ON mb.gid=g.id AND mb.username=?
            LEFT JOIN messages msg ON msg.id=(
                SELECT MAX(m2.id) FROM messages m2 WHERE m2.receiver='g:' || g.id
            )
            LEFT JOIN reads rd ON rd.username=? AND rd.chat='g:' || g.id
            LEFT JOIN cleared cl ON cl.owner=? AND cl.chat='g:' || g.id
            LEFT JOIN chat_settings cs ON cs.owner=? AND cs.chat='g:' || g.id
            ORDER BY pinned DESC, mid DESC
        """, (m, m, m, m, m)).fetchall()

    out = [dict(r) for r in direct]
    out.extend(dict(r) for r in groups)
    out.sort(key=lambda x: (not bool(x.get("pinned")), -int(x.get("mid") or 0)))
    return jsonify(out)


@app.route("/api/chat-settings/<path:chat>", methods=["GET", "POST"])
def chat_settings(chat):
    m = me()
    if not m:
        return jsonify(ok=False, error="Требуется вход"), 401
    chat = chat.lower()
    with db() as c:
        gid = parse_gid(chat)
        allowed = is_member(c, gid, m) if gid is not None else bool(c.execute("SELECT 1 FROM users WHERE username=?", (chat,)).fetchone())
        if not allowed or chat == m:
            return jsonify(ok=False, error="Чат не найден"), 404
        if request.method == "GET":
            row = c.execute("SELECT pinned,archived,expire_after FROM chat_settings WHERE owner=? AND chat=?", (m, chat)).fetchone()
            return jsonify(ok=True, pinned=bool(row["pinned"]) if row else False,
                           archived=bool(row["archived"]) if row else False,
                           expire_after=int(row["expire_after"] or 0) if row else 0)
        d = request.get_json(silent=True) or {}
        old = c.execute("SELECT pinned,archived,expire_after FROM chat_settings WHERE owner=? AND chat=?", (m, chat)).fetchone()
        pinned = int(bool(d.get("pinned", old["pinned"] if old else 0)))
        archived = int(bool(d.get("archived", old["archived"] if old else 0)))
        try:
            expire_after = int(d.get("expire_after", old["expire_after"] if old else 0))
        except (TypeError, ValueError):
            return jsonify(ok=False, error="Некорректный срок автоудаления"), 400
        if expire_after not in (0, 60, 3600, 86400, 604800, 2592000):
            return jsonify(ok=False, error="Недопустимый срок автоудаления"), 400
        c.execute("INSERT INTO chat_settings(owner,chat,pinned,archived,updated_at,expire_after) VALUES(?,?,?,?,?,?) "
                  "ON CONFLICT(owner,chat) DO UPDATE SET pinned=excluded.pinned,archived=excluded.archived,updated_at=excluded.updated_at,expire_after=excluded.expire_after",
                  (m, chat, pinned, archived, int(time.time()), expire_after))
    return jsonify(ok=True, pinned=bool(pinned), archived=bool(archived), expire_after=expire_after)


def purge_expired_messages(c, chat=None):
    """Permanently remove expired messages and their attached media."""
    now = int(time.time())
    if chat is None:
        rows = c.execute("SELECT id,file_id FROM messages WHERE expires_at IS NOT NULL AND expires_at<=?", (now,)).fetchall()
    else:
        gid = parse_gid(chat)
        if gid is not None:
            rows = c.execute("SELECT id,file_id FROM messages WHERE receiver=? AND expires_at IS NOT NULL AND expires_at<=?", (chat, now)).fetchall()
        else:
            rows = c.execute("SELECT id,file_id FROM messages WHERE expires_at IS NOT NULL AND expires_at<=? AND ((sender=? AND receiver=?) OR (sender=? AND receiver=?))", (now, chat, chat, chat, chat)).fetchall()
    if not rows:
        return 0

    # Keep each IN clause comfortably below SQLite's common 999-variable limit.
    for offset in range(0, len(rows), 500):
        batch = rows[offset:offset + 500]
        ids = [int(row["id"]) for row in batch]
        file_ids = [int(row["file_id"]) for row in batch if row["file_id"]]
        marks = ",".join("?" for _ in ids)
        c.execute(f"DELETE FROM reactions WHERE message_id IN ({marks})", ids)
        c.execute(f"DELETE FROM pins WHERE message_id IN ({marks})", ids)
        c.execute(f"DELETE FROM polls WHERE message_id IN ({marks})", ids)
        c.execute(f"DELETE FROM saved_messages WHERE message_id IN ({marks})", ids)
        c.execute(f"UPDATE messages SET reply_to=NULL WHERE reply_to IN ({marks})", ids)
        c.execute(f"DELETE FROM messages WHERE id IN ({marks})", ids)
        for file_id in file_ids:
            c.execute("DELETE FROM files WHERE id=?", (file_id,))
            _drop_upload(file_id)
    return len(rows)


def remove_message_dependencies(c, message_id, file_id=None):
    """Remove records that must not outlive a soft-deleted message."""
    c.execute("DELETE FROM polls WHERE message_id=?", (message_id,))
    c.execute("DELETE FROM reactions WHERE message_id=?", (message_id,))
    c.execute("DELETE FROM pins WHERE message_id=?", (message_id,))
    c.execute("DELETE FROM saved_messages WHERE message_id=?", (message_id,))
    c.execute("UPDATE messages SET reply_to=NULL WHERE reply_to=?", (message_id,))
    if file_id:
        c.execute("DELETE FROM files WHERE id=?", (file_id,))
        _drop_upload(file_id)


@app.route("/api/messages/<path:k>")
def messages(k):
    m = me()
    if not m:
        return jsonify([]), 401
    k = k.lower()
    newly_delivered = 0
    with db() as c:
        purge_expired_messages(c)
        gid = parse_gid(k)
        if gid is not None:
            if not is_member(c, gid, m):
                return jsonify([]), 403
            rows = c.execute("SELECT * FROM (SELECT " + MSG_COLS + """ FROM messages
                WHERE receiver=? ORDER BY id DESC LIMIT 500) ORDER BY id""", (k,)).fetchall()
            out = decorate_messages(c, rows, k, m)
            for x in out: x["name"] = display(c, m, x["sender"]) if x["sender"] else ""
            return jsonify(out)
        # открыл чат, значит всё, что ему отправили, доставлено
        newly_delivered = c.execute("UPDATE messages SET delivered=1 WHERE sender=? AND receiver=? AND delivered=0",
                                    (k, m)).rowcount
        rows = c.execute("SELECT * FROM (SELECT " + MSG_COLS + """ FROM messages
            WHERE id>? AND ((sender=? AND receiver=?) OR (sender=? AND receiver=?))
            ORDER BY id DESC LIMIT 500) ORDER BY id""", (cleared(c, m, k), m, k, k, m)).fetchall()
        out = decorate_messages(c, rows, k, m)
    if newly_delivered:
        socketio.emit("receipt", {"chat": m}, room=k)
    return jsonify(out)


@app.route("/api/read/<path:k>", methods=["POST"])
def mark_read(k):
    m = me()
    if not m:
        return jsonify(ok=False), 401
    k = k.lower()
    dm = parse_gid(k) is None
    with db() as c:
        if not dm:
            mid = c.execute("SELECT MAX(id) FROM messages WHERE receiver=?", (k,)).fetchone()[0]
        else:
            mid = c.execute("""SELECT MAX(id) FROM messages
                WHERE (sender=? AND receiver=?) OR (sender=? AND receiver=?)""", (m, k, k, m)).fetchone()[0]
        if mid:
            c.execute("INSERT OR REPLACE INTO reads VALUES(?,?,?)", (m, k, mid))
            if dm:
                c.execute("UPDATE messages SET delivered=1 WHERE sender=? AND receiver=? AND delivered=0", (k, m))
    if dm and mid:
        socketio.emit("receipt", {"chat": m}, room=k)  # собеседник увидит синие галочки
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
        # при удалении чата человек убирается и из сохранённых контактов
        c.execute("DELETE FROM contacts WHERE owner=? AND username=?", (m, k))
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
        visible = profile_visible(c, m, u)
        seen_visible = last_seen_visible(c, m, u)
        seen_row = c.execute("SELECT MAX(last_seen) AS last_seen FROM device_registry WHERE username=?", (u,)).fetchone()
        last_seen = seen_row["last_seen"] if seen_row else None
        follow_counts = _follow_counts(c, u) if visible else {"followers": 0, "following": 0}
        is_following = bool(m != u and c.execute("SELECT 1 FROM follows WHERE follower_id=? AND following_id=?", (m, u)).fetchone()) if visible else False
        return jsonify(ok=True, username=u, real=r["name"] if visible else u,
                       name=(display(c, m, u) if visible else u), saved=saved,
                       bio=(r["bio"] or "") if visible else "", av=(r["av"] or 0) if visible else 0,
                       accent=(r["accent"] or "#2f6672") if visible else "#2f6672",
                       last_seen=last_seen if seen_visible else None,
                       last_seen_limited=not seen_visible,
                       followers=follow_counts["followers"], following_count=follow_counts["following"],
                       is_following=is_following,
                       blocked=is_blocked(c, m, u), blocked_me=is_blocked(c, u, m), profile_limited=not visible)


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


@app.route("/api/contacts/<u>", methods=["DELETE"])
def delete_contact(u):
    m = me()
    if not m:
        return jsonify(ok=False), 401
    with db() as c:
        c.execute("DELETE FROM contacts WHERE owner=? AND username=?", (m, u.lower()))
    return jsonify(ok=True)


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
    ban_response = active_account_required(m)
    if ban_response:
        return ban_response
    d = request.get_json(force=True)
    name = (d.get("name") or "").strip()[:40]
    if not name:
        return jsonify(ok=False, error="Введите название группы")
    if not rate_ok("grp:" + m, 5, 3600):
        return jsonify(ok=False, error="Слишком много новых групп. Попробуйте позже."), 429
    raw_members = d.get("members") or []
    if not isinstance(raw_members, list):
        raw_members = []
    wanted = {str(x).lower() for x in raw_members[:50]}
    with db() as c:
        mem = {m}
        for u in wanted:
            if not USER_RE.match(u):
                continue
            if not c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
                continue
            if is_blocked(c, u, m) or is_blocked(c, m, u):  # блокировки действуют и для групп
                continue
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


@app.route("/api/group/<int:gid>/add", methods=["POST"])
def group_add(gid):
    m = me()
    if not m:
        return jsonify(ok=False), 401
    ban_response = active_account_required(m)
    if ban_response:
        return ban_response
    d = request.get_json(silent=True) or {}
    raw_members = d.get("members") or []
    if not isinstance(raw_members, list):
        raw_members = []
    if not rate_ok("grpadd:" + m, 30, 3600):
        return jsonify(ok=False, error="Слишком часто. Попробуйте позже."), 429
    added = []
    with db() as c:
        gr = c.execute("SELECT owner FROM chat_groups WHERE id=?", (gid,)).fetchone()
        if not gr or gr["owner"] != m:
            return jsonify(ok=False, error="Добавлять участников может только создатель группы"), 403
        cur = set(members_of(c, gid))
        key = "g:%d" % gid
        last = c.execute("SELECT MAX(id) FROM messages WHERE receiver=?", (key,)).fetchone()[0] or 0
        for u in {str(x).lower() for x in raw_members[:50]}:
            if u in cur or not USER_RE.match(u) or len(cur) + len(added) >= 200:
                continue
            if not c.execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
                continue
            if is_blocked(c, u, m) or is_blocked(c, m, u):
                continue
            c.execute("INSERT OR IGNORE INTO members VALUES(?,?)", (gid, u))
            c.execute("INSERT OR REPLACE INTO reads VALUES(?,?,?)", (u, key, last))
            added.append(u)
        mem = members_of(c, gid)
    for u in mem:
        socketio.emit("refresh", {}, room=u)
    return jsonify(ok=True, added=added)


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
        if not mem:
            delete_group_data(c, gid)
        elif g and g["owner"] == m:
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
            remove_message_dependencies(c, mid, r["file_id"])
            c.execute("UPDATE messages SET text='Сообщение удалено',kind='text',file_id=NULL,mime=NULL,deleted=1 WHERE id=?",(mid,))
        else:
            text=(request.get_json(force=True).get("text") or "").strip()[:4000]
            if not text: return jsonify(ok=False,error="Пустое сообщение"),400
            if r["kind"] not in (None,"text"): return jsonify(ok=False,error="Можно редактировать только текстовые сообщения"),400
            c.execute("UPDATE messages SET text=?,edited=1 WHERE id=?",(text,mid))
        recipients=message_recipients(c,r)
        row=c.execute("SELECT * FROM messages WHERE id=?",(mid,)).fetchall()
        payloads={u:decorate_messages(c,row,chat_key(r,u),u)[0] for u in recipients}
    for u,payload in payloads.items(): socketio.emit("message_update",payload,room=u)
    return jsonify(ok=True)

@app.route("/api/polls", methods=["POST"])
def create_poll():
    m = me()
    if not m:
        return jsonify(ok=False, error="Требуется вход"), 401
    ban_response = active_account_required(m)
    if ban_response:
        return ban_response
    if not rate_ok("poll_create:" + m, 10, 3600):
        return jsonify(ok=False, error="Слишком много опросов. Попробуйте позже."), 429
    d = request.get_json(silent=True) or {}
    chat = str(d.get("chat") or "").strip().lower()[:32]
    question = str(d.get("question") or "").strip()[:240]
    raw_options = d.get("options")
    if not chat or not question or not isinstance(raw_options, list) or len(raw_options) > 10:
        return jsonify(ok=False, error="Укажите чат, вопрос и от 2 до 10 вариантов"), 400
    options = []
    for value in raw_options:
        option = str(value or "").strip()[:100]
        if option and option not in options:
            options.append(option)
    if not 2 <= len(options) <= 10:
        return jsonify(ok=False, error="Нужно от 2 до 10 разных вариантов"), 400
    with db() as c:
        gid = parse_gid(chat)
        if gid is not None:
            if not is_member(c, gid, m):
                return jsonify(ok=False, error="Нет доступа к группе"), 403
        else:
            if not c.execute("SELECT 1 FROM users WHERE username=?", (chat,)).fetchone():
                return jsonify(ok=False, error="Чат не найден"), 404
            if is_blocked(c, m, chat) or is_blocked(c, chat, m):
                return jsonify(ok=False, error="Нельзя создать опрос в этом чате"), 403
        now = int(time.time())
        cur = c.execute("INSERT INTO polls(creator,chat,question,options,created_at) VALUES(?,?,?,?,?)",
                        (m, chat, question, json.dumps(options, ensure_ascii=False), now))
        poll_id = cur.lastrowid
    client_id = "poll" + secrets.token_hex(16)
    result = deliver(m, chat, "📊 " + question, kind="poll", client_id=client_id)
    if result:
        with db() as c:
            c.execute("DELETE FROM polls WHERE id=?", (poll_id,))
        return jsonify(ok=False, error=str(result)), 400
    with db() as c:
        msg = c.execute("SELECT id FROM messages WHERE sender=? AND receiver=? AND client_id=?", (m, chat, client_id)).fetchone()
        if not msg:
            c.execute("DELETE FROM polls WHERE id=?", (poll_id,))
            return jsonify(ok=False, error="Не удалось сохранить сообщение опроса"), 500
        c.execute("UPDATE polls SET message_id=? WHERE id=?", (msg["id"], poll_id))
        row = c.execute("SELECT * FROM messages WHERE id=?", (msg["id"],)).fetchone()
        recipients = message_recipients(c, row)
        payloads = {user: decorate_messages(c, [row], chat_key(row, user), user)[0] for user in recipients}
        payload = payloads[m]
    for user, item in payloads.items():
        socketio.emit("message_update", item, room=user)
    return jsonify(ok=True, poll=payload.get("poll"), message_id=msg["id"])


@app.route("/api/polls/<int:poll_id>/vote", methods=["POST"])
def vote_poll(poll_id):
    m = me()
    if not m:
        return jsonify(ok=False, error="Требуется вход"), 401
    ban_response = active_account_required(m)
    if ban_response:
        return ban_response
    if not rate_ok("poll_vote:" + m, 60, 60):
        return jsonify(ok=False, error="Слишком много голосований. Попробуйте позже."), 429
    d = request.get_json(silent=True) or {}
    try:
        option_index = int(d.get("option_index"))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Некорректный вариант"), 400
    with db() as c:
        poll = c.execute("SELECT * FROM polls WHERE id=?", (poll_id,)).fetchone()
        if not poll:
            return jsonify(ok=False, error="Опрос не найден"), 404
        gid = parse_gid(poll["chat"])
        if gid is not None:
            allowed = is_member(c, gid, m)
        else:
            allowed = m in (poll["creator"], poll["chat"]) or c.execute(
                "SELECT 1 FROM messages WHERE id=? AND ((sender=? AND receiver=?) OR (sender=? AND receiver=?))",
                (poll["message_id"], m, poll["chat"], poll["chat"], m)).fetchone() is not None
        if not allowed:
            return jsonify(ok=False, error="Нет доступа к опросу"), 403
        options = json.loads(poll["options"])
        if option_index < 0 or option_index >= len(options):
            return jsonify(ok=False, error="Такого варианта нет"), 400
        if poll["closed_at"]:
            return jsonify(ok=False, error="Опрос уже закрыт"), 409
        c.execute("INSERT INTO poll_votes(poll_id,username,option_index,voted_at) VALUES(?,?,?,?) "
                  "ON CONFLICT(poll_id,username) DO UPDATE SET option_index=excluded.option_index,voted_at=excluded.voted_at",
                  (poll_id, m, option_index, int(time.time())))
        msg = c.execute("SELECT * FROM messages WHERE id=?", (poll["message_id"],)).fetchone()
        recipients = message_recipients(c, msg)
        payloads = {u: decorate_messages(c, [msg], chat_key(msg, u), u)[0] for u in recipients}
        mine = decorate_messages(c, [msg], chat_key(msg, m), m)[0]
    for user, payload in payloads.items():
        socketio.emit("message_update", payload, room=user)
    return jsonify(ok=True, poll=mine.get("poll"))


@app.route("/api/polls/<int:poll_id>/close", methods=["POST"])
def close_poll(poll_id):
    m = me()
    if not m:
        return jsonify(ok=False), 401
    ban_response = active_account_required(m)
    if ban_response:
        return ban_response
    with db() as c:
        poll = c.execute("SELECT * FROM polls WHERE id=?", (poll_id,)).fetchone()
        if not poll:
            return jsonify(ok=False, error="Опрос не найден"), 404
        if poll["creator"] != m:
            return jsonify(ok=False, error="Закрыть опрос может только автор"), 403
        c.execute("UPDATE polls SET closed_at=? WHERE id=? AND closed_at IS NULL", (int(time.time()), poll_id))
        msg = c.execute("SELECT * FROM messages WHERE id=?", (poll["message_id"],)).fetchone()
        recipients = message_recipients(c, msg)
        payloads = {u: decorate_messages(c, [msg], chat_key(msg, u), u)[0] for u in recipients}
    for user, payload in payloads.items():
        socketio.emit("message_update", payload, room=user)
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
        recipients=message_recipients(c,r)
        rows=c.execute("SELECT * FROM messages WHERE id=?",(mid,)).fetchall()
        payloads={u:decorate_messages(c,rows,chat_key(r,u),u)[0] for u in recipients}
        payload=decorate_messages(c,rows,chat_key(r,m),m)[0]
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
        chat=chat_key(r,m)  # раньше здесь был r["receiver"], и закрепы чужих сообщений терялись
        exists_pin=c.execute("SELECT 1 FROM pins WHERE chat=? AND message_id=? AND owner=?",(chat,mid,m)).fetchone()
        if exists_pin:c.execute("DELETE FROM pins WHERE chat=? AND message_id=? AND owner=?",(chat,mid,m))
        else:c.execute("INSERT INTO pins VALUES(?,?,?,?)",(chat,mid,m,int(time.time())))
    return jsonify(ok=True,pinned=not bool(exists_pin))

@app.route("/api/pins/<path:chat>")
def get_pins(chat):
    m=me()
    if not m:return jsonify([]),401
    chat=chat.lower()
    with db() as c:
        purge_expired_messages(c)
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
    chat=chat.lower()
    with db() as c:
        purge_expired_messages(c)
        gid=parse_gid(chat)
        if gid is not None:
            if not is_member(c,gid,m):return jsonify([]),403
            rows=c.execute("SELECT * FROM messages WHERE receiver=? AND text LIKE ? ESCAPE '\\' AND deleted=0 ORDER BY id DESC LIMIT 50",(chat,"%"+like_escape(q)+"%")).fetchall()
        else:
            if not exists(chat):return jsonify([]),404
            rows=c.execute("SELECT * FROM messages WHERE ((sender=? AND receiver=?) OR (sender=? AND receiver=?)) AND text LIKE ? ESCAPE '\\' AND deleted=0 ORDER BY id DESC LIMIT 50",(m,chat,chat,m,"%"+like_escape(q)+"%")).fetchall()
        return jsonify(decorate_messages(c,rows,chat,m))

@app.route("/api/saved", methods=["GET", "POST"])
def saved_messages():
    user = me()
    if not user: return jsonify(ok=False), 401
    if request.method == "POST":
        d = request.get_json(force=True)
        try: mid = int(d.get("id"))
        except (TypeError, ValueError): return jsonify(ok=False, error="Некорректное сообщение"), 400
        with db() as c:
            if not can_access_message(c, mid, user): return jsonify(ok=False, error="Сообщение недоступно"), 404
            exists_saved = c.execute("SELECT 1 FROM saved_messages WHERE owner=? AND message_id=?", (user, mid)).fetchone()
            if exists_saved:
                c.execute("DELETE FROM saved_messages WHERE owner=? AND message_id=?", (user, mid)); saved = False
            else:
                c.execute("INSERT INTO saved_messages(owner,message_id,ts) VALUES(?,?,?)", (user, mid, int(time.time()))); saved = True
        return jsonify(ok=True, saved=saved)
    with db() as c:
        purge_expired_messages(c)
        rows = c.execute("SELECT m.id,m.sender,m.receiver,m.text,m.ts,m.kind,m.file_id,m.mime,m.reply_to,m.edited,m.deleted,s.ts AS saved_ts FROM saved_messages s JOIN messages m ON m.id=s.message_id WHERE s.owner=? AND m.deleted=0 ORDER BY s.ts DESC LIMIT 300", (user,)).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["chat"] = chat_key(row, user)
            item["name"] = display(c, user, item["sender"]) if item["sender"] else ""
            out.append(item)
        return jsonify(out)

@app.route("/api/report", methods=["POST"])
def submit_report():
    m = me()
    if not m:
        return jsonify(ok=False, error="Требуется вход"), 401
    d = request.get_json(silent=True) or {}
    target = (d.get("username") or "").strip().lower()
    reason = str(d.get("reason") or "").strip()[:500]
    if not USER_RE.fullmatch(target) or target == m or len(reason) < 5:
        return jsonify(ok=False, error="Укажите пользователя и причину жалобы (минимум 5 символов)."), 400
    now = int(time.time())
    with db() as c:
        if not c.execute("SELECT 1 FROM users WHERE username=?", (target,)).fetchone():
            return jsonify(ok=False, error="Пользователь не найден"), 404
        recent = c.execute("SELECT COUNT(*) FROM reports WHERE reporter=? AND created_at>?", (m, now-3600)).fetchone()[0]
        if recent >= 5:
            return jsonify(ok=False, error="Слишком много жалоб. Попробуйте позже."), 429
        c.execute("INSERT INTO reports(reporter,target,reason,created_at) VALUES(?,?,?,?)", (m,target,reason,now))
    return jsonify(ok=True)


@app.route("/api/support/complaint", methods=["POST"])
def support_complaint():
    username = me()
    if not username:
        return jsonify(ok=False, error="Требуется вход"), 401
    data = request.get_json(silent=True) or {}
    category = str(data.get("category") or "Другое").strip()[:40]
    message = str(data.get("message") or "").strip()[:2000]
    allowed_categories = {"Ошибка в приложении", "Проблема с аккаунтом", "Жалоба на пользователя", "Предложение", "Другое"}
    if category not in allowed_categories or len(message) < 10:
        return jsonify(ok=False, error="Выбери тему и напиши не менее 10 символов."), 400
    now = int(time.time())
    with db() as c:
        recent = c.execute("SELECT COUNT(*) FROM support_tickets WHERE username=? AND created_at>?", (username, now-3600)).fetchone()[0]
        if recent >= 3:
            return jsonify(ok=False, error="Можно отправить не более 3 обращений в час."), 429
        cur = c.execute("INSERT INTO support_tickets(username,category,message,created_at) VALUES(?,?,?,?)", (username, category, message, now))
        ticket_id = cur.lastrowid
    return jsonify(ok=True, id=ticket_id)


@app.route("/api/upload", methods=["POST"])
def upload():
    m = me()
    if not m:
        return jsonify(ok=False, error="Войдите заново"), 401
    if not rate_ok("up:" + m, 15, 60):
        return jsonify(ok=False, error="Слишком часто. Подождите минуту.")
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
        expired = c.execute("SELECT 1 FROM messages WHERE file_id=? AND expires_at IS NOT NULL AND expires_at<=? LIMIT 1", (fid, int(time.time()))).fetchone()
        if expired:
            c.execute("DELETE FROM files WHERE id=?", (fid,))
            _drop_upload(fid)
            return "", 404
        gid = parse_gid(r["chat"])
        allowed = is_member(c, gid, m) if gid is not None else m in (r["owner"], r["chat"])
    if not allowed:
        return "", 403
    mime = r["mime"] or "application/octet-stream"
    inline = mime.startswith(("image/", "audio/", "video/")) and "svg" not in mime
    blob = r["data"]
    if blob is None and UPLOAD_DIR:
        try:
            with open(_upload_path(fid), "rb") as fh:
                blob = fh.read()
        except OSError:
            return "", 404
    if blob is None:
        return "", 404
    resp = send_file(io.BytesIO(blob), mimetype=mime, as_attachment=not inline,
                     download_name=r["name"] or "file", conditional=True)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    resp.headers["Cache-Control"] = "private, max-age=86400"
    return resp


# ---------------------------------------------------------------- админ-панель создателя
ADMIN_PAGE = r"""<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Ramplez · Админ-панель</title>
<style>
:root{color-scheme:dark;font-family:Inter,system-ui,Arial;background:#0b1117;color:#edf3f7}*{box-sizing:border-box}body{margin:0;padding:28px;background:radial-gradient(circle at 10% 0,#173b43 0,transparent 35%),#0b1117}.wrap{max-width:1050px;margin:auto}.top{display:flex;align-items:center;justify-content:space-between;gap:15px;margin-bottom:24px}.brand{font-size:24px;font-weight:800}.tag{color:#6db7ff;font-size:13px}.panel{background:linear-gradient(145deg,#14222d,#101922);border:1px solid #2a414e;border-radius:20px;padding:22px;margin:16px 0;box-shadow:0 12px 40px #0003;transition:border-color .18s,transform .18s}.panel:hover{border-color:#3d6576}.btn{transition:filter .18s,transform .18s}.btn:hover{filter:brightness(1.12);transform:translateY(-1px)}input:focus,select:focus{outline:2px solid #3989ad;outline-offset:1px}h1{font-size:27px;margin:0 0 5px}h2{font-size:18px;margin:0 0 16px}.muted{color:#91a5b3;font-size:13px}label{display:block;font-size:13px;color:#b6c7d1;margin:12px 0 6px}input,select,button{font:inherit;border-radius:11px;border:1px solid #344b59;padding:12px;background:#0c151c;color:#f3f7fa}input,select{width:100%}.grid{display:grid;grid-template-columns:1.3fr 1fr 1fr;gap:12px}.btn{cursor:pointer;background:#1769aa;border:0;font-weight:700}.btn.red{background:#b93845}.btn.gray{background:#263946}.row{display:grid;grid-template-columns:1fr auto;gap:12px;align-items:center;padding:14px 0;border-bottom:1px solid #263946}.row:last-child{border:0}.who{font-weight:700}.reason{font-size:13px;color:#9eb1bd;margin-top:4px}.actions{display:flex;gap:7px;flex-wrap:wrap}.actions button{padding:8px 10px;font-size:12px;cursor:pointer}.empty{color:#91a5b3;padding:18px 0}.notice{padding:12px;border-radius:12px;background:#102c3b;color:#a9dcff;margin-top:12px}#status{min-height:20px;color:#91c8ee;font-size:13px;margin-top:10px}@media(max-width:680px){body{padding:14px}.panel{padding:16px}.grid{grid-template-columns:1fr}.row{grid-template-columns:1fr}.top{align-items:flex-start}}
</style><div class="wrap"><div class="top"><div><div class="brand">Ramplez <span class="tag">CREATOR CONSOLE</span></div><div class="muted">Панель управления аккаунтами</div></div><button class="btn gray" onclick="location.href='/'">Вернуться в мессенджер</button></div>
<div class="panel"><h1>Админ-панель</h1><div class="muted">Вы вошли как @{{ admin }}. Управление доступно только главному аккаунту создателя.</div></div>
<div class="panel"><h2>Статистика проекта</h2><div id="stats" class="grid"><div class="notice">Загрузка…</div></div></div>
<div class="panel"><h2>Поиск пользователей</h2><input id="userSearch" placeholder="Юзернейм или имя пользователя"><div id="userResults" class="empty">Введите не менее двух символов.</div><div id="userDetails" class="notice" style="display:none"></div></div>
<div class="panel"><h2>Модерация сообщений</h2><div class="muted">Последние 30 сообщений выбранного пользователя. Удаление необратимо.</div><div class="grid" style="margin-top:12px"><input id="messageUser" placeholder="Юзернейм автора"><button class="btn" onclick="loadUserMessages()">Показать сообщения</button></div><div id="userMessages" class="empty">Введите юзернейм автора.</div></div>
<div class="panel"><h2>Поиск по всем сообщениям</h2><div class="muted">Поиск по тексту сообщений для разбора жалоб. Минимум 3 символа.</div><div class="grid" style="margin-top:12px"><input id="globalMessageQuery" placeholder="Фраза или слово"><button class="btn" onclick="searchAllMessages()">Найти</button></div><div id="globalMessageResults" class="empty">Введите запрос для поиска.</div></div>
<div class="panel"><h2>Обращения в поддержку</h2><div id="supportTickets" class="empty">Загрузка…</div></div>
<div class="panel"><h2>Модерация историй</h2><div class="grid"><input id="storyId" type="number" min="1" placeholder="ID истории"><button class="btn red" onclick="deleteStory()">Удалить историю</button></div><div class="muted">Удаление доступно только по точному ID записи.</div></div>
<div class="panel"><h2>Управление каналами</h2><button class="btn" onclick="loadChannels()">Обновить список каналов</button><div id="channelList" class="empty">Нажми «Обновить список каналов».</div></div>
<div class="panel"><h2>Диагностика сервера</h2><button class="btn" onclick="runDiagnostics()">Проверить базу данных</button><div id="diagnostics" class="notice">Проверка ещё не запускалась.</div></div>
<div class="panel"><h2>Резервная копия</h2><div class="muted">Скачать актуальный снимок SQLite-базы. Храните копию отдельно от Render.</div><div style="margin-top:12px"><button class="btn" onclick="backupDb()">Скачать резервную копию</button></div></div>
<div class="panel"><h2>Заблокировать аккаунт</h2><div class="grid"><div><label>Юзернейм</label><input id="user" placeholder="например, username" maxlength="20"></div><div><label>Срок блокировки</label><select id="duration"><option value="1">1 день</option><option value="30">1 месяц (30 дней)</option><option value="custom">Указать дни</option><option value="permanent">Навсегда</option></select></div><div><label>Количество дней</label><input id="days" type="number" min="1" max="36500" placeholder="Например, 14" disabled></div></div><label>Причина блокировки</label><input id="reason" maxlength="300" placeholder="Причина (необязательно)"><div style="margin-top:14px"><button class="btn red" onclick="banUser()">Подтвердить блокировку</button></div><div id="status"></div></div>
<div class="panel"><h2>Активные блокировки</h2><div id="bans" class="empty">Загрузка…</div></div>
<div class="panel"><h2>Жалобы пользователей</h2><div id="reports" class="empty">Жалоб пока нет</div></div>
<div class="panel"><h2>История банов и действий</h2><div id="audit" class="empty">Загрузка…</div></div></div>
<script>
const $=s=>document.querySelector(s);const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
$('#duration').onchange=()=>{$('#days').disabled=$('#duration').value!=='custom'};
async function api(url,body){const r=await fetch(url,{method:body?'POST':'GET',headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined,credentials:'same-origin'});const d=await r.json().catch(()=>({}));if(!r.ok||!d.ok)throw Error(d.error||'Ошибка запроса');return d}
function fmt(t){return t?new Date(t*1000).toLocaleString('ru-RU'):'Навсегда'}
async function load(){try{const d=await api('/api/admin/data');
$('#stats').innerHTML=[['Пользователи',d.stats.users],['Сообщения',d.stats.messages],['Новые жалобы',d.stats.reports],['Активные баны',d.stats.banned],['Группы',d.stats.groups],['Каналы',d.stats.channels],['Активные истории',d.stats.stories],['Обращения',d.stats.support]].map(x=>`<div class="notice"><b>${esc(x[1])}</b><div class="muted">${esc(x[0])}</div></div>`).join('');
$('#bans').innerHTML=d.bans.length?d.bans.map(x=>`<div class="row"><div><div class="who">@${esc(x.username)}</div><div class="reason">До: ${fmt(x.expires_at)} · Причина: ${esc(x.reason||'не указана')}</div></div><div class="actions"><button class="btn gray" onclick="unban('${esc(x.username)}')">Снять бан</button></div></div>`).join(''):'<div class="empty">Активных блокировок нет</div>';
$('#reports').innerHTML=d.reports.length?d.reports.map(x=>`<div class="row"><div><div class="who">#${x.id} · @${esc(x.reporter)} → @${esc(x.target)}</div><div class="reason">${esc(x.reason)} · ${fmt(x.created_at)} · ${esc(x.status)}</div></div><div class="actions">${x.status==='new'?`<button class="btn gray" onclick="closeReport(${x.id})">Рассмотрено</button>`:''}</div></div>`).join(''):'<div class="empty">Жалоб пока нет</div>';
$('#audit').innerHTML=d.audit.length?d.audit.map(x=>`<div class="row"><div><div class="who">${esc(x.action)} · ${esc(x.target)}</div><div class="reason">${esc(x.details)} · ${fmt(x.ts)} · @${esc(x.admin)}</div></div></div>`).join(''):'<div class="empty">История пока пуста</div>';
$('#supportTickets').innerHTML=d.tickets.length?d.tickets.map(x=>`<div class="row"><div><div class="who">#${x.id} · @${esc(x.username)} · ${esc(x.category)}</div><div class="reason">${esc(x.message)} · ${fmt(x.created_at)} · ${esc(x.status)}</div>${x.admin_reply?`<div class="reason">Ответ: ${esc(x.admin_reply)}</div>`:''}</div><div class="actions">${x.status==='new'?`<button class="btn gray" onclick="closeTicket(${x.id})">Рассмотрено</button>`:''}</div></div>`).join(''):'<div class="empty">Новых обращений нет</div>';
}catch(e){$('#status').textContent=e.message}}
let searchTimer=null;$('#userSearch').addEventListener('input',()=>{clearTimeout(searchTimer);searchTimer=setTimeout(searchUsers,250)});
async function searchUsers(){const q=$('#userSearch').value.trim();if(q.length<2){$('#userResults').textContent='Введите не менее двух символов.';return}try{const d=await api('/api/admin/search?q='+encodeURIComponent(q));$('#userResults').innerHTML=d.users.length?d.users.map(x=>`<div class="row"><div><div class="who">@${esc(x.username)} · ${esc(x.name||'')}</div><div class="reason">${x.banned?'Заблокирован':'Активен'}</div></div><div class="actions"><button class="btn gray" onclick="document.querySelector('#user').value='${esc(x.username)}';document.querySelector('#user').scrollIntoView({behavior:'smooth'})">Выбрать</button><button class="btn" onclick="showUserDetails('${esc(x.username)}')">Карточка</button></div></div>`).join(''):'Пользователи не найдены';}catch(e){$('#userResults').textContent=e.message}}
async function showUserDetails(username){try{const d=await api('/api/admin/user/'+encodeURIComponent(username));const u=d.user;const box=$('#userDetails');box.style.display='block';box.innerHTML=`<b>@${esc(u.username)} · ${esc(u.name)}</b><div class="reason">${u.banned?'Заблокирован: '+esc(u.ban_reason||'без причины'):'Аккаунт активен'}</div><div class="reason">Сообщений: ${u.messages} · Жалоб получено: ${u.reports_received} · Жалоб отправлено: ${u.reports_sent}</div><div class="reason">Групп: ${u.groups} · Каналов создано: ${u.channels_owned} · Историй: ${u.stories}</div><div class="reason">Устройств: ${u.devices} · Push-подписок: ${u.push_devices}</div><div class="actions" style="margin-top:10px"><button class="btn gray" onclick="document.querySelector('#messageUser').value='${esc(u.username)}';loadUserMessages()">Показать сообщения</button><button class="btn gray" onclick="revokePush('${esc(u.username)}')">Сбросить push</button><button class="btn gray" onclick="resetUserProfile('${esc(u.username)}')">Сбросить профиль</button><button class="btn red" onclick="deleteUserStories('${esc(u.username)}')">Удалить истории</button></div>`;}catch(e){$('#status').textContent=e.message}}
async function loadUserMessages(){const username=$('#messageUser').value.trim().toLowerCase();if(!username){$('#userMessages').textContent='Укажи юзернейм.';return}try{const d=await api('/api/admin/messages?username='+encodeURIComponent(username));$('#userMessages').innerHTML=d.messages.length?d.messages.map(m=>`<div class="row"><div><div class="who">#${m.id} · ${esc(m.kind)} · получатель: ${esc(m.receiver)}</div><div class="reason">${esc(m.text||'[без текста]')} · ${fmt(m.ts)}</div></div><div class="actions">${m.deleted?'<span class="muted">Удалено</span>':`<button class="btn red" onclick="deleteModeratedMessage(${m.id},'${esc(username)}')">Удалить</button>`}</div></div>`).join(''):'<div class="empty">Сообщений не найдено</div>';}catch(e){$('#userMessages').textContent=e.message}}
async function deleteModeratedMessage(id,username){if(!confirm('Удалить сообщение #'+id+'? Это действие нельзя отменить.'))return;try{await api('/api/admin/message/'+id+'/delete',{});await loadUserMessages();await load()}catch(e){$('#status').textContent=e.message}}
async function revokePush(username){if(!confirm('Сбросить push-подписки @'+username+'? На его устройства перестанут приходить push-уведомления до повторного включения.'))return;try{const d=await api('/api/admin/push/revoke',{username});$('#status').textContent='Push-подписки удалены: '+d.removed;await showUserDetails(username);await load()}catch(e){$('#status').textContent=e.message}}
async function resetUserProfile(username){if(!confirm('Сбросить оформление профиля @'+username+'?'))return;try{await api('/api/admin/user/'+encodeURIComponent(username)+'/reset-profile',{});$('#status').textContent='Оформление профиля сброшено';await showUserDetails(username);await load()}catch(e){$('#status').textContent=e.message}}
async function deleteUserStories(username){if(!confirm('Удалить все истории пользователя @'+username+'?'))return;try{const d=await api('/api/admin/user/'+encodeURIComponent(username)+'/stories/delete',{});$('#status').textContent='Удалено историй: '+d.removed;await showUserDetails(username);await load()}catch(e){$('#status').textContent=e.message}}
async function closeReport(id){if(!confirm('Отметить жалобу #'+id+' как рассмотренную?'))return;try{await api('/api/admin/report/'+id+'/close',{});await load()}catch(e){$('#status').textContent=e.message}}
async function searchAllMessages(){const q=$('#globalMessageQuery').value.trim();if(q.length<3){$('#globalMessageResults').textContent='Введите минимум 3 символа.';return}try{const d=await api('/api/admin/message-search?q='+encodeURIComponent(q));$('#globalMessageResults').innerHTML=d.messages.length?d.messages.map(m=>`<div class="row"><div><div class="who">#${m.id} · @${esc(m.sender)} → ${esc(m.receiver||'')}</div><div class="reason">${esc(m.text)} · ${fmt(m.ts)}</div></div><div class="actions">${m.deleted?'<span class="muted">Удалено</span>':`<button class="btn red" onclick="deleteGlobalMessage(${m.id})">Удалить</button>`}</div></div>`).join(''):'Совпадений нет'}catch(e){$('#globalMessageResults').textContent=e.message}}
async function deleteGlobalMessage(id){if(!confirm('Удалить сообщение #'+id+'?'))return;try{await api('/api/admin/message/'+id+'/delete',{});await searchAllMessages();await load()}catch(e){$('#status').textContent=e.message}}
async function closeTicket(id){const reply=prompt('Ответ пользователю (необязательно):')??'';if(!confirm('Отметить обращение #'+id+' как рассмотренное?'))return;try{await api('/api/admin/support/'+id+'/close',{reply});await load()}catch(e){$('#status').textContent=e.message}}
async function deleteStory(){const id=Number($('#storyId').value);if(!Number.isInteger(id)||id<1){$('#status').textContent='Укажи корректный ID истории';return}if(!confirm('Удалить историю #'+id+'?'))return;try{await api('/api/admin/story/'+id+'/delete',{});$('#status').textContent='История удалена';$('#storyId').value='';await load()}catch(e){$('#status').textContent=e.message}}
async function runDiagnostics(){try{const d=await api('/api/admin/diagnostics');$('#diagnostics').textContent='SQLite: '+d.integrity+' · База: '+(d.db_size/1024/1024).toFixed(2)+' МБ · Пользователи: '+d.counts.users+' · Сообщения: '+d.counts.messages+' · Файлы: '+d.counts.files+' · Python: '+d.python}catch(e){$('#diagnostics').textContent=e.message}}
async function loadChannels(){try{const d=await api('/api/admin/channels');$('#channelList').innerHTML=d.channels.length?d.channels.map(ch=>`<div class="row"><div><div class="who">#${ch.id} · ${esc(ch.name)} · @${esc(ch.owner)}</div><div class="reason">${esc(ch.description||'Без описания')} · Подписчиков: ${ch.members} · Публикаций: ${ch.posts} · ${fmt(ch.created_at)}</div></div><div class="actions"><button class="btn red" onclick="deleteChannel(${ch.id})">Удалить</button></div></div>`).join(''):'Каналов пока нет'}catch(e){$('#channelList').textContent=e.message}}
async function deleteChannel(id){if(!confirm('Удалить канал #'+id+' вместе с публикациями и подписками?'))return;try{await api('/api/admin/channel/'+id+'/delete',{});await loadChannels();await load()}catch(e){$('#status').textContent=e.message}}
function backupDb(){location.href='/api/admin/backup'}
async function banUser(){const username=$('#user').value.trim().toLowerCase(),v=$('#duration').value;let days=v==='custom'?Number($('#days').value):v==='permanent'?null:Number(v);if(!username){$('#status').textContent='Укажи юзернейм';return}if(v==='custom'&&(!Number.isInteger(days)||days<1||days>36500)){$('#status').textContent='Укажи от 1 до 36500 дней';return}if(!confirm('Подтвердить блокировку @'+username+'?'))return;try{await api('/api/admin/ban',{username,days,reason:$('#reason').value.trim()});$('#status').textContent='Блокировка применена';$('#user').value='';$('#reason').value='';await load()}catch(e){$('#status').textContent=e.message}}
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
        audit = [dict(r) for r in c.execute("SELECT admin,action,target,details,ts FROM admin_audit ORDER BY id DESC LIMIT 50")]
        reports = [dict(r) for r in c.execute("SELECT id,reporter,target,reason,created_at,status FROM reports ORDER BY id DESC LIMIT 50")]
        tickets = [dict(r) for r in c.execute("SELECT id,username,category,message,created_at,status,admin_reply FROM support_tickets ORDER BY id DESC LIMIT 80")]
        stats = {
            "users": c.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "messages": c.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
            "reports": c.execute("SELECT COUNT(*) FROM reports WHERE status='new'").fetchone()[0],
            "banned": c.execute("SELECT COUNT(*) FROM user_bans").fetchone()[0],
            "groups": c.execute("SELECT COUNT(*) FROM chat_groups").fetchone()[0],
            "channels": c.execute("SELECT COUNT(*) FROM channels").fetchone()[0],
            "stories": c.execute("SELECT COUNT(*) FROM stories WHERE expires_at>?", (now,)).fetchone()[0],
            "support": c.execute("SELECT COUNT(*) FROM support_tickets WHERE status='new'").fetchone()[0],
        }
    return jsonify(ok=True, bans=bans, audit=audit, reports=reports, tickets=tickets, stats=stats)


@app.route("/api/admin/search")
def admin_search():
    denied = require_admin()
    if denied: return denied
    q = (request.args.get("q") or "").strip().lower()[:40]
    if len(q) < 2: return jsonify(ok=True, users=[])
    with db() as c:
        rows = c.execute("SELECT username,name FROM users WHERE username LIKE ? ESCAPE '\\' OR lower(name) LIKE ? ESCAPE '\\' ORDER BY username LIMIT 30",
                         ("%"+like_escape(q)+"%", "%"+like_escape(q)+"%")).fetchall()
        out=[]
        for r in rows:
            ban=active_ban(c,r["username"])
            out.append({"username":r["username"],"name":r["name"],"banned":bool(ban),"expires_at":ban["expires_at"] if ban else None})
    return jsonify(ok=True, users=out)


@app.route("/api/admin/user/<username>")
def admin_user_details(username):
    denied = require_admin()
    if denied: return denied
    username = (username or "").strip().lower()
    if not USER_RE.fullmatch(username):
        return jsonify(ok=False, error="Некорректный юзернейм"), 400
    with db() as c:
        user = c.execute("SELECT username,name,bio,av FROM users WHERE username=?", (username,)).fetchone()
        if not user:
            return jsonify(ok=False, error="Пользователь не найден"), 404
        ban = active_ban(c, username)
        details = {
            "username": user["username"],
            "name": user["name"] or "",
            "bio": user["bio"] or "",
            "avatar": bool(user["av"]),
            "banned": bool(ban),
            "ban_reason": ban["reason"] if ban else "",
            "ban_expires": ban["expires_at"] if ban else None,
            "messages": c.execute("SELECT COUNT(*) FROM messages WHERE sender=?", (username,)).fetchone()[0],
            "reports_received": c.execute("SELECT COUNT(*) FROM reports WHERE target=?", (username,)).fetchone()[0],
            "reports_sent": c.execute("SELECT COUNT(*) FROM reports WHERE reporter=?", (username,)).fetchone()[0],
            "groups": c.execute("SELECT COUNT(*) FROM members WHERE username=?", (username,)).fetchone()[0],
            "channels_owned": c.execute("SELECT COUNT(*) FROM channels WHERE owner=?", (username,)).fetchone()[0],
            "stories": c.execute("SELECT COUNT(*) FROM stories WHERE username=?", (username,)).fetchone()[0],
            "devices": c.execute("SELECT COUNT(*) FROM device_registry WHERE username=?", (username,)).fetchone()[0],
            "push_devices": c.execute("SELECT COUNT(*) FROM push_subs WHERE username=?", (username,)).fetchone()[0],
        }
    return jsonify(ok=True, user=details)


@app.route("/api/admin/user/<username>/reset-profile", methods=["POST"])
def admin_reset_user_profile(username):
    denied = require_admin()
    if denied: return denied
    username = (username or "").strip().lower()
    if not USER_RE.fullmatch(username): return jsonify(ok=False, error="Некорректный юзернейм"), 400
    if username == ADMIN_USERNAME: return jsonify(ok=False, error="Нельзя сбросить профиль главного аккаунта"), 400
    with db() as c:
        if not c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            return jsonify(ok=False, error="Пользователь не найден"), 404
        c.execute("DELETE FROM avatars WHERE username=?", (username,))
        c.execute("UPDATE users SET av=0,bio='',accent='#2f6672' WHERE username=?", (username,))
        c.execute("INSERT INTO admin_audit(admin,action,target,details,ts) VALUES(?,?,?,?,?)",
                  (me(), "Сброс оформления профиля", username, "Удалён аватар, очищено описание, сброшен цвет профиля", int(time.time())))
    return jsonify(ok=True)


@app.route("/api/admin/user/<username>/stories/delete", methods=["POST"])
def admin_delete_user_stories(username):
    denied = require_admin()
    if denied: return denied
    username = (username or "").strip().lower()
    if not USER_RE.fullmatch(username): return jsonify(ok=False, error="Некорректный юзернейм"), 400
    with db() as c:
        if not c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            return jsonify(ok=False, error="Пользователь не найден"), 404
        cur = c.execute("DELETE FROM stories WHERE username=?", (username,))
        removed = cur.rowcount
        c.execute("INSERT INTO admin_audit(admin,action,target,details,ts) VALUES(?,?,?,?,?)",
                  (me(), "Удаление историй пользователя", username, f"Удалено историй: {removed}", int(time.time())))
    return jsonify(ok=True, removed=removed)


@app.route("/api/admin/messages")
def admin_messages():
    denied = require_admin()
    if denied: return denied
    username = (request.args.get("username") or "").strip().lower()
    if not USER_RE.fullmatch(username):
        return jsonify(ok=False, error="Укажи корректный юзернейм"), 400
    with db() as c:
        rows = c.execute(
            "SELECT id,receiver,text,ts,kind,deleted FROM messages WHERE sender=? ORDER BY id DESC LIMIT 30",
            (username,)
        ).fetchall()
    return jsonify(ok=True, messages=[
        {"id": r["id"], "receiver": r["receiver"], "text": (r["text"] or "")[:240],
         "ts": r["ts"], "kind": r["kind"] or "text", "deleted": bool(r["deleted"])}
        for r in rows
    ])


@app.route("/api/admin/message/<int:message_id>/delete", methods=["POST"])
def admin_delete_message(message_id):
    denied = require_admin()
    if denied:
        return denied
    now = int(time.time())
    with db() as c:
        row = c.execute("SELECT * FROM messages WHERE id=?", (message_id,)).fetchone()
        if not row:
            return jsonify(ok=False, error="Сообщение не найдено"), 404
        if row["deleted"]:
            return jsonify(ok=False, error="Сообщение уже удалено"), 409

        remove_message_dependencies(c, message_id, row["file_id"])
        c.execute(
            "UPDATE messages SET text=?,kind='text',file_id=NULL,mime=NULL,deleted=1,edited=1 WHERE id=?",
            ("Сообщение удалено модератором Ramplez", message_id),
        )
        updated = c.execute("SELECT * FROM messages WHERE id=?", (message_id,)).fetchone()
        recipients = message_recipients(c, updated)
        payloads = {
            recipient: decorate_messages(c, [updated], chat_key(updated, recipient), recipient)[0]
            for recipient in recipients
        }
        c.execute("INSERT INTO admin_audit(admin,action,target,details,ts) VALUES(?,?,?,?,?)",
                  (me(), "Удаление сообщения", str(message_id),
                   f"Автор: @{row['sender']}; получатель: {row['receiver']}", now))
    for recipient, payload in payloads.items():
        socketio.emit("message_update", payload, room=recipient)
        socketio.emit("refresh", {}, room=recipient)
    return jsonify(ok=True)


@app.route("/api/admin/push/revoke", methods=["POST"])
def admin_revoke_push():
    denied = require_admin()
    if denied: return denied
    d = request.get_json(silent=True) or {}
    username = (d.get("username") or "").strip().lower()
    if not USER_RE.fullmatch(username):
        return jsonify(ok=False, error="Некорректный юзернейм"), 400
    now = int(time.time())
    with db() as c:
        if not c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            return jsonify(ok=False, error="Пользователь не найден"), 404
        cur = c.execute("DELETE FROM push_subs WHERE username=?", (username,))
        removed = cur.rowcount
        c.execute("INSERT INTO admin_audit(admin,action,target,details,ts) VALUES(?,?,?,?,?)",
                  (me(), "Сброс push-устройств", username,
                   f"Удалено подписок: {removed}", now))
    return jsonify(ok=True, removed=removed)


@app.route("/api/admin/report/<int:report_id>/close", methods=["POST"])
def admin_close_report(report_id):
    denied = require_admin()
    if denied: return denied
    with db() as c:
        cur=c.execute("UPDATE reports SET status='reviewed' WHERE id=?",(report_id,))
        if not cur.rowcount: return jsonify(ok=False,error="Жалоба не найдена"),404
        c.execute("INSERT INTO admin_audit(admin,action,target,details,ts) VALUES(?,?,?,?,?)",
                  (me(),"Рассмотрение жалобы",str(report_id),"Жалоба отмечена как рассмотренная",int(time.time())))
    return jsonify(ok=True)


@app.route("/api/admin/support/<int:ticket_id>/close", methods=["POST"])
def admin_close_support_ticket(ticket_id):
    denied = require_admin()
    if denied: return denied
    data = request.get_json(silent=True) or {}
    reply = str(data.get("reply") or "").strip()[:1000]
    with db() as c:
        row = c.execute("SELECT username FROM support_tickets WHERE id=?", (ticket_id,)).fetchone()
        if not row: return jsonify(ok=False, error="Обращение не найдено"), 404
        c.execute("UPDATE support_tickets SET status='reviewed',admin_reply=? WHERE id=?", (reply, ticket_id))
        c.execute("INSERT INTO admin_audit(admin,action,target,details,ts) VALUES(?,?,?,?,?)",
                  (me(), "Рассмотрение обращения", str(ticket_id), "Пользователь: @"+row["username"], int(time.time())))
    return jsonify(ok=True)


@app.route("/api/admin/message-search")
def admin_message_search():
    denied = require_admin()
    if denied: return denied
    query = str(request.args.get("q") or "").strip()[:100]
    if len(query) < 3: return jsonify(ok=True, messages=[])
    with db() as c:
        rows = c.execute("SELECT id,sender,receiver,text,ts,kind,deleted FROM messages WHERE text LIKE ? ORDER BY id DESC LIMIT 50", ("%"+query+"%",)).fetchall()
    return jsonify(ok=True, messages=[{"id":r["id"],"sender":r["sender"],"receiver":r["receiver"],"text":(r["text"] or "")[:260],"ts":r["ts"],"kind":r["kind"] or "text","deleted":bool(r["deleted"])} for r in rows])


@app.route("/api/admin/channels")
def admin_channels():
    denied = require_admin()
    if denied: return denied
    with db() as c:
        rows = c.execute("SELECT ch.id,ch.name,ch.description,ch.owner,ch.created_at,(SELECT COUNT(*) FROM channel_members cm WHERE cm.channel_id=ch.id) AS members,(SELECT COUNT(*) FROM channel_posts cp WHERE cp.channel_id=ch.id) AS posts FROM channels ch ORDER BY ch.id DESC LIMIT 100").fetchall()
    return jsonify(ok=True, channels=[dict(r) for r in rows])


@app.route("/api/admin/channel/<int:channel_id>/delete", methods=["POST"])
def admin_delete_channel(channel_id):
    denied = require_admin()
    if denied: return denied
    with db() as c:
        row = c.execute("SELECT name,owner FROM channels WHERE id=?", (channel_id,)).fetchone()
        if not row: return jsonify(ok=False, error="Канал не найден"), 404
        c.execute("DELETE FROM channel_posts WHERE channel_id=?", (channel_id,))
        c.execute("DELETE FROM channel_members WHERE channel_id=?", (channel_id,))
        c.execute("DELETE FROM channels WHERE id=?", (channel_id,))
        c.execute("INSERT INTO admin_audit(admin,action,target,details,ts) VALUES(?,?,?,?,?)",
                  (me(), "Удаление канала", str(channel_id), f"{row['name']} · владелец @{row['owner']}", int(time.time())))
    return jsonify(ok=True)


@app.route("/api/admin/story/<int:story_id>/delete", methods=["POST"])
def admin_delete_story(story_id):
    denied = require_admin()
    if denied: return denied
    with db() as c:
        row = c.execute("SELECT username FROM stories WHERE id=?", (story_id,)).fetchone()
        if not row: return jsonify(ok=False, error="История не найдена"), 404
        c.execute("DELETE FROM stories WHERE id=?", (story_id,))
        c.execute("INSERT INTO admin_audit(admin,action,target,details,ts) VALUES(?,?,?,?,?)",
                  (me(), "Удаление истории", str(story_id), "Автор: @"+row["username"], int(time.time())))
    return jsonify(ok=True)


@app.route("/api/admin/diagnostics")
def admin_diagnostics():
    denied = require_admin()
    if denied: return denied
    try:
        with db() as c:
            integrity = c.execute("PRAGMA quick_check").fetchone()[0]
            counts = {"users":c.execute("SELECT COUNT(*) FROM users").fetchone()[0],
                      "messages":c.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
                      "files":c.execute("SELECT COUNT(*) FROM files").fetchone()[0]}
        try: db_size = os.path.getsize(DB)
        except OSError: db_size = 0
        return jsonify(ok=True, integrity=integrity, db_size=db_size, counts=counts, python=__import__("sys").version.split()[0])
    except Exception:
        return jsonify(ok=False, error="Не удалось выполнить диагностику базы данных"), 500


@app.route("/api/admin/backup")
def admin_backup():
    denied = require_admin()
    if denied: return denied
    try:
        source = sqlite3.connect(DB)
        target = sqlite3.connect(":memory:")
        source.backup(target)
        data = target.serialize()
        target.close(); source.close()
        filename = "ramplez-backup-%s.db" % time.strftime("%Y%m%d-%H%M%S")
        return send_file(io.BytesIO(data), mimetype="application/x-sqlite3", as_attachment=True, download_name=filename)
    except Exception:
        return jsonify(ok=False,error="Не удалось создать резервную копию базы данных"),500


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
        lock_devices_for_banned_user(c, target, reason)
        c.execute("INSERT INTO admin_audit(admin,action,target,details,ts) VALUES(?,?,?,?,?)", (me(), "Блокировка", target, f"Срок: {label}. Причина: {reason or 'не указана'}. Регистрация с привязанных устройств закрыта минимум на 40 дней.", now))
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
    SOCK_SK[request.sid] = (m, session.get("k"))
    p = PENDING.get(m)  # звонок, пришедший, пока человек был не в сети
    if p and time.time() - p["ts"] < 40:
        emit("call", p["offer"])
        for x in p["ice"]:
            emit("call", x)


@socketio.on("disconnect")
def on_disconnect(*args):
    SOCK_SK.pop(request.sid, None)


@socketio.on("delivered")
def on_delivered(d):
    """Получатель подтвердил, что сообщение дошло до его устройства (две серые галочки)."""
    m = me()
    if not m:
        return
    try:
        mid = int((d or {}).get("id"))
    except (TypeError, ValueError):
        return
    with db() as c:
        r = c.execute("SELECT sender, receiver, delivered FROM messages WHERE id=?", (mid,)).fetchone()
        if not r or r["receiver"] != m or r["delivered"] or parse_gid(r["receiver"]) is not None:
            return
        c.execute("UPDATE messages SET delivered=1 WHERE id=?", (mid,))
        sender = r["sender"]
    socketio.emit("receipt", {"chat": m}, room=sender)


@socketio.on("typing")
def on_typing(d):
    m = me()
    if not m or not isinstance(d, dict) or not rate_ok("typ:" + m, 10, 5): return
    with db() as c:
        if active_ban(c, m): return
        chat = (d.get("to") or "").lower()
        gid = parse_gid(chat)
        if gid is not None:
            if not is_member(c, gid, m): return
            recipients = [u for u in members_of(c, gid) if u != m]
        else:
            if not c.execute("SELECT 1 FROM users WHERE username=?", (chat,)).fetchone(): return
            if is_blocked(c, chat, m) or is_blocked(c, m, chat): return
            recipients = [chat]
    payload = {"from": m, "to": chat}
    for recipient in recipients:
        socketio.emit("typing", payload, room=recipient)


@socketio.on("send")
def on_send(d):
    m = me()
    if not m or not isinstance(d, dict):
        return {"ok": False, "error": "Сессия завершена"}
    if not rate_ok("send:" + m, 25, 10):
        return {"ok": False, "error": "Слишком часто. Подождите немного."}
    with db() as c:
        if active_ban(c, m):
            return {"ok": False, "error": "Аккаунт ограничен"}
    to = (d.get("to") or "").lower()
    text = (d.get("text") or "").strip()[:4000]
    if not text:
        return {"ok": False, "error": "Пустое сообщение"}
    error = deliver(m, to, text, reply_to=d.get("reply_to"), client_id=d.get("client_id"))
    if error == "blocked":
        emit("blocked", {"key": to})
        return {"ok": False, "error": "Нельзя отправить сообщение этому пользователю"}
    if error:
        return {"ok": False, "error": error}
    return {"ok": True}


@socketio.on("call")
def on_call(d):
    m = me()
    if not m or not isinstance(d, dict):
        return
    if not rate_ok("call:" + m, 240, 60):
        return
    with db() as c:
        if active_ban(c, m):
            return
    to = (d.get("to") or "").strip().lower()
    kind = d.get("kind")
    if not m or to == m or kind not in ("offer", "answer", "ice", "end", "decline"):
        return

    # Аккаунт разработчика не принимает входящие звонки.
    # Проверка выполняется на сервере, поэтому её нельзя обойти скрытием кнопки в интерфейсе.
    if to == ADMIN_USERNAME:
        if kind == "offer":
            emit("call", {"kind": "decline", "from": ADMIN_USERNAME,
                          "reason": "creator_unavailable"})
        return
    with db() as c:
        if not c.execute("SELECT 1 FROM users WHERE username=?", (to,)).fetchone():
            return
        privacy = c.execute("SELECT calls FROM privacy_settings WHERE username=?", (to,)).fetchone()
        call_rule = privacy["calls"] if privacy else "everyone"
        is_contact = bool(c.execute("SELECT 1 FROM contacts WHERE owner=? AND username=?", (to, m)).fetchone())
        if kind == "offer" and (call_rule == "nobody" or (call_rule == "contacts" and not is_contact)):
            emit("call", {"kind":"decline", "from":to, "reason":"privacy"})
            return
        if is_blocked(c, to, m) or is_blocked(c, m, to):
            emit("call", {"kind": "decline", "from": to, "reason": "blocked"})
            return
        name = display(c, to, m)
        av = av_of(c, m)
    payload = {"kind": kind, "from": m, "name": name, "av": av, "data": d.get("data"),
               "video": bool(d.get("video")), "reason": d.get("reason")}
    if kind == "offer":
        for k_ in [k_ for k_, v_ in PENDING.items() if time.time() - v_["ts"] > 60]:
            PENDING.pop(k_, None)  # чистим старые, чтобы словарь не рос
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
