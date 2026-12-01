import os
import json
import time
import re
import secrets
import queue
import threading
from datetime import datetime
from flask import (Flask, render_template, request, redirect, url_for,
                   session, jsonify, send_from_directory, Response)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import event, inspect, text
from sqlalchemy.engine import Engine

app = Flask(__name__)

app.secret_key = os.environ.get('SECRET_KEY', 'super-secret-god-mode-2026')
_db_url = os.environ.get('DATABASE_URL', 'sqlite:///ramplez.db?timeout=30')
if _db_url.startswith('postgres://'):
    _db_url = _db_url.replace('postgres://', 'postgresql://', 1)

app.config['SQLALCHEMY_DATABASE_URI'] = _db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.environ.get('UPLOAD_FOLDER', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

DANGEROUS_EXTS = {'php', 'phtml', 'exe', 'dll', 'bat', 'cmd', 'js', 'html', 'htm', 'svg', 'xml', 'apk'}


@event.listens_for(Engine, "connect")
def _set_sqlite_pragma(dbapi_connection, connection_record):
    if db.engine.url.drivername.startswith('sqlite'):
        try:
            cur = dbapi_connection.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.close()
        except Exception:
            pass


db = SQLAlchemy(app)


class User(db.Model):
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False)
    password = db.Column(db.String(200), nullable=False)
    bio = db.Column(db.String(200), default='')
    avatar = db.Column(db.Text, default='')
    typing_to = db.Column(db.Integer, default=0)
    typing_at = db.Column(db.Float, default=0.0)
    last_seen = db.Column(db.Float, default=0.0)


class Message(db.Model):
    __tablename__ = 'message'
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, nullable=False)
    receiver_id = db.Column(db.Integer, nullable=False, index=True)
    msg_type = db.Column(db.String(20), default='text')
    content = db.Column(db.Text, nullable=False)
    file_name = db.Column(db.String(200), default='')
    timestamp = db.Column(db.String(10), default='')
    created_at = db.Column(db.Float, default=0.0, index=True)
    read_at = db.Column(db.Float, default=0.0)


class Chat(db.Model):
    __tablename__ = 'chat'
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(100), nullable=False)
    owner_id = db.Column(db.Integer, nullable=False)
    is_channel = db.Column(db.Integer, default=0)
    created_at = db.Column(db.Float, default=0.0)


class ChatMember(db.Model):
    __tablename__ = 'chat_member'
    chat_id = db.Column(db.Integer, primary_key=True, index=True)
    user_id = db.Column(db.Integer, primary_key=True, index=True)


class CallLog(db.Model):
    __tablename__ = 'call_log'
    id = db.Column(db.Integer, primary_key=True)
    caller_id = db.Column(db.Integer, nullable=False)
    receiver_id = db.Column(db.Integer, nullable=False)
    is_video = db.Column(db.Integer, default=0)
    status = db.Column(db.String(20), default='missed')
    created_at = db.Column(db.Float, default=0.0)


def ensure_schema():
    with app.app_context():
        try:
            db.create_all()
            insp = inspect(db.engine)
            tables = set(insp.get_table_names())

            if 'user' in tables:
                cols = {c['name'] for c in insp.get_columns('user')}
                if 'last_seen' not in cols:
                    db.session.execute(text('ALTER TABLE "user" ADD COLUMN last_seen FLOAT DEFAULT 0.0'))
                if 'typing_to' not in cols:
                    db.session.execute(text('ALTER TABLE "user" ADD COLUMN typing_to INTEGER DEFAULT 0'))
                if 'typing_at' not in cols:
                    db.session.execute(text('ALTER TABLE "user" ADD COLUMN typing_at FLOAT DEFAULT 0.0'))

            if 'message' in tables:
                cols = {c['name'] for c in insp.get_columns('message')}
                if 'file_name' not in cols:
                    db.session.execute(text("ALTER TABLE message ADD COLUMN file_name VARCHAR(200) DEFAULT ''"))

            if 'chat' in tables:
                cols = {c['name'] for c in insp.get_columns('chat')}
                if 'is_channel' not in cols:
                    db.session.execute(text('ALTER TABLE chat ADD COLUMN is_channel INTEGER DEFAULT 0'))

            db.session.commit()
        except Exception as e:
            db.session.rollback()
            print(f"DB Migrate Error: {e}")


ensure_schema()

# ===================== SSE =====================
_sse_subscribers = {}
_sse_lock = threading.Lock()


def sse_publish(user_ids, event_type, data):
    payload = (event_type, data)
    with _sse_lock:
        for uid in user_ids:
            for q in _sse_subscribers.get(uid, []):
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    pass


def sse_subscribe(uid):
    q = queue.Queue(maxsize=100)
    with _sse_lock:
        _sse_subscribers.setdefault(uid, []).append(q)
    return q


def sse_unsubscribe(uid, q):
    with _sse_lock:
        lst = _sse_subscribers.get(uid, [])
        if q in lst:
            lst.remove(q)
        if not lst:
            _sse_subscribers.pop(uid, None)


@app.route('/stream')
def stream():
    if 'uid' not in session:
        return Response('unauthorized', 401)

    uid = session['uid']
    q = sse_subscribe(uid)

    def gen():
        try:
            yield f"event: hello\ndata: {json.dumps({'ok': True})}\n\n"
            last_ping = time.time()
            while True:
                try:
                    event, data = q.get(timeout=1.0)
                    yield f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
                except queue.Empty:
                    if time.time() - last_ping > 15:
                        yield ": ping\n\n"
                        last_ping = time.time()
        except Exception:
            pass
        finally:
            sse_unsubscribe(uid, q)

    resp = Response(gen(), mimetype='text/event-stream')
    resp.headers['Cache-Control'] = 'no-cache'
    resp.headers['X-Accel-Buffering'] = 'no'
    return resp


# ===================== HELPERS =====================
def is_online(u):
    return bool(u and u.last_seen and (time.time() - u.last_seen) < 30)


def is_member(uid, gid):
    return ChatMember.query.filter_by(chat_id=gid, user_id=uid).first() is not None


def serialize_msg(m, sender_name=""):
    return {
        'id': m.id,
        'sender_id': m.sender_id,
        'receiver_id': m.receiver_id,
        'msg_type': m.msg_type,
        'content': m.content,
        'file_name': m.file_name,
        'timestamp': m.timestamp,
        'created_at': m.created_at,
        'read_at': m.read_at or 0.0,
        'sender_name': sender_name
    }


@app.before_request
def _ensure_csrf():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_urlsafe(32)


@app.after_request
def add_header(response):
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return response


# ===================== AUTH =====================
@app.route('/', methods=['GET', 'POST'])
def index():
    if 'uid' in session:
        return redirect(url_for('chat'))

    error = None

    if request.method == 'POST':
        action = request.form.get('action', 'login')
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')
        name = request.form.get('name', '').strip() or username

        if not username or not password:
            error = 'Заполните поля'
        elif action == 'register':
            if User.query.filter_by(username=username).first():
                error = 'Логин занят'
            else:
                u = User(username=username, name=name, password=generate_password_hash(password))
                db.session.add(u)
                db.session.commit()
                session['uid'] = u.id
                return redirect(url_for('chat'))
        else:
            u = User.query.filter_by(username=username).first()
            if u and check_password_hash(u.password, password):
                session['uid'] = u.id
                return redirect(url_for('chat'))
            error = 'Неверный логин или пароль'

    return render_template('login.html', error=error)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))


# ===================== CHAT =====================
@app.route('/chat')
def chat():
    if 'uid' not in session:
        return redirect(url_for('index'))

    me = db.session.get(User, session['uid'])
    if not me:
        session.clear()
        return redirect(url_for('index'))

    try:
        me.last_seen = time.time()
        db.session.commit()
    except Exception:
        db.session.rollback()

    gid = request.args.get('g', type=int)
    oid = request.args.get('u', type=int)

    mode, other, group = None, None, None

    if gid and is_member(me.id, gid):
        group = db.session.get(Chat, gid)
        mode = 'group'
    elif oid:
        other = db.session.get(User, oid)
        if other:
            mode = 'saved' if other.id == me.id else 'personal'

    sent = {
        r[0] for r in db.session.query(Message.receiver_id).filter(
            Message.sender_id == me.id,
            Message.receiver_id > 0
        ).distinct()
    }
    received = {
        r[0] for r in db.session.query(Message.sender_id).filter(
            Message.receiver_id == me.id
        ).distinct()
    }
    contact_ids = list(sent | received)

    users = User.query.filter(User.id.in_(contact_ids)).all() if contact_ids else []
    my_groups = db.session.query(Chat).join(
        ChatMember, ChatMember.chat_id == Chat.id
    ).filter(ChatMember.user_id == me.id).all()

    convs = []

    for u in users:
        if u.id == me.id:
            continue
        unread = Message.query.filter_by(
            sender_id=u.id, receiver_id=me.id, read_at=0
        ).count()
        convs.append({
            'type': 'user',
            'id': u.id,
            'title': u.name,
            'avatar': u.avatar,
            'sub': u.bio or ('@' + u.username),
            'online': is_online(u),
            'unread': unread
        })

    for g in my_groups:
        convs.append({
            'type': 'group',
            'id': g.id,
            'title': g.title,
            'avatar': '',
            'sub': 'Канал' if g.is_channel else 'Группа',
            'online': False,
            'unread': 0
        })

    convs.append({
        'type': 'saved',
        'id': me.id,
        'title': 'Избранное',
        'avatar': '',
        'sub': 'Заметки',
        'online': False,
        'unread': 0
    })

    convs.sort(key=lambda c: (not c['online'], c['title'].lower()))

    return render_template(
        'chat.html',
        me=me,
        users=users,
        other=other,
        group=group,
        mode=mode,
        conversations=convs,
        now=time.time()
    )


@app.route('/api/conversations')
def api_conversations():
    me = db.session.get(User, session['uid'])
    if not me:
        return jsonify({'ok': False}), 401

    sent = {
        r[0] for r in db.session.query(Message.receiver_id).filter(
            Message.sender_id == me.id,
            Message.receiver_id > 0
        ).distinct()
    }
    received = {
        r[0] for r in db.session.query(Message.sender_id).filter(
            Message.receiver_id == me.id
        ).distinct()
    }

    users = User.query.filter(User.id.in_(list(sent | received))).all() if (sent or received) else []
    my_groups = db.session.query(Chat).join(
        ChatMember, ChatMember.chat_id == Chat.id
    ).filter(ChatMember.user_id == me.id).all()

    convs = []

    for u in users:
        if u.id == me.id:
            continue
        unread = Message.query.filter_by(
            sender_id=u.id, receiver_id=me.id, read_at=0
        ).count()
        convs.append({
            'type': 'user',
            'id': u.id,
            'title': u.name,
            'avatar': u.avatar,
            'sub': u.bio or ('@' + u.username),
            'online': is_online(u),
            'unread': unread
        })

    for g in my_groups:
        convs.append({
            'type': 'group',
            'id': g.id,
            'title': g.title,
            'avatar': '',
            'sub': 'Канал' if g.is_channel else 'Группа',
            'online': False,
            'unread': 0
        })

    return jsonify({'ok': True, 'conversations': convs})


@app.route('/api/check_username')
def check_username():
    if 'uid' not in session:
        return jsonify({'ok': False}), 401

    new_un = (request.args.get('u') or '').strip().lower().replace('@', '')

    if not new_un:
        return jsonify({'available': False, 'msg': 'Введите username'})

    me = db.session.get(User, session['uid'])
    if me and new_un == me.username:
        return jsonify({'available': True, 'msg': 'Текущий'})

    if not re.match(r'^[a-z0-9_]+$', new_un):
        return jsonify({'available': False, 'msg': 'Только a-z, 0-9, _'})

    if len(new_un) < 3:
        return jsonify({'available': False, 'msg': 'Минимум 3 символа'})

    exists = User.query.filter_by(username=new_un).first()
    return jsonify({
        'available': not exists,
        'msg': 'Свободен' if not exists else 'Занят'
    })


@app.route('/api/contacts')
def api_contacts():
    if 'uid' not in session:
        return jsonify({'ok': False}), 401

    users = User.query.filter(User.id != session['uid']).limit(100).all()
    return jsonify({
        'ok': True,
        'users': [
            {
                'id': u.id,
                'username': u.username,
                'name': u.name,
                'online': is_online(u)
            }
            for u in users
        ]
    })


@app.route('/api/calls')
def api_calls():
    if 'uid' not in session:
        return jsonify({'ok': False}), 401

    logs = CallLog.query.filter(
        (CallLog.caller_id == session['uid']) | (CallLog.receiver_id == session['uid'])
    ).order_by(CallLog.created_at.desc()).limit(30).all()

    out = []
    for l in logs:
        peer_id = l.receiver_id if l.caller_id == session['uid'] else l.caller_id
        peer = db.session.get(User, peer_id)
        out.append({
            'id': l.id,
            'peer_name': peer.name if peer else 'Аноним',
            'peer_id': peer_id,
            'is_video': l.is_video,
            'status': l.status,
            'time': datetime.fromtimestamp(l.created_at).strftime('%H:%M')
        })

    return jsonify({'ok': True, 'calls': out})


@app.route('/update_settings', methods=['POST'])
def update_settings():
    data = request.get_json(silent=True) or {}
    me = db.session.get(User, session['uid'])

    if not me:
        return jsonify({'ok': False, 'error': 'Не авторизован'}), 401

    try:
        if 'username' in data:
            new_un = str(data['username']).strip().lower().replace('@', '')
            if new_un and new_un != me.username:
                if not re.match(r'^[a-z0-9_]+$', new_un):
                    return jsonify({'ok': False, 'error': 'Только a-z, 0-9, _'})
                if len(new_un) < 3:
                    return jsonify({'ok': False, 'error': 'Минимум 3 символа'})
                if User.query.filter(User.username == new_un, User.id != me.id).first():
                    return jsonify({'ok': False, 'error': 'Занят'})
                me.username = new_un

        if 'name' in data:
            me.name = str(data['name']).strip()[:80] or me.username

        if 'bio' in data:
            me.bio = str(data['bio']).strip()[:200]

        db.session.commit()
    except Exception:
        db.session.rollback()
        return jsonify({'ok': False, 'error': 'Ошибка базы данных'})

    return jsonify({'ok': True})


@app.route('/send', methods=['POST'])
def send():
    data = request.get_json() or {}
    oid = int(data.get('oid', 0))
    content = str(data.get('content', '')).strip()

    if not oid or not content:
        return jsonify({'ok': False})

    msg = Message(
        sender_id=session['uid'],
        receiver_id=oid,
        msg_type='text',
        content=content,
        timestamp=datetime.now().strftime('%H:%M'),
        created_at=time.time()
    )
    db.session.add(msg)
    db.session.commit()

    me = db.session.get(User, session['uid'])
    msg_data = serialize_msg(msg, me.name)

    sse_publish([oid, session['uid']], 'new_message', msg_data)
    return jsonify({'ok': True, 'message': msg_data})


@app.route('/send_group', methods=['POST'])
def send_group():
    data = request.get_json() or {}
    gid = int(data.get('gid', 0))
    content = str(data.get('content', '')).strip()

    if not gid or not content or not is_member(session['uid'], gid):
        return jsonify({'ok': False})

    msg = Message(
        sender_id=session['uid'],
        receiver_id=-gid,
        msg_type='text',
        content=content,
        timestamp=datetime.now().strftime('%H:%M'),
        created_at=time.time()
    )
    db.session.add(msg)
    db.session.commit()

    me = db.session.get(User, session['uid'])
    msg_data = serialize_msg(msg, me.name)

    sse_publish(
        [mb.user_id for mb in ChatMember.query.filter_by(chat_id=gid).all()],
        'new_message',
        msg_data
    )
    return jsonify({'ok': True, 'message': msg_data})


@app.route('/create_group', methods=['POST'])
def create_group():
    data = request.get_json() or {}
    title = str(data.get('title', '')).strip()
    is_channel = int(data.get('is_channel', 0))

    if not title:
        return jsonify({'ok': False, 'error': 'Введите название'})

    g = Chat(
        title=title,
        owner_id=session['uid'],
        is_channel=is_channel,
        created_at=time.time()
    )
    db.session.add(g)
    db.session.commit()

    member_ids = {session['uid']}
    for mid in data.get('members', []):
        try:
            member_ids.add(int(mid))
        except Exception:
            pass

    for mid in member_ids:
        if db.session.get(User, mid):
            db.session.add(ChatMember(chat_id=g.id, user_id=mid))

    db.session.commit()
    return jsonify({'ok': True, 'gid': g.id})


@app.route('/upload_file', methods=['POST'])
def upload_file():
    oid = request.form.get('oid', type=int)
    gid = request.form.get('gid', type=int)
    f = request.files.get('file')

    if not f or not f.filename:
        return jsonify({'ok': False, 'error': 'Нет файла'}), 400

    if gid and not is_member(session['uid'], gid):
        return jsonify({'ok': False, 'error': 'Нет доступа'}), 403

    if not oid and not gid:
        return jsonify({'ok': False, 'error': 'Нет получателя'}), 400

    orig_name = secure_filename(f.filename) or 'file'
    ext = orig_name.rsplit('.', 1)[-1].lower() if '.' in orig_name else ''

    if ext in DANGEROUS_EXTS:
        return jsonify({'ok': False, 'error': 'bad file'}), 400

    saved_name = f"{int(time.time() * 1000)}_{secrets.token_hex(4)}_{orig_name}"
    f.save(os.path.join(app.config['UPLOAD_FOLDER'], saved_name))

    if ext in ('png', 'jpg', 'jpeg', 'gif', 'webp'):
        mtype = 'image'
    elif ext in ('webm', 'ogg', 'mp3', 'wav', 'm4a'):
        mtype = 'audio'
    else:
        mtype = 'file'

    msg = Message(
        sender_id=session['uid'],
        receiver_id=(-gid if gid else oid),
        msg_type=mtype,
        content=url_for('uploaded_file', fn=saved_name),
        file_name=f.filename,
        timestamp=datetime.now().strftime('%H:%M'),
        created_at=time.time()
    )
    db.session.add(msg)
    db.session.commit()

    me = db.session.get(User, session['uid'])
    msg_data = serialize_msg(msg, me.name)

    if gid:
        sse_publish(
            [mb.user_id for mb in ChatMember.query.filter_by(chat_id=gid).all()],
            'new_message',
            msg_data
        )
    else:
        sse_publish([oid, session['uid']], 'new_message', msg_data)

    return jsonify({'ok': True, 'message': msg_data})


@app.route('/uploads/<path:fn>')
def uploaded_file(fn):
    return send_from_directory(app.config['UPLOAD_FOLDER'], fn)


@app.route('/poll/<int:oid>')
def poll(oid):
    uid = session['uid']
    now = time.time()

    Message.query.filter_by(
        sender_id=oid, receiver_id=uid, read_at=0
    ).update({'read_at': now})
    db.session.commit()

    msgs = Message.query.filter(
        ((Message.sender_id == uid) & (Message.receiver_id == oid)) |
        ((Message.sender_id == oid) & (Message.receiver_id == uid))
    ).order_by(Message.id.asc()).all()

    other = db.session.get(User, oid)
    out = [
        serialize_msg(m, other.name if m.sender_id == oid else "Вы")
        for m in msgs
    ]

    return jsonify({
        'ok': True,
        'messages': out,
        'typing': bool(
            other and other.typing_to == uid and
            (now - (other.typing_at or 0)) < 3.5
        ),
        'other_online': is_online(other)
    })


@app.route('/poll_group/<int:gid>')
def poll_group(gid):
    msgs = Message.query.filter(
        Message.receiver_id == -gid
    ).order_by(Message.id.asc()).all()

    member_users = User.query.filter(
        User.id.in_([mb.user_id for mb in ChatMember.query.filter_by(chat_id=gid).all()])
    ).all()
    users_map = {u.id: u.name for u in member_users}

    out = [serialize_msg(m, users_map.get(m.sender_id, 'Аноним')) for m in msgs]
    return jsonify({'ok': True, 'messages': out})


@app.route('/typing/<int:oid>', methods=['POST'])
def typing(oid):
    me = db.session.get(User, session['uid'])
    if me:
        me.typing_to = oid
        me.typing_at = time.time()
        db.session.commit()
        sse_publish([oid], 'typing', {'from': me.id})
    return jsonify({'ok': True})


@app.route('/typing_group/<int:gid>', methods=['POST'])
def typing_group(gid):
    if not is_member(session['uid'], gid):
        return jsonify({'ok': False}), 403

    members = ChatMember.query.filter_by(chat_id=gid).all()
    sse_publish(
        [mb.user_id for mb in members if mb.user_id != session['uid']],
        'typing',
        {'from': session['uid'], 'gid': gid}
    )
    return jsonify({'ok': True})


@app.route('/call_signal', methods=['POST'])
def call_signal():
    if 'uid' not in session:
        return jsonify({'ok': False}), 401

    data = request.get_json() or {}
    to = int(data.get('to', 0))
    typ = data.get('type')
    payload = data.get('payload') or {}

    if not to or typ not in ('offer', 'answer', 'ice', 'end', 'reject'):
        return jsonify({'ok': False}), 400

    uid = session['uid']

    if typ == 'offer':
        log = CallLog(
            caller_id=uid,
            receiver_id=to,
            is_video=int(payload.get('video', 0)),
            status='outgoing',
            created_at=time.time()
        )
        db.session.add(log)
        db.session.commit()

    sse_publish([to], 'call_signal', {
        'from': uid,
        'type': typ,
        'payload': payload
    })

    return jsonify({'ok': True})


if __name__ == '__main__':
    app.run(
        host='0.0.0.0',
        port=int(os.environ.get('PORT', 5000)),
        threaded=True
    )
