import os
import json
import time
import re
import hmac
import secrets
import queue
import threading
from datetime import datetime
from flask import (Flask, render_template, request, redirect, url_for,
                   session, jsonify, send_from_directory, abort, Response)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import event, inspect, text
from sqlalchemy.engine import Engine

app = Flask(__name__)

# ===================== КОНФИГ =====================
app.secret_key = os.environ.get('SECRET_KEY', 'ramplez-secret-2026')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///ramplez.db?timeout=30'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.environ.get('UPLOAD_FOLDER', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024
app.config['SESSION_COOKIE_HTTPONLY'] = True

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

@event.listens_for(Engine, "connect")
def _set_sqlite_pragma(dbapi_connection, connection_record):
    try:
        cur = dbapi_connection.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()
    except Exception: pass

db = SQLAlchemy(app)

# ===================== МОДЕЛИ =====================
class User(db.Model):
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False)
    password = db.Column(db.String(200), nullable=False)
    bio = db.Column(db.String(200), default='')
    avatar = db.Column(db.Text, default='')
    last_seen = db.Column(db.Float, default=0.0)
    public_key = db.Column(db.Text, default='')

class Message(db.Model):
    __tablename__ = 'message'
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, nullable=False)
    receiver_id = db.Column(db.Integer, nullable=False, index=True)
    msg_type = db.Column(db.String(20), default='text')
    content = db.Column(db.Text, nullable=False) # Шифротекст
    file_name = db.Column(db.String(200), default='')
    timestamp = db.Column(db.String(10), default='')
    created_at = db.Column(db.Float, default=0.0, index=True)
    read_at = db.Column(db.Float, default=0.0)
    is_secret = db.Column(db.Integer, default=0) # Burn After Reading

class Chat(db.Model):
    __tablename__ = 'chat'
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(100), nullable=False)
    owner_id = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.Float, default=0.0)

class ChatMember(db.Model):
    __tablename__ = 'chat_member'
    chat_id = db.Column(db.Integer, primary_key=True, index=True)
    user_id = db.Column(db.Integer, primary_key=True, index=True)

# ===================== ИНИЦИАЛИЗАЦИЯ =====================
with app.app_context():
    try:
        db.session.rollback()
        db.create_all()
        insp = inspect(db.engine)
        if 'user' in insp.get_table_names():
            cols = [c['name'] for c in insp.get_columns('user')]
            if 'public_key' not in cols: db.session.execute(text('ALTER TABLE "user" ADD COLUMN public_key TEXT DEFAULT ""'))
        if 'message' in insp.get_table_names():
            cols = [c['name'] for c in insp.get_columns('message')]
            if 'is_secret' not in cols: db.session.execute(text('ALTER TABLE "message" ADD COLUMN is_secret INTEGER DEFAULT 0'))
        db.session.commit()
    except Exception as e: db.session.rollback()

# ===================== ЗАЩИТА ОТ КЕША =====================
@app.after_request
def add_header(response):
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return response

# ===================== CSRF =====================
@app.before_request
def _ensure_csrf():
    if 'csrf_token' not in session: session['csrf_token'] = secrets.token_urlsafe(32)

@app.before_request
def _csrf_protect():
    if request.method in ('GET', 'HEAD', 'OPTIONS'): return
    if request.path == '/': return
    token = session.get('csrf_token', '')
    sent = request.headers.get('X-CSRFToken', '')
    if not token or not sent or not hmac.compare_digest(token, sent):
        return jsonify({'ok': False, 'error': 'csrf'}), 403

# ===================== SSE (МГНОВЕННЫЕ СООБЩЕНИЯ) =====================
_sse_subscribers = {}
_sse_lock = threading.Lock()

def sse_publish(user_ids, event_type, data):
    payload = (event_type, data)
    with _sse_lock:
        for uid in user_ids:
            for q in _sse_subscribers.get(uid, []):
                try: q.put_nowait(payload)
                except queue.Full: pass

@app.route('/stream')
def stream():
    if 'uid' not in session: return Response('unauthorized', 401)
    uid = session['uid']
    q = queue.Queue(maxsize=200)
    with _sse_lock: _sse_subscribers.setdefault(uid, []).append(q)
    def gen():
        try:
            yield f"event: hello\ndata: {json.dumps({'ok': True})}\n\n"
            while True:
                try:
                    event, data = q.get(timeout=2.0)
                    yield f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
                except queue.Empty: yield ": ping\n\n"
        except GeneratorExit: pass
        finally:
            with _sse_lock:
                if q in _sse_subscribers[uid]: _sse_subscribers[uid].remove(q)
    resp = Response(gen(), mimetype='text/event-stream')
    resp.headers['Cache-Control'] = 'no-cache'; resp.headers['X-Accel-Buffering'] = 'no'
    return resp

# ===================== ХЕЛПЕРЫ =====================
def is_online(u): return bool(u and u.last_seen and (time.time() - u.last_seen) < 30)
def is_member(uid, gid): return ChatMember.query.filter_by(chat_id=gid, user_id=uid).first() is not None

def get_my_contacts(me_id):
    sent = {r[0] for r in db.session.query(Message.receiver_id).filter(Message.sender_id == me_id, Message.receiver_id > 0).distinct()}
    received = {r[0] for r in db.session.query(Message.sender_id).filter(Message.receiver_id == me_id).distinct()}
    return list(sent | received)

def serialize_msg(m):
    return {'id': m.id, 'sender_id': m.sender_id, 'receiver_id': m.receiver_id, 'msg_type': m.msg_type,
            'content': m.content, 'file_name': m.file_name, 'timestamp': m.timestamp,
            'created_at': m.created_at, 'read_at': m.read_at or 0.0, 'is_secret': m.is_secret}

def _build_conversations(me):
    contact_ids = get_my_contacts(me.id)
    users = User.query.filter(User.id.in_(contact_ids)).all() if contact_ids else []
    convs = []
    for u in users:
        unread = Message.query.filter_by(sender_id=u.id, receiver_id=me.id, read_at=0).count()
        convs.append({'type': 'user', 'id': u.id, 'title': u.name, 'sub': u.bio or ('@'+u.username), 'online': is_online(u), 'unread': unread})
    my_groups = (db.session.query(Chat).join(ChatMember, ChatMember.chat_id == Chat.id).filter(ChatMember.user_id == me.id).all())
    for g in my_groups:
        convs.append({'type': 'group', 'id': g.id, 'title': g.title, 'sub': 'Групповой чат', 'online': False, 'unread': 0})
    return convs

# ===================== AUTH =====================
@app.route('/', methods=['GET', 'POST'])
def index():
    if 'uid' in session: return redirect(url_for('chat'))
    error = None
    if request.method == 'POST':
        action = request.form.get('action', 'login')
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')
        name = request.form.get('name', '').strip() or username
        try:
            if action == 'register':
                if User.query.filter_by(username=username).first(): error = 'Логин занят'
                else:
                    u = User(username=username, name=name, password=generate_password_hash(password))
                    db.session.add(u); db.session.commit()
                    session['uid'] = u.id; return redirect(url_for('chat'))
            else:
                u = User.query.filter_by(username=username).first()
                if u and check_password_hash(u.password, password): session['uid'] = u.id; return redirect(url_for('chat'))
                error = 'Неверный логин или пароль'
        except: db.session.rollback(); error = 'Ошибка БД'
    return render_template('login.html', error=error)

@app.route('/logout')
def logout(): session.clear(); return redirect(url_for('index'))

@app.route('/chat')
def chat():
    if 'uid' not in session: return redirect(url_for('index'))
    me = db.session.get(User, session['uid'])
    if not me: session.clear(); return redirect(url_for('index'))
    try: me.last_seen = time.time(); db.session.commit()
    except: db.session.rollback()

    gid, oid = request.args.get('g', type=int), request.args.get('u', type=int)
    mode, other, group, other_key = None, None, None, ""
    
    if gid and is_member(me.id, gid): group = db.session.get(Chat, gid); mode = 'group'
    elif oid: 
        other = db.session.get(User, oid); mode = 'personal' if other and other.id != me.id else None
        if other: other_key = other.public_key

    return render_template('chat.html', me=me, other=other, group=group, mode=mode, 
                           conversations=_build_conversations(me), now=time.time(), other_key=other_key)

# ===================== API =====================
@app.route('/api/save_pubkey', methods=['POST'])
def save_pubkey():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    me = db.session.get(User, session['uid'])
    if me: me.public_key = request.json.get('key', ''); db.session.commit()
    return jsonify({'ok': True})

@app.route('/api/search_users')
def api_search_users():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    q = (request.args.get('q') or '').strip().lower()
    users = User.query.filter(User.username.ilike(f'%{q}%'), User.id != session['uid']).limit(10).all()
    return jsonify({'ok': True, 'users': [{'id': u.id, 'username': u.username, 'name': u.name} for u in users]})

@app.route('/update_settings', methods=['POST'])
def update_settings():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    data = request.get_json()
    me = db.session.get(User, session['uid'])
    if me:
        if 'name' in data: me.name = str(data['name']).strip()
        if 'bio' in data: me.bio = str(data['bio']).strip()
        db.session.commit()
    return jsonify({'ok': True})

@app.route('/create_group', methods=['POST'])
def create_group():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    g = Chat(title=request.json.get('title', 'Группа'), owner_id=session['uid'], created_at=time.time())
    db.session.add(g); db.session.commit()
    db.session.add(ChatMember(chat_id=g.id, user_id=session['uid'])); db.session.commit()
    return jsonify({'ok': True, 'gid': g.id})

# ===================== ОТПРАВКА / ПОЛУЧЕНИЕ =====================
@app.route('/send', methods=['POST'])
def send():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    data = request.get_json()
    oid = int(data.get('oid', 0))
    msg = Message(sender_id=session['uid'], receiver_id=oid, content=data['content'], 
                  timestamp=datetime.now().strftime('%H:%M'), created_at=time.time(), is_secret=int(data.get('is_secret', 0)))
    db.session.add(msg); db.session.commit()
    msg_data = serialize_msg(msg)
    sse_publish([oid, session['uid']], 'new_message', msg_data)
    return jsonify({'ok': True, 'message': msg_data})

@app.route('/send_group', methods=['POST'])
def send_group():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    data = request.get_json()
    gid = int(data.get('gid', 0))
    msg = Message(sender_id=session['uid'], receiver_id=-gid, content=data['content'], 
                  timestamp=datetime.now().strftime('%H:%M'), created_at=time.time(), is_secret=int(data.get('is_secret', 0)))
    db.session.add(msg); db.session.commit()
    msg_data = serialize_msg(msg)
    recipients = [mb.user_id for mb in ChatMember.query.filter_by(chat_id=gid).all()]
    sse_publish(recipients, 'new_message', msg_data)
    return jsonify({'ok': True, 'message': msg_data})

@app.route('/poll/<int:oid>')
def poll(oid):
    if 'uid' not in session: return jsonify({'ok': False}), 401
    uid = session['uid']
    now = time.time()
    me = db.session.get(User, uid)
    if me: me.last_seen = now; db.session.commit()
    
    unread = Message.query.filter_by(sender_id=oid, receiver_id=uid, read_at=0).all()
    for m in unread:
        m.read_at = now
        if m.is_secret: db.session.delete(m) # СЖЕЧЬ
    db.session.commit()

    msgs = Message.query.filter(((Message.sender_id == uid) & (Message.receiver_id == oid)) | ((Message.sender_id == oid) & (Message.receiver_id == uid))).order_by(Message.id.asc()).all()
    return jsonify({'ok': True, 'messages': [serialize_msg(m) for m in msgs]})

@app.route('/poll_group/<int:gid>')
def poll_group(gid):
    if 'uid' not in session or not is_member(session['uid'], gid): return jsonify({'ok': False}), 403
    msgs = Message.query.filter(Message.receiver_id == -gid).order_by(Message.id.asc()).all()
    return jsonify({'ok': True, 'messages': [serialize_msg(m) for m in msgs]})

# ===================== ЗВОНКИ =====================
@app.route('/call_signal', methods=['POST'])
def call_signal():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    data = request.get_json()
    me = db.session.get(User, session['uid'])
    sse_publish([int(data['target_id'])], 'call_signal', {'from': session['uid'], 'from_name': me.name, 'type': data['type'], 'payload': data['payload']})
    return jsonify({'ok': True})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), threaded=True)
