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
from sqlalchemy import event, inspect, text, or_
from sqlalchemy.engine import Engine

# ==============================================================================
# ИНИЦИАЛИЗАЦИЯ ПРИЛОЖЕНИЯ
# ==============================================================================
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'super-secure-ramplez-military-grade-2026')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///ramplez.db?timeout=30'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.environ.get('UPLOAD_FOLDER', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024 # Максимум 100MB на файл
app.config['SESSION_COOKIE_HTTPONLY'] = True

# Создаем папку для загрузок, если её нет
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Настройка SQLite для высокой нагрузки
@event.listens_for(Engine, "connect")
def _set_sqlite_pragma(dbapi_connection, connection_record):
    try:
        cur = dbapi_connection.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.close()
    except Exception: 
        pass

db = SQLAlchemy(app)

# ==============================================================================
# МОДЕЛИ БАЗЫ ДАННЫХ (User, Message, Chat, ChatMember)
# ==============================================================================
class User(db.Model):
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False, default='Пользователь')
    password = db.Column(db.String(200), nullable=False)
    bio = db.Column(db.String(200), default='')
    avatar = db.Column(db.Text, default='')
    last_seen = db.Column(db.Float, default=0.0)
    public_key = db.Column(db.Text, default='') # Публичный ключ E2EE
    is_admin = db.Column(db.Integer, default=0)
    settings = db.Column(db.Text, default='{}') # JSON настройки

class Message(db.Model):
    __tablename__ = 'message'
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, nullable=False)
    receiver_id = db.Column(db.Integer, nullable=False, index=True) # >0 для юзеров, <0 для групп
    msg_type = db.Column(db.String(20), default='text') # text, image, file, audio, video, poll, task, location
    content = db.Column(db.Text, nullable=False) # Зашифрованный текст
    file_name = db.Column(db.String(200), default='')
    timestamp = db.Column(db.String(10), default='')
    created_at = db.Column(db.Float, default=0.0, index=True)
    read_at = db.Column(db.Float, default=0.0)
    
    # Функции для чата
    parent_id = db.Column(db.Integer, default=0) # ID сообщения, на которое отвечаем
    quote_text = db.Column(db.Text, default='') # Текст цитаты
    is_pinned = db.Column(db.Integer, default=0) # Закреплено
    is_deleted = db.Column(db.Integer, default=0) # Удалено
    edit_history = db.Column(db.Text, default='[]') # История правок
    reactions = db.Column(db.Text, default='{}') # Реакции {emoji: [user_ids]}
    
    # Опросы и задачи
    poll_options = db.Column(db.Text, default='[]')
    poll_votes = db.Column(db.Text, default='{}')
    task_status = db.Column(db.String(20), default='todo')
    task_assignee = db.Column(db.Integer, default=0)
    task_deadline = db.Column(db.Float, default=0.0)
    
    # Геолокация и расшифровка
    lat = db.Column(db.Float, default=0.0)
    lng = db.Column(db.Float, default=0.0)
    transcript = db.Column(db.Text, default='')

class Chat(db.Model):
    __tablename__ = 'chat'
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(100), nullable=False)
    owner_id = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.Float, default=0.0)
    is_channel = db.Column(db.Integer, default=0)
    invite_link = db.Column(db.String(100), default='')

class ChatMember(db.Model):
    __tablename__ = 'chat_member'
    chat_id = db.Column(db.Integer, primary_key=True, index=True)
    user_id = db.Column(db.Integer, primary_key=True, index=True)
    role = db.Column(db.String(20), default='member')

# ==============================================================================
# АВТО-МИГРАЦИЯ БАЗЫ ДАННЫХ (Защита от падений при обновлении)
# ==============================================================================
with app.app_context():
    try:
        db.session.rollback()
        db.create_all()
        insp = inspect(db.engine)
        if 'user' in insp.get_table_names():
            cols = [c['name'] for c in insp.get_columns('user')]
            if 'public_key' not in cols:
                try: db.session.execute(text('ALTER TABLE "user" ADD COLUMN public_key TEXT DEFAULT ""'))
                except: pass
            if 'settings' not in cols:
                try: db.session.execute(text('ALTER TABLE "user" ADD COLUMN settings TEXT DEFAULT "{}"'))
                except: pass
        if 'message' in insp.get_table_names():
            cols = [c['name'] for c in insp.get_columns('message')]
            new_cols = {
                'parent_id': 'INTEGER DEFAULT 0', 'quote_text': 'TEXT DEFAULT ""',
                'is_pinned': 'INTEGER DEFAULT 0', 'is_deleted': 'INTEGER DEFAULT 0',
                'edit_history': 'TEXT DEFAULT "[]"', 'reactions': 'TEXT DEFAULT "{}"',
                'poll_options': 'TEXT DEFAULT "[]"', 'poll_votes': 'TEXT DEFAULT "{}"',
                'task_status': 'VARCHAR(20) DEFAULT "todo"', 'task_assignee': 'INTEGER DEFAULT 0',
                'task_deadline': 'FLOAT DEFAULT 0.0', 'lat': 'FLOAT DEFAULT 0.0',
                'lng': 'FLOAT DEFAULT 0.0', 'transcript': 'TEXT DEFAULT ""'
            }
            for c, defn in new_cols.items():
                if c not in cols:
                    try: db.session.execute(text(f'ALTER TABLE "message" ADD COLUMN {c} {defn}'))
                    except: pass
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        print(f"DB Init Error: {e}")

# ==============================================================================
# БЕЗОПАСНОСТЬ, CSRF И ЗАГОЛОВКИ КЭША
# ==============================================================================
@app.after_request
def add_header(response):
    # Запрет кэширования для безопасности
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return response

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

# ==============================================================================
# SSE (МГНОВЕННАЯ ДОСТАВКА СООБЩЕНИЙ)
# ==============================================================================
_sse = {}
_lock = threading.Lock()

def sse_publish(uids, event, data):
    with _lock:
        for u in uids:
            for q in _sse.get(u, []):
                try: q.put_nowait((event, data))
                except: pass

@app.route('/stream')
def stream():
    if 'uid' not in session: return Response('', 401)
    uid = session['uid']
    q = queue.Queue(maxsize=100)
    with _lock: _sse.setdefault(uid, []).append(q)
    def gen():
        try:
            yield "event: ping\ndata: {}\n\n"
            while True:
                try:
                    e, d = q.get(timeout=2.0)
                    yield f"event: {e}\ndata: {json.dumps(d, ensure_ascii=False)}\n\n"
                except queue.Empty: yield ": ping\n\n"
        except GeneratorExit: pass
        finally:
            with _lock:
                if q in _sse[uid]: _sse[uid].remove(q)
    return Response(gen(), mimetype='text/event-stream')

# ==============================================================================
# ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ
# ==============================================================================
def is_online(u): return bool(u and u.last_seen and (time.time() - u.last_seen) < 30)

def serialize_msg(m):
    data = {}
    for c in m.__table__.columns:
        data[c.name] = getattr(m, c.name)
    return data

def _build_convs(me):
    sent = {r[0] for r in db.session.query(Message.receiver_id).filter(Message.sender_id == me.id, Message.receiver_id > 0).distinct()}
    recv = {r[0] for r in db.session.query(Message.sender_id).filter(Message.receiver_id == me.id).distinct()}
    uids = list(sent | recv)
    users = User.query.filter(User.id.in_(uids)).all() if uids else []
    convs = []
    for u in users:
        unread = Message.query.filter_by(sender_id=u.id, receiver_id=me.id, read_at=0).count()
        convs.append({'type': 'user', 'id': u.id, 'title': u.name or u.username, 'avatar': u.avatar, 'online': is_online(u), 'unread': unread})
    return convs

# ==============================================================================
# АУТЕНТИФИКАЦИЯ (ВХОД/РЕГИСТРАЦИЯ)
# ==============================================================================
@app.route('/', methods=['GET', 'POST'])
def index():
    if 'uid' in session: return redirect(url_for('chat'))
    error = None
    if request.method == 'POST':
        act = request.form.get('action')
        un = request.form.get('username', '').strip().lower()
        pw = request.form.get('password', '')
        nm = request.form.get('name', '').strip() or un
        try:
            if act == 'register':
                if User.query.filter_by(username=un).first(): error = 'Логин занят'
                else:
                    u = User(username=un, name=nm, password=generate_password_hash(pw))
                    db.session.add(u); db.session.commit()
                    session['uid'] = u.id; return redirect(url_for('chat'))
            else:
                u = User.query.filter_by(username=un).first()
                if u and check_password_hash(u.password, pw): session['uid'] = u.id; return redirect(url_for('chat'))
                error = 'Неверный логин или пароль'
        except Exception as e: db.session.rollback(); error = f'Ошибка БД: {e}'
    return render_template('login.html', error=error)

@app.route('/logout')
def logout(): session.clear(); return redirect(url_for('index'))

# ==============================================================================
# ОСНОВНОЙ ЧАТ
# ==============================================================================
@app.route('/chat')
def chat():
    if 'uid' not in session: return redirect(url_for('index'))
    me = db.session.get(User, session['uid'])
    if not me: session.clear(); return redirect(url_for('index'))
    try: me.last_seen = time.time(); db.session.commit()
    except: db.session.rollback()
    
    oid = request.args.get('u', type=int)
    other = db.session.get(User, oid) if oid else None
    mode = 'personal' if other else None
    other_key = other.public_key if other else ""
    
    return render_template('chat.html', me=me, other=other, mode=mode, 
                           conversations=_build_convs(me), now=time.time(), other_key=other_key)

# ==============================================================================
# API ДЛЯ ФРОНТЕНДА (ПОИСК, КЛЮЧИ, НАСТРОЙКИ)
# ==============================================================================
@app.route('/api/save_pubkey', methods=['POST'])
def save_pubkey():
    me = db.session.get(User, session['uid'])
    if me: me.public_key = request.json.get('key', ''); db.session.commit()
    return jsonify({'ok': True})

@app.route('/api/search_users')
def search_users():
    q = (request.args.get('q') or '').strip()
    if not q: return jsonify({'ok': True, 'users': []})
    users = User.query.filter(or_(User.username.ilike(f'%{q}%'), User.name.ilike(f'%{q}%')), User.id != session['uid']).limit(10).all()
    return jsonify({'ok': True, 'users': [{'id': u.id, 'username': u.username, 'name': u.name, 'avatar': u.avatar, 'online': is_online(u)} for u in users]})

@app.route('/api/conversations')
def api_convs():
    me = db.session.get(User, session['uid'])
    return jsonify({'ok': True, 'conversations': _build_convs(me)})

@app.route('/update_settings', methods=['POST'])
def update_settings():
    me = db.session.get(User, session['uid'])
    data = request.json
    if me:
        if 'name' in data: me.name = str(data['name']).strip()
        if 'bio' in data: me.bio = str(data['bio']).strip()
        if 'avatar' in data: me.avatar = data['avatar']
        db.session.commit()
    return jsonify({'ok': True})

# ==============================================================================
# ОТПРАВКА СООБЩЕНИЙ И ДЕЙСТВИЯ С НИМИ
# ==============================================================================
@app.route('/send', methods=['POST'])
def send():
    data = request.json
    oid = int(data.get('oid', 0))
    msg = Message(
        sender_id=session['uid'], receiver_id=oid, msg_type=data.get('type', 'text'),
        content=data['content'], file_name=data.get('file_name', ''), timestamp=datetime.now().strftime('%H:%M'),
        created_at=time.time(), quote_text=data.get('quote_text', ''), parent_id=int(data.get('parent_id', 0)),
        poll_options=json.dumps(data.get('poll_options', [])), lat=data.get('lat', 0.0), lng=data.get('lng', 0.0)
    )
    db.session.add(msg); db.session.commit()
    msg_data = serialize_msg(msg)
    sse_publish([oid, session['uid']], 'new_message', msg_data)
    return jsonify({'ok': True, 'message': msg_data})

@app.route('/api/message/<int:mid>/<action>', methods=['POST'])
def msg_action(mid, action):
    msg = db.session.get(Message, mid)
    if not msg: return jsonify({'ok': False}), 404
    data = request.json or {}
    
    if action == 'edit':
        hist = json.loads(msg.edit_history)
        hist.append({'content': msg.content, 'at': time.time()})
        msg.edit_history = json.dumps(hist)
        msg.content = data.get('content', msg.content)
    elif action == 'delete':
        msg.is_deleted = 1; msg.content = "Сообщение удалено"
    elif action == 'pin':
        msg.is_pinned = 1 if msg.is_pinned == 0 else 0
    elif action == 'react':
        reacts = json.loads(msg.reactions)
        emoji = data.get('emoji')
        uid = str(session['uid'])
        if emoji not in reacts: reacts[emoji] = []
        if uid in reacts[emoji]: reacts[emoji].remove(uid)
        else: reacts[emoji].append(uid)
        if not reacts[emoji]: del reacts[emoji]
        msg.reactions = json.dumps(reacts)
    elif action == 'poll_vote':
        votes = json.loads(msg.poll_votes)
        idx = str(data.get('index'))
        uid = str(session['uid'])
        if idx not in votes: votes[idx] = []
        if uid not in votes[idx]: votes[idx].append(uid)
        msg.poll_votes = json.dumps(votes)
    elif action == 'task_status':
        msg.task_status = data.get('status', 'done')
        
    db.session.commit()
    sse_publish([msg.sender_id, msg.receiver_id], 'msg_update', serialize_msg(msg))
    return jsonify({'ok': True, 'message': serialize_msg(msg)})

@app.route('/poll/<int:oid>')
def poll(oid):
    uid = session['uid']
    now = time.time()
    me = db.session.get(User, uid)
    if me: me.last_seen = now; db.session.commit()
    Message.query.filter_by(sender_id=oid, receiver_id=uid, read_at=0).update({'read_at': now})
    db.session.commit()
    msgs = Message.query.filter(((Message.sender_id == uid) & (Message.receiver_id == oid)) | ((Message.sender_id == oid) & (Message.receiver_id == uid))).order_by(Message.id.asc()).all()
    return jsonify({'ok': True, 'messages': [serialize_msg(m) for m in msgs]})

# ==============================================================================
# ФАЙЛЫ, AI И ЭКСПОРТ
# ==============================================================================
@app.route('/upload', methods=['POST'])
def upload():
    f = request.files.get('file')
    if not f: return jsonify({'ok': False}), 400
    saved = f"{int(time.time())}_{secure_filename(f.filename)}"
    f.save(os.path.join(app.config['UPLOAD_FOLDER'], saved))
    return jsonify({'ok': True, 'url': url_for('uploaded_file', fn=saved), 'name': f.filename})

@app.route('/uploads/<path:fn>')
def uploaded_file(fn):
    return send_from_directory(os.path.abspath(app.config['UPLOAD_FOLDER']), fn)

@app.route('/api/summarize/<int:oid>')
def summarize(oid):
    msgs = Message.query.filter(((Message.sender_id == session['uid']) & (Message.receiver_id == oid)) | ((Message.sender_id == oid) & (Message.receiver_id == session['uid']))).order_by(Message.id.desc()).limit(50).all()
    text = " ".join([m.content for m in msgs if m.msg_type == 'text' and not m.is_deleted])
    words = re.findall(r'\w+', text.lower())
    freq = {}
    for w in words: freq[w] = freq.get(w, 0) + 1
    sorted_words = sorted(freq.items(), key=lambda x: x[1], reverse=True)[:10]
    return jsonify({'ok': True, 'summary': "Главные темы: " + ", ".join([w[0] for w in sorted_words])})

@app.route('/api/export/<int:oid>')
def export(oid):
    msgs = Message.query.filter(((Message.sender_id == session['uid']) & (Message.receiver_id == oid)) | ((Message.sender_id == oid) & (Message.receiver_id == session['uid']))).all()
    return jsonify([serialize_msg(m) for m in msgs])

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), threaded=True)
