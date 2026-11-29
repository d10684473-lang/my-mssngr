import os
import json
import time
import re
import hmac
import secrets
from datetime import datetime
from flask import (Flask, render_template, request, redirect, url_for,
                   session, jsonify, send_from_directory)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import event, inspect, text, or_, and_
from sqlalchemy.engine import Engine

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'super-secure-ramplez-2026')

# ===================== НАСТРОЙКА БАЗЫ ДАННЫХ =====================
_db_url = os.environ.get('DATABASE_URL', 'sqlite:///ramplez.db?timeout=30')
if _db_url.startswith('postgres://'): 
    _db_url = _db_url.replace('postgres://', 'postgresql+psycopg://', 1)
elif _db_url.startswith('postgresql://'):
    _db_url = _db_url.replace('postgresql://', 'postgresql+psycopg://', 1)

app.config['SQLALCHEMY_DATABASE_URI'] = _db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {"pool_pre_ping": True, "pool_recycle": 300}
app.config['UPLOAD_FOLDER'] = os.environ.get('UPLOAD_FOLDER', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024
app.config['SESSION_COOKIE_HTTPONLY'] = True

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

@event.listens_for(Engine, "connect")
def _set_sqlite_pragma(dbapi_connection, connection_record):
    if 'sqlite' in str(db.engine.url):
        try:
            cur = dbapi_connection.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.close()
        except Exception: pass

db = SQLAlchemy(app)

# ===================== МОДЕЛИ =====================
class User(db.Model):
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False, default='Пользователь')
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
    content = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.String(10), default='')
    created_at = db.Column(db.Float, default=0.0, index=True)
    read_at = db.Column(db.Float, default=0.0)
    deleted_by_sender = db.Column(db.Boolean, default=False)
    deleted_by_receiver = db.Column(db.Boolean, default=False)

class Chat(db.Model):
    __tablename__ = 'chat'
    id = db.Column(db.Integer, primary_key=True)
    user1_id = db.Column(db.Integer, nullable=False, index=True)
    user2_id = db.Column(db.Integer, nullable=False, index=True)
    hidden_by_user1 = db.Column(db.Boolean, default=False)
    hidden_by_user2 = db.Column(db.Boolean, default=False)
    updated_at = db.Column(db.Float, default=0.0)

# ===================== ИНИЦИАЛИЗАЦИЯ =====================
with app.app_context():
    try:
        db.session.rollback()
        db.create_all()
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        print(f"DB Init Error: {e}")

# ===================== БЕЗОПАСНОСТЬ =====================
@app.after_request
def add_header(response):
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

def is_online(u): return bool(u and u.last_seen and (time.time() - u.last_seen) < 30)

def serialize_msg(m):
    data = {}
    for c in m.__table__.columns: data[c.name] = getattr(m, c.name)
    return data

def get_chat(u1, u2):
    return Chat.query.filter(
        or_(
            and_(Chat.user1_id == u1, Chat.user2_id == u2),
            and_(Chat.user1_id == u2, Chat.user2_id == u1)
        )
    ).first()

# ЖЕЛЕЗОБЕТОННАЯ СБОРКА КОНТАКТОВ
def _build_convs(me):
    try:
        if not me: return []
        
        # 1. Ищем всех, с кем есть переписка (даже старые сообщения)
        sent = {r[0] for r in db.session.query(Message.receiver_id).filter(Message.sender_id == me.id, Message.receiver_id > 0).distinct()}
        recv = {r[0] for r in db.session.query(Message.sender_id).filter(Message.receiver_id == me.id).distinct()}
        msg_uids = sent | recv

        # 2. Ищем всех, у кого есть запись в новой таблице Chat
        chats = Chat.query.filter(or_(Chat.user1_id == me.id, Chat.user2_id == me.id)).all()
        chat_map = {}
        for c in chats:
            other_id = c.user2_id if c.user1_id == me.id else c.user1_id
            chat_map[other_id] = c

        # 3. Объединяем списки
        all_uids = list(msg_uids | set(chat_map.keys()))
        
        # ОТЛАДКА: Выведет в логи Render, сколько чатов найдено
        print(f"DEBUG: User {me.id} (@{me.username}) - Found {len(all_uids)} total uids. Msg uids: {len(msg_uids)}, Chat table: {len(chats)}")
        
        convs = []
        for uid in all_uids:
            if uid == me.id: continue # Не показываем себя
            
            c = chat_map.get(uid)
            # Если чат скрыт (удален) мной - пропускаем
            if c:
                if c.user1_id == me.id and c.hidden_by_user1: continue
                if c.user2_id == me.id and c.hidden_by_user2: continue
                
            u = db.session.get(User, uid)
            if not u: continue
            
            unread = Message.query.filter_by(sender_id=u.id, receiver_id=me.id, read_at=0, deleted_by_receiver=False).count()
            convs.append({'type': 'user', 'id': u.id, 'title': u.name or u.username, 'avatar': u.avatar, 'online': is_online(u), 'unread': unread})
            
        convs.sort(key=lambda x: (-x['unread'], not x['online'], x['title'].lower()))
        return convs
    except Exception as e:
        print(f"Conv Error: {e}")
        return []

# ===================== РОУТЫ =====================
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
    
    if other:
        c = get_chat(me.id, other.id)
        if not c:
            c = Chat(user1_id=me.id, user2_id=other.id, updated_at=time.time())
            db.session.add(c)
        else:
            if c.user1_id == me.id: c.hidden_by_user1 = False
            else: c.hidden_by_user2 = False
        db.session.commit()
            
    return render_template('chat.html', me=me, other=other, mode=mode, conversations=_build_convs(me), now=time.time())

@app.route('/api/user_profile/<int:uid>')
def user_profile(uid):
    if 'uid' not in session: return jsonify({'ok': False}), 401
    u = db.session.get(User, uid)
    if not u: return jsonify({'ok': False}), 404
    
    media_count = Message.query.filter(
        or_(
            and_(Message.sender_id == session['uid'], Message.receiver_id == uid),
            and_(Message.sender_id == uid, Message.receiver_id == session['uid'])
        ),
        Message.msg_type == 'image',
        Message.deleted_by_sender == False,
        Message.deleted_by_receiver == False
    ).count()

    return jsonify({
        'ok': True, 
        'user': {'id': u.id, 'username': u.username, 'name': u.name, 'bio': u.bio, 'avatar': u.avatar, 'online': is_online(u)},
        'stats': {'media': media_count, 'groups': 0}
    })

@app.route('/api/user_media/<int:uid>')
def user_media(uid):
    if 'uid' not in session: return jsonify({'ok': False}), 401
    msgs = Message.query.filter(
        or_(
            and_(Message.sender_id == session['uid'], Message.receiver_id == uid),
            and_(Message.sender_id == uid, Message.receiver_id == session['uid'])
        ),
        Message.msg_type == 'image',
        Message.deleted_by_sender == False,
        Message.deleted_by_receiver == False
    ).order_by(Message.id.desc()).all()
    return jsonify({'ok': True, 'media': [m.content for m in msgs]})

@app.route('/api/delete_avatar', methods=['POST'])
def delete_avatar():
    me = db.session.get(User, session['uid'])
    if me:
        me.avatar = ''
        db.session.commit()
    return jsonify({'ok': True})

@app.route('/update_settings', methods=['POST'])
def update_settings():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    try:
        me = db.session.get(User, session['uid'])
        if not me: return jsonify({'ok': False}), 404
        
        data = request.json or {}
        if 'name' in data: me.name = str(data['name']).strip()
        if 'bio' in data: me.bio = str(data['bio']).strip()
        if 'avatar' in data and data['avatar']: me.avatar = data['avatar']
            
        db.session.commit()
        return jsonify({'ok': True})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/send', methods=['POST'])
def send():
    data = request.json
    oid = int(data.get('oid', 0))
    
    c = get_chat(session['uid'], oid)
    if not c:
        c = Chat(user1_id=session['uid'], user2_id=oid, updated_at=time.time())
        db.session.add(c)
    else:
        c.updated_at = time.time()
        if c.user1_id == session['uid']: c.hidden_by_user1 = False
        else: c.hidden_by_user2 = False
        
    msg = Message(sender_id=session['uid'], receiver_id=oid, msg_type=data.get('type', 'text'),
                  content=data['content'], created_at=time.time())
    db.session.add(msg)
    db.session.commit()
    return jsonify({'ok': True, 'message': serialize_msg(msg)})

@app.route('/poll/<int:oid>')
def poll(oid):
    uid = session['uid']
    now = time.time()
    me = db.session.get(User, uid)
    if me: me.last_seen = now; db.session.commit()
    
    Message.query.filter_by(sender_id=oid, receiver_id=uid, read_at=0, deleted_by_receiver=False).update({'read_at': now})
    db.session.commit()
    
    msgs = Message.query.filter(
        or_(
            (Message.sender_id == uid) & (Message.receiver_id == oid) & (Message.deleted_by_sender == False),
            (Message.sender_id == oid) & (Message.receiver_id == uid) & (Message.deleted_by_receiver == False)
        )
    ).order_by(Message.id.asc()).all()
    return jsonify({'ok': True, 'messages': [serialize_msg(m) for m in msgs]})

@app.route('/api/delete_message', methods=['POST'])
def delete_message():
    data = request.json or {}
    msg_id = data.get('msg_id')
    mode = data.get('mode')
    msg = db.session.get(Message, msg_id)
    if msg:
        if mode == 'all' and msg.sender_id == session['uid']:
            msg.msg_type = 'deleted'
            msg.content = 'Сообщение удалено'
        else:
            if msg.sender_id == session['uid']: msg.deleted_by_sender = True
            else: msg.deleted_by_receiver = True
        db.session.commit()
    return jsonify({'ok': True})

@app.route('/api/delete_chat', methods=['POST'])
def delete_chat():
    oid = request.json.get('oid')
    c = get_chat(session['uid'], oid)
    if c:
        if c.user1_id == session['uid']: c.hidden_by_user1 = True
        else: c.hidden_by_user2 = True
        db.session.commit()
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

@app.route('/api/save_pubkey', methods=['POST'])
def save_pubkey():
    me = db.session.get(User, session['uid'])
    if me: me.public_key = request.json.get('key', ''); db.session.commit()
    return jsonify({'ok': True})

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

# ===================== ЗВОНКИ =====================
call_signals = {}

@app.route('/call_signal', methods=['POST'])
def call_signal():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    data = request.json
    target_id = int(data.get('target_id'))
    if target_id not in call_signals: call_signals[target_id] = []
    call_signals[target_id].append({'from': session['uid'], 'type': data.get('type'), 'payload': data.get('payload')})
    return jsonify({'ok': True})

@app.route('/get_call_signal')
def get_call_signal():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    uid = session['uid']
    signals = call_signals.get(uid, [])
    call_signals[uid] = []
    return jsonify({'ok': True, 'signals': signals})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), threaded=True)
