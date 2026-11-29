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
from sqlalchemy import event, inspect, text, or_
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
    # Новые колонки для удаления
    deleted_by_sender = db.Column(db.Boolean, default=False)
    deleted_by_receiver = db.Column(db.Boolean, default=False)

# ===================== ИНИЦИАЛИЗАЦИЯ И МИГРАЦИЯ =====================
with app.app_context():
    try:
        db.session.rollback()
        db.create_all()
        
        insp = inspect(db.engine)
        # Миграция для user
        if 'user' in insp.get_table_names():
            cols = [c['name'] for c in insp.get_columns('user')]
            if 'public_key' not in cols:
                db.session.execute(text('ALTER TABLE "user" ADD COLUMN public_key TEXT DEFAULT ""'))
                
        # Миграция для message (добавляем колонки удаления)
        if 'message' in insp.get_table_names():
            msg_cols = [c['name'] for c in insp.get_columns('message')]
            if 'deleted_by_sender' not in msg_cols:
                db.session.execute(text('ALTER TABLE message ADD COLUMN deleted_by_sender BOOLEAN DEFAULT FALSE'))
            if 'deleted_by_receiver' not in msg_cols:
                db.session.execute(text('ALTER TABLE message ADD COLUMN deleted_by_receiver BOOLEAN DEFAULT FALSE'))
                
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

def _build_convs(me):
    # Ищем только те сообщения, которые НЕ удалены у меня
    sent = {r[0] for r in db.session.query(Message.receiver_id).filter(Message.sender_id == me.id, Message.receiver_id > 0, Message.deleted_by_sender == False).distinct()}
    recv = {r[0] for r in db.session.query(Message.sender_id).filter(Message.receiver_id == me.id, Message.deleted_by_receiver == False).distinct()}
    uids = list(sent | recv)
    users = User.query.filter(User.id.in_(uids)).all() if uids else []
    convs = []
    for u in users:
        unread = Message.query.filter_by(sender_id=u.id, receiver_id=me.id, read_at=0, deleted_by_receiver=False).count()
        convs.append({'type': 'user', 'id': u.id, 'title': u.name or u.username, 'avatar': u.avatar, 'online': is_online(u), 'unread': unread})
    convs.sort(key=lambda c: (-c['unread'], not c['online'], c['title'].lower()))
    return convs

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
    other_key = other.public_key if other else ""
    
    return render_template('chat.html', me=me, other=other, mode=mode, 
                           conversations=_build_convs(me), now=time.time(), other_key=other_key)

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
    if 'uid' not in session: return jsonify({'ok': False, 'error': 'auth'}), 401
    try:
        me = db.session.get(User, session['uid'])
        if not me: return jsonify({'ok': False, 'error': 'Пользователь не найден'}), 404
        
        data = request.json or {}
        if 'name' in data: me.name = str(data['name']).strip()
        if 'bio' in data: me.bio = str(data['bio']).strip()
        if 'avatar' in data and data['avatar']:
            me.avatar = data['avatar']
            
        db.session.commit()
        return jsonify({'ok': True})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/send', methods=['POST'])
def send():
    data = request.json
    oid = int(data.get('oid', 0))
    msg = Message(sender_id=session['uid'], receiver_id=oid, msg_type=data.get('type', 'text'),
                  content=data['content'], timestamp=datetime.now().strftime('%H:%M'), created_at=time.time())
    db.session.add(msg); db.session.commit()
    return jsonify({'ok': True, 'message': serialize_msg(msg)})

@app.route('/poll/<int:oid>')
def poll(oid):
    uid = session['uid']
    now = time.time()
    me = db.session.get(User, uid)
    if me: me.last_seen = now; db.session.commit()
    
    # Помечаем прочитанными только те, что не удалены
    Message.query.filter_by(sender_id=oid, receiver_id=uid, read_at=0, deleted_by_receiver=False).update({'read_at': now})
    db.session.commit()
    
    # Выдаем сообщения, которые не удалены у меня
    msgs = Message.query.filter(
        or_(
            (Message.sender_id == uid) & (Message.receiver_id == oid) & (Message.deleted_by_sender == False),
            (Message.sender_id == oid) & (Message.receiver_id == uid) & (Message.deleted_by_receiver == False)
        )
    ).order_by(Message.id.asc()).all()
    return jsonify({'ok': True, 'messages': [serialize_msg(m) for m in msgs]})

# ===================== УДАЛЕНИЕ =====================
@app.route('/api/delete_message', methods=['POST'])
def delete_message():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    data = request.json or {}
    msg_id = data.get('msg_id')
    mode = data.get('mode') # 'me' или 'all'
    
    msg = db.session.get(Message, msg_id)
    if not msg: return jsonify({'ok': False, 'error': 'Сообщение не найдено'})
    
    try:
        if mode == 'all' and msg.sender_id == session['uid']:
            msg.msg_type = 'deleted'
            msg.content = 'Сообщение удалено'
        else:
            if msg.sender_id == session['uid']:
                msg.deleted_by_sender = True
            else:
                msg.deleted_by_receiver = True
        db.session.commit()
        return jsonify({'ok': True})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/delete_chat', methods=['POST'])
def delete_chat():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    oid = request.json.get('oid')
    if not oid: return jsonify({'ok': False})
    
    try:
        # Скрываем все сообщения с этим пользователем для меня
        msgs = Message.query.filter(
            or_(
                (Message.sender_id == session['uid']) & (Message.receiver_id == oid),
                (Message.sender_id == oid) & (Message.receiver_id == session['uid'])
            )
        ).all()
        for m in msgs:
            if m.sender_id == session['uid']: m.deleted_by_sender = True
            else: m.deleted_by_receiver = True
        db.session.commit()
        return jsonify({'ok': True})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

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
