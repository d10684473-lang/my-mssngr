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

# ===================== ЛОКАЛЬНАЯ БАЗА =====================
app.secret_key = os.environ.get('SECRET_KEY', 'military-zero-knowledge-2026')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///ramplez.db?timeout=30'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.environ.get('UPLOAD_FOLDER', 'uploads')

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
    username = db.Column(db.String(50), unique=True, nullable=False)
    name = db.Column(db.String(80), nullable=False)
    password = db.Column(db.String(200), nullable=False)
    last_seen = db.Column(db.Float, default=0.0)
    public_key = db.Column(db.Text, default='') # Публичный ключ

class Message(db.Model):
    __tablename__ = 'message'
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, nullable=False)
    receiver_id = db.Column(db.Integer, nullable=False)
    content = db.Column(db.Text, nullable=False) # ТУТ ТОЛЬКО ШИФРОТЕКСТ
    timestamp = db.Column(db.String(10), default='')
    created_at = db.Column(db.Float, default=0.0)
    read_at = db.Column(db.Float, default=0.0)
    is_secret = db.Column(db.Integer, default=0) # Сжечь после прочтения

# ===================== ИНИЦИАЛИЗАЦИЯ =====================
with app.app_context():
    try:
        db.session.rollback()
        db.create_all()
    except: db.session.rollback()

# ===================== API =====================
@app.before_request
def _ensure_csrf():
    if 'csrf_token' not in session: session['csrf_token'] = secrets.token_urlsafe(32)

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
                if User.query.filter_by(username=username).first(): error = 'Занят'
                else:
                    u = User(username=username, name=name, password=generate_password_hash(password))
                    db.session.add(u); db.session.commit()
                    session['uid'] = u.id; return redirect(url_for('chat'))
            else:
                u = User.query.filter_by(username=username).first()
                if u and check_password_hash(u.password, password): session['uid'] = u.id; return redirect(url_for('chat'))
                error = 'Ошибка'
        except: db.session.rollback(); error = 'Ошибка БД'
    return render_template('login.html', error=error)

@app.route('/logout')
def logout(): session.clear(); return redirect(url_for('index'))

@app.route('/chat')
def chat():
    if 'uid' not in session: return redirect(url_for('index'))
    me = db.session.get(User, session['uid'])
    oid = request.args.get('u', type=int)
    other = db.session.get(User, oid) if oid else None
    
    other_key = other.public_key if other else ''
    return render_template('chat.html', me=me, other=other, mode='personal' if other else None, other_key=other_key)

@app.route('/api/save_pubkey', methods=['POST'])
def save_pubkey():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    data = request.get_json()
    me = db.session.get(User, session['uid'])
    if me: me.public_key = data.get('key', ''); db.session.commit()
    return jsonify({'ok': True})

@app.route('/api/get_pubkey/<int:oid>')
def get_pubkey(oid):
    u = db.session.get(User, oid)
    return jsonify({'key': u.public_key if u else ''})

@app.route('/send', methods=['POST'])
def send():
    if 'uid' not in session: return jsonify({'ok': False}), 401
    data = request.get_json()
    # Сервер сохраняет то, что дали. Он не знает, что это.
    msg = Message(sender_id=session['uid'], receiver_id=int(data['oid']), 
                  content=data['content'], timestamp=datetime.now().strftime('%H:%M'), 
                  created_at=time.time(), is_secret=int(data.get('is_secret', 0)))
    db.session.add(msg); db.session.commit()
    return jsonify({'ok': True, 'message': {'id': msg.id, 'sender_id': msg.sender_id, 'content': msg.content, 'timestamp': msg.timestamp, 'created_at': msg.created_at, 'is_secret': msg.is_secret}})

@app.route('/poll/<int:oid>')
def poll(oid):
    if 'uid' not in session: return jsonify({'ok': False}), 401
    uid = session['uid']
    me = db.session.get(User, uid)
    if me: me.last_seen = time.time(); db.session.commit()
    
    msgs = Message.query.filter(((Message.sender_id == uid) & (Message.receiver_id == oid)) | ((Message.sender_id == oid) & (Message.receiver_id == uid))).order_by(Message.id.asc()).all()
    
    out = []
    for m in msgs:
        # ЛОГИКА САМОУНИЧТОЖЕНИЯ
        if m.is_secret and m.receiver_id == uid and m.read_at == 0:
            m.read_at = time.time()
            db.session.delete(m) # Удаляем из базы НАВСЕГДА
            out.append({'id': m.id, 'sender_id': m.sender_id, 'content': m.content, 'timestamp': m.timestamp, 'created_at': m.created_at, 'is_secret': 1, 'burned': True})
        elif not m.is_secret:
            out.append({'id': m.id, 'sender_id': m.sender_id, 'content': m.content, 'timestamp': m.timestamp, 'created_at': m.created_at, 'is_secret': 0})
    db.session.commit()
    return jsonify({'ok': True, 'messages': out})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))
