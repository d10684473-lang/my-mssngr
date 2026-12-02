import os
import time
from flask import Flask, render_template, request, redirect, url_for, session
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO, join_room, leave_room, emit
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'super-secret-key-2026')

# Настройка БД (на Render нужно будет добавить DATABASE_URL)
db_url = os.environ.get('DATABASE_URL', 'sqlite:///messenger.db')
if db_url.startswith('postgres://'):
    db_url = db_url.replace('postgres://', 'postgresql://', 1)

app.config['SQLALCHEMY_DATABASE_URI'] = db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
socketio = SocketIO(app, cors_allowed_origins="*")

# --- МОДЕЛИ БАЗЫ ДАННЫХ ---
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    theme = db.Column(db.String(10), default='dark')

class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    receiver_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    content = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.Float, default=time.time)
    reactions = db.Column(db.String(200), default='{}') # JSON строка с реакциями
    thread_id = db.Column(db.Integer, db.ForeignKey('message.id'), nullable=True) # Для тредов

class Note(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    chat_id = db.Column(db.String(50), nullable=False) # Формат "user1_user2"
    content = db.Column(db.Text, default='')

with app.app_context():
    db.create_all()

# --- МАРШРУТЫ ---
@app.route('/', methods=['GET', 'POST'])
def index():
    if 'user_id' in session:
        return redirect(url_for('chat'))

    error = None
    if request.method == 'POST':
        action = request.form.get('action')
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')

        if action == 'register':
            if User.query.filter_by(username=username).first():
                error = 'Логин уже занят'
            else:
                hashed_pw = generate_password_hash(password)
                new_user = User(username=username, password=hashed_pw)
                db.session.add(new_user)
                db.session.commit()
                session['user_id'] = new_user.id
                session['username'] = new_user.username
                return redirect(url_for('chat'))
        elif action == 'login':
            user = User.query.filter_by(username=username).first()
            if user and check_password_hash(user.password, password):
                session['user_id'] = user.id
                session['username'] = user.username
                return redirect(url_for('chat'))
            else:
                error = 'Неверный логин или пароль'

    return render_template('login.html', error=error)

@app.route('/chat')
def chat():
    if 'user_id' not in session:
        return redirect(url_for('index'))
    
    # Получаем всех пользователей для списка чатов (кроме себя)
    users = User.query.filter(User.id != session['user_id']).all()
    return render_template('chat.html', current_user=session['username'], users=users)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

# --- SOCKET.IO СОБЫТИЯ ---
@socketio.on('connect')
def handle_connect():
    if 'user_id' in session:
        join_room(f"user_{session['user_id']}")
        print(f"User {session['username']} connected")

@socketio.on('join_chat')
def on_join(data):
    # Комната для двоих участников (сортируем ID, чтобы название было одинаковым)
    room = f"chat_{min(session['user_id'], data['receiver_id'])}_{max(session['user_id'], data['receiver_id'])}"
    join_room(room)
    emit('status', {'msg': f"{session['username']} в сети"}, room=room)

@socketio.on('send_message')
def handle_message(data):
    receiver_id = data['receiver_id']
    content = data['content']
    thread_id = data.get('thread_id')
    
    msg = Message(sender_id=session['user_id'], receiver_id=receiver_id, content=content, thread_id=thread_id)
    db.session.add(msg)
    db.session.commit()

    room = f"chat_{min(session['user_id'], receiver_id)}_{max(session['user_id'], receiver_id)}"
    emit('receive_message', {
        'id': msg.id,
        'sender': session['username'],
        'sender_id': session['user_id'],
        'content': msg.content,
        'timestamp': time.strftime('%H:%M', time.localtime(msg.timestamp)),
        'thread_id': thread_id
    }, room=room)

@socketio.on('typing')
def handle_typing(data):
    room = f"chat_{min(session['user_id'], data['receiver_id'])}_{max(session['user_id'], data['receiver_id'])}"
    emit('typing_status', {'username': session['username']}, room=room, include_self=False)

@socketio.on('react')
def handle_reaction(data):
    msg_id = data['msg_id']
    reaction = data['reaction']
    msg = db.session.get(Message, msg_id)
    if msg:
        import json
        reactions = json.loads(msg.reactions)
        reactions[reaction] = reactions.get(reaction, 0) + 1
        msg.reactions = json.dumps(reactions)
        db.session.commit()
        
        room = f"chat_{min(session['user_id'], data['receiver_id'])}_{max(session['user_id'], data['receiver_id'])}"
        emit('update_reaction', {'msg_id': msg_id, 'reactions': reactions}, room=room)

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), allow_unsafe_werkzeug=True)
