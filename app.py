import eventlet
eventlet.monkey_patch()

import os
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from flask_socketio import SocketIO, emit, join_room

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'super-secret-mssngr-key-2026')
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')

# Хранилище в памяти (для Render)
users = {}
messages = []
calls_history = []
online_sids = {}

@app.route('/')
def index():
    return redirect(url_for('chat')) if 'user' in session else redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lstrip('@')
        phone = request.form.get('phone', '+7 700 000 00 00').strip()
        if not username:
            return render_template('login.html', error='Введите юзернейм')
        if username not in users:
            users[username] = {
                'name': '.',
                'username': username,
                'phone': phone,
                'bio': 'На связи в новом мессенджере',
                'birthday': '2000-01-01',
                'folders': ['Все', 'Личное', 'Работа', 'Каналы']
            }
        session['user'] = username
        return redirect(url_for('chat'))
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))

@app.route('/chat')
def chat():
    if 'user' not in session or session['user'] not in users:
        return redirect(url_for('login'))
    return render_template('chat.html', user=users[session['user']], users=list(users.values()))

@app.route('/api/profile', methods=['POST'])
def update_profile():
    if 'user' not in session:
        return jsonify({'ok': False}), 401
    u = users[session['user']]
    data = request.json or {}
    for field in ['name', 'phone', 'bio', 'birthday', 'folders']:
        if field in data:
            u[field] = data[field]
    return jsonify({'ok': True, 'user': u})

@socketio.on('connect')
def on_connect():
    u = session.get('user')
    if u:
        online_sids[u] = request.sid
        join_room(u)
        emit('online_users', list(online_sids.keys()), broadcast=True)
        emit('init_data', {'messages': messages[-100:], 'calls': calls_history[-50:]})

@socketio.on('disconnect')
def on_disconnect():
    u = session.get('user')
    if u and online_sids.get(u) == request.sid:
        online_sids.pop(u, None)
        emit('online_users', list(online_sids.keys()), broadcast=True)

@socketio.on('send_message')
def handle_msg(data):
    u = session.get('user')
    if not u or not data.get('text', '').strip():
        return
    msg = {
        'id': len(messages) + 1,
        'sender': u,
        'to': data.get('to', 'general'),
        'folder': data.get('folder', 'Все'),
        'text': data['text'].strip(),
        'time': datetime.now().strftime('%H:%M')
    }
    messages.append(msg)
    emit('new_message', msg, broadcast=True)

# WebRTC сигналинг для звонков как в WhatsApp
@socketio.on('call_signal')
def handle_call(data):
    u = session.get('user')
    target = data.get('to')
    if data.get('type') == 'offer':
        calls_history.append({
            'from': u, 'to': target, 'mode': data.get('mode', 'audio'),
            'time': datetime.now().strftime('%d.%m %H:%M')
        })
    if target in online_sids:
        data['from'] = u
        emit('call_signal', data, room=target)

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    socketio.run(app, host='0.0.0.0', port=port)
