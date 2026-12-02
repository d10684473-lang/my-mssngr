import eventlet
eventlet.monkey_patch()

import os
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from flask_socketio import SocketIO, emit, join_room, leave_room

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'ramplez_default_secret_key_2026')

socketio = SocketIO(app, async_mode='eventlet', cors_allowed_origins="*")

# Хранилище в памяти (для работы без внешней БД на бесплатном тарифе Render)
users_db = {}          # username -> {name, password, bio, status, settings}
online_users = {}      # username -> sid
messages_history = {
    "general": [
        {
            "id": 1,
            "sender": "system",
            "sender_name": "Ramplez",
            "target": "general",
            "text": "Добро пожаловать в Ramplez! Выберите чат или напишите в общий канал.",
            "time": datetime.now().strftime("%H:%M")
        }
    ]
}

DEFAULT_SETTINGS = {
    "theme": "dark",
    "scale": 100,
    "notifications": True,
    "sound": True,
    "privacy_last_seen": "Все",
    "enter_to_send": True,
    "language": "Русский"
}


@app.route('/')
def index():
    if 'username' in session and session['username'] in users_db:
        return redirect(url_for('chat'))
    return redirect(url_for('login'))


@app.route('/health')
def health():
    return jsonify({"status": "ok"}), 200


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        name = request.form.get('name', '').strip()
        password = request.form.get('password', '').strip()

        if not username or not password:
            return render_template('login.html', error="Введите юзернейм и пароль")

        if not name:
            name = username.capitalize()

        # Если пользователь уже есть — проверяем пароль, если новый — регистрируем
        if username in users_db:
            if users_db[username]['password'] != password:
                return render_template('login.html', error="Неверный пароль для этого юзернейма")
            if name:
                users_db[username]['name'] = name
        else:
            users_db[username] = {
                "username": username,
                "name": name,
                "password": password,
                "bio": "На связи в Ramplez",
                "settings": DEFAULT_SETTINGS.copy()
            }

        session['username'] = username
        return redirect(url_for('chat'))

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect(url_for('login'))


@app.route('/chat')
def chat():
    username = session.get('username')
    if not username or username not in users_db:
        return redirect(url_for('login'))

    user_data = users_db[username]
    all_users = [
        {"username": u["username"], "name": u["name"], "bio": u["bio"], "online": u["username"] in online_users}
        for u in users_db.values() if u["username"] != username
    ]

    return render_template(
        'chat.html',
        user=user_data,
        all_users=all_users,
        general_messages=messages_history["general"]
    )


@app.route('/api/profile', methods=['POST'])
def update_profile():
    username = session.get('username')
    if not username or username not in users_db:
        return jsonify({"ok": False, "error": "Unauthorized"}), 401

    data = request.get_json() or {}
    user = users_db[username]

    if 'name' in data and data['name'].strip():
        user['name'] = data['name'].strip()
    if 'bio' in data:
        user['bio'] = data['bio'].strip()
    if 'settings' in data and isinstance(data['settings'], dict):
        user['settings'].update(data['settings'])

    socketio.emit('user_updated', {
        "username": username,
        "name": user['name'],
        "bio": user['bio']
    })

    return jsonify({"ok": True, "user": {
        "username": user['username'],
        "name": user['name'],
        "bio": user['bio'],
        "settings": user['settings']
    }})


@app.route('/api/history/<target>')
def get_history(target):
    username = session.get('username')
    if not username:
        return jsonify([]), 401

    if target == 'general':
        return jsonify(messages_history.get('general', []))

    room_id = "_".join(sorted([username, target]))
    return jsonify(messages_history.get(room_id, []))


# --- SOCKET.IO EVENTS ---

@socketio.on('connect')
def handle_connect():
    username = session.get('username')
    if not username or username not in users_db:
        return False

    online_users[username] = request.sid
    join_room('general')
    join_room(username)

    emit('presence_update', {
        "online_users": list(online_users.keys()),
        "users_list": [
            {"username": u["username"], "name": u["name"], "bio": u["bio"], "online": u["username"] in online_users}
            for u in users_db.values()
        ]
    }, broadcast=True)


@socketio.on('disconnect')
def handle_disconnect():
    username = session.get('username')
    if username and online_users.get(username) == request.sid:
        del online_users[username]
        emit('presence_update', {
            "online_users": list(online_users.keys()),
            "users_list": [
                {"username": u["username"], "name": u["name"], "bio": u["bio"], "online": u["username"] in online_users}
                for u in users_db.values()
            ]
        }, broadcast=True)


@socketio.on('send_message')
def handle_send_message(data):
    username = session.get('username')
    if not username or username not in users_db:
        return

    target = data.get('target', 'general').strip()
    text = data.get('text', '').strip()
    msg_type = data.get('type', 'text')  # text, call_log

    if not text:
        return

    msg_obj = {
        "id": int(datetime.now().timestamp() * 1000),
        "sender": username,
        "sender_name": users_db[username]['name'],
        "target": target,
        "text": text,
        "type": msg_type,
        "time": datetime.now().strftime("%H:%M")
    }

    if target == 'general':
        messages_history.setdefault('general', []).append(msg_obj)
        emit('new_message', msg_obj, room='general')
    else:
        room_id = "_".join(sorted([username, target]))
        messages_history.setdefault(room_id, []).append(msg_obj)
        emit('new_message', msg_obj, room=target)
        if target != username:
            emit('new_message', msg_obj, room=username)


@socketio.on('call_signal')
def handle_call_signal(data):
    username = session.get('username')
    if not username or username not in users_db:
        return

    target = data.get('target')
    if not target:
        return

    payload = {
        "from": username,
        "from_name": users_db[username]['name'],
        "signal_type": data.get('signal_type'),  # offer, answer, ice, hangup, reject, busy
        "call_mode": data.get('call_mode', 'video'),  # audio or video
        "sdp": data.get('sdp'),
        "candidate": data.get('candidate')
    }
    emit('call_signal', payload, room=target)


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    socketio.run(app, host='0.0.0.0', port=port)
