import os
import time
import hmac
import secrets
from datetime import datetime
from typing import List, Dict, Any, Optional, Union, Set, Tuple
from flask import (Flask, render_template, request, redirect, url_for,
                   session, jsonify, send_from_directory, Response)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from sqlalchemy import event, inspect, text, or_, and_, func
from sqlalchemy.engine import Engine

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))

# ===================== DATABASE CONFIG =====================
_db_url: str = os.environ.get('DATABASE_URL', 'sqlite:///fishchat.db?timeout=30')
if _db_url.startswith('postgres://'):
    _db_url = _db_url.replace('postgres://', 'postgresql+psycopg://', 1)
elif _db_url.startswith('postgresql://'):
    _db_url = _db_url.replace('postgresql://', 'postgresql+psycopg://', 1)

app.config['SQLALCHEMY_DATABASE_URI'] = _db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {"pool_pre_ping": True, "pool_recycle": 300}
app.config['UPLOAD_FOLDER'] = os.environ.get('UPLOAD_FOLDER', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024 # Снижено до 50MB для безопасности
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

@event.listens_for(Engine, "connect")
def _set_sqlite_pragma(dbapi_connection: Any, connection_record: Any) -> None:
    if 'sqlite' in str(db.engine.url):
        try:
            cur = dbapi_connection.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()
        except Exception:
            pass

db = SQLAlchemy(app)

# ===================== MODELS =====================
class User(db.Model):
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False, index=True)
    name = db.Column(db.String(80), nullable=False, default='Пользователь')
    password = db.Column(db.String(200), nullable=False)
    bio = db.Column(db.String(200), default='')
    avatar = db.Column(db.Text, default='')
    last_seen = db.Column(db.Float, default=0.0)

class Message(db.Model):
    __tablename__ = 'message'
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, nullable=False, index=True)
    receiver_id = db.Column(db.Integer, nullable=True, index=True)
    group_id = db.Column(db.Integer, nullable=True, index=True)
    msg_type = db.Column(db.String(20), default='text')
    content = db.Column(db.Text, nullable=False)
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
    is_pinned_user1 = db.Column(db.Boolean, default=False)
    is_pinned_user2 = db.Column(db.Boolean, default=False)
    updated_at = db.Column(db.Float, default=0.0, index=True)

class Group(db.Model):
    __tablename__ = 'group'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    creator_id = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.Float, default=0.0)
    is_pinned = db.Column(db.Boolean, default=False)
    hidden = db.Column(db.Boolean, default=False)

class GroupMember(db.Model):
    __tablename__ = 'group_member'
    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, nullable=False, index=True)
    user_id = db.Column(db.Integer, nullable=False, index=True)

with app.app_context():
    try:
        db.create_all()
    except Exception as e:
        print(f"DB Init Error: {e}")

# ===================== SECURITY =====================
@app.after_request
def add_header(response: Response) -> Response:
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    return response

@app.before_request
def _ensure_csrf() -> Optional[Response]:
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_urlsafe(32)

@app.before_request
def _csrf_protect() -> Optional[Response]:
    if request.method in ('GET', 'HEAD', 'OPTIONS'):
        return None
    if request.path == '/':
        return None
    token = session.get('csrf_token', '')
    sent = request.headers.get('X-CSRFToken', '')
    if not token or not sent or not hmac.compare_digest(token, sent):
        return jsonify({'ok': False, 'error': 'CSRF verification failed'}), 403

def is_online(u: Optional[User]) -> bool:
    return bool(u and u.last_seen and (time.time() - u.last_seen) < 30)

def serialize_msg(m: Message) -> Dict[str, Any]:
    return {c.name: getattr(m, c.name) for c in m.__table__.columns}

def get_chat(u1: int, u2: int) -> Optional[Chat]:
    # Гарантируем строгий порядок ID для предотвращения дублирования чатов
    id1, id2 = min(u1, u2), max(u1, u2)
    return Chat.query.filter_by(user1_id=id1, user2_id=id2).first()

# ===================== CONVERSATIONS BUILDER =====================
def _build_convs(me: User) -> List[Dict[str, Any]]:
    """
    Собирает список чатов. Приоритет: Закрепленные -> Непрочитанные -> По времени последнего сообщения.
    """
    try:
        if not me:
            return []
        
        convs: List[Dict[str, Any]] = []
        
        # 1. Личные чаты
        # Получаем всех, с кем была переписка
        sent_uids = {r[0] for r in db.session.query(Message.receiver_id).filter_by(sender_id=me.id).all() if r[0]}
        recv_uids = {r[0] for r in db.session.query(Message.sender_id).filter_by(receiver_id=me.id).all()}
        
        # Получаем все чаты из таблицы Chat, где я участник
        chats = Chat.query.filter(or_(Chat.user1_id == me.id, Chat.user2_id == me.id)).all()
        chat_map: Dict[int, Chat] = {(c.user2_id if c.user1_id == me.id else c.user1_id): c for c in chats}
        
        all_uids = sent_uids | recv_uids | set(chat_map.keys())
        
        for uid in all_uids:
            if uid == me.id:
                continue
                
            c = chat_map.get(uid)
            # Если чат скрыт мной (удален), пропускаем
            if c:
                if c.user1_id == me.id and c.hidden_by_user1: continue
                if c.user2_id == me.id and c.hidden_by_user2: continue
                
            u = db.session.get(User, uid)
            if not u:
                continue
                
            is_pin = False
            if c:
                is_pin = c.is_pinned_user1 if c.user1_id == me.id else c.is_pinned_user2
                
            unread = Message.query.filter_by(sender_id=u.id, receiver_id=me.id, read_at=0, deleted_by_receiver=False).count()
            
            # Если нет записи в Chat, берем время из последнего сообщения
            last_msg = Message.query.filter(
                or_(
                    and_(Message.sender_id == me.id, Message.receiver_id == u.id),
                    and_(Message.sender_id == u.id, Message.receiver_id == me.id)
                )
            ).order_by(Message.created_at.desc()).first()
            
            updated_at = c.updated_at if c else (last_msg.created_at if last_msg else 0)
            
            convs.append({
                'type': 'user', 'id': u.id, 'title': u.name, 
                'avatar': u.avatar, 'online': is_online(u), 
                'unread': unread, 'is_pin': is_pin, 'updated_at': updated_at
            })

        # 2. Группы
        my_groups = GroupMember.query.filter_by(user_id=me.id).all()
        for gm in my_groups:
            g = db.session.get(Group, gm.group_id)
            if not g or g.hidden: continue
            
            # Считаем непрочитанные (упрощенно: считаем все сообщения в группе)
            unread = Message.query.filter_by(group_id=g.id, read_at=0).count()
            last_msg = Message.query.filter_by(group_id=g.id).order_by(Message.created_at.desc()).first()
            
            convs.append({
                'type': 'group', 'id': g.id, 'title': g.name, 
                'avatar': '', 'online': True, 'unread': unread, 
                'is_pin': g.is_pinned, 'updated_at': last_msg.created_at if last_msg else g.created_at
            })

        # СОРТИРОВКА: Закрепы -> Непрочитанные -> Время последнего сообщения
        convs.sort(key=lambda x: (not x['is_pin'], -x['unread'], -x['updated_at']))
        return convs
    except Exception as e:
        print(f"Conv Error: {e}")
        return []

# ===================== ROUTES =====================
@app.route('/', methods=['GET', 'POST'])
def index() -> Union[str, Response]:
    if 'uid' in session: return redirect(url_for('chat'))
    error = None
    if request.method == 'POST':
        act = request.form.get('action')
        un = request.form.get('username', '').strip().lower()
        pw = request.form.get('password', '')
        nm = request.form.get('name', '').strip() or un
        try:
            if act == 'register':
                if User.query.filter_by(username=un).first():
                    error = 'Логин занят'
                else:
                    u = User(username=un, name=nm, password=generate_password_hash(pw))
                    db.session.add(u)
                    db.session.commit()
                    session['uid'] = u.id
                    return redirect(url_for('chat'))
            else:
                u = User.query.filter_by(username=un).first()
                if u and check_password_hash(u.password, pw):
                    session['uid'] = u.id
                    return redirect(url_for('chat'))
                error = 'Неверный логин или пароль'
        except Exception as e:
            db.session.rollback()
            error = f'Ошибка БД: {e}'
    return render_template('login.html', error=error)

@app.route('/logout')
def logout() -> Response:
    session.clear()
    return redirect(url_for('index'))

@app.route('/chat')
def chat() -> Union[str, Response]:
    if 'uid' not in session: return redirect(url_for('index'))
    me = db.session.get(User, session['uid'])
    if not me:
        session.clear()
        return redirect(url_for('index'))
        
    try:
        me.last_seen = time.time()
        db.session.commit()
    except:
        db.session.rollback()
    
    oid = request.args.get('u', type=int)
    gid = request.args.get('g', type=int)
    
    other = db.session.get(User, oid) if oid else None
    group = db.session.get(Group, gid) if gid else None
    mode = 'personal' if other else ('group' if group else None)
    
    if other:
        c = get_chat(me.id, other.id)
        if not c:
            id1, id2 = min(me.id, other.id), max(me.id, other.id)
            c = Chat(user1_id=id1, user2_id=id2, updated_at=time.time())
            db.session.add(c)
        else:
            # При открытии чата, снимаем скрытие
            if c.user1_id == me.id: c.hidden_by_user1 = False
            else: c.hidden_by_user2 = False
        db.session.commit()
            
    return render_template('chat.html', me=me, other=other, group=group, mode=mode, conversations=_build_convs(me), now=time.time())

@app.route('/send', methods=['POST'])
def send() -> Response:
    data = request.json or {}
    oid = data.get('oid')
    gid = data.get('gid')
    
    if not oid and not gid:
        return jsonify({'ok': False, 'error': 'Missing receiver'}), 400
        
    try:
        msg = Message(
            sender_id=session['uid'], 
            msg_type=data.get('type', 'text'), 
            content=str(data.get('content', '')), 
            created_at=time.time()
        )
        
        if gid:
            msg.group_id = int(gid)
        else:
            msg.receiver_id = int(oid)
            # КРИТИЧЕСКИЙ ФИКС: Обновляем Chat и снимаем скрытие у получателя
            c = get_chat(session['uid'], msg.receiver_id)
            if not c:
                id1, id2 = min(session['uid'], msg.receiver_id), max(session['uid'], msg.receiver_id)
                c = Chat(user1_id=id1, user2_id=id2, updated_at=time.time())
                db.session.add(c)
            else:
                c.updated_at = time.time()
                if c.user1_id == msg.receiver_id: c.hidden_by_user1 = False
                else: c.hidden_by_user2 = False
                
        db.session.add(msg)
        db.session.commit()
        return jsonify({'ok': True, 'message': serialize_msg(msg)})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/poll')
def poll() -> Response:
    uid = session['uid']
    oid = request.args.get('oid', type=int)
    gid = request.args.get('gid', type=int)
    
    try:
        me = db.session.get(User, uid)
        if me:
            me.last_seen = time.time()
            db.session.commit()
            
        if gid:
            # Отмечаем прочитанными сообщения в группе
            Message.query.filter_by(group_id=gid, read_at=0).update({'read_at': time.time()})
            db.session.commit()
            msgs = Message.query.filter_by(group_id=gid, deleted_by_receiver=False).order_by(Message.id.asc()).all()
        else:
            Message.query.filter_by(sender_id=oid, receiver_id=uid, read_at=0).update({'read_at': time.time()})
            db.session.commit()
            msgs = Message.query.filter(
                or_(
                    and_(Message.sender_id == uid, Message.receiver_id == oid, Message.deleted_by_sender == False),
                    and_(Message.sender_id == oid, Message.receiver_id == uid, Message.deleted_by_receiver == False)
                )
            ).order_by(Message.id.asc()).all()
            
        result = []
        for m in msgs:
            d = serialize_msg(m)
            sender = db.session.get(User, m.sender_id)
            d['sender_name'] = sender.name if sender else "Unknown"
            result.append(d)
            
        return jsonify({'ok': True, 'messages': result})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/conversations')
def api_convs() -> Response:
    me = db.session.get(User, session['uid'])
    if not me: return jsonify({'ok': False}), 401
    return jsonify({'ok': True, 'conversations': _build_convs(me)})

@app.route('/api/delete_chat', methods=['POST'])
def delete_chat() -> Response:
    data = request.json or {}
    oid = data.get('oid')
    gid = data.get('gid')
    try:
        if gid:
            g = db.session.get(Group, int(gid))
            if g: 
                g.hidden = True
                db.session.commit()
        elif oid:
            c = get_chat(session['uid'], int(oid))
            if c:
                if c.user1_id == session['uid']: c.hidden_by_user1 = True
                else: c.hidden_by_user2 = True
                db.session.commit()
        return jsonify({'ok': True})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/pin_chat', methods=['POST'])
def pin_chat() -> Response:
    data = request.json or {}
    ctype = data.get('type')
    cid = int(data.get('id', 0))
    state = bool(data.get('state'))
    uid = session['uid']

    try:
        if ctype == 'user':
            c = get_chat(uid, cid)
            if c:
                if c.user1_id == uid: c.is_pinned_user1 = state
                else: c.is_pinned_user2 = state
                db.session.commit()
        elif ctype == 'group':
            g = db.session.get(Group, cid)
            if g: 
                g.is_pinned = state
                db.session.commit()
        return jsonify({'ok': True})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/create_group', methods=['POST'])
def create_group() -> Response:
    data = request.json or {}
    name = data.get('name')
    members = data.get('members', [])
    if not name: return jsonify({'ok': False, 'error': 'Name required'}), 400
    
    try:
        g = Group(name=name, creator_id=session['uid'], created_at=time.time())
        db.session.add(g)
        db.session.flush()
        
        db.session.add(GroupMember(group_id=g.id, user_id=session['uid']))
        for m in members:
            db.session.add(GroupMember(group_id=g.id, user_id=int(m)))
        db.session.commit()
        return jsonify({'ok': True, 'group_id': g.id})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/delete_message', methods=['POST'])
def delete_message() -> Response:
    data = request.json or {}
    msg_id = data.get('msg_id')
    mode = data.get('mode')
    try:
        msg = db.session.get(Message, msg_id)
        if not msg: return jsonify({'ok': False}), 404
        
        if mode == 'all' and msg.sender_id == session['uid']:
            msg.msg_type = 'deleted'
            msg.content = 'Сообщение удалено'
        else:
            if msg.sender_id == session['uid']: msg.deleted_by_sender = True
            else: msg.deleted_by_receiver = True
        db.session.commit()
        return jsonify({'ok': True})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/search_users')
def search_users() -> Response:
    q = (request.args.get('q') or '').strip()
    if not q: return jsonify({'ok': True, 'users': []})
    try:
        users = User.query.filter(or_(User.username.ilike(f'%{q}%'), User.name.ilike(f'%{q}%'))).limit(20).all()
        return jsonify({'ok': True, 'users': [{'id': u.id, 'username': u.username, 'name': u.name, 'avatar': u.avatar, 'online': is_online(u)} for u in users if u.id != session['uid']]})
    except Exception:
        return jsonify({'ok': True, 'users': []})

@app.route('/api/all_users')
def all_users() -> Response:
    try:
        users = User.query.filter(User.id != session['uid']).all()
        return jsonify({'ok': True, 'users': [{'id': u.id, 'name': u.name, 'username': u.username} for u in users]})
    except Exception:
        return jsonify({'ok': True, 'users': []})

@app.route('/api/delete_avatar', methods=['POST'])
def delete_avatar() -> Response:
    try:
        me = db.session.get(User, session['uid'])
        if me:
            me.avatar = ''
            db.session.commit()
        return jsonify({'ok': True})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/update_settings', methods=['POST'])
def update_settings() -> Response:
    data = request.json or {}
    try:
        me = db.session.get(User, session['uid'])
        if not me: return jsonify({'ok': False}), 404
        
        if 'name' in data: me.name = str(data['name']).strip()
        if 'bio' in data: me.bio = str(data['bio']).strip()
        if 'avatar' in data and data['avatar']: me.avatar = str(data['avatar'])
            
        db.session.commit()
        return jsonify({'ok': True})
    except Exception as e:
        db.session.rollback()
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/upload', methods=['POST'])
def upload() -> Response:
    f = request.files.get('file')
    if not f: return jsonify({'ok': False}), 400
    try:
        saved = f"{int(time.time())}_{secure_filename(f.filename)}"
        f.save(os.path.join(app.config['UPLOAD_FOLDER'], saved))
        return jsonify({'ok': True, 'url': url_for('uploaded_file', fn=saved), 'name': f.filename})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/uploads/<path:fn>')
def uploaded_file(fn: str) -> Response:
    return send_from_directory(os.path.abspath(app.config['UPLOAD_FOLDER']), fn)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), threaded=True)
