import os
import sqlite3
import secrets
import hashlib
import smtplib
import ssl
from email.message import EmailMessage
from datetime import datetime, date, timezone
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, render_template, request, redirect, url_for, session, flash, g, abort

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "movimenta.db")
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "troque-esta-chave-antes-de-publicar")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"
app.config["MAIL_USERNAME"] = os.environ.get("MAIL_USERNAME", "").strip()
app.config["MAIL_APP_PASSWORD"] = os.environ.get("MAIL_APP_PASSWORD", "").replace(" ", "")
app.config["MAIL_DEFAULT_SENDER"] = os.environ.get("MAIL_DEFAULT_SENDER", "").strip() or app.config["MAIL_USERNAME"]
app.config["APP_BASE_URL"] = os.environ.get("APP_BASE_URL", "").rstrip("/")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'participant', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS sports (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
        description TEXT DEFAULT '', icon TEXT DEFAULT '⚽', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS activities (
        id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, sport_id INTEGER,
        description TEXT DEFAULT '', location TEXT NOT NULL, activity_date TEXT NOT NULL,
        activity_time TEXT NOT NULL, capacity INTEGER NOT NULL DEFAULT 20,
        status TEXT NOT NULL DEFAULT 'open', created_by INTEGER,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(sport_id) REFERENCES sports(id) ON DELETE SET NULL,
        FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE TABLE IF NOT EXISTS enrollments (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, activity_id INTEGER NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(user_id, activity_id),
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY(activity_id) REFERENCES activities(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS teams (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, sport_id INTEGER,
        description TEXT DEFAULT '', captain_id INTEGER, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(sport_id) REFERENCES sports(id) ON DELETE SET NULL,
        FOREIGN KEY(captain_id) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE TABLE IF NOT EXISTS reservations (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, space_name TEXT NOT NULL,
        reservation_date TEXT NOT NULL, reservation_time TEXT NOT NULL, purpose TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS account_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        token_hash TEXT NOT NULL UNIQUE, purpose TEXT NOT NULL, payload TEXT DEFAULT '',
        expires_at INTEGER NOT NULL, used_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    """)
    admin = db.execute("SELECT id FROM users WHERE email=?", ("admin@movimenta.local",)).fetchone()
    if not admin:
        db.execute("INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)",
                   ("Administrador", "admin@movimenta.local", generate_password_hash("Admin@123"), "admin"))
    defaults = [
        ("Futebol", "Jogos e atividades de futebol.", "⚽"),
        ("Vôlei", "Treinos e partidas de vôlei.", "🏐"),
        ("Basquete", "Treinos e partidas de basquete.", "🏀"),
        ("Corrida", "Corridas e caminhadas comunitárias.", "🏃"),
        ("Futsal", "Atividades de futsal.", "🥅"),
        ("Dança", "Atividades de dança e movimento.", "💃")
    ]
    for item in defaults:
        db.execute("INSERT OR IGNORE INTO sports (name,description,icon) VALUES (?,?,?)", item)
    db.commit()


@app.before_request
def prepare():
    init_db()
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(24)
    g.user = None
    if session.get("user_id"):
        g.user = get_db().execute("SELECT id,name,email,role FROM users WHERE id=?", (session["user_id"],)).fetchone()


@app.context_processor
def inject_globals():
    return {"current_user": getattr(g, "user", None), "csrf_token": session.get("csrf_token")}


def csrf_protect():
    token = request.form.get("csrf_token", "")
    if not secrets.compare_digest(token, session.get("csrf_token", "")):
        abort(400, "Sessão expirada. Atualize a página e tente novamente.")


def mail_is_configured():
    return bool(app.config["MAIL_USERNAME"] and app.config["MAIL_APP_PASSWORD"] and app.config["MAIL_DEFAULT_SENDER"])


def send_email(recipient, subject, body):
    if not mail_is_configured():
        raise RuntimeError("O Gmail ainda não foi configurado.")
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = app.config["MAIL_DEFAULT_SENDER"]
    message["To"] = recipient
    message.set_content(body)
    with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
        server.ehlo()
        server.starttls(context=ssl.create_default_context())
        server.ehlo()
        server.login(app.config["MAIL_USERNAME"], app.config["MAIL_APP_PASSWORD"])
        server.send_message(message)


def action_link(endpoint, token):
    path = url_for(endpoint, token=token)
    return app.config["APP_BASE_URL"] + path if app.config["APP_BASE_URL"] else url_for(endpoint, token=token, _external=True)


def create_token(user_id, purpose, payload=""):
    raw = secrets.token_urlsafe(36)
    digest = hashlib.sha256(raw.encode()).hexdigest()
    expiry = int(datetime.now(timezone.utc).timestamp()) + 1800
    db = get_db()
    db.execute("UPDATE account_tokens SET used_at=? WHERE user_id=? AND purpose=? AND used_at IS NULL",
               (datetime.now(timezone.utc).isoformat(), user_id, purpose))
    db.execute("INSERT INTO account_tokens (user_id,token_hash,purpose,payload,expires_at) VALUES (?,?,?,?,?)",
               (user_id, digest, purpose, payload, expiry))
    db.commit()
    return raw


def valid_token(raw, purpose):
    if not raw or len(raw) > 200:
        return None
    digest = hashlib.sha256(raw.encode()).hexdigest()
    now = int(datetime.now(timezone.utc).timestamp())
    return get_db().execute("""SELECT t.*,u.email,u.name FROM account_tokens t
        JOIN users u ON u.id=t.user_id
        WHERE t.token_hash=? AND t.purpose=? AND t.used_at IS NULL AND t.expires_at>=?""",
        (digest, purpose, now)).fetchone()


def consume_token(token_id):
    get_db().execute("UPDATE account_tokens SET used_at=? WHERE id=? AND used_at IS NULL",
                     (datetime.now(timezone.utc).isoformat(), token_id))
    get_db().commit()


def read_ampm_time(prefix):
    hour = int(request.form.get(f"{prefix}_hour", "0"))
    minute = int(request.form.get(f"{prefix}_minute", "-1"))
    period = request.form.get(f"{prefix}_period", "").upper()
    if not (1 <= hour <= 12 and 0 <= minute <= 59 and period in ("AM", "PM")):
        raise ValueError("Horário inválido")
    hour %= 12
    if period == "PM":
        hour += 12
    return f"{hour:02d}:{minute:02d}"


@app.template_filter("brdate")
def brdate(value):
    try:
        return datetime.strptime(value, "%Y-%m-%d").strftime("%d/%m/%Y")
    except (ValueError, TypeError):
        return value


@app.template_filter("ampm")
def ampm(value):
    try:
        return datetime.strptime(value, "%H:%M").strftime("%I:%M %p").lstrip("0")
    except (ValueError, TypeError):
        return value


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.user:
            flash("Entre na sua conta para continuar.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.user:
            flash("Entre na sua conta.", "warning")
            return redirect(url_for("login"))
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@app.route("/")
def index():
    db = get_db()
    activities = db.execute("""SELECT a.*,s.name AS sport_name,s.icon,
        (SELECT COUNT(*) FROM enrollments e WHERE e.activity_id=a.id) AS enrolled
        FROM activities a LEFT JOIN sports s ON s.id=a.sport_id
        WHERE a.status='open' AND a.activity_date>=? ORDER BY a.activity_date,a.activity_time LIMIT 6""",
        (date.today().isoformat(),)).fetchall()
    sports = db.execute("SELECT * FROM sports ORDER BY name").fetchall()
    return render_template("index.html", activities=activities, sports=sports)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        csrf_protect()
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(name) < 2 or "@" not in email or len(password) < 8:
            flash("Confira os dados. A senha precisa ter pelo menos 8 caracteres.", "danger")
            return render_template("register.html")
        try:
            cur = get_db().execute("INSERT INTO users (name,email,password_hash) VALUES (?,?,?)",
                                   (name, email, generate_password_hash(password)))
            get_db().commit()
            session.clear()
            session["user_id"] = cur.lastrowid
            session["csrf_token"] = secrets.token_hex(24)
            flash("Conta criada com sucesso. Bem-vindo ao Movimenta!", "success")
            return redirect(url_for("dashboard"))
        except sqlite3.IntegrityError:
            flash("Este e-mail já está cadastrado.", "danger")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        csrf_protect()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["csrf_token"] = secrets.token_hex(24)
            flash("Login realizado com sucesso.", "success")
            return redirect(url_for("dashboard"))
        flash("E-mail ou senha incorretos.", "danger")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    csrf_protect()
    session.clear()
    flash("Você saiu da sua conta.", "info")
    return redirect(url_for("index"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    if request.method == "POST":
        csrf_protect()
        action = request.form.get("action", "")
        user = db.execute("SELECT * FROM users WHERE id=?", (g.user["id"],)).fetchone()
        if not check_password_hash(user["password_hash"], request.form.get("current_password", "")):
            flash("A senha atual está incorreta. Nenhuma alteração foi feita.", "danger")
            return redirect(url_for("profile"))
        if action == "update_name":
            name = request.form.get("name", "").strip()
            if not 2 <= len(name) <= 100:
                flash("Informe um nome entre 2 e 100 caracteres.", "danger")
            else:
                db.execute("UPDATE users SET name=? WHERE id=?", (name, g.user["id"]))
                db.commit()
                flash("Nome atualizado com sucesso.", "success")
        elif action == "change_password":
            new = request.form.get("new_password", "")
            confirm = request.form.get("confirm_password", "")
            if len(new) < 8:
                flash("A nova senha precisa ter pelo menos 8 caracteres.", "danger")
            elif new != confirm:
                flash("A confirmação da nova senha não corresponde.", "danger")
            elif check_password_hash(user["password_hash"], new):
                flash("Escolha uma senha diferente da atual.", "warning")
            else:
                now = datetime.now(timezone.utc).isoformat()
                db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), g.user["id"]))
                db.execute("UPDATE account_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL", (now, g.user["id"]))
                db.commit()
                flash("Senha alterada com sucesso.", "success")
        elif action == "change_email":
            new_email = request.form.get("new_email", "").strip().lower()
            if new_email == user["email"].lower():
                flash("Esse já é o e-mail cadastrado.", "info")
            elif len(new_email) > 254 or "@" not in new_email or "." not in new_email.rsplit("@", 1)[-1]:
                flash("Informe um endereço de e-mail válido.", "danger")
            elif db.execute("SELECT id FROM users WHERE email=?", (new_email,)).fetchone():
                flash("Esse e-mail já está sendo usado por outra conta.", "danger")
            elif not mail_is_configured():
                flash("O envio de e-mails ainda não foi configurado. Configure o Gmail para confirmar a troca.", "warning")
            else:
                token = create_token(g.user["id"], "change_email", new_email)
                try:
                    send_email(new_email, "Confirme seu novo e-mail - Movimenta Propriá",
                               f"Olá, {user['name']}!\n\nConfirme a alteração do e-mail em até 30 minutos pelo link:\n\n{action_link('confirm_email_change', token)}\n\nSe não solicitou, ignore esta mensagem.")
                    flash("Enviamos um link de confirmação para o novo endereço. O e-mail só mudará depois da confirmação.", "success")
                except Exception:
                    db.execute("UPDATE account_tokens SET used_at=? WHERE user_id=? AND purpose='change_email' AND used_at IS NULL",
                               (datetime.now(timezone.utc).isoformat(), g.user["id"]))
                    db.commit()
                    app.logger.exception("Falha ao enviar confirmação de e-mail")
                    flash("Não foi possível enviar o e-mail. Confira a configuração do Gmail.", "danger")
        else:
            abort(400)
        return redirect(url_for("profile"))
    return render_template("profile.html")


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        csrf_protect()
        email = request.form.get("email", "").strip().lower()
        user = get_db().execute("SELECT id,name,email FROM users WHERE email=?", (email,)).fetchone()
        if user and mail_is_configured():
            token = create_token(user["id"], "reset_password")
            try:
                send_email(user["email"], "Recuperação de senha - Movimenta Propriá",
                           f"Olá, {user['name']}!\n\nPara redefinir sua senha, abra o link em até 30 minutos. Ele só pode ser usado uma vez:\n\n{action_link('reset_password', token)}\n\nSe não solicitou, ignore esta mensagem.")
            except Exception:
                get_db().execute("UPDATE account_tokens SET used_at=? WHERE user_id=? AND purpose='reset_password' AND used_at IS NULL",
                                 (datetime.now(timezone.utc).isoformat(), user["id"]))
                get_db().commit()
                app.logger.exception("Falha ao enviar recuperação de senha")
        flash("Se o endereço estiver cadastrado e o envio de e-mails estiver ativo, você receberá as instruções.", "info")
        return redirect(url_for("login"))
    return render_template("forgot_password.html", mail_ready=mail_is_configured())


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    record = valid_token(token, "reset_password")
    if not record:
        flash("Este link é inválido, já foi utilizado ou expirou. Solicite uma nova recuperação.", "warning")
        return redirect(url_for("forgot_password"))
    if request.method == "POST":
        csrf_protect()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if len(password) < 8:
            flash("A nova senha precisa ter pelo menos 8 caracteres.", "danger")
        elif password != confirm:
            flash("As senhas não correspondem.", "danger")
        else:
            db = get_db()
            now = datetime.now(timezone.utc).isoformat()
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(password), record["user_id"]))
            db.execute("UPDATE account_tokens SET used_at=? WHERE user_id=? AND used_at IS NULL", (now, record["user_id"]))
            db.commit()
            flash("Senha redefinida. Entre com sua nova senha.", "success")
            return redirect(url_for("login"))
    return render_template("reset_password.html", token=token)


@app.route("/confirm-email/<token>")
@login_required
def confirm_email_change(token):
    record = valid_token(token, "change_email")
    if not record or record["user_id"] != g.user["id"]:
        flash("Este link é inválido, expirou ou pertence a outra conta. Entre na conta que solicitou a alteração.", "warning")
        return redirect(url_for("profile"))
    new_email = record["payload"].strip().lower()
    if get_db().execute("SELECT id FROM users WHERE email=? AND id<>?", (new_email, g.user["id"])).fetchone():
        consume_token(record["id"])
        flash("Esse e-mail já está sendo usado por outra conta.", "danger")
        return redirect(url_for("profile"))
    try:
        get_db().execute("UPDATE users SET email=? WHERE id=?", (new_email, g.user["id"]))
        consume_token(record["id"])
        flash("E-mail atualizado e confirmado com sucesso.", "success")
    except sqlite3.IntegrityError:
        flash("Não foi possível atualizar: esse e-mail já está em uso.", "danger")
    return redirect(url_for("profile"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    my_enrollments = db.execute("""SELECT a.*,s.name AS sport_name,s.icon,e.created_at AS enrolled_at
        FROM enrollments e JOIN activities a ON a.id=e.activity_id LEFT JOIN sports s ON s.id=a.sport_id
        WHERE e.user_id=? ORDER BY a.activity_date,a.activity_time""", (g.user["id"],)).fetchall()
    my_reservations = db.execute("SELECT * FROM reservations WHERE user_id=? ORDER BY reservation_date DESC LIMIT 5",
                                 (g.user["id"],)).fetchall()
    stats = {"enrollments": len(my_enrollments),
             "teams": db.execute("SELECT COUNT(*) FROM teams WHERE captain_id=?", (g.user["id"],)).fetchone()[0],
             "reservations": db.execute("SELECT COUNT(*) FROM reservations WHERE user_id=?", (g.user["id"],)).fetchone()[0]}
    return render_template("dashboard.html", enrollments=my_enrollments, reservations=my_reservations, stats=stats)


@app.post("/activities/<int:activity_id>/enroll")
@login_required
def enroll(activity_id):
    csrf_protect()
    db = get_db()
    activity = db.execute("SELECT * FROM activities WHERE id=? AND status='open'", (activity_id,)).fetchone()
    if not activity:
        flash("Atividade não encontrada ou inscrições encerradas.", "danger")
        return redirect(url_for("index"))
    count = db.execute("SELECT COUNT(*) FROM enrollments WHERE activity_id=?", (activity_id,)).fetchone()[0]
    if count >= activity["capacity"]:
        flash("As vagas desta atividade foram preenchidas.", "warning")
    else:
        try:
            db.execute("INSERT INTO enrollments (user_id,activity_id) VALUES (?,?)", (g.user["id"], activity_id))
            db.commit()
            flash("Inscrição confirmada! Confira sua agenda no painel.", "success")
        except sqlite3.IntegrityError:
            flash("Você já está inscrito nesta atividade.", "info")
    return redirect(url_for("dashboard"))


@app.route("/reservations", methods=["GET", "POST"])
@login_required
def reservations():
    db = get_db()
    if request.method == "POST":
        csrf_protect()
        space = request.form.get("space_name", "").strip()
        day = request.form.get("reservation_date", "")
        purpose = request.form.get("purpose", "").strip()
        try:
            time = read_ampm_time("reservation")
        except (ValueError, TypeError):
            time = ""
        if not all([space, day, time, purpose]) or day < date.today().isoformat():
            flash("Preencha todos os campos, escolha AM ou PM e informe uma data válida.", "danger")
        else:
            db.execute("INSERT INTO reservations (user_id,space_name,reservation_date,reservation_time,purpose) VALUES (?,?,?,?,?)",
                       (g.user["id"], space, day, time, purpose))
            db.commit()
            flash("Solicitação enviada! Ela ficará pendente até a aprovação da administração.", "success")
            return redirect(url_for("reservations"))
    items = db.execute("SELECT * FROM reservations WHERE user_id=? ORDER BY reservation_date DESC", (g.user["id"],)).fetchall()
    return render_template("reservations.html", reservations=items, today=date.today().isoformat())


@app.route("/admin")
@admin_required
def admin():
    db = get_db()
    stats = {"users": db.execute("SELECT COUNT(*) FROM users WHERE role='participant'").fetchone()[0],
             "activities": db.execute("SELECT COUNT(*) FROM activities").fetchone()[0],
             "enrollments": db.execute("SELECT COUNT(*) FROM enrollments").fetchone()[0],
             "pending": db.execute("SELECT COUNT(*) FROM reservations WHERE status='pending'").fetchone()[0]}
    activities = db.execute("""SELECT a.*,s.name AS sport_name,
        (SELECT COUNT(*) FROM enrollments e WHERE e.activity_id=a.id) AS enrolled
        FROM activities a LEFT JOIN sports s ON s.id=a.sport_id ORDER BY a.activity_date DESC LIMIT 50""").fetchall()
    reservations = db.execute("SELECT r.*,u.name AS user_name FROM reservations r JOIN users u ON u.id=r.user_id ORDER BY r.created_at DESC LIMIT 50").fetchall()
    sports = db.execute("SELECT * FROM sports ORDER BY name").fetchall()
    return render_template("admin.html", stats=stats, activities=activities, reservations=reservations, sports=sports)


@app.post("/admin/activities")
@admin_required
def create_activity():
    csrf_protect()
    title = request.form.get("title", "").strip()
    sport_id = request.form.get("sport_id") or None
    description = request.form.get("description", "").strip()
    location = request.form.get("location", "").strip()
    day = request.form.get("activity_date", "")
    try:
        time = read_ampm_time("activity")
    except (ValueError, TypeError):
        time = ""
    try:
        capacity = max(1, min(500, int(request.form.get("capacity", "20"))))
    except ValueError:
        capacity = 20
    if not all([title, location, day, time]) or day < date.today().isoformat():
        flash("Informe título, local, data futura e horário com AM ou PM.", "danger")
    else:
        get_db().execute("""INSERT INTO activities (title,sport_id,description,location,activity_date,activity_time,capacity,created_by)
            VALUES (?,?,?,?,?,?,?,?)""", (title, sport_id, description, location, day, time, capacity, g.user["id"]))
        get_db().commit()
        flash("Atividade publicada com sucesso.", "success")
    return redirect(url_for("admin"))


@app.post("/admin/activities/<int:activity_id>/delete")
@admin_required
def delete_activity(activity_id):
    csrf_protect()
    db = get_db()
    activity = db.execute("SELECT id,title FROM activities WHERE id=?", (activity_id,)).fetchone()
    if not activity:
        flash("Atividade não encontrada.", "warning")
    else:
        db.execute("DELETE FROM activities WHERE id=?", (activity_id,))
        db.commit()
        flash(f'Atividade "{activity["title"]}" e suas inscrições foram excluídas.', "success")
    return redirect(url_for("admin"))


@app.post("/admin/activities/<int:activity_id>/status")
@admin_required
def activity_status(activity_id):
    csrf_protect()
    status = request.form.get("status")
    if status not in ("open", "closed"):
        abort(400)
    get_db().execute("UPDATE activities SET status=? WHERE id=?", (status, activity_id))
    get_db().commit()
    flash("Status da atividade atualizado.", "success")
    return redirect(url_for("admin"))


@app.post("/admin/sports")
@admin_required
def create_sport():
    csrf_protect()
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    icon = request.form.get("icon", "⚽").strip()[:8]
    if len(name) < 2:
        flash("Informe o nome da modalidade.", "danger")
    else:
        try:
            get_db().execute("INSERT INTO sports (name,description,icon) VALUES (?,?,?)", (name, description, icon or "⚽"))
            get_db().commit()
            flash("Modalidade adicionada.", "success")
        except sqlite3.IntegrityError:
            flash("Essa modalidade já existe.", "warning")
    return redirect(url_for("admin"))


@app.post("/admin/reservations/<int:reservation_id>")
@admin_required
def reservation_status(reservation_id):
    csrf_protect()
    status = request.form.get("status")
    if status not in ("approved", "rejected"):
        abort(400)
    get_db().execute("UPDATE reservations SET status=? WHERE id=?", (status, reservation_id))
    get_db().commit()
    flash("Solicitação de reserva atualizada.", "success")
    return redirect(url_for("admin"))


@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html", code=403, message="Você não tem permissão para acessar esta área."), 403


@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404, message="A página que você procura não existe."), 404


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "1") == "1")
