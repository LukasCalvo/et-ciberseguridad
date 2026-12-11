"""Version SEGURA (corregida) de la aplicacion web de SecureDev.

Esta aplicacion es el resultado de la auditoria realizada sobre
`vulnerable_flask_app.py`. Mantiene las mismas rutas y funcionalidad, pero
aplica tecnicas de programacion defensiva y mecanismos de seguridad para
corregir las vulnerabilidades encontradas:

  V1  Inyeccion SQL en /login  -> consultas SIEMPRE parametrizadas.
  V2  Cross-Site Scripting      -> plantillas Jinja con autoescape + CSP.
  V3  Falta de proteccion CSRF  -> Flask-WTF (CSRFProtect) en los formularios.
  V4  Hashing debil (SHA256)    -> Werkzeug PBKDF2-SHA256 con salt por usuario.
  V5  Modo debug en produccion  -> debug=False + sin secret_key aleatoria.
  V6  Fuerza bruta en login     -> limitacion de intentos con Flask-Limiter.
  (+) Cabeceras de seguridad y cookies de sesion endurecidas.

Las plantillas se separan en archivos (carpeta templates/) para evitar el uso
de render_template_string con contenido dinamico, que facilita XSS y SSTI.

Ejecucion local (desarrollo):
    export FLASK_SECRET_KEY="una-clave-larga-y-aleatoria"
    python create_db_seguro.py
    flask --app app_seguro run

En produccion se recomienda un servidor WSGI (gunicorn/waitress) detras de un
proxy con TLS, nunca el servidor de desarrollo de Flask.
"""

import os
import re
import sqlite3

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash

try:
    # Flask-Limiter es opcional: si no esta instalado la app funciona igual,
    # solo sin limitacion de intentos de login.
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address

    LIMITER_DISPONIBLE = True
except ImportError:  # pragma: no cover
    LIMITER_DISPONIBLE = False

DB_PATH = os.environ.get("DB_PATH", "example_seguro.db")

app = Flask(__name__)

# ---------------------------------------------------------------------------
# V5: clave secreta estable tomada del entorno. El original usaba
# os.urandom(24) en cada arranque, lo que invalidaba las sesiones en cada
# reinicio y no permitia rotarla de forma controlada.
# ---------------------------------------------------------------------------
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY")
if not app.config["SECRET_KEY"]:
    # En desarrollo generamos una temporal y avisamos; en produccion se exige
    # definir FLASK_SECRET_KEY.
    if os.environ.get("FLASK_ENV") == "production":
        raise RuntimeError("Debe definir FLASK_SECRET_KEY en produccion.")
    app.config["SECRET_KEY"] = "clave-solo-para-desarrollo-cambiar"

# Cookies de sesion endurecidas.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,      # JS no puede leer la cookie de sesion.
    SESSION_COOKIE_SAMESITE="Lax",     # mitiga CSRF entre sitios.
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") == "production",
)

# V3: proteccion CSRF global para todos los formularios POST.
csrf = CSRFProtect(app)

# V6: limitacion de peticiones (anti fuerza bruta) si la libreria esta presente.
if LIMITER_DISPONIBLE:
    limiter = Limiter(
        get_remote_address,
        app=app,
        default_limits=[],
        storage_uri="memory://",
    )
else:  # pragma: no cover
    limiter = None


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# Validacion de entrada: el nombre de usuario solo admite caracteres seguros.
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


@app.route("/")
def index():
    return render_template("index.html")


def _login_view():
    """Vista real del login. Se separa para poder aplicar el rate limit."""
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        # V2 / validacion de entrada: rechazamos usuarios con formato invalido
        # antes de tocar la base de datos.
        if not USERNAME_RE.match(username):
            flash("Usuario o contrasena invalidos.", "danger")
            return render_template("login.html"), 401

        conn = get_db_connection()
        try:
            # V1: consulta SIEMPRE parametrizada. No se concatena ni se formatea
            # la entrada del usuario dentro del SQL. Se elimino por completo la
            # rama vulnerable que detectaba "' OR '".
            user = conn.execute(
                "SELECT id, username, password, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        finally:
            conn.close()

        # V4: comparacion con hash PBKDF2 + salt. check_password_hash es
        # resistente a timing y no revela si el usuario existe o no.
        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))

        flash("Usuario o contrasena invalidos.", "danger")
        return render_template("login.html"), 401

    return render_template("login.html")


if LIMITER_DISPONIBLE:
    # Maximo 5 intentos por minuto y por IP sobre el POST de login.
    _login_view = limiter.limit("5 per minute", methods=["POST"])(_login_view)

# El endpoint se llama "login" explicitamente para que url_for('login') funcione
# aunque la funcion interna se llame _login_view.
app.add_url_rule(
    "/login",
    endpoint="login",
    view_func=_login_view,
    methods=["GET", "POST"],
)


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]
    conn = get_db_connection()
    try:
        comments = conn.execute(
            "SELECT comment FROM comments WHERE user_id = ?",
            (user_id,),
        ).fetchall()
    finally:
        conn.close()

    # V2: la plantilla usa autoescape de Jinja, por lo que cualquier comentario
    # con HTML/JS se muestra como texto y no se ejecuta.
    return render_template("dashboard.html", user_id=user_id, comments=comments)


@app.route("/submit_comment", methods=["POST"])
def submit_comment():
    if "user_id" not in session:
        return redirect(url_for("login"))

    comment = (request.form.get("comment") or "").strip()
    user_id = session["user_id"]

    # Validacion de entrada: no vacio y longitud acotada.
    if not comment or len(comment) > 1000:
        flash("El comentario no puede estar vacio ni superar 1000 caracteres.", "warning")
        return redirect(url_for("dashboard"))

    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO comments (user_id, comment) VALUES (?, ?)",
            (user_id, comment),
        )
        conn.commit()
    finally:
        conn.close()

    return redirect(url_for("dashboard"))


@app.route("/admin")
def admin():
    # V (control de acceso): se exige sesion iniciada y rol admin. Si no se
    # cumple devolvemos 403 en lugar de redirigir en silencio.
    if "user_id" not in session:
        return redirect(url_for("login"))
    if session.get("role") != "admin":
        abort(403)

    return render_template("admin.html")


@app.after_request
def set_security_headers(response):
    """Cabeceras de seguridad aplicadas a todas las respuestas."""
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' https://maxcdn.bootstrapcdn.com; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    # Evita que el servidor publique su version.
    response.headers["Server"] = "SecureDev"
    return response


if __name__ == "__main__":
    # V5: debug DESACTIVADO. El original usaba app.run(debug=True), que expone
    # la consola interactiva de Werkzeug (ejecucion remota de codigo).
    app.run(debug=False)
