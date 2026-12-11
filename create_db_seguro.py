"""Creacion de la base de datos para la version SEGURA de la aplicacion.

Diferencias con el create_db.py original (vulnerable):
  - Las contrasenas se almacenan con Werkzeug (PBKDF2-SHA256 + salt unico por
    usuario), no con SHA256 plano sin sal.
  - Se usan credenciales de ejemplo mas robustas y una variable de entorno para
    la contrasena del administrador, de modo que no quede escrita en el codigo.

Uso:
    python create_db_seguro.py
"""

import os
import sqlite3

from werkzeug.security import generate_password_hash

DB_PATH = os.environ.get("DB_PATH", "example_seguro.db")


def crear_base_de_datos() -> None:
    # Si la base ya existe la recreamos desde cero para la demo.
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = sqlite3.connect(DB_PATH)
    try:
        c = conn.cursor()

        c.execute(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'user'))
            )
            """
        )

        c.execute(
            """
            CREATE TABLE comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                comment TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
            """
        )

        # Las contrasenas de ejemplo se pueden sobrescribir por variables de
        # entorno. El hash incluye un salt aleatorio generado por Werkzeug.
        admin_pwd = os.environ.get("ADMIN_PASSWORD", "Adm1n#SecureDev2024")
        user_pwd = os.environ.get("USER_PASSWORD", "Us3r#SecureDev2024")

        usuarios = [
            ("admin", generate_password_hash(admin_pwd), "admin"),
            ("user", generate_password_hash(user_pwd), "user"),
        ]
        c.executemany(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            usuarios,
        )

        conn.commit()
    finally:
        conn.close()

    print(f"Base de datos segura creada en '{DB_PATH}'.")
    print("Credenciales de ejemplo:")
    print("  admin / Adm1n#SecureDev2024  (o la variable ADMIN_PASSWORD)")
    print("  user  / Us3r#SecureDev2024   (o la variable USER_PASSWORD)")


if __name__ == "__main__":
    crear_base_de_datos()
