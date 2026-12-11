"""Pruebas automatizadas de seguridad para app_seguro.py.

Se ejecutan en la etapa Test del pipeline de Jenkins. Verifican que las
correcciones de la auditoria siguen activas (pruebas de regresion de seguridad).
"""
import os
import tempfile
import unittest

# Base de datos temporal para los tests.
os.environ["DB_PATH"] = os.path.join(tempfile.gettempdir(), "test_eft.db")
os.environ["FLASK_SECRET_KEY"] = "clave-para-tests"

import create_db_seguro  # noqa: E402
import app_seguro  # noqa: E402

create_db_seguro.DB_PATH = os.environ["DB_PATH"]


class SeguridadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        create_db_seguro.crear_base_de_datos()

    def setUp(self):
        app_seguro.app.config["WTF_CSRF_ENABLED"] = False  # simplifica POST en tests
        app_seguro.app.config["TESTING"] = True
        self.client = app_seguro.app.test_client()

    def test_v1_sqli_no_permite_bypass(self):
        """La inyeccion SQL clasica ya no inicia sesion."""
        r = self.client.post(
            "/login",
            data={"username": "admin", "password": "' OR '1'='1"},
        )
        self.assertEqual(r.status_code, 401)
        self.assertNotIn("dashboard", r.headers.get("Location", ""))

    def test_v2_xss_comentario_se_escapa(self):
        """Un comentario con HTML se muestra escapado, no se ejecuta."""
        self.client.post("/login", data={"username": "user", "password": "Us3r#SecureDev2024"})
        self.client.post("/submit_comment", data={"comment": "<script>alert(1)</script>"})
        r = self.client.get("/dashboard")
        cuerpo = r.get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", cuerpo)
        self.assertIn("&lt;script&gt;", cuerpo)

    def test_v4_login_valido_funciona(self):
        """El login con credenciales correctas (hash seguro) funciona."""
        r = self.client.post(
            "/login",
            data={"username": "user", "password": "Us3r#SecureDev2024"},
        )
        self.assertIn(r.status_code, (301, 302))

    def test_v7_cabeceras_de_seguridad_presentes(self):
        r = self.client.get("/")
        for h in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"):
            self.assertIn(h, r.headers)

    def test_control_acceso_admin(self):
        """Un usuario normal no entra al panel admin (403)."""
        self.client.post("/login", data={"username": "user", "password": "Us3r#SecureDev2024"})
        r = self.client.get("/admin")
        self.assertEqual(r.status_code, 403)


if __name__ == "__main__":
    unittest.main(verbosity=2)
