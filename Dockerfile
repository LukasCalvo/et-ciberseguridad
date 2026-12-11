# Imagen minima para la version segura de la aplicacion.
FROM python:3.13-slim
WORKDIR /app

# Usuario sin privilegios (defensa en profundidad: no correr como root).
RUN useradd --create-home --uid 10001 appuser

COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY app_seguro.py create_db_seguro.py test_app.py ./
COPY templates ./templates

# Clave secreta inyectada en despliegue (aqui una por defecto para la demo).
ENV FLASK_SECRET_KEY="cambiar-esta-clave-en-produccion"
ENV DB_PATH="/app/example_seguro.db"

# Se crea la base y se arranca con el servidor de desarrollo de Flask
# (en produccion usar gunicorn/waitress detras de un proxy con TLS).
RUN python create_db_seguro.py
USER appuser
EXPOSE 5000
CMD ["python", "-m", "flask", "--app", "app_seguro", "run", "--host=0.0.0.0"]
