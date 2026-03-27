import logging
import os
from pathlib import Path
from logging.handlers import RotatingFileHandler

from flask import Flask, request
from flask_login import current_user
from flask_security import Security, SQLAlchemyUserDatastore
from flask_security.utils import hash_password
from flask_sqlalchemy import SQLAlchemy

# Creamos una instancia de SQLAlchemy

db = SQLAlchemy()

from .models import User, Role

user_datastore = SQLAlchemyUserDatastore(db, User, Role)


def configure_logging(app):
    log_dir = Path(app.root_path).parent / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "app.log"

    handler_exists = any(
        isinstance(handler, RotatingFileHandler)
        and Path(getattr(handler, "baseFilename", "")) == log_file
        for handler in app.logger.handlers
    )

    if not handler_exists:
        file_handler = RotatingFileHandler(
            log_file,
            maxBytes=1_048_576,
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setLevel(logging.INFO)
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        )
        app.logger.addHandler(file_handler)

    app.logger.setLevel(logging.INFO)
    app.logger.propagate = False


def create_app():
    app = Flask(__name__)
    configure_logging(app)
    default_db_path = (Path(app.root_path).parent / "flasksecurity.db").resolve()
    default_database_url = f"sqlite:///{default_db_path.as_posix()}"

    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    # Generamos la clave aleatoria de sesion Flask para crear una cookie con la info de la sesion
    app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', os.urandom(24))
    # Definimos la ruta a la BD: mysql://user:password@localhost/bd'
    # Agregamos +pymysql despues de mysql
    app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get(
        'DATABASE_URL',
        default_database_url,
    )
    app.config['SECURITY_PASSWORD_HASH'] = 'pbkdf2_sha512'
    app.config['SECURITY_PASSWORD_SALT'] = 'thisissecretsalt'

    # Conectando los modelos a flask-security usando SQLAlchemyUserDatastore
    Security(app, user_datastore)

    # Inicializamos y creamos la BD
    db.init_app(app)

    with app.app_context():
        db.create_all()

        # Creamos los roles base si aun no existen.
        user_datastore.find_or_create_role(name='admin', description='Administrator')
        user_datastore.find_or_create_role(name='user', description='End User')

        # Usuarios de ejemplo con nombre completo.
        encrypted_password = hash_password('password')
        default_users = (
            ('juan@example.com', 'Juan Perez', 'user'),
            ('admin@example.com', 'Ismael Hernandez', 'admin'),
        )

        for email, full_name, role_name in default_users:
            user = user_datastore.find_user(email=email)
            if not user:
                user = user_datastore.create_user(
                    name=full_name,
                    email=email,
                    password=encrypted_password,
                    active=True,
                )
            else:
                if not user.name or user.name in {'Juan', 'Ismael'}:
                    user.name = full_name
                if user.active is None:
                    user.active = True

            role = user_datastore.find_role(role_name)
            if role and role not in user.roles:
                user_datastore.add_role_to_user(user, role)

        db.session.commit()

    @app.teardown_request
    def log_errors(exception):
        if exception is None:
            return

        user_id = "-"
        email = "-"
        if getattr(current_user, "is_authenticated", False):
            user_id = current_user.id
            email = current_user.email

        app.logger.error(
            "event=error user_id=%s email=%s path=%s error=%s",
            user_id,
            email,
            request.path,
            exception,
            exc_info=(type(exception), exception, exception.__traceback__),
        )

    # Registramos un blueprint para las rutas auth
    from .auth import auth as auth_blueprint
    app.register_blueprint(auth_blueprint)

    # Registramos un blueprint para las rutas principales
    from .main import main as main_blueprint
    app.register_blueprint(main_blueprint)

    app.logger.info("event=app_start status=success")

    return app
