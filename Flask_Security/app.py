import os
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_security import Security, SQLAlchemyUserDatastore
from flask_security.utils import hash_password

# SQLAlchemy instance

db = SQLAlchemy()

from models import User, Role

user_datastore = SQLAlchemyUserDatastore(db, User, Role)


def create_app():
    app = Flask(__name__)
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', os.urandom(24))
    app.config['SQLALCHEMY_DATABASE_URI'] = 'mysql+pymysql://root:root@localhost/flasksecurity'

    app.config['SECURITY_PASSWORD_HASH'] = 'pbkdf2_sha512'
    app.config['SECURITY_PASSWORD_SALT'] = 'thisissecretsalt'
    app.config['SECURITY_REGISTERABLE'] = True
    app.config['SECURITY_SEND_REGISTER_EMAIL'] = False

    Security(app, user_datastore)

    db.init_app(app)

    with app.app_context():
        db.create_all()

        user_datastore.find_or_create_role(name='admin', description='Administrator')
        user_datastore.find_or_create_role(name='user', description='End user')

        encrypted_password = hash_password('password')
        #Creando usuarios de prueba
        if not user_datastore.find_user(email='juan@example.com'):
            user_datastore.create_user(name='Juan', email='juan@example.com', password=encrypted_password)
        if not user_datastore.find_user(email='admin@example.com'):
            user_datastore.create_user(name='Ismael', email='admin@example.com', password=encrypted_password)

        db.session.commit()

        user_datastore.add_role_to_user(
            user_datastore.find_user(email='juan@example.com'),
            user_datastore.find_role('user')
        )
        user_datastore.add_role_to_user(
            user_datastore.find_user(email='admin@example.com'),
            user_datastore.find_role('admin')
        )
        db.session.commit()

    from auth import auth as auth_blueprint

    app.register_blueprint(auth_blueprint)

    from main import main as main_blueprint
    app.register_blueprint(main_blueprint)

    return app
