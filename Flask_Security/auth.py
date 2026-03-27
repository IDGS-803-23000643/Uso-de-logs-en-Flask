from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import login_required, login_user, logout_user
from flask_security.utils import hash_password, verify_password

from . import db, user_datastore
from .models import User

auth = Blueprint("auth", __name__, url_prefix="/security")


@auth.route("/login")
def login():
    return render_template("security/login.html")


@auth.route("/login", methods=["POST"])
def login_post():
    email = (request.form.get("email") or "").strip().lower()
    password = request.form.get("password") or ""
    remember = bool(request.form.get("remember"))

    user = User.query.filter_by(email=email).first()

    if not user or not verify_password(password, user.password):
        current_app.logger.warning(
            "event=login_failed user_id=%s email=%s reason=invalid_credentials",
            getattr(user, "id", "-"),
            email or "-",
        )
        flash("El correo o la contrasena son incorrectos")
        return redirect(url_for("auth.login"))

    login_user(user, remember=remember)
    current_app.logger.info(
        "event=login_success user_id=%s email=%s",
        user.id,
        user.email,
    )
    return redirect(url_for("main.profile"))


@auth.route("/register")
def register():
    return render_template("security/register.html")


@auth.route("/register", methods=["POST"])
def register_post():
    email = (request.form.get("email") or "").strip().lower()
    full_name = (request.form.get("name") or request.form.get("nombre") or "").strip()
    password = request.form.get("password") or ""

    if not email or not full_name or not password:
        flash("Todos los campos son obligatorios")
        return redirect(url_for("auth.register"))

    user = User.query.filter_by(email=email).first()
    if user:
        current_app.logger.warning(
            "event=register_failed user_id=%s email=%s reason=email_exists",
            user.id,
            email,
        )
        flash("El correo ya esta registrado")
        return redirect(url_for("auth.register"))

    new_user = User(
        email=email,
        name=full_name,
        active=True,
        password=hash_password(password),
    )
    db.session.add(new_user)

    default_role = user_datastore.find_role("user")
    if default_role:
        new_user.roles.append(default_role)

    db.session.commit()

    current_app.logger.info(
        "event=register_success user_id=%s email=%s",
        new_user.id,
        new_user.email,
    )
    flash("Registro exitoso. Ya puedes iniciar sesion.")
    return redirect(url_for("auth.login"))


@auth.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("main.index"))
