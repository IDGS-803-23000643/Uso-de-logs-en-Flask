import uuid

from . import db

from flask_security import UserMixin, RoleMixin
 
users_roles = db.Table(
    'users_roles',
    db.Column('userId', db.Integer, db.ForeignKey('user.id')),
    db.Column('roleId', db.Integer, db.ForeignKey('role.id')),
)
 
class User(db.Model, UserMixin):
    """User account model"""
   
    __tablename__ = 'user'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False)
    email = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(255), nullable=False)
    fs_uniquifier = db.Column(
        db.String(255),
        unique=True,
        nullable=False,
        default=lambda: uuid.uuid4().hex,
    )
    active = db.Column(db.Boolean, default=True)
    confirmed_at = db.Column(db.DateTime)
    roles = db.relationship(
        'Role',
        secondary=users_roles,
        backref=db.backref('users', lazy='dynamic'),
    )
 
class Role(RoleMixin, db.Model):
    """Role model"""
 
    __tablename__ = 'role'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    description =  db.Column(db.String(255))
    
