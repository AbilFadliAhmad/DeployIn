# models.py
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
import os # Tambahkan ini di atas
from datetime import datetime, timezone
import uuid6
from dotenv import load_dotenv

# Inisialisasi Flask
app = Flask(__name__)

# Memuat variabel dari file .env ke os.environ
load_dotenv()

# Gunakan database SQLite yang disimpan di folder yang sama dengan aplikasi
BASE_DIR = os.path.abspath(os.path.dirname(__file__))  # ✅

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(BASE_DIR, 'deployin.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY')

db = SQLAlchemy(app)


# --- TABEL USERS ---
class User(db.Model, UserMixin):
    __tablename__ = 'users'
    id = db.Column(
        db.String(36),
        primary_key=True,
        default=lambda: str(uuid6.uuid7()),   # ← str(), dan lambda
    )
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default='user')  # Akan berisi 'admin' atau 'user'
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    # Relasi ke template yang dibuat user ini
    templates = db.relationship('Template', backref='pemilik', lazy=True)


# --- TABEL TEMPLATES ---
class Template(db.Model):
    __tablename__ = 'templates'
    id                       = db.Column(db.Integer, primary_key=True)
    technology               = db.Column(db.String(100), nullable=False)
    default_command          = db.Column(db.Text,     nullable=False)
    default_application_path = db.Column(db.String(255), nullable=False)
    is_global                = db.Column(db.Boolean,  default=False, nullable=False)
    user_id                  = db.Column(db.String(36), db.ForeignKey('users.id'), nullable=True)
    created_at               = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

# --- TABEL UNTUK MENYIMPAN SARAN & LAPORAN BUG ---
class Feedback(db.Model):
    __tablename__ = 'feedbacks'
    id       = db.Column(db.Integer, primary_key=True)
    user_id  = db.Column(db.String(36), db.ForeignKey('users.id'), nullable=False)
    type     = db.Column(db.String(20), nullable=False)  # 'bug' | 'saran'
    message  = db.Column(db.Text, nullable=False)
    status   = db.Column(db.String(20), nullable=False, default='open')  # 'open'|'resolved'|'closed'
    date     = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    user = db.relationship('User', backref='feedbacks')

# --- TABEL UNTUK MELACAK AKTIVITAS DEPLOYMENT (UNTUK GRAFIK ANALISA) ---
class DeploymentLog(db.Model):
    __tablename__ = 'deployment_logs'

    id = db.Column(db.String(36), primary_key=True,default=lambda: str(uuid6.uuid7()))
    message = db.Column(db.Text, nullable=True)  # ringkasan perilaku, mis. "Update ke a1b2c3d"
    
    # relasi
    user_id     = db.Column(db.String(36), db.ForeignKey('users.id'), nullable=False)
    target_id = db.Column(db.String(36),
                          db.ForeignKey('deployment_targets.id', ondelete='SET NULL'),
                          nullable=True)  # nullable untuk log lama / deploy ad-hoc

    # target VPS (semua WAJIB dari form deploy)
    username_vps = db.Column(db.String(64),  nullable=False)
    host_vps     = db.Column(db.String(255), nullable=False)  # IP atau hostname

    # Status
    status = db.Column(db.String(20), nullable=False, default='running') # 'running' | 'success' | 'failed'
    action = db.Column(db.String(20), nullable=False, default='deploy') # 'deploy' | 'update' | 'rollback'

    # Deploy command & path
    command = db.Column(db.Text, nullable=False)  # command deploy yang dijalankan
    application_path = db.Column(db.String(255), nullable=False)  # direktori tujuan di VPS, absolute

    # data penting deploy
    repo_github = db.Column(db.String(255), nullable=False)  # link repo GitHub (token sudah di-strip)
    domain      = db.Column(db.String(255), nullable=True)   # null = tanpa domain
    port        = db.Column(db.Integer,    nullable=True)    # null = tanpa port khusus

    # env: hanya NAMA KEY, value TIDAK disimpan
    env_keys    = db.Column(db.Text, nullable=True)  # JSON array, mis. ["DB_HOST","API_KEY"]

    # status & hasil
    stdout      = db.Column(db.Text,     nullable=True)  # akumulasi output setiap langkah
    error_type  = db.Column(db.String(50), nullable=True)
    error_msg   = db.Column(db.Text,     nullable=True)  # sanitasi secret sebelum save
    exit_code   = db.Column(db.Integer,  nullable=True)

    # waktu
    started_at  = db.Column(db.DateTime, nullable=False,default=lambda: datetime.now(timezone.utc))
    finished_at = db.Column(db.DateTime, nullable=True)

    # relasi ORM
    user     = db.relationship('User',     backref='deployments')
    target    = db.relationship('DeploymentTarget', backref='logs')


    __table_args__ = (
        db.CheckConstraint(
            'port IS NULL OR (port >= 1 AND port <= 65535)',
            name='ck_deploy_port_range'
        ),
        db.CheckConstraint(
            "status IN ('running','success','failed')",
            name='ck_deploy_status'
        ),
        db.CheckConstraint(
            "(domain IS NOT NULL AND domain <> '' AND port IS NULL) "
            "OR ((domain IS NULL OR domain = '') AND port IS NOT NULL)",
            name='ck_deploy_domain_xor_port'
        ),
        db.CheckConstraint(
            "action IN ('deploy','update','rollback')",
            name='ck_deploy_action'
        ),
        db.Index('ix_deploy_user_started', 'user_id', 'id'),
    )

class DeploymentTarget(db.Model):
    __tablename__ = 'deployment_targets'
    id = db.Column(db.String(36), primary_key=True,
                   default=lambda: str(uuid6.uuid7()))
    user_id = db.Column(db.String(36), db.ForeignKey('users.id'), nullable=False)

    # Informasi target VPS dan aplikasi
    application_path  = db.Column(db.String(255), nullable=False)
    name_application  = db.Column(db.String(100), nullable=False)

    # Informasi VPS
    username_vps = db.Column(db.String(64),  nullable=False)
    host_vps     = db.Column(db.String(255), nullable=False)
    domain       = db.Column(db.String(255), nullable=True)
    port         = db.Column(db.Integer,    nullable=True)

    # env: hanya NAMA KEY, value TIDAK disimpan
    env_keys    = db.Column(db.Text, nullable=True)  # JSON array, mis. ["DB_HOST","API_KEY"]

    commits       = db.Column(db.JSON, nullable=False, default=list)  # ["sha1","sha2",...]
    current_index = db.Column(db.Integer, nullable=False, default=0)

    last_updated_at = db.Column(db.DateTime, nullable=True)

    __table_args__ = (
        db.CheckConstraint(
            'port IS NULL OR (port >= 1 AND port <= 65535)',
            name='ck_target_port_range'
        ),
        db.CheckConstraint(
            "(domain IS NOT NULL AND domain <> '' AND port IS NULL) "
            "OR ((domain IS NULL OR domain = '') AND port IS NOT NULL)",
            name='ck_target_domain_xor_port'
        ),
        db.UniqueConstraint('application_path', 'host_vps', name='uq_target'),
    )

# Fungsi untuk membuat database pertama kali
def init_db():
    with app.app_context():
        db.create_all()
        print("Tabel database berhasil dibuat!")


if __name__ == '__main__':
    # Jalankan file ini secara langsung (python models.py) untuk membuat tabel
    init_db()