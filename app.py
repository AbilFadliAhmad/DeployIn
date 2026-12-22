# app.py
from flask import request, render_template, redirect, url_for, flash, jsonify
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
import bcrypt
import paramiko
from models import app, db, User, Template, DeploymentLog, DeploymentTarget, Feedback
import json
from sqlalchemy import or_
from werkzeug.security import generate_password_hash
import subprocess
import json
import shlex
import os
import uuid6
from logger import logger
import re
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse
import threading
from loki_shipper import LokiFileShipper
from dotenv import load_dotenv

# Inisialisasi Env
load_dotenv()

# Validasi port kritis yang tidak boleh digunakan untuk deployment
PORT_KRITIS = {
    22: "SSH (Akses Remote Utama VPS)",
    80: "HTTP Web Server (Nginx / Apache)",
    443: "HTTPS Web Server Secure (SSL/TLS)",
    3306: "MySQL / MariaDB Database",
    5432: "PostgreSQL Database",
    6379: "Redis Cache System",
    27017: "MongoDB Database",
    9000: "PHP-FPM / Port Utama Management Service",
    9050: "Tor / Proxy Core Service",
    8888: "Web Panel Admin (aaPanel / CyberPanel)",
    2083: "cPanel Web Panel",
    2087: "WHM Admin Panel",
}

# --- KONFIGURASI FLASK-LOGIN ---
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'  # Jika belum login, lempar ke rute ini

# --- KONFIGURASI LOGGING DEPLOYIN ---
DEPLOY_LOG_DIR = os.path.join(os.getcwd(), "logs")
DEPLOY_LOG_FILE = os.path.join(DEPLOY_LOG_DIR, "deploy.log")


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(str(user_id))


def write_deploy_log_file(
    log_id: str,
    level: str,
    event: str,
    message: str,
    **meta,
) -> str:
    """
    Tulis satu baris log terstruktur (JSON Lines) ke logs/deploy.log
    untuk dikirim Grafana Alloy ke Loki.
    Mengembalikan string baris log rapi untuk ditampilkan ke terminal UI.
    """
    os.makedirs(DEPLOY_LOG_DIR, exist_ok=True)
    ts = datetime.now(timezone.utc).isoformat()

    record = {
        "timestamp": ts,
        "level": level.upper(),
        "service": "deployin",
        "log_id": log_id,
        "event": event,
        "message": message,
        **meta,
    }

    with open(DEPLOY_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")

    # Format rapi untuk ditampilkan di terminal client
    return f"[{ts}] [{level.upper()}] [{event}] {message}"


# --- RUTE AUTENTIKASI ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        password_raw = request.form.get('password') or ''
        password = password_raw.encode('utf-8')

        if not username or not password_raw:
            write_deploy_log_file(
                log_id="auth-login",
                level="WARN",
                event="login_failed",
                message="Gagal login: username atau password kosong.",
                ip=request.remote_addr,
            )
            flash('Username dan password wajib diisi!', 'error')
            return render_template('login.html')

        user = User.query.filter_by(username=username).first()

        # Pengecekan password menggunakan bcrypt
        if user and bcrypt.checkpw(password, user.password_hash.encode('utf-8')):
            login_user(user)
            write_deploy_log_file(
                log_id=f"auth-{user.id}",
                level="INFO",
                event="login_success",
                message=f"User '{user.username}' berhasil login.",
                user_id=user.id,
                ip=request.remote_addr,
            )
            return redirect(url_for('deployment'))
        else:
            write_deploy_log_file(
                log_id="auth-login",
                level="WARN",
                event="login_failed",
                message=f"Percobaan login gagal untuk username '{username}'.",
                ip=request.remote_addr,
            )
            flash('Username atau password salah!', 'error')

    return render_template('login.html')


@app.route('/register', methods=['POST'])
def register():
    username = (request.form.get('username') or '').strip()
    password = request.form.get('password') or ''
    confirm_password = request.form.get('confirm_password') or ''

    if not username or not password or not confirm_password:
        write_deploy_log_file(
            log_id="auth-register",
            level="WARN",
            event="register_failed",
            message="Gagal registrasi: ada kolom yang kosong.",
            ip=request.remote_addr,
        )
        flash('Semua kolom wajib diisi!', 'error')
        return redirect(url_for('login'))

    errors = []
    if len(password) < 8:
        errors.append("minimal 8 karakter")
    if not re.search(r'[A-Z]', password):
        errors.append("huruf besar (A-Z)")
    if not re.search(r'[a-z]', password):
        errors.append("huruf kecil (a-z)")
    if not re.search(r'\d', password):
        errors.append("angka (0-9)")
    if not re.search(r'[^A-Za-z0-9]', password):
        errors.append("simbol (!@#$%^&*, dll.)")

    if errors:
        detail = ", ".join(errors)
        write_deploy_log_file(
            log_id="auth-register",
            level="WARN",
            event="register_failed",
            message=f"Gagal registrasi '{username}': password belum memenuhi syarat ({detail}).",
            ip=request.remote_addr,
        )
        flash(f'Password belum kuat! Wajib mengandung: {detail}.', 'error')
        return redirect(url_for('login'))

    if password != confirm_password:
        write_deploy_log_file(
            log_id="auth-register",
            level="WARN",
            event="register_failed",
            message=f"Gagal registrasi '{username}': konfirmasi password tidak cocok.",
            ip=request.remote_addr,
        )
        flash('Konfirmasi password tidak cocok!', 'error')
        return redirect(url_for('login'))

    if User.query.filter_by(username=username).first():
        write_deploy_log_file(
            log_id="auth-register",
            level="WARN",
            event="register_failed",
            message=f"Gagal registrasi: username '{username}' sudah digunakan.",
            ip=request.remote_addr,
        )
        flash(f'Username "{username}" sudah digunakan. Silakan pilih yang lain.', 'error')
        return redirect(url_for('login'))

    hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    new_user = User(username=username, password_hash=hashed_pw, role='user')
    db.session.add(new_user)
    db.session.commit()

    write_deploy_log_file(
        log_id=f"auth-{new_user.id}",
        level="INFO",
        event="register_success",
        message=f"Akun baru '{username}' berhasil didaftarkan.",
        user_id=new_user.id,
        ip=request.remote_addr,
    )
    flash('Akun berhasil dibuat! Silakan login dengan akun baru Anda.', 'success')
    return redirect(url_for('login'))


@app.route('/logout')
@login_required
def logout():
    user_id = current_user.id
    username = current_user.username
    logout_user()

    write_deploy_log_file(
        log_id=f"auth-{user_id}",
        level="INFO",
        event="logout_success",
        message=f"User '{username}' berhasil logout.",
        user_id=user_id,
        ip=request.remote_addr,
    )
    flash('Anda telah berhasil logout.', 'success')
    return redirect(url_for('login'))


# --- RUTE LANDING PAGE (PUBLIK) ---
@app.route('/')
def index():
    # Jika user sudah login, langsung lempar ke deployment
    if current_user.is_authenticated:
        return redirect(url_for('deployment'))
    return render_template('landing.html')

@app.route('/dashboard')
@login_required
def dashboard():
    if current_user.role == 'admin':
        targets = DeploymentTarget.query.order_by(
            DeploymentTarget.last_updated_at.desc().nullslast()
        ).all()
        running_logs = DeploymentLog.query.filter_by(status='running').order_by(
            DeploymentLog.started_at.desc()
        ).all()
        failed_logs = DeploymentLog.query.filter_by(status='failed').order_by(
            DeploymentLog.started_at.desc()
        ).limit(50).all()
    else:
        targets = DeploymentTarget.query.filter_by(user_id=current_user.id).order_by(
            DeploymentTarget.last_updated_at.desc().nullslast()
        ).all()
        running_logs = DeploymentLog.query.filter_by(
            user_id=current_user.id, status='running'
        ).order_by(DeploymentLog.started_at.desc()).all()
        failed_logs = DeploymentLog.query.filter_by(
            user_id=current_user.id, status='failed'
        ).order_by(DeploymentLog.started_at.desc()).limit(50).all()

    summary = {
        'aktif': len(targets),
        'running': len(running_logs),
        'failed': len(failed_logs),
    }

    return render_template(
        'dashboard.html',
        summary=summary,
        targets=targets,
        running_logs=running_logs,
        failed_logs=failed_logs,
    )

# --- RUTE deployment (HARUS LOGIN) ---
# Ubah rute deployment yang tadinya '/' menjadi '/deployment'
@app.route('/deployment')
@login_required
def deployment():
    templates = Template.query.filter(
        (Template.is_global == True) | (Template.user_id == current_user.id)
    ).all()
    return render_template('deployment.html', templates=templates)


# --- API UNTUK MENGAMBIL PERINTAH OTOMATIS SAAT DROPDOWN DIPILIH ---
@app.route('/api/get_template/<int:template_id>', methods=['GET'])
@login_required
def get_template(template_id):
    template = Template.query.get(template_id)

    # Pastikan template ada dan user berhak melihatnya
    if template and (template.is_global or template.user_id == current_user.id):
        return jsonify({
            'status': 'success',
            'perintah_default': template.perintah_default
        })

    return jsonify({'status': 'error', 'message': 'Template tidak ditemukan'}), 404

def _strip_github_token(repo_url: str) -> str:
    """Hapus kredensial/token dari URL repo sebelum disimpan ke database."""
    try:
        parsed = urlparse(repo_url)
        if parsed.username or parsed.password:
            netloc = parsed.hostname or ""
            if parsed.port:
                netloc = f"{netloc}:{parsed.port}"
            parsed = parsed._replace(netloc=netloc)
        return urlunparse(parsed)
    except Exception:
        return repo_url

def _extract_env_keys(env_content: str) -> str | None:
    """Ambil HANYA nama key dari string .env, return JSON array string."""
    keys = []
    for line in env_content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key = line.split("=", 1)[0].strip()
        if key:
            keys.append(key)
    return json.dumps(keys) if keys else None

def _check_port_active_ssh(ssh: paramiko.SSHClient, port: int) -> tuple[bool, str]:
    """Cek apakah port TCP sedang aktif (listening) di VPS melalui Paramiko."""
    cmd = (
        f"ss -tlnH sport = :{port} 2>/dev/null "
        f"|| lsof -iTCP:{port} -sTCP:LISTEN -n -P 2>/dev/null "
        f"|| true"
    )
    stdin, stdout, stderr = ssh.exec_command(cmd, timeout=15)
    stdin.close()
    out = stdout.read().decode("utf-8", errors="replace").strip()
    err = stderr.read().decode("utf-8", errors="replace").strip()
    if out:
        return True, out
    return False, err

@app.route("/api/execute_deploy", methods=["POST"])
@login_required
def execute_deploy():
    data = request.get_json(silent=True) or {}

    host = str(data.get("host", "")).strip()
    username = str(data.get("username", "")).strip() or "root"
    password = str(data.get("password", ""))
    port_vps = int(data.get("port_vps", 22))  # default SSH port 22
    github_link = str(data.get("github_link", "")).strip()
    perintah_mentah = str(data.get("default_command", "")).strip()
    app_path_mentah = str(data.get("application_path", "")).strip()
    env_content = str(data.get("env", "")).strip()
    domain = str(data.get("domain", "")).strip() or None
    port_raw = str(data.get("port", "")).strip()
    kill_port = bool(data.get("kill_port", False))
    run_update = bool(data.get("run_update", False))  # <-- tambahkan di bagian atas

    # 1. Validasi field wajib
    if not all([host, username, password, github_link, perintah_mentah, app_path_mentah]):
        return jsonify({
            "status": "error",
            "log": "Host, username, password, link GitHub, command, dan application path wajib diisi!",
        }), 400

    # 2. Validasi XOR: domain ATAU port
    has_domain = bool(domain)
    has_port = bool(port_raw)
    if has_domain == has_port:
        return jsonify({
            "status": "error",
            "log": "Isi salah satu saja: Domain ATAU Port (tidak boleh keduanya diisi atau keduanya kosong).",
        }), 400

    port = None
    if has_port:
        if not port_raw.isdigit():
            return jsonify({"status": "error", "log": "Port harus berupa angka (1-65535)."}), 400
        port = int(port_raw)
        if not (1 <= port <= 65535):
            return jsonify({"status": "error", "log": "Port harus berada di rentang 1 sampai 65535."}), 400
        if port in PORT_KRITIS:
            pesan_blokir = (
                f"[DEPLOYIN SECURITY] ❌ Eksekusi dibatalkan! "
                f"Port {port} dideteksi sebagai port vital VPS untuk layanan: {PORT_KRITIS[port]}."
            )
            return jsonify({"status": "error", "log": pesan_blokir}), 403

    # 3. Bentuk name_application dari link GitHub
    try:
        link_bersih = github_link.replace(".git", "").rstrip("/")
        parts = link_bersih.split("/")
        name_application = f"{parts[-2]}_{parts[-1]}" if len(parts) >= 2 else "app_deployment_default"
    except Exception:
        name_application = "app_deployment_default"

    # 4. Susun perintah .env
    if env_content:
        env_aman = env_content.replace("'", "'\\''")
        perintah_env = f"printf '%s' '{env_aman}' > ./.env &&"
    else:
        perintah_env = ": &&"

    # 5. Ganti placeholder di application_path
    application_path = app_path_mentah.replace("{name_application}", name_application)

    # 6. Ganti placeholder di default_command
    perintah_siap = perintah_mentah
    replacements = {
        "{application_path}": application_path,
        "{name_application}": name_application,
        "{github_link}": github_link,
        "{env}": perintah_env,
        "{port}": str(port) if port is not None else "80",
        "{domain}": domain or "",
        "{host}": host,
    }
    for placeholder, value in replacements.items():
        perintah_siap = perintah_siap.replace(placeholder, value)

    # 7. Pastikan TIDAK ADA tanda kurung kurawal tersisa
    sisa_cmd = re.findall(r"\{[^}]*\}", perintah_siap)
    sisa_path = re.findall(r"\{[^}]*\}", application_path)
    if sisa_cmd or sisa_path:
        return jsonify({
            "status": "error",
            "log": (
                f"[DEPLOYIN VALIDATION] ❌ Masih ada placeholder yang belum terganti.\n"
                f"Command : {sisa_cmd}\n"
                f"Path    : {sisa_path}"
            ),
        }), 400

    # print(f"[DEBUG] Perintah siap dijalankan: {perintah_siap}")
    # print(f"[DEBUG] Aplikasi Path: {application_path}")
    # return

    # 7.5. Cek apakah kombinasi application_path + host_vps sudah ada di DeploymentTarget
    existing_target = DeploymentTarget.query.filter_by(
        application_path=application_path,
        host_vps=host,
    ).first()

    if existing_target and not run_update:
        return jsonify({
            "status": "target_exists",
            "target_exists": True,
            "target_id": existing_target.id,
            "name_application": existing_target.name_application,
            "application_path": existing_target.application_path,
            "host_vps": existing_target.host_vps,
            "log": (
                f"[DEPLOYIN] ⚠️ Aplikasi '{existing_target.name_application}' "
                f"di {host} ({application_path}) sudah ada. "
                f"Menunggu konfirmasi untuk menjalankan update."
            ),
        }), 409

    # 8. Koneksi SSH dengan Paramiko & cek apakah port masih aktif
    ssh = None
    port_detail = ""
    info_port = "Mode domain (tidak ada cek port langsung)."

    # Inisialisasi flag untuk menandai apakah SSH akan ditutup di blok finally
    ssh = None
    handed_off_to_worker = False  # Flag untuk menandai apakah SSH sudah diserahkan ke worker

    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(
            hostname=host,
            port=port_vps,
            username=username,
            password=password,
            timeout=10,
            banner_timeout=15,
            auth_timeout=15,
        )

        # Heartbeat / keepalive SSH setiap 30 detik
        transport = ssh.get_transport()
        if transport is not None:
            transport.set_keepalive(30)

        # Jika user memilih lanjut ke Update Worker dari modal SweetAlert2
        if existing_target and run_update:
            env_dict, env_keys = _parse_env_content(env_content)
            update_mode = "version"
            repo_clean = _strip_github_token(github_link)

            command_summary = (
                f"update_mode={update_mode}; "
                f"git pull ({existing_target.application_path}); "
                + (f"update_env_keys={env_keys}; " if env_keys else "")
                + f"restart {existing_target.name_application}"
            )

            deploy_log = DeploymentLog(
                user_id=current_user.id,
                target_id=existing_target.id,
                username_vps=username,
                host_vps=host,
                status="running",
                action="update",
                command=command_summary,
                application_path=existing_target.application_path,
                repo_github=repo_clean,
                domain=existing_target.domain,
                port=existing_target.port,
                env_keys=json.dumps(env_keys) if env_keys else None,
                message=f"Target sudah ada. Memulai update versi untuk {existing_target.name_application}...",
                started_at=datetime.now(timezone.utc),
            )
            db.session.add(deploy_log)
            db.session.commit()

            log_line = write_deploy_log_file(
                deploy_log.id, "INFO", "update_queued_from_deploy",
                f"Deploy dialihkan ke update worker untuk {existing_target.name_application}.",
                host=host, target_id=existing_target.id, env_keys=env_keys,
            )

            worker = threading.Thread(
                target=_run_update_worker,
                args=(app.app_context(), deploy_log.id, existing_target.id, ssh, update_mode, env_dict),
                daemon=True,
            )
            worker.start()
            handed_off_to_worker = True

            return jsonify({
                "status": "queued",
                "mode": "update",
                "log_id": deploy_log.id,
                "log": log_line,
            }), 202

        if port is not None:
            is_active, port_detail = _check_port_active_ssh(ssh, port)
            if is_active:
                info_port = f"Port {port} MASIH AKTIF di VPS."
                # Kembalikan status ke client agar modal konfirmasi muncul
                if not kill_port:
                    return jsonify({
                        "status": "port_in_use",
                        "port_active": True,
                        "port": port,
                        "log": f"Port {port} terdeteksi sedang digunakan di VPS.\n{port_detail}",
                    }), 409
            else:
                info_port = f"Port {port} TIDAK AKTIF (kosong / siap dipakai)."

        # 9. Buat DeploymentLog SETELAH validasi & cek port Paramiko berhasil
        repo_clean = _strip_github_token(github_link)
        env_keys_json = _extract_env_keys(env_content)

        deploy_log = DeploymentLog(
            user_id=current_user.id,
            username_vps=username,
            host_vps=host,
            status="running",
            action="deploy",
            command=perintah_siap,
            application_path=application_path,
            repo_github=repo_clean,
            domain=domain,
            port=port,
            env_keys=env_keys_json,
            message=f"Validasi & cek port selesai untuk {name_application}",
            started_at=datetime.now(timezone.utc),
        )
        db.session.add(deploy_log)
        db.session.commit()

        # 10. Tulis baris log rapi ke file (untuk Grafana Alloy -> Loki)
        log_lines = [
            write_deploy_log_file(
                deploy_log.id, "INFO", "validation_passed",
                f"Validasi selesai untuk {name_application}",
                host=host, username=username, application_path=application_path,
                domain=domain, port=port,
            ),
            write_deploy_log_file(
                deploy_log.id, "INFO", "port_check",
                info_port,
                host=host, port=port, kill_port=kill_port,
            ),
            write_deploy_log_file(
                deploy_log.id, "INFO", "queued_to_worker",
                f"Tugas deployment {deploy_log.id} dikirim ke worker.",
                host=host, name_application=name_application,
            ),
        ]

        # 11. Kirim eksekusi ke worker background
        worker = threading.Thread(
            target=_run_deploy_worker,
            args=(app.app_context(), deploy_log.id, ssh),
            daemon=True,
        )
        worker.start()
        handed_off_to_worker = True  # sekarang tanggung jawab close() pindah ke worker

        return jsonify({
            "status": "queued",
            "log_id": deploy_log.id,
            "log": "\n".join(log_lines),
        }), 202
    
    except paramiko.AuthenticationException:
        return jsonify({"status": "error", "log": "Autentikasi SSH gagal."}), 401
    except Exception as e:
        return jsonify({"status": "error", "log": f"Gagal terhubung/cek port via SSH: {str(e)}"}), 500
    finally:
        if ssh and not handed_off_to_worker:
            ssh.close()

def _append_stdout(deploy_log: DeploymentLog, text: str):
    """Tambahkan baris baru ke kolom stdout tanpa menimpa isi sebelumnya."""
    if not text:
        return
    if deploy_log.stdout:
        deploy_log.stdout += f"\n{text}"
    else:
        deploy_log.stdout = text

def _strip_ansi(text: str) -> str:
    """Bersihkan kode warna/kontrol ANSI dari output terminal interaktif."""
    return re.sub(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])", "", text)

def _inspect_env_step(step: str) -> tuple[bool, str, list[str]]:
    """
    Mendeteksi apakah step merupakan perintah pembuatan .env.
    Mengembalikan: (is_env_step, teks_log_tersensor, daftar_env_keys)
    """
    match = re.match(r"^printf\s+'%s'\s+'(.*)'\s*>\s*(?:\./)?\.env$", step, re.DOTALL)
    if not match:
        return False, step, []

    # Kembalikan escape '\'' menjadi ' agar parsing akurat
    raw_env = match.group(1).replace("'\\''", "'")
    env_keys = []
    for line in raw_env.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key = line.split("=", 1)[0].strip()
        if key and key not in env_keys:
            env_keys.append(key)

    return True, "Sedang membuat .env...", env_keys

def _run_command_steps(
    ssh: paramiko.SSHClient,
    deploy_log: DeploymentLog,
    command: str,
    timeout: int = 300,
) -> tuple[bool, int, str, list[str]]:
    steps = [step.strip() for step in command.split("&&") if step.strip()]
    total = len(steps)
    collected_env_keys: list[str] = []

    shell = ssh.invoke_shell(term="dumb", width=200, height=50)
    shell.settimeout(5)

    import time
    time.sleep(0.5)
    while shell.recv_ready():
        shell.recv(65535)

    try:
        for idx, step in enumerate(steps, start=1):
            is_env, display_step, step_env_keys = _inspect_env_step(step)
            if is_env and step_env_keys:
                collected_env_keys.extend(
                    k for k in step_env_keys if k not in collected_env_keys
                )

            msg_start = f"[{idx}/{total}] {display_step}" if is_env else f"[{idx}/{total}] Menjalankan: {display_step}"
            deploy_log.message = msg_start
            _append_stdout(deploy_log, msg_start)
            db.session.commit()
            write_deploy_log_file(
                log_id=deploy_log.id,
                level="INFO",
                event="step_started",
                message=msg_start,
                step=idx,
                total_steps=total,
            )

            marker = f"__DEPLOYIN_DONE_{uuid6.uuid7().hex[:8]}__"
            shell.send(f"{step}; echo {marker}:$?\n")

            buffer = ""
            start_time = time.time()
            pattern = re.compile(rf"{marker}:(\d+)")
            exit_code = None

            while time.time() - start_time < timeout:
                if shell.recv_ready():
                    chunk = shell.recv(65535).decode("utf-8", errors="replace")
                    buffer += chunk
                    for line in buffer.splitlines():
                        clean_line = _strip_ansi(line).strip()
                        if clean_line.startswith(f"{marker}:"):
                            match = pattern.search(clean_line)
                            if match:
                                exit_code = int(match.group(1))
                                break
                    if exit_code is not None:
                        break
                else:
                    time.sleep(0.1)

            if exit_code is None:
                err_msg = f"Timeout ({timeout}s) menunggu selesai: {display_step}"
                _append_stdout(deploy_log, err_msg)
                db.session.commit()
                write_deploy_log_file(
                    log_id=deploy_log.id,
                    level="ERROR",
                    event="step_timeout",
                    message=err_msg,
                    step=idx,
                )
                return False, 124, err_msg, collected_env_keys

            # Jika step adalah .env, JANGAN cetak isi buffer agar echo secret tidak bocor
            if is_env:
                if exit_code == 0:
                    keys_info = ", ".join(step_env_keys) if step_env_keys else "-"
                    output_text = f"File .env berhasil dibuat (keys: {keys_info})."
                else:
                    output_text = "Gagal membuat file .env (output disensor demi keamanan)."
            else:
                clean_lines = []
                for line in _strip_ansi(buffer).splitlines():
                    stripped = line.strip()
                    if not stripped or marker in stripped:
                        continue
                    clean_lines.append(stripped)
                output_text = "\n".join(clean_lines).strip()

            if output_text:
                _append_stdout(deploy_log, output_text)
                db.session.commit()
                write_deploy_log_file(
                    log_id=deploy_log.id,
                    level="INFO" if exit_code == 0 else "ERROR",
                    event="step_output",
                    message=output_text,
                    step=idx,
                    exit_code=exit_code,
                )

            if exit_code != 0:
                err_msg = output_text or f"Command gagal dengan exit code {exit_code}"
                msg_fail = f"[{idx}/{total}] Gagal (exit {exit_code}): {display_step}"
                deploy_log.message = msg_fail
                _append_stdout(deploy_log, msg_fail)
                db.session.commit()
                write_deploy_log_file(
                    log_id=deploy_log.id,
                    level="ERROR",
                    event="step_failed",
                    message=msg_fail,
                    step=idx,
                    exit_code=exit_code,
                )
                return False, exit_code, err_msg, collected_env_keys

            msg_ok = f"[{idx}/{total}] Selesai: {display_step}"
            deploy_log.message = msg_ok
            _append_stdout(deploy_log, msg_ok)
            db.session.commit()
            write_deploy_log_file(
                log_id=deploy_log.id,
                level="INFO",
                event="step_completed",
                message=msg_ok,
                step=idx,
                exit_code=exit_code,
            )

        return True, 0, "", collected_env_keys
    finally:
        shell.close()

def _register_systemctl(
    ssh: paramiko.SSHClient,
    deploy_log: DeploymentLog,
    name_application: str,
    timeout: int = 120,
) -> tuple[bool, int, str]:
    """
    Tahap 2: Membuat file service systemd untuk Gunicorn dengan Unix socket,
    lalu daemon-reload, start, restart, enable, cek status, dan cek file app.sock.
    """
    app_path = deploy_log.application_path.rstrip("/")
    sock_path = f"{app_path}/app.sock"
    service_name = name_application
    service_file = f"/etc/systemd/system/{service_name}.service"

    service_content = f"""[Unit]
Description=Gunicorn instance untuk melayani aplikasi Flask ({service_name})
After=network.target

[Service]
User=root
Group=root
WorkingDirectory={app_path}
Environment="PATH={app_path}/venv/bin"
ExecStart={app_path}/venv/bin/gunicorn --workers 1 --bind unix:{sock_path} -m 000 app:app
Restart=always

[Install]
WantedBy=multi-user.target
"""

    write_service_cmd = (
        f"cat <<'EOF' > {service_file}\n"
        f"{service_content}"
        f"EOF"
    )

    commands = [
        ("Tulis file service systemd", write_service_cmd),
        ("Reload systemd daemon", "systemctl daemon-reload"),
        ("Start service", f"systemctl start {service_name}"),
        ("Restart service", f"systemctl restart {service_name}.service"),
        ("Enable service", f"systemctl enable {service_name}"),
        ("Cek status service", f"systemctl status {service_name} --no-pager"),
        ("Cek file socket", f"ls -l {sock_path}"),
    ]

    total = len(commands)
    for idx, (label, cmd) in enumerate(commands, start=1):
        msg_start = f"[SYSTEMCTL {idx}/{total}] {label}..."
        deploy_log.message = msg_start
        _append_stdout(deploy_log, msg_start)
        db.session.commit()
        write_deploy_log_file(
            log_id=deploy_log.id,
            level="INFO",
            event="systemctl_step_started",
            message=msg_start,
            step=idx,
            total_steps=total,
        )

        stdin, stdout, stderr = ssh.exec_command(cmd, timeout=timeout)
        stdin.close()

        out = stdout.read().decode("utf-8", errors="replace").strip()
        err = stderr.read().decode("utf-8", errors="replace").strip()
        exit_code = stdout.channel.recv_exit_status()

        if out:
            _append_stdout(deploy_log, out)
            db.session.commit()
            write_deploy_log_file(
                log_id=deploy_log.id,
                level="INFO",
                event="systemctl_stdout",
                message=out,
                step=idx,
            )

        if err:
            _append_stdout(deploy_log, err)
            db.session.commit()
            write_deploy_log_file(
                log_id=deploy_log.id,
                level="WARN" if exit_code == 0 else "ERROR",
                event="systemctl_stderr",
                message=err,
                step=idx,
            )

        if exit_code != 0:
            err_msg = err or f"{label} gagal dengan exit code {exit_code}"
            msg_fail = f"[SYSTEMCTL {idx}/{total}] Gagal (exit {exit_code}): {label}"
            deploy_log.message = msg_fail
            _append_stdout(deploy_log, msg_fail)
            db.session.commit()
            write_deploy_log_file(
                log_id=deploy_log.id,
                level="ERROR",
                event="systemctl_step_failed",
                message=msg_fail,
                step=idx,
                exit_code=exit_code,
            )
            return False, exit_code, err_msg

    msg_done = f"[SYSTEMCTL] Service {service_name} berhasil didaftarkan & berjalan."
    deploy_log.message = msg_done
    _append_stdout(deploy_log, msg_done)
    db.session.commit()
    write_deploy_log_file(
        log_id=deploy_log.id,
        level="INFO",
        event="systemctl_completed",
        message=msg_done,
    )
    return True, 0, ""

def _register_nginx(
    ssh: paramiko.SSHClient,
    deploy_log: DeploymentLog,
    name_application: str,
    timeout: int = 60,
) -> tuple[bool, int, str]:
    """
    Tahap 3: Membuat konfigurasi Nginx yang mem-proxy ke Unix socket,
    membuat symlink ke sites-enabled, validasi nginx -t, dan reload nginx.
    """
    app_path = deploy_log.application_path.rstrip("/")
    sock_path = f"{app_path}/app.sock"
    site_name = name_application
    available_path = f"/etc/nginx/sites-available/{site_name}"
    enabled_path = f"/etc/nginx/sites-enabled/{site_name}"

    if deploy_log.domain:
        listen_directive = "listen 80;"
        server_name_value = deploy_log.domain
    else:
        listen_directive = f"listen {deploy_log.port};"
        server_name_value = deploy_log.host_vps

    nginx_config = f"""server {{
    {listen_directive}
    server_name {server_name_value};

    location / {{
        proxy_pass http://unix:{sock_path};
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }}
}}
"""

    write_nginx_cmd = (
        f"cat <<'EOF' > {available_path}\n"
        f"{nginx_config}"
        f"EOF"
    )

    commands = [
        ("Tulis konfigurasi Nginx", write_nginx_cmd),
        ("Aktifkan site (symlink)", f"ln -sf {available_path} {enabled_path}"),
        ("Uji konfigurasi Nginx", "nginx -t"),
        ("Reload Nginx", "systemctl reload nginx"),
    ]

    total = len(commands)
    for idx, (label, cmd) in enumerate(commands, start=1):
        msg_start = f"[NGINX {idx}/{total}] {label}..."
        deploy_log.message = msg_start
        _append_stdout(deploy_log, msg_start)
        db.session.commit()
        write_deploy_log_file(
            log_id=deploy_log.id,
            level="INFO",
            event="nginx_step_started",
            message=msg_start,
            step=idx,
            total_steps=total,
        )

        stdin, stdout, stderr = ssh.exec_command(cmd, timeout=timeout)
        stdin.close()

        out = stdout.read().decode("utf-8", errors="replace").strip()
        err = stderr.read().decode("utf-8", errors="replace").strip()
        exit_code = stdout.channel.recv_exit_status()

        if out:
            _append_stdout(deploy_log, out)
            db.session.commit()
            write_deploy_log_file(
                log_id=deploy_log.id,
                level="INFO",
                event="nginx_stdout",
                message=out,
                step=idx,
            )

        if err:
            _append_stdout(deploy_log, err)
            db.session.commit()
            write_deploy_log_file(
                log_id=deploy_log.id,
                level="WARN" if exit_code == 0 else "ERROR",
                event="nginx_stderr",
                message=err,
                step=idx,
            )

        if exit_code != 0:
            err_msg = err or f"{label} gagal dengan exit code {exit_code}"
            msg_fail = f"[NGINX {idx}/{total}] Gagal (exit {exit_code}): {label}"
            deploy_log.message = msg_fail
            _append_stdout(deploy_log, msg_fail)
            db.session.commit()
            write_deploy_log_file(
                log_id=deploy_log.id,
                level="ERROR",
                event="nginx_step_failed",
                message=msg_fail,
                step=idx,
                exit_code=exit_code,
            )
            return False, exit_code, err_msg

    msg_done = f"[NGINX] Site {site_name} ({server_name_value}) aktif & Nginx berhasil di-reload."
    deploy_log.message = msg_done
    _append_stdout(deploy_log, msg_done)
    db.session.commit()
    write_deploy_log_file(
        log_id=deploy_log.id,
        level="INFO",
        event="nginx_completed",
        message=msg_done,
    )
    return True, 0, ""

def _get_latest_commit_sha(github_link: str, branch: str = "HEAD") -> str | None:
    """Ambil commit SHA terbaru dari link repo GitHub tanpa clone."""
    try:
        result = subprocess.run(
            ["git", "ls-remote", github_link, branch],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        # Format output: "<sha>\tHEAD"
        output = result.stdout.strip()
        if output:
            return output.split()[0]
    except Exception:
        return None
    return None

def _run_deploy_worker(
    app_ctx,
    log_id: str,
    ssh: paramiko.SSHClient,
):
    """
    Worker background:
    1. Menjalankan command deploy secara bertahap via SSH
    2. Daftarkan service systemd (Gunicorn + app.sock)
    3. Konfigurasi & reload Nginx
    """
    try:
        with app_ctx:

            # Inisialisasi ulang session database di thread worker
            deploy_log = db.session.get(DeploymentLog, log_id)
            if not deploy_log:
                return
            command = deploy_log.command
            application_path = deploy_log.application_path
            name_application = application_path.rsplit("/", 1)[-1] if "/" in application_path else application_path
              
            try:
                write_deploy_log_file(
                    log_id=log_id,
                    level="INFO",
                    event="worker_started",
                    message=f"Worker mulai memproses deployment {name_application}.",
                    host=deploy_log.host_vps,
                    user_id=deploy_log.user_id,
                )

                # 1. Menjalankan command deploy secara bertahap via SSH
                ok, exit_code, err_msg, env_keys = _run_command_steps(ssh, deploy_log, command)
                if not ok:
                    deploy_log.status = "failed"
                    deploy_log.exit_code = exit_code
                    deploy_log.error_type = "CommandFailed"
                    deploy_log.error_msg = err_msg[:500]
                    deploy_log.finished_at = datetime.now(timezone.utc)
                    db.session.commit()

                    write_deploy_log_file(
                        log_id=log_id,
                        level="ERROR",
                        event="worker_failed",
                        message=f"Worker gagal memproses {name_application}: {err_msg}",
                        status="failed",
                        exit_code=exit_code,
                    )
                    return

                # 2. Daftarkan service systemd + app.sock
                ok, exit_code, err_msg = _register_systemctl(ssh, deploy_log, name_application)
                if not ok:
                    deploy_log.status = "failed"
                    deploy_log.exit_code = exit_code
                    deploy_log.error_type = "SystemctlFailed"
                    deploy_log.error_msg = err_msg[:500]
                    deploy_log.finished_at = datetime.now(timezone.utc)
                    db.session.commit()

                    write_deploy_log_file(
                        log_id=log_id,
                        level="ERROR",
                        event="worker_failed",
                        message=f"Worker gagal di tahap systemctl ({name_application}): {err_msg}",
                        status="failed",
                        exit_code=exit_code,
                    )
                    return

                # 3. Daftarkan & reload Nginx
                ok, exit_code, err_msg = _register_nginx(ssh, deploy_log, name_application)
                if not ok:
                    deploy_log.status = "failed"
                    deploy_log.exit_code = exit_code
                    deploy_log.error_type = "NginxFailed"
                    deploy_log.error_msg = err_msg[:500]
                    deploy_log.finished_at = datetime.now(timezone.utc)
                    db.session.commit()

                    write_deploy_log_file(
                        log_id=log_id,
                        level="ERROR",
                        event="worker_failed",
                        message=f"Worker gagal di tahap nginx ({name_application}): {err_msg}",
                        status="failed",
                        exit_code=exit_code,
                    )
                    return

                # 4. Buat DeploymentTarget baru di database (jika belum ada)
                latest_sha = _get_latest_commit_sha(deploy_log.repo_github)
                deployment_target = DeploymentTarget(
                    name_application=name_application, 
                    application_path=application_path, 
                    user_id=deploy_log.user_id,
                    username_vps=deploy_log.username_vps,
                    host_vps=deploy_log.host_vps,
                    domain=deploy_log.domain,
                    port=deploy_log.port,
                    env_keys=json.dumps(env_keys) if env_keys else None,
                    commits=[latest_sha] if latest_sha else [],
                    current_index=0,
                    last_updated_at= datetime.now(timezone.utc)
                )
                db.session.add(deployment_target)

                # 5. Berikan tanda sukses pada log dan simpan ke database
                deploy_log.status = "success"
                deploy_log.exit_code = 0
                deploy_log.finished_at = datetime.now(timezone.utc)

                db.session.commit()

                write_deploy_log_file(
                    log_id=log_id,
                    level="INFO",
                    event="worker_finished",
                    message=f"Worker selesai memproses {name_application}.",
                    status="success",
                    exit_code=0,
                )
            except Exception as e:
                deploy_log.status = "failed"
                deploy_log.error_type = type(e).__name__
                deploy_log.error_msg = str(e)[:500]
                deploy_log.finished_at = datetime.now(timezone.utc)
                db.session.commit()

                write_deploy_log_file(
                    log_id=log_id,
                    level="ERROR",
                    event="worker_failed",
                    message=f"Worker gagal: {str(e)}",
                    error_type=type(e).__name__,
                )
    except Exception as e:
        import traceback
        print("[DEPLOY WORKER ERROR]", traceback.format_exc(), flush=True)
        db.session.rollback()

        deploy_log = db.session.get(DeploymentLog, log_id)
        if deploy_log:
            deploy_log.status = "failed"
            deploy_log.error_type = type(e).__name__
            deploy_log.error_msg = str(e)[:500]
            deploy_log.finished_at = datetime.now(timezone.utc)
            db.session.commit()

        write_deploy_log_file(
            log_id=log_id,
            level="ERROR",
            event="worker_failed",
            message=f"Worker gagal: {str(e)}",
            error_type=type(e).__name__,
        )
    finally:
        if ssh:
            ssh.close()

@app.route("/api/deploy_status/<string:log_id>", methods=["GET"])
@login_required
def get_deploy_status(log_id):
    """Endpoint GET untuk polling status & stdout DeploymentLog langsung dari database."""
    deploy_log = DeploymentLog.query.filter_by(
        id=log_id,
    ).first()

    if not deploy_log:
        return jsonify({"status": "error", "log": "DeploymentLog tidak ditemukan."}), 404

    return jsonify({
        "log_id": deploy_log.id,
        "status": deploy_log.status,  # 'running' | 'success' | 'failed'
        "message": deploy_log.message,
        "error_type": deploy_log.error_type,
        "error_msg": deploy_log.error_msg,
        "exit_code": deploy_log.exit_code,
        "log": deploy_log.stdout or "",
    }), 200

def _parse_env_content(raw: str) -> tuple[dict[str, str], list[str]]:
    """Parse teks .env (KEY=VALUE) dan mengembalikan dict serta daftar nama key."""
    env_dict: dict[str, str] = {}
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key:
            env_dict[key] = val
    return env_dict, list(env_dict.keys())

def _run_update_worker(
    app_ctx,
    log_id: str,
    target_id: str,
    ssh: paramiko.SSHClient,
    update_mode: str,
    env_dict: dict[str, str],
):
    """
    Worker background untuk update target:
    - mode 'version': git pull -> (opsional) update .env -> restart service / reload nginx
    - mode 'env':     update/upsert .env -> restart service / reload nginx
    """
    try:
        with app_ctx:
            deploy_log = db.session.get(DeploymentLog, log_id)
            target = db.session.get(DeploymentTarget, target_id)
            if not deploy_log or not target:
                return

            app_path = target.application_path.rstrip("/")
            service_name = target.name_application

            try:
                write_deploy_log_file(
                    log_id=log_id,
                    level="INFO",
                    event="update_worker_started",
                    message=f"Mulai {update_mode} update untuk {service_name}.",
                    host=deploy_log.host_vps,
                    user_id=deploy_log.user_id,
                    update_mode=update_mode,
                )

                commands: list[tuple[str, str]] = []

                # 1. Jika update versi: tarik commit terbaru dari GitHub
                if update_mode == "version":
                    commands.append((
                        "Git pull versi terbaru",
                        f"cd {shlex.quote(app_path)} && git pull --ff-only"
                    ))

                # 2. Jika ada input .env (wajib di mode env, opsional di mode version)
                if env_dict:
                    env_file = f"{app_path}/.env"
                    py_upsert = (
                        "import os\n"
                        f"path = {env_file!r}\n"
                        f"updates = {env_dict!r}\n"
                        "lines = []\n"
                        "seen = set()\n"
                        "if os.path.exists(path):\n"
                        "    with open(path, 'r', encoding='utf-8') as f:\n"
                        "        for raw in f:\n"
                        "            stripped = raw.strip()\n"
                        "            if stripped and not stripped.startswith('#') and '=' in stripped:\n"
                        "                k = stripped.split('=', 1)[0].strip()\n"
                        "                if k in updates:\n"
                        "                    lines.append(f'{k}={updates[k]}\\n')\n"
                        "                    seen.add(k)\n"
                        "                    continue\n"
                        "            lines.append(raw if raw.endswith('\\n') else raw + '\\n')\n"
                        "for k, v in updates.items():\n"
                        "    if k not in seen:\n"
                        "        lines.append(f'{k}={v}\\n')\n"
                        "with open(path, 'w', encoding='utf-8') as f:\n"
                        "    f.writelines(lines)\n"
                        "print('Updated keys:', ', '.join(updates.keys()))\n"
                    )
                    commands.append((
                        "Update file .env",
                        f"python3 -c {shlex.quote(py_upsert)}"
                    ))

                # 3. Restart service sesuai stack
                commands.append((
                    f"Restart service {service_name}",
                    f"systemctl restart {shlex.quote(service_name)}"
                ))
                commands.append((
                    f"Cek status service {service_name}",
                    f"systemctl status {shlex.quote(service_name)} --no-pager"
                ))

                total = len(commands)
                for idx, (label, cmd) in enumerate(commands, start=1):
                    msg_start = f"[UPDATE {idx}/{total}] {label}..."
                    deploy_log.message = msg_start
                    _append_stdout(deploy_log, msg_start)
                    db.session.commit()

                    write_deploy_log_file(
                        log_id=log_id,
                        level="INFO",
                        event="update_step_started",
                        message=msg_start,
                        step=idx,
                        total_steps=total,
                    )

                    stdin, stdout, stderr = ssh.exec_command(cmd, timeout=180)
                    stdin.close()

                    out = stdout.read().decode("utf-8", errors="replace").strip()
                    err = stderr.read().decode("utf-8", errors="replace").strip()
                    exit_code = stdout.channel.recv_exit_status()

                    if out:
                        _append_stdout(deploy_log, out)
                        db.session.commit()
                        write_deploy_log_file(
                            log_id=log_id,
                            level="INFO",
                            event="update_stdout",
                            message=out,
                            step=idx,
                        )

                    if err:
                        _append_stdout(deploy_log, err)
                        db.session.commit()
                        write_deploy_log_file(
                            log_id=log_id,
                            level="WARN" if exit_code == 0 else "ERROR",
                            event="update_stderr",
                            message=err,
                            step=idx,
                        )

                    if exit_code != 0:
                        err_msg = err or f"{label} gagal dengan exit code {exit_code}"
                        deploy_log.status = "failed"
                        deploy_log.exit_code = exit_code
                        deploy_log.error_type = "UpdateStepFailed"
                        deploy_log.error_msg = err_msg[:500]
                        deploy_log.message = f"[UPDATE {idx}/{total}] Gagal: {label}"
                        deploy_log.finished_at = datetime.now(timezone.utc)
                        db.session.commit()

                        write_deploy_log_file(
                            log_id=log_id,
                            level="ERROR",
                            event="update_worker_failed",
                            message=f"Update gagal di tahap '{label}': {err_msg}",
                            status="failed",
                            exit_code=exit_code,
                        )
                        return

                # 4. Ambil commit SHA terbaru jika mode version
                if update_mode == "version":
                    stdin, stdout, _ = ssh.exec_command(
                        f"cd {shlex.quote(app_path)} && git rev-parse HEAD",
                        timeout=30,
                    )
                    stdin.close()
                    new_sha = stdout.read().decode("utf-8", errors="replace").strip()
                    if new_sha:
                        commits = list(target.commits or [])
                        if new_sha not in commits:
                            commits.append(new_sha)
                        target.commits = commits
                        target.current_index = commits.index(new_sha)

                # 5. Gabungkan env_keys lama + baru (tanpa menyimpan value!)
                if env_dict:
                    try:
                        existing_keys = json.loads(target.env_keys) if target.env_keys else []
                    except Exception:
                        existing_keys = []
                    merged_keys = list(dict.fromkeys(list(existing_keys) + list(env_dict.keys())))
                    target.env_keys = json.dumps(merged_keys)
                    deploy_log.env_keys = json.dumps(list(env_dict.keys()))

                now_utc = datetime.now(timezone.utc)
                target.host_vps = deploy_log.host_vps
                target.username_vps = deploy_log.username_vps
                target.last_updated_at = now_utc

                deploy_log.status = "success"
                deploy_log.exit_code = 0
                deploy_log.message = f"Update ({update_mode}) untuk {service_name} selesai."
                deploy_log.finished_at = now_utc
                db.session.commit()

                write_deploy_log_file(
                    log_id=log_id,
                    level="INFO",
                    event="update_worker_finished",
                    message=deploy_log.message,
                    status="success",
                    exit_code=0,
                    update_mode=update_mode,
                )

            except Exception as e:
                db.session.rollback()
                deploy_log = db.session.get(DeploymentLog, log_id)
                if deploy_log:
                    deploy_log.status = "failed"
                    deploy_log.error_type = type(e).__name__
                    deploy_log.error_msg = str(e)[:500]
                    deploy_log.finished_at = datetime.now(timezone.utc)
                    db.session.commit()

                write_deploy_log_file(
                    log_id=log_id,
                    level="ERROR",
                    event="update_worker_failed",
                    message=f"Update worker error: {str(e)}",
                    error_type=type(e).__name__,
                )
    finally:
        if ssh:
            ssh.close()

@app.route('/update-target/<string:id>', methods=['POST'])
@login_required
def update_target(id):
    target = DeploymentTarget.query.get_or_404(id)

    # Validasi kepemilikan
    if current_user.role != 'admin' and target.user_id != current_user.id:
        write_deploy_log_file(
            log_id=f"update-denied-{id}",
            level="WARN",
            event="update_target_denied",
            message=f"Akses ditolak saat mencoba update target '{target.name_application}'.",
            user_id=current_user.id,
        )
        flash('Akses ditolak! Anda tidak diizinkan memperbarui aplikasi ini.', 'error')
        return redirect(url_for('dashboard'))

    update_mode = (request.form.get('update_mode') or 'version').strip()
    host_vps = (request.form.get('host_vps') or '').strip()
    username_vps = (request.form.get('username_vps') or '').strip()
    password_vps = request.form.get('password_vps') or ''
    port_vps_raw = (request.form.get('port_vps') or '22').strip()
    env_content = request.form.get('env_content') or ''

    if update_mode not in ('version', 'env'):
        flash('Mode update tidak valid.', 'error')
        return redirect(url_for('dashboard'))

    if not host_vps or not username_vps or not password_vps:
        flash('Host, username, dan password VPS wajib diisi.', 'error')
        return redirect(url_for('dashboard'))

    try:
        port_vps = int(port_vps_raw)
        if not (1 <= port_vps <= 65535):
            raise ValueError
    except ValueError:
        flash('Port SSH VPS harus berupa angka antara 1–65535.', 'error')
        return redirect(url_for('dashboard'))

    env_dict, env_keys = _parse_env_content(env_content)
    if update_mode == 'env' and not env_dict:
        flash('Mode Update Env membutuhkan minimal satu pasangan KEY=VALUE.', 'error')
        return redirect(url_for('dashboard'))

    # Ambil repo_github dari log deploy terakhir target ini (wajib nullable=False di DeploymentLog)
    last_log = (
        DeploymentLog.query.filter_by(target_id=target.id)
        .order_by(DeploymentLog.started_at.desc())
        .first()
    )
    repo_github = last_log.repo_github if last_log else '-'

    command_summary = (
        f"update_mode={update_mode}; "
        + (f"git pull ({target.application_path}); " if update_mode == 'version' else "")
        + (f"update_env_keys={env_keys}; " if env_keys else "")
        + f"restart {target.name_application}"
    )

    deploy_log = DeploymentLog(
        user_id=current_user.id,
        target_id=target.id,
        username_vps=username_vps,
        host_vps=host_vps,
        status='running',
        action='update',
        command=command_summary,
        application_path=target.application_path,
        repo_github=repo_github,
        domain=target.domain,
        port=target.port,
        env_keys=json.dumps(env_keys) if env_keys else None,
        message=f"Menghubungkan SSH ke {username_vps}@{host_vps}:{port_vps}...",
        started_at=datetime.now(timezone.utc),
    )
    db.session.add(deploy_log)
    db.session.commit()

    write_deploy_log_file(
        log_id=deploy_log.id,
        level="INFO",
        event="update_requested",
        message=f"Permintaan update ({update_mode}) diterima untuk {target.name_application}.",
        user_id=current_user.id,
        target_id=target.id,
        host=host_vps,
        env_keys=env_keys,
    )

    # Koneksi SSH terlebih dahulu agar error auth langsung terlihat user
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect(
            hostname=host_vps,
            port=port_vps,
            username=username_vps,
            password=password_vps,
            timeout=15,
        )
    except Exception as e:
        deploy_log.status = 'failed'
        deploy_log.error_type = type(e).__name__
        deploy_log.error_msg = str(e)[:500]
        deploy_log.finished_at = datetime.now(timezone.utc)
        db.session.commit()

        write_deploy_log_file(
            log_id=deploy_log.id,
            level="ERROR",
            event="update_ssh_failed",
            message=f"Gagal koneksi SSH saat update {target.name_application}: {str(e)}",
            error_type=type(e).__name__,
            host=host_vps,
        )
        flash(f'Gagal terhubung ke VPS ({host_vps}): {e}', 'error')
        return redirect(url_for('dashboard'))

    # Jalankan update di thread background
    worker = threading.Thread(
        target=_run_update_worker,
        args=(app.app_context(), deploy_log.id, target.id, ssh, update_mode, env_dict),
        daemon=True,
    )
    worker.start()

    flash(
        f'Proses update ({update_mode}) untuk "{target.name_application}" sedang berjalan. '
        f'Pantau progresnya di bagian Deployment Running.',
        'success',
    )
    return redirect(url_for('dashboard'))

def _run_rollback_worker(
    app_ctx,
    log_id: str,
    target_id: str,
    ssh: paramiko.SSHClient,
    commit_index: int,
    target_sha: str,
):
    """
    Worker background untuk rollback target:
    1. git checkout <target_sha>
    2. Restart service systemd (atau clear cache & reload Nginx untuk Laravel)
    3. Update current_index & last_updated_at di DeploymentTarget
    """
    try:
        with app_ctx:
            deploy_log = db.session.get(DeploymentLog, log_id)
            target = db.session.get(DeploymentTarget, target_id)
            if not deploy_log or not target:
                return

            app_path = target.application_path.rstrip("/")
            service_name = target.name_application

            try:
                write_deploy_log_file(
                    log_id=log_id,
                    level="INFO",
                    event="rollback_worker_started",
                    message=f"Mulai rollback {service_name} ke commit {target_sha[:7]} (index {commit_index}).",
                    host=deploy_log.host_vps,
                    user_id=deploy_log.user_id,
                    commit_sha=target_sha,
                    commit_index=commit_index,
                )

                commands: list[tuple[str, str]] = [
                    (
                        f"Checkout commit {target_sha[:7]}",
                        f"cd {shlex.quote(app_path)} && git checkout {shlex.quote(target_sha)}"
                    ),
                ]

                commands.append((
                    f"Restart service {service_name}",
                    f"systemctl restart {shlex.quote(service_name)}"
                ))
                commands.append((
                    f"Cek status service {service_name}",
                    f"systemctl status {shlex.quote(service_name)} --no-pager"
                ))

                total = len(commands)
                for idx, (label, cmd) in enumerate(commands, start=1):
                    msg_start = f"[ROLLBACK {idx}/{total}] {label}..."
                    deploy_log.message = msg_start
                    _append_stdout(deploy_log, msg_start)
                    db.session.commit()

                    write_deploy_log_file(
                        log_id=log_id,
                        level="INFO",
                        event="rollback_step_started",
                        message=msg_start,
                        step=idx,
                        total_steps=total,
                    )

                    stdin, stdout, stderr = ssh.exec_command(cmd, timeout=180)
                    stdin.close()

                    out = stdout.read().decode("utf-8", errors="replace").strip()
                    err = stderr.read().decode("utf-8", errors="replace").strip()
                    exit_code = stdout.channel.recv_exit_status()

                    if out:
                        _append_stdout(deploy_log, out)
                        db.session.commit()
                        write_deploy_log_file(
                            log_id=log_id,
                            level="INFO",
                            event="rollback_stdout",
                            message=out,
                            step=idx,
                        )

                    if err:
                        _append_stdout(deploy_log, err)
                        db.session.commit()
                        write_deploy_log_file(
                            log_id=log_id,
                            level="WARN" if exit_code == 0 else "ERROR",
                            event="rollback_stderr",
                            message=err,
                            step=idx,
                        )

                    if exit_code != 0:
                        err_msg = err or f"{label} gagal dengan exit code {exit_code}"
                        deploy_log.status = "failed"
                        deploy_log.exit_code = exit_code
                        deploy_log.error_type = "RollbackStepFailed"
                        deploy_log.error_msg = err_msg[:500]
                        deploy_log.message = f"[ROLLBACK {idx}/{total}] Gagal: {label}"
                        deploy_log.finished_at = datetime.now(timezone.utc)
                        db.session.commit()

                        write_deploy_log_file(
                            log_id=log_id,
                            level="ERROR",
                            event="rollback_worker_failed",
                            message=f"Rollback gagal di tahap '{label}': {err_msg}",
                            status="failed",
                            exit_code=exit_code,
                        )
                        return

                now_utc = datetime.now(timezone.utc)
                target.current_index = commit_index
                target.host_vps = deploy_log.host_vps
                target.username_vps = deploy_log.username_vps
                target.last_updated_at = now_utc

                deploy_log.status = "success"
                deploy_log.exit_code = 0
                deploy_log.message = f"Rollback {service_name} ke v{commit_index + 1} ({target_sha[:7]}) selesai."
                deploy_log.finished_at = now_utc
                db.session.commit()

                write_deploy_log_file(
                    log_id=log_id,
                    level="INFO",
                    event="rollback_worker_finished",
                    message=deploy_log.message,
                    status="success",
                    exit_code=0,
                    commit_sha=target_sha,
                    commit_index=commit_index,
                )

            except Exception as e:
                db.session.rollback()
                deploy_log = db.session.get(DeploymentLog, log_id)
                if deploy_log:
                    deploy_log.status = "failed"
                    deploy_log.error_type = type(e).__name__
                    deploy_log.error_msg = str(e)[:500]
                    deploy_log.finished_at = datetime.now(timezone.utc)
                    db.session.commit()

                write_deploy_log_file(
                    log_id=log_id,
                    level="ERROR",
                    event="rollback_worker_failed",
                    message=f"Rollback worker error: {str(e)}",
                    error_type=type(e).__name__,
                )
    finally:
        if ssh:
            ssh.close()

@app.route('/rollback-target/<string:id>', methods=['POST'])
@login_required
def rollback_target(id):
    target = DeploymentTarget.query.get_or_404(id)

    # Validasi kepemilikan
    if current_user.role != 'admin' and target.user_id != current_user.id:
        write_deploy_log_file(
            log_id=f"rollback-denied-{id}",
            level="WARN",
            event="rollback_target_denied",
            message=f"Akses ditolak saat mencoba rollback target '{target.name_application}'.",
            user_id=current_user.id,
        )
        flash('Akses ditolak! Anda tidak diizinkan melakukan rollback aplikasi ini.', 'error')
        return redirect(url_for('dashboard'))

    commits = list(target.commits or [])
    commit_index_raw = (request.form.get('commit_index') or '').strip()
    host_vps = (request.form.get('host_vps') or '').strip()
    username_vps = (request.form.get('username_vps') or '').strip()
    password_vps = request.form.get('password_vps') or ''
    port_vps_raw = (request.form.get('port_vps') or '22').strip()

    try:
        commit_index = int(commit_index_raw)
        if not (0 <= commit_index < len(commits)):
            raise ValueError
    except ValueError:
        flash('Versi commit tujuan rollback tidak valid.', 'error')
        return redirect(url_for('dashboard'))

    if commit_index == target.current_index:
        flash('Versi yang dipilih sudah aktif saat ini.', 'error')
        return redirect(url_for('dashboard'))

    if not host_vps or not username_vps or not password_vps:
        flash('Host, username, dan password VPS wajib diisi.', 'error')
        return redirect(url_for('dashboard'))

    try:
        port_vps = int(port_vps_raw)
        if not (1 <= port_vps <= 65535):
            raise ValueError
    except ValueError:
        flash('Port SSH VPS harus berupa angka antara 1–65535.', 'error')
        return redirect(url_for('dashboard'))

    target_sha = commits[commit_index]

    last_log = (
        DeploymentLog.query.filter_by(target_id=target.id)
        .order_by(DeploymentLog.started_at.desc())
        .first()
    )
    repo_github = last_log.repo_github if last_log else '-'

    command_summary = (
        f"git checkout {target_sha} ({target.application_path}); "
        f"restart {target.name_application}"
    )

    deploy_log = DeploymentLog(
        user_id=current_user.id,
        target_id=target.id,
        username_vps=username_vps,
        host_vps=host_vps,
        status='running',
        action='rollback',
        command=command_summary,
        application_path=target.application_path,
        repo_github=repo_github,
        domain=target.domain,
        port=target.port,
        env_keys=target.env_keys,
        message=f"Menghubungkan SSH ke {username_vps}@{host_vps}:{port_vps} untuk rollback ke {target_sha[:7]}...",
        started_at=datetime.now(timezone.utc),
    )
    db.session.add(deploy_log)
    db.session.commit()

    write_deploy_log_file(
        log_id=deploy_log.id,
        level="INFO",
        event="rollback_requested",
        message=f"Permintaan rollback diterima untuk {target.name_application} ke v{commit_index + 1} ({target_sha[:7]}).",
        user_id=current_user.id,
        target_id=target.id,
        host=host_vps,
        commit_sha=target_sha,
        commit_index=commit_index,
    )

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh.connect(
            hostname=host_vps,
            port=port_vps,
            username=username_vps,
            password=password_vps,
            timeout=15,
        )
    except Exception as e:
        deploy_log.status = 'failed'
        deploy_log.error_type = type(e).__name__
        deploy_log.error_msg = str(e)[:500]
        deploy_log.finished_at = datetime.now(timezone.utc)
        db.session.commit()

        write_deploy_log_file(
            log_id=deploy_log.id,
            level="ERROR",
            event="rollback_ssh_failed",
            message=f"Gagal koneksi SSH saat rollback {target.name_application}: {str(e)}",
            error_type=type(e).__name__,
            host=host_vps,
        )
        flash(f'Gagal terhubung ke VPS ({host_vps}): {e}', 'error')
        return redirect(url_for('dashboard'))

    worker = threading.Thread(
        target=_run_rollback_worker,
        args=(app.app_context(), deploy_log.id, target.id, ssh, commit_index, target_sha),
        daemon=True,
    )
    worker.start()

    flash(
        f'Proses rollback "{target.name_application}" ke v{commit_index + 1} ({target_sha[:7]}) sedang berjalan. '
        f'Pantau progresnya di bagian Deployment Running.',
        'success',
    )
    return redirect(url_for('dashboard'))

# --- RUTE MANAJEMEN TEMPLATE ---
@app.route('/manage-templates', methods=['GET', 'POST'])
@login_required
def manage_templates():
    if request.method == 'POST':
        technology = (request.form.get('technology') or '').strip()
        default_command = (request.form.get('default_command') or '').strip()
        default_application_path = (request.form.get('default_application_path') or '').strip()

        is_global = (current_user.role == 'admin' and request.form.get('is_global') == 'on')

        if technology and default_command and default_application_path:
            new_template = Template(
                technology=technology,
                default_command=default_command,
                default_application_path=default_application_path,
                is_global=is_global,
                user_id=None if is_global else current_user.id
            )
            db.session.add(new_template)
            db.session.commit()

            write_deploy_log_file(
                log_id=f"template-{new_template.id}",
                level="INFO",
                event="template_created",
                message=f"Template '{technology}' berhasil ditambahkan.",
                user_id=current_user.id,
                is_global=is_global,
            )
            flash('Template baru berhasil ditambahkan!', 'success')
        else:
            write_deploy_log_file(
                log_id="template-validation",
                level="WARN",
                event="template_create_failed",
                message="Gagal menambah template: field wajib ada yang kosong.",
                user_id=current_user.id,
            )
            flash('Gagal! Nama teknologi, default command, dan application path tidak boleh kosong.', 'error')

        return redirect(url_for('manage_templates'))

    if current_user.role == 'admin':
        templates = Template.query.all()
    else:
        templates = Template.query.filter(
            or_(Template.user_id == current_user.id, Template.is_global.is_(True))
        ).all()

    return render_template('manage_template.html', templates=templates)


# --- RUTE UNTUK MENGEDIT TEMPLATE ---
@app.route('/edit-template/<string:id>', methods=['POST'])
@login_required
def edit_template(id):
    template = Template.query.get_or_404(id)

    # Validasi Keamanan: Hanya Admin atau Pembuat Template yang boleh mengedit
    if current_user.role == 'admin' or template.user_id == current_user.id:
        template.technology = (request.form.get('technology') or '').strip()
        template.default_command = (request.form.get('default_command') or '').strip()
        template.default_application_path = (request.form.get('default_application_path') or '').strip()

        # Cek checkbox global (Hanya Admin)
        if current_user.role == 'admin':
            template.is_global = (request.form.get('is_global') == 'on')

        db.session.commit()
        write_deploy_log_file(
            log_id=f"template-{template.id}",
            level="INFO",
            event="template_updated",
            message=f"Template '{template.technology}' berhasil diperbarui.",
            user_id=current_user.id,
            is_global=template.is_global,
        )
        flash('Template berhasil diperbarui!', 'success')
    else:
        write_deploy_log_file(
            log_id=f"template-{template.id}",
            level="WARN",
            event="template_update_denied",
            message=f"Akses ditolak saat mencoba mengedit template '{template.technology}'.",
            user_id=current_user.id,
        )
        flash('Akses ditolak! Anda tidak diizinkan mengedit template ini.', 'error')

    return redirect(url_for('manage_templates'))


# --- RUTE UNTUK MENGHAPUS TEMPLATE ---
@app.route('/delete-template/<string:id>', methods=['POST'])
@login_required
def delete_template(id):
    template = Template.query.get_or_404(id)

    # Validasi Keamanan: Admin bisa hapus apapun, User hanya bisa hapus miliknya sendiri
    if current_user.role == 'admin' or template.user_id == current_user.id:
        template_name = template.technology
        template_id = template.id
        db.session.delete(template)
        db.session.commit()

        write_deploy_log_file(
            log_id=f"template-{template_id}",
            level="INFO",
            event="template_deleted",
            message=f"Template '{template_name}' berhasil dihapus.",
            user_id=current_user.id,
        )
        flash('Template berhasil dihapus!', 'success')
    else:
        write_deploy_log_file(
            log_id=f"template-{template.id}",
            level="WARN",
            event="template_delete_denied",
            message=f"Akses ditolak saat mencoba menghapus template '{template.technology}'.",
            user_id=current_user.id,
        )
        flash('Akses ditolak! Anda tidak bisa menghapus template ini.', 'error')

    return redirect(url_for('manage_templates'))


# --- RUTE MANAJEMEN USER (KHUSUS ADMIN) ---
@app.route('/manage-users', methods=['GET', 'POST'])
@login_required
def manage_users():
    # Keamanan Ganda: Cek apakah yang akses benar-benar admin
    if current_user.role != 'admin':
        write_deploy_log_file(
            log_id="auth-manage-users",
            level="WARN",
            event="manage_users_denied",
            message="User non-admin mencoba mengakses halaman manage-users.",
            user_id=current_user.id,
        )
        flash('Akses Ditolak! Halaman ini hanya untuk Administrator.', 'error')
        return redirect(url_for('deployment'))

    # Jika Admin mengirim form (Tambah User Baru)
    if request.method == 'POST':
        new_username = (request.form.get('username') or '').strip()
        new_password = request.form.get('password') or ''
        new_role = request.form.get('role', 'user')  # Default 'user'

        # Cek apakah username sudah ada di database
        user_exists = User.query.filter_by(username=new_username).first()

        if user_exists:
            write_deploy_log_file(
                log_id="user-create",
                level="WARN",
                event="user_create_failed",
                message=f"Gagal menambah user: username '{new_username}' sudah digunakan.",
                user_id=current_user.id,
            )
            flash(f'Gagal! Username "{new_username}" sudah digunakan.', 'error')
        elif not new_username or not new_password:
            write_deploy_log_file(
                log_id="user-create",
                level="WARN",
                event="user_create_failed",
                message="Gagal menambah user: username atau password kosong.",
                user_id=current_user.id,
            )
            flash('Gagal! Username dan password harus diisi.', 'error')
        else:
            # Enkripsi sandi sebelum disimpan
            hashed_pw = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
            new_user = User(username=new_username, password_hash=hashed_pw, role=new_role)
            db.session.add(new_user)
            db.session.commit()

            write_deploy_log_file(
                log_id=f"user-{new_user.id}",
                level="INFO",
                event="user_created",
                message=f"Akun baru '{new_username}' (role: {new_role}) berhasil ditambahkan.",
                user_id=current_user.id,
                target_user_id=new_user.id,
            )
            flash(f'Berhasil! Akun baru "{new_username}" telah ditambahkan.', 'success')

        return redirect(url_for('manage_users'))

    users = User.query.all()
    return render_template('manage_users.html', users=users)


# --- RUTE HAPUS USER ---
@app.route('/delete-user/<string:id>', methods=['POST'])
@login_required
def delete_user(id):
    if current_user.role != 'admin':
        write_deploy_log_file(
            log_id=f"user-{id}",
            level="WARN",
            event="user_delete_denied",
            message="User non-admin mencoba menghapus user.",
            user_id=current_user.id,
        )
        flash('Akses Ditolak!', 'error')
        return redirect(url_for('deployment'))

    user_to_delete = User.query.get_or_404(id)

    # Proteksi: Admin tidak boleh menghapus akunnya sendiri
    if user_to_delete.id == current_user.id:
        write_deploy_log_file(
            log_id=f"user-{user_to_delete.id}",
            level="WARN",
            event="user_delete_self_blocked",
            message="Admin mencoba menghapus akunnya sendiri.",
            user_id=current_user.id,
        )
        flash('Anda tidak dapat menghapus akun Anda sendiri!', 'error')
    else:
        deleted_username = user_to_delete.username
        deleted_id = user_to_delete.id
        Template.query.filter_by(user_id=deleted_id).delete()

        db.session.delete(user_to_delete)
        db.session.commit()

        write_deploy_log_file(
            log_id=f"user-{deleted_id}",
            level="INFO",
            event="user_deleted",
            message=f"Akun '{deleted_username}' beserta template miliknya berhasil dihapus.",
            user_id=current_user.id,
            target_user_id=deleted_id,
        )
        flash(f'Akun "{deleted_username}" berhasil dihapus.', 'success')

    return redirect(url_for('manage_users'))

@app.route('/feedbacks', methods=['GET', 'POST'])
@login_required
def kirim_feedback():
    if request.method == 'POST':
        feedback_type = (request.form.get('type') or '').strip().lower()
        message = (request.form.get('message') or '').strip()

        if feedback_type not in ('bug', 'saran') or not message:
            write_deploy_log_file(
                log_id="feedback-validation",
                level="WARN",
                event="feedback_failed",
                message="Gagal mengirim feedback: jenis tidak valid atau pesan kosong.",
                user_id=current_user.id,
            )
            flash('Gagal! Pilih jenis laporan (bug/saran) dan isi pesan dengan lengkap.', 'error')
            return redirect(url_for('kirim_feedback'))

        baru_feedback = Feedback(
            user_id=current_user.id,
            type=feedback_type,
            message=message,
            status='open',
        )
        db.session.add(baru_feedback)
        db.session.commit()

        write_deploy_log_file(
            log_id=f"feedback-{baru_feedback.id}",
            level="INFO",
            event="feedback_created",
            message=f"Feedback baru diterima (type: {feedback_type}).",
            user_id=current_user.id,
        )
        flash('Terima kasih! Laporan/saran Anda berhasil dikirim.', 'success')
        return redirect(url_for('kirim_feedback'))

    # Urutkan dari terbaru ke terlama (admin melihat semua, user melihat miliknya saja)
    if current_user.role == 'admin':
        feedbacks = Feedback.query.order_by(Feedback.date.desc(), Feedback.id.desc()).all()
    else:
        feedbacks = (
            Feedback.query.filter_by(user_id=current_user.id)
            .order_by(Feedback.date.desc(), Feedback.id.desc())
            .all()
        )

    return render_template('kirim_feedback.html', feedbacks=feedbacks)


# --- RUTE UPDATE DATA PENGGUNA (KHUSUS ADMIN) ---
@app.route('/update-user/<int:user_id>', methods=['POST'])
@login_required
def update_user(user_id):
    # Proteksi ganda: Pastikan hanya admin yang bisa mengeksekusi
    if current_user.role != 'admin':
        flash('Akses Ditolak! Anda tidak memiliki izin untuk mengubah data.', 'error')
        return redirect(url_for('deployment'))

    # Ambil data user dari database berdasarkan ID
    user = User.query.get_or_404(user_id)

    # Mencegah admin mengedit akunnya sendiri melalui rute ini (demi keamanan sesi)
    if user.id == current_user.id:
        flash('Untuk keamanan, ubah profil Anda melalui menu pengaturan akun.', 'error')
        return redirect(url_for('manage_users'))  # Sesuaikan dengan nama fungsi rute manajemen Anda

    # Ambil data dari form input modal
    username_baru = request.form.get('username').strip()
    role_baru = request.form.get('role')
    password_baru = request.form.get('password')

    # Validasi: Cek apakah username baru kembar dengan user lain di database
    username_exist = User.query.filter(User.username == username_baru, User.id != user_id).first()
    if username_exist:
        flash(f'Gagal! Username "{username_baru}" sudah digunakan oleh orang lain.', 'error')
        return redirect(request.referrer or url_for('deployment'))

    try:
        # 1. Update data dasar
        user.username = username_baru
        user.role = role_baru

        # 2. Update password HANYA JIKA kolom password diisi oleh admin
        if password_baru and password_baru.strip() != '':
            user.password_hash = generate_password_hash(password_baru)
            flash(f'Data akun {user.username} dan password berhasil diperbarui!', 'success')
        else:
            flash(f'Data akun {user.username} berhasil diperbarui (Tanpa ganti password).', 'success')

        # Simpan perubahan ke database SQLite
        db.session.commit()

    except Exception as e:
        db.session.rollback()
        flash(f'Terjadi kesalahan sistem saat memperbarui data: {str(e)}', 'error')

    return redirect(request.referrer or url_for('deployment'))

def init_database():
    # 1. Buka konteks aplikasi agar bisa berinteraksi dengan database
    with app.app_context():
        # 2. Buat file SQLite dan tabel-tabelnya jika belum ada
        db.create_all()

        # 3. Cek apakah tabel User masih kosong
        if not User.query.first():
            print("Database kosong terdeteksi. Memulai proses seeding...")

            # 1. Buat password hash (Sandi: 123)
            hashed_pw = bcrypt.hashpw(b'123', bcrypt.gensalt()).decode('utf-8')

            # 2. Buat User Admin
            id_admin = str(uuid6.uuid7())
            admin = User(username='admin', password_hash=hashed_pw, role='admin', id=id_admin)
            db.session.add(admin)

            # 5. Buat Template Global
            templates = [
                Template(
                    technology='Python Flask (Gunicorn)',
                    default_command=(
                        'if [ -d {application_path}/.git ]; then echo "Folder sudah ada, menjalankan git pull..."; git -C {application_path} pull --ff-only; else mkdir -p {application_path}; git clone {github_link} {application_path}; fi && '
                        'cd {application_path} && '
                        '{env} '
                        'sudo apt update && '
                        'sudo apt install -y python3-pip python3-venv nginx && '
                        'python3 -m venv venv && '
                        'source venv/bin/activate && '
                        'pip install -r requirements.txt && '
                        'pip install gunicorn && '
                        'rm -rf gunicorn.conf.py && '
                        'sudo ufw allow 80 && '
                        'sudo ufw allow 443 && '
                        'sudo ufw allow {port} && '
                        'sudo ufw allow 22'
                    ),
                    default_application_path='/deployin/flask/{name_application}',
                    is_global=True,
                    user_id=id_admin
                ),
            ]

            db.session.add_all(templates)

            # 6. Simpan semua data sekaligus ke database
            db.session.commit()
        else:
            print("Database sudah berisi data. Melewati proses seeding.")

init_database()

if os.environ.get("LOKI_URL") and os.environ.get("LOKI_API_KEY"):
    loki_shipper = LokiFileShipper(
        log_file="logs/deploy.log",  # sesuaikan path file write_deploy_log_file kamu
        loki_url=os.environ.get("LOKI_URL"), # type: ignore
        username=os.environ.get("LOKI_USER"),
        password=os.environ.get("LOKI_API_KEY"),
        labels={"job": "Deployin", "env": "production"},
    )
    loki_shipper.start()


# --- JALANKAN APLIKASI & AUTO SETUP DATABASE ---
if __name__ == '__main__':

    # 4. Jalankan server Flask
    app.run(debug=True, port=8001)
