<div align="center">

# DeployIn

**Automated VPS Deployment & Real-Time Observability Platform**

Deploy aplikasi dari repositori GitHub ke VPS sendiri secara otomatis — lengkap dengan konfigurasi **systemd**, **Nginx reverse proxy**, manajemen `.env` aman, **update & rollback**, serta integrasi **Grafana Cloud Loki**.

[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)
[![Live Demo](https://img.shields.io/badge/Live_Demo-deployin.tebaslahandev.my.id-0ea5e9?style=for-the-badge&logo=google-chrome&logoColor=white)](http://deployin.tebaslahandev.my.id)
[![GitHub](https://img.shields.io/badge/GitHub-AbilFadliAhmad%2FDeployIn-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/AbilFadliAhmad/DeployIn)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-SQLAlchemy-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Grafana Loki](https://img.shields.io/badge/Observability-Grafana_Cloud_Loki-F46800?style=for-the-badge&logo=grafana&logoColor=white)](https://grafana.com/)

</div>

---

## Ringkasan

**DeployIn v1** adalah aplikasi web untuk mengotomatisasi proses deployment ke VPS Linux langsung dari satu dashboard — **tanpa perlu menghubungkan akun GitHub (OAuth)** dan **tanpa konfigurasi server manual** berulang kali. Cukup tempel URL repositori, masukkan kredensial SSH VPS, dan biarkan worker di latar belakang menangani sisanya.

---

## Fitur Utama

* **Deploy Otomatis Berbasis URL Repo:** Cukup masukkan link GitHub dan akses SSH VPS. Sistem otomatis melakukan `git clone` (atau `git pull` jika folder `.git` sudah ada), membuat virtual environment (`venv`), menginstal dependencies, dan menjalankan aplikasi.
* **Auto-Config `systemd` & Nginx:** Mendaftarkan service `systemd` agar aplikasi berjalan persisten di background dan mengonfigurasi Nginx reverse proxy (mendukung **Unix Socket `app.sock`** maupun port lokal) serta validasi `nginx -t` sebelum reload.
* **Fleksibel Domain atau Port:** Pilih salah satu mode akses — menggunakan **domain** khusus atau langsung melalui **port** lokal VPS (dilengkapi proteksi port kritis sistem).
* **Update & Rollback Versi:** Tarik versi terbaru, perbarui variabel `.env`, atau lakukan **rollback** ke indeks commit sebelumnya langsung dari kartu aplikasi aktif di dashboard.
* **Keamanan Kredensial & Sensor `.env`:** Nilai rahasia di file `.env` tidak pernah disimpan di database maupun dicetak di log terminal (hanya menyimpan nama key-nya saja). Autentikasi pengguna menggunakan hashing `bcrypt` dengan standar validasi password ketat.
* **Deteksi Duplikasi Target:** Mendeteksi otomatis jika kombinasi `application_path` dan `host_vps` sudah terdaftar di database atau sudah ada secara fisik di VPS, lalu menawarkan konfirmasi update via modal.
* **Centralized Logging & Alerting (Tanpa Docker):** Menggunakan thread kustom **`LokiFileShipper`** yang melakukan *tailing* file log secara asinkron ke **Grafana Cloud Loki**, lengkap dengan aturan **threshold-based error alerting** di Grafana.

---

## Catatan & Batasan Versi 1 (v1)

* **Fokus Template Flask:** Saat ini DeployIn v1 baru mendukung template aplikasi **Flask** dengan konvensi standar instance bernama **`app`** di dalam file **`app.py`** (contoh: `app = Flask(__name__)`).
* **Update Bersifat Manual:** Karena tidak memerlukan integrasi OAuth/webhook dengan akun GitHub, sistem belum mendeteksi commit baru secara otomatis. Saat ada pembaruan kode di GitHub, pengguna perlu menekan tombol **Update** secara manual di dashboard.

---

## Arsitektur & Alur Kerja

```mermaid
flowchart LR
    U[User / Browser] -->|HTTPS| D[DeployIn Web<br/>Flask + Dashboard]
    D -->|Auth & Metadata<br/>tanpa value .env| DB[(SQLAlchemy DB)]
    D -->|Trigger Background Thread| W[Deploy / Update Worker]
    W -->|SSH / Paramiko| VPS[Target Linux VPS]

    subgraph VPS_Stack [Target VPS]
        VPS --> GIT[Git Clone / Pull]
        GIT --> ENV[Venv & .env Injection]
        ENV --> SYS[systemd Service<br/>Gunicorn / app.sock]
        SYS --> NGX[Nginx Reverse Proxy<br/>Domain / Port]
    end

    D -->|Append JSON/Text Log| LF[(deploy.log)]
    LF -->|Tailing Async| LS[LokiFileShipper]
    LS -->|HTTPS Push API<br/>Basic Auth| LOKI[Grafana Cloud Loki]
    LOKI --> GRAF[Grafana Dashboard &<br/>Error Alerting]
```

### Penjelasan Diagram
1. **DeployIn Web & Database:** Menerima permintaan deploy, memvalidasi form (XOR domain/port, port kritis, deteksi duplikasi), dan mencatat metadata ke database tanpa menyimpan isi rahasia `.env`.
2. **Background Worker & SSH:** Menjalankan pipeline deployment di thread terpisah melalui Paramiko (`invoke_shell` untuk command berantai, `exec_command` untuk `systemd` & `nginx`), termasuk penyensoran output saat pembuatan `.env`.
3. **Target VPS Stack:** Menyiapkan repositori, virtual environment, mendaftarkan service `systemd` dengan Gunicorn/Unix socket, lalu mengaktifkan virtual host Nginx setelah lolos `nginx -t`.
4. **Observability Pipeline:** Setiap langkah menulis log ke file lokal yang dipantau terus-menerus oleh `LokiFileShipper`, dikirim secara batch ke **Grafana Cloud Loki** untuk visualisasi dashboard dan peringatan otomatis saat error melonjak.

---

## Cara Penggunaan (Quick Start di Web)

1. **Daftar & Login:** Buat akun di [deployin.tebaslahandev.my.id](http://deployin.tebaslahandev.my.id) (password wajib minimal 8 karakter dengan huruf besar, huruf kecil, angka, dan simbol).
2. **Siapkan Repo Flask:** Pastikan repositori GitHub bersifat publik (atau sertakan token akses sementara pada URL jika privat), memiliki `requirements.txt`, dan instance Flask bernama `app` di dalam `app.py`.
3. **Isi Form Deployment:**
   * Masukkan **IP VPS**, **Username**, **Password**, dan **Port SSH** (default `22`).
   * Tempel **Link GitHub** repositori.
   * Pilih salah satu: aktifkan toggle **Gunakan Domain** dan isi domain, atau isi **Port** aplikasi.
   * *(Opsional)* Masukkan variabel lingkungan pada kolom `.env`.
4. **Pantau Proses Real-Time:** Tunggu proses otomatis selesai di layar terminal (clone → venv → `.env` tersensor → `systemd` → `nginx`).
5. **Kelola Aplikasi:** Setelah selesai, modal sukses akan menampilkan tautan aplikasi yang langsung aktif. Kamu bisa memantau statistik, melihat log lengkap, melakukan **Update**, atau **Rollback** versi melalui menu **Dashboard**.

---

## Menjalankan Secara Lokal (Development)

```bash
# 1. Clone repositori
git clone [https://github.com/AbilFadliAhmad/DeployIn.git](https://github.com/AbilFadliAhmad/DeployIn.git)
cd DeployIn

# 2. Buat & aktifkan virtual environment
python3 -m venv venv
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Konfigurasi environment variables
cp .env.example .env
# Edit .env dan sesuaikan SECRET_KEY, DATABASE_URL, serta kredensial Loki (opsional)

# 5. Jalankan aplikasi
python app.py
```

### Contoh Konfigurasi `.env` untuk Integrasi Grafana Cloud Loki

```env
SECRET_KEY=ganti_dengan_secret_key_aman
LOKI_URL=[https://logs-prod-xxx.grafana.net/loki/api/v1/push](https://logs-prod-xxx.grafana.net/loki/api/v1/push)
LOKI_USER=your_instance_id
LOKI_API_KEY=glc_your_logs_write_only_token
```

> **Tips Keamanan:** Buat Access Policy khusus di Grafana Cloud yang hanya memiliki izin **`logs:WRITE`** (prinsip *least privilege*).

---

## Tech Stack

* **Backend:** Python, Flask, Flask-Login, SQLAlchemy, Paramiko (SSH), bcrypt
* **Frontend:** HTML, Tailwind CSS (Dark Mode), Lucide Icons, Chart.js, SweetAlert2
* **Infrastructure:** Linux (Ubuntu/Debian), Gunicorn, `systemd`, Nginx
* **Observability:** Custom `LokiFileShipper`, Grafana Cloud Loki (LogQL), Grafana Alerting

---

## Roadmap

- [ ] Dukungan multi-stack (FastAPI, Node.js, Go, Laravel)
- [ ] Auto-deploy via GitHub Webhook
- [ ] Integrasi SSL otomatis (Certbot / Let's Encrypt)
- [ ] Dukungan autentikasi SSH Private Key (selain password)

---

## Kontribusi & Feedback

Menemukan bug atau punya ide fitur baru? Silakan buka **Issue** di repositori ini atau kirimkan langsung melalui halaman **Feedback** di dalam aplikasi DeployIn.

Jika proyek ini bermanfaat untukmu, pertimbangkan untuk memberikan **Star** di repositori ini!

---

## Lisensi

Proyek ini dirilis di bawah lisensi **MIT** — silakan lihat file [LICENSE](LICENSE) untuk detail lengkapnya.

---

<div align="center">
  Dibuat oleh <strong>Abil Fadli Ahmad</strong>
</div>
