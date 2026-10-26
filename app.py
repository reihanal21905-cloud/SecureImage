import os
import sqlite3
import secrets
from datetime import datetime, timezone
from io import BytesIO

from flask import Flask, render_template, request, redirect, url_for, flash, send_file, abort
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.environ.get("SECUREIMAGE_DB", os.path.join(BASE_DIR, "secureimage.db"))
MAX_FILE_BYTES = 10 * 1024 * 1024
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}
MAGIC = b"SIM1"
SALT_LEN = 16
NONCE_LEN = 12
PBKDF2_ITERATIONS = 600_000

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_BYTES + 1024 * 1024


def get_db():
    conn = sqlite3.connect(DATABASE, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS encrypted_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                mime_type TEXT NOT NULL,
                encrypted_data BLOB NOT NULL,
                created_at TEXT NOT NULL,
                size_bytes INTEGER NOT NULL
            )
        """)
        conn.commit()


# Ensure the SQLite table exists both locally and when loaded by a WSGI server.
init_db()


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(data: bytes, password: str) -> bytes:
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, data, None)
    return MAGIC + salt + nonce + ciphertext


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    header_len = len(MAGIC) + SALT_LEN + NONCE_LEN
    if len(blob) <= header_len or not blob.startswith(MAGIC):
        raise ValueError("Format file tidak dikenali atau file rusak.")
    offset = len(MAGIC)
    salt = blob[offset:offset + SALT_LEN]
    offset += SALT_LEN
    nonce = blob[offset:offset + NONCE_LEN]
    offset += NONCE_LEN
    ciphertext = blob[offset:]
    key = derive_key(password, salt)
    return AESGCM(key).decrypt(nonce, ciphertext, None)


@app.errorhandler(413)
def too_large(_error):
    flash("File terlalu besar. Batas ukuran adalah 10 MB.", "error")
    return redirect(url_for("index"))


@app.route("/", methods=["GET"])
def index():
    with get_db() as conn:
        rows = conn.execute("""
            SELECT id, original_name, stored_name, mime_type, created_at, size_bytes
            FROM encrypted_files ORDER BY id DESC
        """).fetchall()
    return render_template("index.html", files=rows)


@app.route("/encrypt", methods=["POST"])
def encrypt_upload():
    uploaded = request.files.get("image")
    password = request.form.get("password", "")
    if not uploaded or not uploaded.filename:
        flash("Pilih gambar terlebih dahulu.", "error")
        return redirect(url_for("index"))
    if not allowed_file(uploaded.filename):
        flash("Format yang didukung: PNG, JPG, JPEG, dan WEBP.", "error")
        return redirect(url_for("index"))
    if len(password) < 8:
        flash("Gunakan kata sandi minimal 8 karakter.", "error")
        return redirect(url_for("index"))

    raw = uploaded.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        flash("File terlalu besar. Batas ukuran adalah 10 MB.", "error")
        return redirect(url_for("index"))
    if not raw:
        flash("File kosong.", "error")
        return redirect(url_for("index"))

    try:
        encrypted = encrypt_bytes(raw, password)
    except Exception:
        flash("Enkripsi gagal. Coba lagi.", "error")
        return redirect(url_for("index"))

    original_name = secure_filename(uploaded.filename) or "gambar"
    stem = original_name.rsplit(".", 1)[0]
    stored_name = (stem or "gambar") + ".enc"
    mime_type = uploaded.mimetype or "application/octet-stream"
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    with get_db() as conn:
        cursor = conn.execute("""
            INSERT INTO encrypted_files
            (original_name, stored_name, mime_type, encrypted_data, created_at, size_bytes)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (original_name, stored_name, mime_type, encrypted, created_at, len(raw)))
        file_id = cursor.lastrowid
        conn.commit()

    flash(f"Gambar berhasil dienkripsi dan disimpan. ID file: {file_id}", "success")
    return redirect(url_for("index"))


@app.route("/download/<int:file_id>", methods=["GET"])
def download_encrypted(file_id):
    with get_db() as conn:
        row = conn.execute(
            "SELECT stored_name, encrypted_data FROM encrypted_files WHERE id = ?",
            (file_id,)
        ).fetchone()
    if row is None:
        abort(404)
    return send_file(
        BytesIO(row["encrypted_data"]),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=row["stored_name"],
    )


@app.route("/decrypt/<int:file_id>", methods=["POST"])
def decrypt_file(file_id):
    password = request.form.get("password", "")
    if not password:
        flash("Masukkan kata sandi untuk dekripsi.", "error")
        return redirect(url_for("index"))

    with get_db() as conn:
        row = conn.execute("""
            SELECT original_name, mime_type, encrypted_data
            FROM encrypted_files WHERE id = ?
        """, (file_id,)).fetchone()
    if row is None:
        abort(404)

    try:
        plain = decrypt_bytes(row["encrypted_data"], password)
    except Exception:
        flash("Dekripsi gagal. Kata sandi mungkin salah atau file rusak.", "error")
        return redirect(url_for("index"))

    name = row["original_name"] or "gambar"
    return send_file(
        BytesIO(plain),
        mimetype=row["mime_type"] or "application/octet-stream",
        as_attachment=True,
        download_name=name,
    )


if __name__ == "__main__":
    # Local development only. Keep debug=False for internet hosting.
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
