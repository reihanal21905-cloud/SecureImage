# SecureImage — shared SQLite prototype

## Jalankan lokal (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Buka http://127.0.0.1:5000.

Jika PowerShell memblokir aktivasi, untuk terminal yang sedang dibuka saja jalankan:
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`
lalu ulangi aktivasi.

## Catatan penting tentang hosting

- Untuk diakses dari laptop mana saja, deploy aplikasi ke layanan hosting yang mendukung Flask/Python.
- SQLite menyimpan data di `secureimage.db`. Hosting harus menyediakan **persistent disk/volume** dan variabel `SECUREIMAGE_DB` diarahkan ke file di volume tersebut. Tanpa penyimpanan persisten, database dapat hilang saat aplikasi di-deploy ulang atau instance diganti.
- Set variabel lingkungan `FLASK_SECRET_KEY` ke nilai acak yang kuat di hosting.
- Gunakan HTTPS dan `debug=False`. Jangan jalankan server development Flask untuk penggunaan publik.
- Semua file pada prototipe ini dapat dilihat/diunduh oleh pengunjung situs. Jangan mengunggah gambar rahasia.
- Prototipe ini mengirim kata sandi ke backend saat enkripsi/dekripsi. Operator server secara teknis dapat mengubah kode server untuk menangkap kata sandi. Untuk keamanan yang lebih tinggi, implementasikan enkripsi/dekripsi di browser dengan Web Crypto API sebelum digunakan untuk file sensitif.
- Jangan gunakan kata sandi yang sama dengan akun pribadi. File yang terenkripsi tidak dapat dipulihkan jika kata sandi hilang.
