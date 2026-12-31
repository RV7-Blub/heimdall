"""File umpan Heimdall: file palsu yang menggoda, yang tidak pernah kamu buka.

Tiap file memuat password unik. Heimdall tahu begitu file dibuka, dan Loki tahu
begitu passwordnya dipakai, termasuk file mana yang dicuri.
"""
from __future__ import annotations

import ctypes
import json
import os
import secrets
import struct
import time
from pathlib import Path

IN_MODIFY, IN_OPEN, IN_DELETE_SELF, IN_MOVE_SELF = 0x2, 0x20, 0x400, 0x800
IN_IGNORED = 0x8000
JEDA_UMPAN = 600            # detik sebelum file yang sama dikabarkan lagi

BAWAAN = ("passwords.txt", "backup/server-lama.txt", ".env.production")

CATATAN = """\
== PASSWORDS (jangan dishare!!) ==

wifi kantor      : Merdeka-{acak}
email lama       : {user}@srv-db01.internal

server db (srv-db01)
  ssh      port {ssh}   user {user}
  telnet   port {telnet}   user {user}
  mysql    port {mysql}   user {user}
  password : {password}

admin web  http://srv-db01:{http}/admin   (login sama dgn di atas)

TODO: ganti password, udah kepake di semua server
"""
ENV = """\
APP_ENV=production
APP_KEY=base64:{acak}
SSH_HOST=srv-db01
SSH_PORT={ssh}
DB_HOST=srv-db01
DB_PORT={mysql}
DB_USERNAME={user}
DB_PASSWORD={password}
"""
PORT = {"ssh": 2222, "telnet": 2323, "mysql": 3306, "http": 8080}


def _tulis_json(path: Path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    with open(tmp, "w", opener=lambda p, f: os.open(p, f, 0o600)) as f:
        json.dump(data, f)
    tmp.replace(path)


def muat(folder: Path) -> dict:
    """{jalur: password}"""
    try:
        d = json.loads((Path(folder) / "umpan.json").read_text())
        return {str(k): str(v) for k, v in d.items()}
    except (OSError, ValueError, AttributeError):
        return {}


def simpan(folder: Path, folder_loki: Path, daftar: dict):
    _tulis_json(Path(folder) / "umpan.json", daftar)
    # Loki membaca ini untuk mengenali password dari file umpan.
    _tulis_json(Path(folder_loki) / "umpan_file.json", {v: k for k, v in daftar.items()})


def tandai(jalur):
    """Mundurkan waktu akses. Pembacaan berikutnya pasti memajukannya lagi (juga
    di mount relatime), jadi pembacaan saat Heimdall mati tetap ketahuan."""
    st = os.stat(jalur)
    os.utime(jalur, ns=(st.st_mtime_ns - 86_400 * 10**9, st.st_mtime_ns))


def buat(jalur) -> str:
    """Tulis satu file umpan. Tidak pernah menimpa file yang sudah ada."""
    password = secrets.token_urlsafe(12)
    isi = (ENV if ".env" in os.path.basename(jalur) else CATATAN).format(
        user="deploy", password=password, acak=secrets.token_hex(4), **PORT)
    os.makedirs(os.path.dirname(jalur), exist_ok=True)
    with open(jalur, "x", opener=lambda p, f: os.open(p, f, 0o644)) as f:
        f.write(isi)
    # Umurnya dibuat tua supaya tidak terlihat baru ditaruh.
    lama = time.time() - secrets.randbelow(200 * 86_400) - 30 * 86_400
    os.utime(jalur, (lama, lama))
    tandai(jalur)
    return password


class Pengintai:
    """Mengawasi file umpan lewat inotify. Tanpa inotify, tetap ada cek waktu akses."""
    def __init__(self, folder):
        self.folder = Path(folder)
        self.fd, self.libc = -1, None
        self.jalur, self.wd = {}, {}            # wd -> jalur, jalur -> wd
        self.hilang, self.kabar = set(), {}
        try:
            self.libc = ctypes.CDLL(None, use_errno=True)
            self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        except (OSError, AttributeError):
            pass

    def tutup(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1

    def segarkan(self):
        """Ikuti daftar umpan terbaru. Mengembalikan [(jalur, pesan)]."""
        daftar, out = muat(self.folder), []
        for p in [p for p in self.wd if p not in daftar]:
            self.lepas(p)
        self.hilang &= daftar.keys()
        for p in daftar:
            if p in self.wd:
                continue
            try:
                st = os.stat(p)
                if st.st_atime_ns > st.st_mtime_ns:
                    out.append((p, "file umpan DIBUKA selagi tidak diawasi"))
                    tandai(p)
            except OSError:
                if p not in self.hilang:
                    self.hilang.add(p)
                    out.append((p, "file umpan HILANG atau dipindah"))
                continue
            self.hilang.discard(p)
            if self.fd >= 0:
                wd = self.libc.inotify_add_watch(
                    self.fd, os.fsencode(p),
                    IN_OPEN | IN_MODIFY | IN_DELETE_SELF | IN_MOVE_SELF)
                if wd >= 0:
                    self.wd[p], self.jalur[wd] = wd, p
        return out

    def lepas(self, p):
        wd = self.wd.pop(p, None)
        if wd is not None:
            self.jalur.pop(wd, None)
            self.libc.inotify_rm_watch(self.fd, wd)

    def baca(self):
        """Kejadian inotify yang menunggu, satu kabar per file."""
        ubah = {}
        while self.fd >= 0:
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                break
            i = 0
            while i + 16 <= len(data):
                wd, mask, _, n = struct.unpack_from("iIII", data, i)
                i += 16 + n
                p = self.jalur.get(wd)
                if not p:
                    continue
                if mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED):
                    self.lepas(p)       # segarkan() yang mengabarkan hilangnya
                elif mask & IN_MODIFY:
                    ubah[p] = "file umpan DIUBAH"
                elif mask & IN_OPEN:
                    ubah.setdefault(p, "file umpan DIBUKA")
        out, now = [], time.monotonic()
        for p, pesan in ubah.items():
            try:
                tandai(p)
            except OSError:
                pass
            if now - self.kabar.get((p, pesan), -JEDA_UMPAN) >= JEDA_UMPAN:
                self.kabar[p, pesan] = now
                out.append((p, pesan))
        return out
