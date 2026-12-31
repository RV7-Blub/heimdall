"""Backup dan pemulihan untuk Heimdall.

Isi file disimpan sekali per sidik jari di ~/.heimdall/backup/objek, dan
backup.json mencatat file mana memakai isi yang mana. Hanya keadaan yang cocok
dengan pedoman yang dibackup, supaya file yang sudah diutak-atik penyusup tidak
pernah tersimpan sebagai versi aman.
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import stat
import tempfile
from datetime import datetime
from pathlib import Path

BATAS_FILE = 100 * 1024 * 1024      # lebih besar dari ini tidak dibackup
MAKS_VERSI = 5                      # versi yang disimpan per file


class GagalPulih(Exception):
    """Satu file tidak bisa dipulihkan. `perintah` = cara manual, kalau ada."""
    def __init__(self, pesan, perintah=None):
        super().__init__(pesan)
        self.perintah = perintah


def _sekarang():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _salin(sumber, tujuan):
    """Salin sambil menghitung SHA-256."""
    h = hashlib.sha256()
    while potong := sumber.read(1 << 20):
        h.update(potong)
        tujuan.write(potong)
    return h.hexdigest()


class Cadangan:
    def __init__(self, folder: Path):
        self.folder = Path(folder)
        self.objek = self.folder / "backup" / "objek"
        self.indeks = self.folder / "backup" / "backup.json"
        self.file, self.ditolak = {}, None
        try:
            d = json.loads(self.indeks.read_text())
            self.file = {str(k): list(v) for k, v in d["file"].items()}
            self.ditolak = d.get("ditolak")
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            # Jangan ditimpa diam-diam: bisa jadi ini satu-satunya backup.
            raise GagalPulih(f"daftar backup rusak: {self.indeks}") from None

    def simpan(self):
        self.indeks.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.indeks.with_name(f"backup.json.{os.getpid()}.tmp")
        with open(tmp, "w", opener=lambda p, f: os.open(p, f, 0o600)) as f:
            json.dump({"file": self.file, "ditolak": self.ditolak}, f)
        tmp.replace(self.indeks)

    def punya(self, jalur, sidik):
        return (any(v["hash"] == sidik for v in self.file.get(jalur, []))
                and (self.objek / sidik).is_file())

    def bisa(self, e):
        """Hanya file biasa yang isinya terbaca. Tautan dan folder cukup dari pedoman."""
        return e.get("jenis") == "file" and ":" not in e.get("hash", ":")

    def perlu(self, pedoman):
        """[(jalur, sidik)] yang versi amannya belum dibackup."""
        return [(p, e["hash"]) for p, e in sorted(pedoman.items())
                if self.bisa(e) and not self.punya(p, e["hash"])]

    def ambil(self, jalur, sidik):
        """Backup satu file. Mengembalikan None, atau alasan kenapa dilewati."""
        self.objek.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.objek)
        try:
            with open(fd, "wb") as t:
                with open(jalur, "rb", opener=lambda p, f: os.open(
                        p, f | os.O_NONBLOCK | os.O_NOFOLLOW)) as f:
                    st = os.fstat(f.fileno())
                    if not stat.S_ISREG(st.st_mode):
                        return "bukan file biasa lagi"
                    if st.st_size > BATAS_FILE:
                        return "lebih dari 100 MB"
                    kini = _salin(f, t)
            if kini != sidik:
                return "isinya sudah berubah dari pedoman (heimdall terima dulu)"
            os.replace(tmp, self.objek / sidik)
        except FileNotFoundError:
            return "file tidak ada"
        except OSError as e:
            return e.strerror or str(e)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        versi = [v for v in self.file.get(jalur, []) if v["hash"] != sidik]
        self.file[jalur] = (versi + [{"hash": sidik, "waktu": _sekarang()}])[-MAKS_VERSI:]
        return None

    def rapikan(self):
        """Buang isi yang tidak dipakai versi mana pun."""
        dipakai = {v["hash"] for daftar in self.file.values() for v in daftar}
        if self.objek.is_dir():
            for p in self.objek.iterdir():
                if p.name not in dipakai:
                    p.unlink()

    def ukuran(self):
        return sum(p.stat().st_size for p in self.objek.iterdir()) if self.objek.is_dir() else 0

    # -----------------------------------------------------------------------
    # Pemulihan
    # -----------------------------------------------------------------------
    def karantina(self, jalur, wadah: Path):
        """Simpan keadaan sekarang sebagai bukti sebelum ditimpa."""
        tujuan = wadah / jalur.lstrip("/")
        tujuan.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.path.islink(jalur):
            os.symlink(os.readlink(jalur), tujuan)
            return
        with open(jalur, "rb") as f, open(
                tujuan, "wb", opener=lambda p, g: os.open(p, g, 0o600)) as t:
            shutil.copyfileobj(f, t)

    def pulihkan(self, jalur, aman, wadah: Path):
        """Kembalikan satu jalur ke keadaan `aman` (catatan pedoman)."""
        izin = int(aman["izin"], 8)
        uid, gid = map(int, aman["pemilik"].split(":"))
        try:
            st = os.lstat(jalur)
        except OSError:
            st = None
        objek = self.objek / aman.get("hash", "-")
        manual = None
        if aman["jenis"] == "file" and self.punya(jalur, aman["hash"]):
            manual = " ".join(["sudo", "install", "-m", f"{izin:o}", "-o", str(uid), "-g",
                               str(gid), shlex.quote(str(objek)), shlex.quote(jalur)])
        tmp = None
        try:
            if st and stat.S_ISDIR(st.st_mode) and aman["jenis"] != "folder":
                raise GagalPulih("tempatnya sekarang ditempati folder; pindahkan folder itu dulu")
            if aman["jenis"] == "folder":
                if st and not stat.S_ISDIR(st.st_mode):
                    self.karantina(jalur, wadah)
                    os.unlink(jalur)
                os.makedirs(jalur, exist_ok=True)
                self._pemilik(jalur, izin, uid, gid)
            elif aman["jenis"] == "tautan":
                if st and stat.S_ISLNK(st.st_mode) and os.readlink(jalur) == aman["tautan"]:
                    raise GagalPulih(f"tautannya utuh, yang berubah file tujuannya "
                                     f"({os.path.realpath(jalur)})")
                if st:
                    self.karantina(jalur, wadah)
                    os.unlink(jalur)
                os.symlink(aman["tautan"], jalur)
            elif aman["jenis"] == "file":
                if not self.punya(jalur, aman["hash"]):
                    raise GagalPulih("tidak ada backup")
                if st:
                    self.karantina(jalur, wadah)
                fd, tmp = tempfile.mkstemp(dir=os.path.dirname(jalur), prefix=".heimdall-")
                with open(fd, "wb") as t, open(objek, "rb") as f:
                    if _salin(f, t) != aman["hash"]:
                        raise GagalPulih("isi backup rusak atau diutak-atik, jadi tidak dipakai")
                self._pemilik(tmp, izin, uid, gid)
                os.replace(tmp, jalur)      # juga mengganti tautan tanpa mengikutinya
            else:
                raise GagalPulih(f"jenis '{aman['jenis']}' tidak bisa dipulihkan")
        except PermissionError:
            raise GagalPulih("butuh root", manual) from None
        except OSError as e:
            raise GagalPulih(e.strerror or str(e), manual) from None
        finally:
            if tmp and os.path.exists(tmp):
                os.unlink(tmp)

    @staticmethod
    def _pemilik(jalur, izin, uid, gid):
        st = os.stat(jalur)
        if (st.st_uid, st.st_gid) != (uid, gid):
            os.chown(jalur, uid, gid)
        os.chmod(jalur, izin)       # setelah chown, karena chown menghapus setuid
