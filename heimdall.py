#!/usr/bin/env python3
"""Heimdall - penjaga file: memberi tahu kalau ada yang berubah di lingkunganmu.

Heimdall merekam sidik jari (SHA-256, izin, pemilik) banyak file dan folder
sekaligus sebagai pedoman, lalu terus membandingkannya. File baru, berubah, atau
hilang dicatat ke ~/.heimdall/jejak.jsonl dan dikabarkan ke Telegram.

Kalau Loki ada, Heimdall memakai sambungan Telegram-nya dan mengecek apakah
perubahan terjadi berdekatan dengan kedatangan penyusup di port jebakan.

Heimdall hanya membaca, kecuali kamu menyuruhnya memulihkan file dari backup.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import fnmatch
import getpass
import hashlib
import json
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import umpan as U
from cadangan import Cadangan, GagalPulih

VERSION = "2.1.0"

JEDA = 5                            # detik antar pemeriksaan
JEDA_YAKIN = 0.5                    # tunggu editor selesai menyimpan
JEDA_PESAN = 30                     # detik minimum antar pesan Telegram
JEDA_ULANG = 60                     # detik sebelum mencoba kirim lagi
BATAS_HASH = 512 * 1024 * 1024      # lebih besar dari ini: ukuran dan waktu saja
BATAS_RINCI = 256 * 1024            # file teks yang perubahan barisnya bisa dilihat
BATAS_ISI = 50_000                  # file dan folder yang dijaga
BATAS_LOG = 50 * 1024 * 1024
JENDELA_LOKI = 15                   # menit

NAMA_TINGKAT = ["rendah", "sedang", "tinggi", "gawat"]
ABAIKAN = [".git", "__pycache__", ".venv", "node_modules", "known_hosts*",
           "*.swp", "*.swx", "*~", "4913"]

UMPAN = set()                       # file umpan: tidak pernah dibaca Heimdall

RUMAH = Path.home()
SINI = Path(__file__).resolve().parent

# Tempat yang biasa dipakai untuk menanam pintu belakang. Yang belum ada tetap
# dijaga, karena kemunculannya justru tanda bahaya.
GAWAT = [str(RUMAH / p) for p in (
    ".ssh", ".config/systemd/user", ".config/autostart",
    ".loki/telegram.json", ".loki/umpan.json")] + [
    "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d",
    "/etc/ssh", "/etc/pam.d", "/etc/ld.so.preload", "/etc/crontab", "/etc/cron.d",
    "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
    "/var/spool/cron/crontabs", "/etc/systemd/system"]
TINGGI = [str(RUMAH / p) for p in (
    ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases",
    ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".gitconfig",
    ".local/bin", ".claude/settings.json")] + [
    "/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/etc/zsh",
    "/etc/environment", "/etc/hosts", "/etc/wsl.conf", "/usr/local/bin",
    str(SINI), str(SINI.parent / "loki"), str(SINI.parent / "hermes")]


class Galat(Exception):
    pass


class C:
    def __init__(self, on: bool):
        def mk(code): return code if on else ""
        self.reset = mk("\033[0m")
        self.bold = mk("\033[1m")
        self.red = mk("\033[38;5;203m")
        self.green = mk("\033[38;5;108m")
        self.yellow = mk("\033[38;5;179m")
        self.gray = mk("\033[38;5;245m")

    def tingkat(self, n):
        return [self.gray, self.green, self.yellow, self.red + self.bold][n]


def teks(s, maks=300):
    """Nama file bisa berisi kode kontrol terminal, jadi di-escape dulu."""
    out = "".join(c if c.isprintable() else c.encode("unicode_escape").decode()
                  for c in str(s))
    return out if len(out) <= maks else out[:maks] + "..."


def pendek(jalur):
    r = str(RUMAH)
    return teks("~" + jalur[len(r):] if jalur == r or jalur.startswith(r + "/") else jalur)


def di_bawah(jalur, akar):
    return jalur == akar or jalur.startswith(akar.rstrip("/") + "/")


def tanya(pesan, bawaan):
    """True / False, atau None kalau tidak ada orang yang bisa ditanya."""
    if not sys.stdin.isatty():
        return None
    try:
        jawab = input(f"{pesan} [{'Y/t' if bawaan else 'y/T'}] ").strip().lower()
    except EOFError:
        return None
    return jawab in ("y", "ya", "yes") if jawab else bawaan


def ukuran(n):
    for satuan in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {satuan}"
        n /= 1024
    return f"{n:.1f} GB"


def tingkat_jalur(jalur):
    if any(di_bawah(jalur, a) for a in GAWAT):
        return 3
    return 2 if any(di_bawah(jalur, a) for a in TINGGI) else 1


# ---------------------------------------------------------------------------
# Penyimpanan
# ---------------------------------------------------------------------------
def simpan(path: Path, data):
    """Tulis lalu ganti nama, supaya file tidak pernah setengah jadi."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    with open(tmp, "w", opener=lambda p, f: os.open(p, f, 0o600)) as f:
        json.dump(data, f)
    tmp.replace(path)


def muat_pantauan(folder: Path):
    """(jalur, abaikan). Rusak atau hilang adalah galat, bukan diam-diam kosong."""
    try:
        d = json.loads((folder / "pantauan.json").read_text())
        if all(isinstance(x, str) for x in d["jalur"] + d["abaikan"]):
            return d["jalur"], d["abaikan"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    raise Galat("daftar pantauan hilang atau rusak (pantauan.json)")


def muat_pedoman(folder: Path):
    try:
        d = json.loads((folder / "pedoman.json").read_text())
        if isinstance(d, dict) and all(isinstance(v, dict) for v in d.values()):
            return d
    except (OSError, ValueError):
        pass
    raise Galat("pedoman hilang atau rusak (pedoman.json)")


# ---------------------------------------------------------------------------
# Potret: keadaan semua file yang dijaga
# ---------------------------------------------------------------------------
def tanda(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def hash_baris(b: bytes):
    return hashlib.sha256(b).hexdigest()[:12]


def isi_file(jalur, st):
    """Sidik jari isi, plus sidik tiap baris untuk file teks kecil. Isinya
    sendiri tidak disimpan, supaya pedoman tidak menjadi salinan rahasiamu."""
    longgar = f"{st.st_size}:{st.st_mtime_ns}"
    if jalur in UMPAN:
        return {"hash": "umpan:" + longgar}         # membacanya akan memicu alarm sendiri
    if st.st_size > BATAS_HASH:
        return {"hash": "besar:" + longgar}
    try:
        with open(jalur, "rb", opener=lambda p, f: os.open(p, f | os.O_NONBLOCK)) as f:
            if st.st_size <= BATAS_RINCI:
                data = f.read(BATAS_RINCI + 1)
                e = {"hash": hashlib.sha256(data).hexdigest()}
                if len(data) <= BATAS_RINCI and b"\0" not in data and b"PRIVATE KEY" not in data:
                    e["baris"] = [hash_baris(b) for b in data.splitlines()]
                return e
            return {"hash": hashlib.file_digest(f, "sha256").hexdigest()}
    except PermissionError:
        return {"hash": "tertutup:" + longgar}      # butuh root; waktu ubah tetap terlihat


def periksa_satu(jalur, tembolok):
    """Keadaan satu jalur, atau None kalau tidak ada."""
    try:
        st = os.lstat(jalur)
        tujuan = None
        kunci = tanda(st)
        if stat.S_ISLNK(st.st_mode):
            with contextlib.suppress(OSError):
                tujuan = os.stat(jalur)
                kunci += tanda(tujuan)
        # ctime ikut dicek: memundurkan mtime dengan touch tidak bisa menipunya.
        lama = tembolok.get(jalur)
        if lama and lama[0] == kunci:
            return lama[1]
        e = {"izin": f"{stat.S_IMODE(st.st_mode):04o}", "pemilik": f"{st.st_uid}:{st.st_gid}"}
        if stat.S_ISLNK(st.st_mode):
            e.update(jenis="tautan", tautan=os.readlink(jalur))
            if tujuan and stat.S_ISREG(tujuan.st_mode):
                e.update(isi_file(jalur, tujuan))
        elif stat.S_ISREG(st.st_mode):
            e.update(jenis="file", **isi_file(jalur, st))
        elif stat.S_ISDIR(st.st_mode):
            e["jenis"] = "folder"
            if not os.access(jalur, os.R_OK | os.X_OK):
                e["hash"] = f"tertutup:{st.st_mtime_ns}"
        else:
            e["jenis"] = "khusus"
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as g:
        return {"jenis": "galat", "hash": f"errno:{g.errno}"}
    # File yang baru saja berubah bisa berubah lagi dengan cap waktu yang sama,
    # jadi sidiknya belum boleh dipercaya untuk putaran berikutnya.
    if time.time() - max(st.st_ctime, tujuan.st_ctime if tujuan else 0) > 1:
        tembolok[jalur] = (kunci, e)
    else:
        tembolok.pop(jalur, None)
    return e


def terabaikan(jalur, akar, abaikan):
    bagian = jalur[len(akar.rstrip("/")):].strip("/").split("/") if jalur != akar else []
    return any(fnmatch.fnmatchcase(b, p) for b in bagian for p in abaikan)


def potret(jalur, abaikan, tembolok=None):
    """Rekam semua jalur. Tautan ke folder dicatat tapi tidak dimasuki."""
    tembolok = {} if tembolok is None else tembolok
    hasil = {}

    def tambah(p):
        e = periksa_satu(p, tembolok)
        if e:
            hasil[p] = e
            if len(hasil) > BATAS_ISI:
                raise Galat(f"lebih dari {BATAS_ISI} file. Pilih folder yang lebih kecil, "
                            "atau kecualikan sebagian dengan: heimdall abaikan <pola>")
        return e

    for akar in jalur:
        e = tambah(akar)
        antre = [akar] if e and e["jenis"] == "folder" else []
        while antre:
            try:
                with os.scandir(antre.pop()) as it:
                    anak = [x.path for x in it
                            if not any(fnmatch.fnmatchcase(x.name, p) for p in abaikan)]
            except OSError:
                continue
            for p in anak:
                e = tambah(p)
                if e and e["jenis"] == "folder":
                    antre.append(p)
    for p in tembolok.keys() - hasil.keys():
        del tembolok[p]
    return hasil


def uraikan(lama, baru):
    """(aksi, keterangan) untuk satu perubahan."""
    if lama is None:
        return "baru", baru["jenis"] + (f" ke {teks(baru['tautan'])}" if "tautan" in baru else "")
    if baru is None:
        return "hilang", lama["jenis"]
    ket = []
    if lama["jenis"] != baru["jenis"]:
        ket.append(f"{lama['jenis']} menjadi {baru['jenis']}")
    if lama.get("tautan") != baru.get("tautan") and "tautan" in lama and "tautan" in baru:
        ket.append(f"tautan {teks(lama['tautan'])} menjadi {teks(baru['tautan'])}")
    if lama.get("hash") != baru.get("hash"):
        ket.append("isi berubah")
    if lama.get("izin") != baru.get("izin"):
        ket.append(f"izin {lama.get('izin')} menjadi {baru.get('izin')}")
    if lama.get("pemilik") != baru.get("pemilik"):
        ket.append(f"pemilik {lama.get('pemilik')} menjadi {baru.get('pemilik')}")
    return "ubah", ", ".join(ket) or "berubah"


def banding(lama, baru):
    """Daftar kejadian, yang paling gawat dulu."""
    out = []
    for p in lama.keys() | baru.keys():
        a, b = lama.get(p), baru.get(p)
        if a == b:
            continue
        aksi, ket = uraikan(a, b)
        tingkat = tingkat_jalur(p)
        if b and b["jenis"] == "file" and int(b["izin"], 8) & 0o6000:
            tingkat, ket = 3, ket + ", SETUID/SETGID"
        out.append({"jenis": aksi, "jalur": p, "tingkat": tingkat, "pesan": ket})
    return sorted(out, key=lambda e: (-e["tingkat"], e["jalur"]))


# ---------------------------------------------------------------------------
# Kerja sama dengan Loki
# ---------------------------------------------------------------------------
def tamu_loki(folder_loki: Path, sejak: datetime):
    """{ip: jenis kejadian terberat} dari jejak Loki setelah waktu itu."""
    berat = {"login": 1, "perintah": 1, "scan": 2, "serangan": 2, "unduh": 2,
             "masuk": 3, "umpan": 3}
    tamu = {}
    try:
        with open(folder_loki / "jejak.jsonl", "rb") as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - 1_000_000))
            baris = f.read().splitlines()
    except OSError:
        return {}
    for b in baris:
        try:
            e = json.loads(b)
            ip, jenis = str(e["ip"]), e["jenis"]
            if jenis in berat and datetime.fromisoformat(e["waktu"]) >= sejak:
                if berat[jenis] > berat.get(tamu.get(ip), 0):
                    tamu[ip] = jenis
        except (ValueError, KeyError, TypeError):
            continue
    return tamu


class GalatTelegram(Exception):
    pass


def telegram(folder_loki: Path, pesan):
    """Kirim lewat bot Loki. False kalau belum disambungkan. Token ada di URL,
    jadi URL tidak boleh masuk pesan galat."""
    try:
        d = json.loads((folder_loki / "telegram.json").read_text())
        token, chat = d["token"], d["chat"]
        if not re.fullmatch(r"\d+:[\w-]+", token):
            return False
    except (OSError, ValueError, KeyError, TypeError):
        return False
    req = Request(f"https://api.telegram.org/bot{token}/sendMessage",
                  data=json.dumps({"chat_id": chat, "text": pesan,
                                   "link_preview_options": {"is_disabled": True}}).encode(),
                  headers={"Content-Type": "application/json", "User-Agent": "heimdall"})
    try:
        with urlopen(req, timeout=10):
            return True
    except HTTPError as e:
        e.close()
        raise GalatTelegram(f"Telegram menolak ({e.code})") from None
    except (OSError, ValueError) as e:
        raise GalatTelegram(f"Telegram tidak terjangkau: {type(e).__name__}") from None


class Pengabar:
    """Menggabungkan perubahan yang berdekatan jadi satu pesan. Yang gagal
    terkirim disimpan dan dicoba lagi."""
    def __init__(self, folder_loki, folder=None):
        self.folder_loki, self.folder = folder_loki, folder
        self.antre, self.boleh = [], 0.0

    def dorong(self, paksa=False):
        if not self.antre or (time.monotonic() < self.boleh and not paksa):
            return
        n = len(self.antre)
        urut = sorted(self.antre, key=lambda e: -e["tingkat"])
        judul = "Heimdall: PERUBAHAN GAWAT" if urut[0]["tingkat"] == 3 else "Heimdall: ada perubahan"
        if any(e["jenis"] == "umpan" for e in self.antre):
            judul = "Heimdall: FILE UMPAN TERSENTUH"
        baris = [f"[{e['jenis']}] {pendek(e['jalur']) if e['jalur'] else ''}\n    {e['pesan']}"
                 for e in urut[:12]]
        if n > 12:
            baris.append(f"... dan {n - 12} lainnya")
        tamu = {}
        for e in self.antre:
            tamu.update(e.get("tamu", {}))
        if tamu:
            baris.append("\nLoki mencatat tamu di waktu berdekatan:\n" + "\n".join(
                f"  {teks(ip)} ({j})" for ip, j in list(tamu.items())[:5]))
        baris.append(f"\nWaktu: {self.antre[-1]['waktu'][:19].replace('T', ' ')}\n"
                     "Usut: heimdall periksa --rinci" + self.saran_pulih())
        self.boleh = time.monotonic() + JEDA_PESAN
        try:
            telegram(self.folder_loki, f"{judul}\n\n" + "\n".join(baris))
        except GalatTelegram as e:
            print(f"heimdall: notifikasi gagal: {e}", file=sys.stderr)
            self.boleh = time.monotonic() + JEDA_ULANG
            del self.antre[:-1000]
            return
        self.antre.clear()

    def saran_pulih(self):
        rusak = {e["jalur"] for e in self.antre if e["jenis"] in ("ubah", "hilang")}
        if not rusak or not self.folder:
            return ""
        try:
            ada = sum(p in Cadangan(self.folder).file for p in rusak)
        except GagalPulih:
            return "\nDaftar backup rusak."
        return (f"\nPulihkan ({ada} dari {len(rusak)} punya backup): heimdall pulihkan" if ada
                else "\nFile ini tidak punya backup, jadi isinya tidak bisa dipulihkan.")


# ---------------------------------------------------------------------------
# Jaga
# ---------------------------------------------------------------------------
def tulis_jejak(folder, ev):
    log = Path(folder) / "jejak.jsonl"
    try:
        if log.exists() and log.stat().st_size > BATAS_LOG:
            log.replace(log.with_suffix(".jsonl.1"))
        with open(log, "a", opener=lambda p, f: os.open(p, f, 0o600)) as f:
            f.write(json.dumps(ev) + "\n")
    except OSError as e:
        print(f"heimdall: gagal menulis jejak: {e}", file=sys.stderr)


def muat_umpan(folder):
    UMPAN.clear()
    UMPAN.update(U.muat(folder))


class Heimdall:
    def __init__(self, folder, folder_loki, col=None, diam=False):
        self.folder, self.folder_loki = Path(folder), Path(folder_loki)
        self.col, self.diam = col or C(False), diam
        self.pengabar = Pengabar(self.folder_loki, self.folder)
        self.pengintai = U.Pengintai(self.folder)
        self.tembolok, self.tersimpan = {}, None
        self.jalur, self.abaikan = muat_pantauan(self.folder)
        self.pedoman = muat_pedoman(self.folder)
        self.rusak, self.versi = set(), {}
        # "Terakhir" adalah keadaan yang sudah pernah dikabarkan. Disimpan supaya
        # perubahan saat Heimdall mati ketahuan, tapi tidak dikabarkan dua kali.
        try:
            d = json.loads((self.folder / "terakhir.json").read_text())
            self.terakhir, jalur_lama = dict(d["isi"]), list(d["jalur"])
        except (OSError, ValueError, KeyError, TypeError):
            self.terakhir, jalur_lama = dict(self.pedoman), self.jalur
        if jalur_lama != self.jalur:
            self.ganti_jalur(jalur_lama)

    def catat(self, jenis, jalur, tingkat, pesan, kabari=True, **lain):
        now = datetime.now().astimezone()
        ev = {"waktu": now.isoformat(timespec="seconds"), "jenis": jenis, "jalur": jalur,
              "tingkat": tingkat, "pesan": pesan, **lain}
        tulis_jejak(self.folder, ev)
        if kabari:
            self.pengabar.antre.append(ev)
        if not self.diam:
            c = self.col
            print(f"{c.gray}{now:%H:%M:%S}{c.reset}  {c.tingkat(tingkat)}{jenis:<8}{c.reset}  "
                  f"{pendek(jalur) if jalur else ''}  {c.gray}{pesan}{c.reset}", flush=True)

    def ganti_jalur(self, lama):
        """Jalur yang baru dijaga dimulai dari pedoman, bukan dianggap file baru."""
        for a in self.jalur:
            if a not in lama:
                for p, e in self.pedoman.items():
                    if di_bawah(p, a):
                        self.terakhir.setdefault(p, e)
                self.catat("pantauan", a, 0, "mulai dijaga")
        for a in lama:
            if a not in self.jalur:
                self.catat("pantauan", a, max(2, tingkat_jalur(a)), "TIDAK dijaga lagi")

    def muat_ulang(self):
        """Ikuti tambah, hapus, dan terima dari terminal lain. Dikabarkan juga,
        karena penyusup bisa menjalankannya untuk menutupi jejak."""
        baru = {}
        for nama, muat in (("pedoman", muat_pedoman), ("pantauan", muat_pantauan)):
            try:
                versi = tanda(os.stat(self.folder / f"{nama}.json"))
            except OSError:
                versi = None
            if versi and versi == self.versi.get(nama):
                continue
            self.versi[nama] = versi
            try:
                baru[nama] = muat(self.folder)
                self.rusak.discard(nama)
            except Galat as e:
                if nama not in self.rusak:
                    self.rusak.add(nama)
                    self.catat("pantauan", str(self.folder / f"{nama}.json"), 3,
                               f"{e}; memakai yang lama")
        if "pantauan" in baru:
            jalur, abaikan = baru["pantauan"]
        else:
            jalur, abaikan = self.jalur, self.abaikan
        pedoman_lama = self.pedoman
        self.pedoman = baru.get("pedoman", self.pedoman)
        pola_berubah = abaikan != self.abaikan
        if pola_berubah:
            for p in set(abaikan) - set(self.abaikan):
                self.catat("pantauan", "", 2, f"pola diabaikan: {teks(p)}")
            self.abaikan = abaikan
        if jalur != self.jalur:
            lama, self.jalur = self.jalur, jalur
            self.ganti_jalur(lama)
        elif not pola_berubah and self.pedoman != pedoman_lama:
            n = len(banding(pedoman_lama, self.pedoman))
            self.catat("terima", "", 1, f"{n} perubahan diterima sebagai pedoman")

    def terjaga(self, isi):
        return {p: e for p, e in isi.items()
                if any(di_bawah(p, a) and not terabaikan(p, a, self.abaikan)
                       for a in self.jalur)}

    def cek_umpan(self):
        """Kabarkan file umpan yang dibuka, diubah, atau hilang."""
        muat_umpan(self.folder)
        kabar = self.pengintai.baca()
        kabar += self.pengintai.segarkan()
        if not kabar:
            return
        tamu = tamu_loki(self.folder_loki, datetime.now().astimezone()
                         - timedelta(minutes=JENDELA_LOKI))
        for p, pesan in kabar:
            self.catat("umpan", p, 3, pesan, **({"tamu": tamu} if tamu else {}))

    def tunggu(self, detik):
        """Tidur sampai putaran berikutnya, tapi bangun seketika kalau umpan disentuh."""
        fd, habis = self.pengintai.fd, time.monotonic() + detik
        while (sisa := habis - time.monotonic()) > 0:
            if fd < 0:
                time.sleep(sisa)
            elif select.select([fd], [], [], sisa)[0]:
                self.cek_umpan()
                self.pengabar.dorong()

    def putaran(self, jeda_yakin=JEDA_YAKIN):
        """Satu kali pemeriksaan. Mengembalikan jumlah perubahan."""
        self.cek_umpan()
        self.muat_ulang()
        kini = potret(self.jalur, self.abaikan, self.tembolok)
        lama = self.terjaga(self.terakhir)
        if kini != lama and jeda_yakin:
            time.sleep(jeda_yakin)
            kini = potret(self.jalur, self.abaikan, self.tembolok)
        ubah = banding(lama, kini)
        if ubah:
            tamu = tamu_loki(self.folder_loki, datetime.now().astimezone()
                             - timedelta(minutes=JENDELA_LOKI))
            for e in ubah:
                if kini.get(e["jalur"]) == self.pedoman.get(e["jalur"]):
                    self.catat("cocok", e["jalur"], 0, "sesuai pedoman", kabari=False)
                else:
                    self.catat(**e | ({"tingkat": 3, "tamu": tamu} if tamu else {}))
            if tamu and not self.diam:
                print(f"          {self.col.red}Loki mencatat tamu dalam {JENDELA_LOKI} menit "
                      f"terakhir: {', '.join(teks(i) for i in list(tamu)[:5])}{self.col.reset}")
        self.terakhir = kini
        if ubah or self.tersimpan != (self.jalur, self.abaikan):
            simpan(self.folder / "terakhir.json", {"jalur": self.jalur, "isi": kini})
            self.tersimpan = (self.jalur, self.abaikan)
        self.pengabar.dorong()
        return len(ubah)


def siapkan(folder: Path, col):
    """Buat pantauan dan pedoman saat pertama kali dipakai."""
    ada = [(folder / f"{n}.json").exists() for n in ("pantauan", "pedoman")]
    if all(ada):
        return
    # Kalau salah satu saja yang hilang, jangan diam-diam percaya keadaan sekarang.
    if any(ada) or (folder / "terakhir.json").exists():
        raise Galat("pedoman atau daftar pantauan hilang. Kalau bukan kamu yang menghapusnya, "
                    f"curigai penyusup.\nUntuk mulai dari nol, hapus folder {folder}")
    jalur = []
    for p in GAWAT + TINGGI:
        # /etc/zsh dan semacamnya bisa berupa tautan ke folder: jaga folder aslinya.
        p = os.path.realpath(p) if os.path.isdir(p) else p
        if p not in jalur:
            jalur.append(p)
    isi = potret(jalur, ABAIKAN)
    simpan(folder / "pedoman.json", isi)
    simpan(folder / "pantauan.json", {"jalur": jalur, "abaikan": ABAIKAN})
    print(f"Pedoman pertama dibuat: {len(isi)} file dan folder.\n"
          f"{col.gray}Keadaan sekarang dianggap aman. Kalau komputer ini sudah disusupi "
          f"sebelumnya,\nHeimdall tidak akan tahu.{col.reset}\n")


def jaga(args, col):
    with open(args.folder / "jaga.lock", "a+") as kunci:
        for _ in range(5):
            # Dashboard Loki memegang kunci ini sekejap tiap kali mengecek status.
            try:
                fcntl.flock(kunci, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(0.2)
        else:
            raise Galat("Heimdall sudah berjaga di tempat lain. Cek: heimdall latar status")
        kunci.seek(0)                   # nomor proses, supaya `heimdall berhenti` bisa menemukannya
        kunci.truncate()
        kunci.write(str(os.getpid()))
        kunci.flush()
        h = Heimdall(args.folder, args.folder_loki, col, args.senyap)

        def berhenti(*_): raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, berhenti)
        ingatkan_backup(args, col)
        ada_tele = (args.folder_loki / "telegram.json").exists()
        print(f"Heimdall menjaga {len(h.pedoman)} file dan folder, dicek tiap {args.jeda:g} detik.\n"
              f"Telegram: {'lewat bot Loki' if ada_tele else 'belum tersambung (loki notif)'}. "
              "Berhenti: Ctrl+C\n", flush=True)
        try:
            while True:
                try:
                    h.putaran()
                except (Galat, OSError) as e:
                    print(f"heimdall: {e}", file=sys.stderr)
                h.tunggu(args.jeda)
        except KeyboardInterrupt:
            h.cek_umpan()
            h.pengabar.dorong(paksa=True)
            print("\nHeimdall berhenti berjaga.")
    return 0


# ---------------------------------------------------------------------------
# Backup dan pemulihan
# ---------------------------------------------------------------------------
def buat_backup(folder, cad, perlu, col):
    gagal = []
    for p, sidik in perlu:
        sebab = cad.ambil(p, sidik)
        if sebab:
            gagal.append((p, sebab))
    cad.ditolak = None
    cad.rapikan()
    cad.simpan()
    n = len(perlu) - len(gagal)
    if n:
        print(f"{col.green}{n} file dibackup.{col.reset} Tersimpan di {pendek(str(cad.objek.parent))} "
              f"({ukuran(cad.ukuran())}).")
    for p, sebab in gagal[:20]:
        print(f"  {col.yellow}dilewati{col.reset}  {pendek(p)}  {col.gray}{teks(sebab)}{col.reset}")
    if len(gagal) > 20:
        print(f"  ... dan {len(gagal) - 20} file lain dilewati")
    return n, len(gagal)


def ingatkan_backup(args, col, akar=None):
    """Sarankan backup. Ditanya sekali; kalau ditolak, setelah itu cukup diingatkan."""
    try:
        cad = Cadangan(args.folder)
    except GagalPulih as e:         # jangan sampai menghalangi Heimdall berjaga
        print(f"heimdall: {e}", file=sys.stderr)
        return
    perlu = cad.perlu({p: e for p, e in muat_pedoman(args.folder).items()
                       if akar is None or any(di_bawah(p, a) for a in akar)})
    if not perlu:
        return
    if cad.ditolak and akar is None:
        print(f"{col.yellow}{len(perlu)} file belum punya backup{col.reset}, jadi tidak bisa "
              "dipulihkan. Backup: heimdall backup\n")
        return
    besar = 0
    for p, _ in perlu:
        with contextlib.suppress(OSError):
            besar += os.stat(p).st_size
    print(f"\n{col.yellow}Saran Heimdall:{col.reset} {len(perlu)} file yang dijaga belum punya "
          f"backup ({ukuran(besar)}).\nDengan backup, file yang dirusak atau dihapus bisa "
          "kukembalikan seperti semula.")
    jawab = tanya("Backup sekarang?", True)
    if jawab:
        buat_backup(args.folder, cad, perlu, col)
    elif jawab is None:
        print("Jalankan: heimdall backup")
    else:
        cad.ditolak = datetime.now().astimezone().isoformat(timespec="seconds")
        cad.simpan()
        print("Baik, tanpa backup. Tapi kalau file itu nanti rusak atau hilang, Heimdall tidak\n"
              "akan bisa memulihkannya. Berubah pikiran: heimdall backup")
    print()


def pilih_jalur(objek):
    return [os.path.abspath(os.path.expanduser(o)) for o in objek]


def backup(args, col):
    cad = Cadangan(args.folder)
    pedoman = muat_pedoman(args.folder)
    if args.objek == ["daftar"]:
        for p, versi in sorted(cad.file.items()):
            print(f"  {versi[-1]['waktu'][:16].replace('T', ' ')}  {len(versi)} versi  {pendek(p)}")
        print(f"{len(cad.file)} file punya backup ({ukuran(cad.ukuran())}), "
              f"{len(cad.perlu(pedoman))} file belum.")
        return 0
    pilih = pilih_jalur(args.objek)
    for p in pilih:
        if not any(di_bawah(q, p) for q in pedoman):
            raise Galat(f"{pendek(p)} belum dijaga. Jaga dulu: heimdall tambah {pendek(p)}")
    lingkup = {p: e for p, e in pedoman.items() if not pilih or any(di_bawah(p, a) for a in pilih)}
    perlu = cad.perlu(lingkup)
    tertutup = sum(e.get("hash", "").startswith(("tertutup:", "besar:")) for e in lingkup.values())
    if not perlu:
        print("Semua file yang bisa dibackup sudah punya backup terbaru.")
    n, gagal = buat_backup(args.folder, cad, perlu, col) if perlu else (0, 0)
    if tertutup:
        print(f"{col.gray}{tertutup} file tidak bisa dibackup: hanya bisa dibaca root, "
              f"atau terlalu besar.{col.reset}")
    return 1 if gagal and not n else 0


def pulihkan(args, col):
    cad = Cadangan(args.folder)
    jalur, abaikan = muat_pantauan(args.folder)
    pedoman = muat_pedoman(args.folder)
    pilih = pilih_jalur(args.objek)
    ubah = [e for e in banding(pedoman, potret(jalur, abaikan))
            if not pilih or any(di_bawah(e["jalur"], p) for p in pilih)]
    for p in pilih:
        if not any(di_bawah(q, p) for q in pedoman) and \
                not any(di_bawah(e["jalur"], p) for e in ubah):
            raise Galat(f"{pendek(p)} tidak dijaga Heimdall, jadi tidak ada yang bisa dipulihkan")
    baru = [e for e in ubah if e["jenis"] == "baru"]
    rusak = sorted((e for e in ubah if e["jenis"] != "baru"), key=lambda e: e["jalur"])
    if not rusak:
        print("Tidak ada yang perlu dipulihkan: tidak ada file yang berubah atau hilang.")
    bisa, tanpa = [], []
    for e in rusak:
        aman = pedoman[e["jalur"]]
        (tanpa if aman["jenis"] == "file" and not cad.punya(e["jalur"], aman["hash"])
         else bisa).append(e)
    kode = 0
    if bisa:
        print(f"{len(bisa)} bisa dikembalikan ke keadaan pedoman:\n")
        cetak_ubah(bisa, col)
        jawab = True if args.ya else tanya("\nPulihkan sekarang? Keadaan yang sekarang disimpan "
                                           "dulu sebagai bukti.", False)
        if jawab is None:
            raise Galat("butuh persetujuan. Tambahkan --ya kalau yakin")
        if not jawab:
            print("Dibatalkan. Tidak ada file yang diubah.")
            return 1
        wadah = args.folder / "karantina" / f"{datetime.now():%Y%m%d-%H%M%S}"
        n = 0
        for e in bisa:
            p = e["jalur"]
            try:
                cad.pulihkan(p, pedoman[p], wadah)
            except GagalPulih as g:
                kode = 1
                print(f"  {col.red}gagal{col.reset}  {pendek(p)}: {teks(g)}")
                if g.perintah:
                    print(f"         {g.perintah}")
                continue
            n += 1
            print(f"  {col.green}pulih{col.reset}  {pendek(p)}")
            tulis_jejak(args.folder, {
                "waktu": datetime.now().astimezone().isoformat(timespec="seconds"),
                "jenis": "pulih", "jalur": p, "tingkat": 1, "pesan": "dikembalikan dari backup"
                if pedoman[p]["jenis"] == "file" else "dikembalikan seperti pedoman"})
        print(f"\n{n} dari {len(bisa)} dipulihkan."
              + (f" Versi sebelumnya ada di {pendek(str(wadah))}" if wadah.exists() else ""))
    if tanpa:
        kode = 1
        print(f"\n{col.red}Maaf, Heimdall tidak bisa memulihkan {len(tanpa)} file ini karena "
              f"kamu tidak punya backup-nya:{col.reset}")
        for e in tanpa[:20]:
            print(f"  {pendek(e['jalur'])}  {col.gray}{e['pesan']}{col.reset}")
        if len(tanpa) > 20:
            print(f"  ... dan {len(tanpa) - 20} lainnya")
        if cad.ditolak:
            print(f"{col.gray}Backup pernah kusarankan, dan kamu menolaknya pada "
                  f"{teks(cad.ditolak[:10])}.{col.reset}")
        print("Supaya tidak terulang: heimdall backup")
    if baru:
        print(f"\n{len(baru)} file baru tidak kuhapus. Periksa sendiri: heimdall periksa --rinci")
    return kode


# ---------------------------------------------------------------------------
# File umpan
# ---------------------------------------------------------------------------
def umpan(args, col):
    aksi, objek = (args.objek[0] if args.objek else "daftar"), args.objek[1:]
    ada = U.muat(args.folder)
    if aksi == "daftar" and not objek:
        for p in sorted(ada):
            print(f"  {col.green + 'terpasang' if os.path.exists(p) else col.red + 'hilang   '}"
                  f"{col.reset}  {pendek(p)}")
        print(f"{len(ada)} file umpan. " + ("Jangan dibuka sendiri: Heimdall akan mengabarimu."
              if ada else "Pasang: heimdall umpan pasang"))
        return 0
    if aksi not in ("pasang", "hapus"):
        raise Galat("pakai: heimdall umpan pasang [jalur...] | hapus [jalur...] | daftar")
    jalur, _ = muat_pantauan(args.folder)
    pedoman, gagal = muat_pedoman(args.folder), 0
    if aksi == "pasang":
        for p in pilih_jalur(objek) or [str(RUMAH / n) for n in U.BAWAAN]:
            if os.path.lexists(p):
                sudah = p in ada
                gagal += not sudah
                print(f"  {'sudah terpasang' if sudah else 'dilewati, sudah ada file asli'}  {pendek(p)}")
                continue
            ada[p] = U.buat(p)
            print(f"  {col.green}terpasang{col.reset}  {pendek(p)}")
    else:
        for p in pilih_jalur(objek) or list(ada):
            if p not in ada:
                gagal += 1
                print(f"  bukan file umpan  {pendek(p)}")
                continue
            del ada[p]
            with contextlib.suppress(FileNotFoundError):
                os.unlink(p)
            print(f"  dihapus  {pendek(p)}")
    # File ini buatan Heimdall sendiri, jadi langsung masuk pedoman kalau foldernya dijaga.
    lama = set(UMPAN)
    U.simpan(args.folder, args.folder_loki, ada)
    muat_umpan(args.folder)
    ubah = False
    for p in lama ^ UMPAN | {str(Path(p).parent) for p in lama ^ UMPAN}:
        if any(di_bawah(p, a) for a in jalur) and (e := periksa_satu(p, {})) != pedoman.get(p):
            ubah = True
            pedoman.pop(p, None)
            if e:
                pedoman[p] = e
    if ubah:
        simpan(args.folder / "pedoman.json", pedoman)
    if aksi == "pasang" and ada:
        print("\nIsinya password palsu yang unik per file. Kalau dibuka, Heimdall mengabarimu.\n"
              "Kalau passwordnya dipakai di Loki, Loki tahu file mana yang dicuri.\n"
              f"{col.gray}Program backup, antivirus, atau 'grep -r' milikmu juga bisa memicunya."
              f"{col.reset}")
    return 1 if gagal else 0


# ---------------------------------------------------------------------------
# Perintah lain
# ---------------------------------------------------------------------------
def baris_baru(jalur, lama):
    """Baris yang tidak ada di pedoman, atau None kalau tidak bisa dibandingkan."""
    if jalur in UMPAN:
        return None
    try:
        st = os.stat(jalur)
        if not stat.S_ISREG(st.st_mode) or st.st_size > BATAS_RINCI:
            return None
        data = Path(jalur).read_bytes()
    except OSError:
        return None
    if b"\0" in data or b"PRIVATE KEY" in data or (lama and "baris" not in lama):
        return None
    dikenal = set(lama["baris"]) if lama else set()
    return [(n, b.decode("utf-8", "backslashreplace"))
            for n, b in enumerate(data.splitlines(), 1) if hash_baris(b) not in dikenal]


def cetak_ubah(ubah, col, pedoman=None):
    for e in ubah:
        print(f"  {col.tingkat(e['tingkat'])}{NAMA_TINGKAT[e['tingkat']]:<7}{e['jenis']:<7}"
              f"{col.reset} {pendek(e['jalur'])}  {col.gray}{e['pesan']}{col.reset}")
        if pedoman is None or e["jenis"] == "hilang":
            continue
        baru = baris_baru(e["jalur"], pedoman.get(e["jalur"]))
        for n, b in (baru or [])[:20]:
            print(f"      {col.green}{n:>5} + {teks(b, 160)}{col.reset}")
        if baru and len(baru) > 20:
            print(f"      ... dan {len(baru) - 20} baris lain")
        elif baru == [] and "isi berubah" in e["pesan"]:
            print(f"      {col.gray}tidak ada baris baru: ada yang dihapus atau dipindah{col.reset}")


def periksa(args, col):
    jalur, abaikan = muat_pantauan(args.folder)
    pedoman = muat_pedoman(args.folder)
    ubah = banding(pedoman, potret(jalur, abaikan))
    if args.json:
        print(json.dumps(ubah, indent=2))
    elif not ubah:
        print(f"{col.green}Aman.{col.reset} {len(pedoman)} file dan folder sesuai pedoman.")
    else:
        print(f"{len(ubah)} perubahan sejak pedoman:\n")
        cetak_ubah(ubah, col, pedoman if args.rinci else None)
        print("\nKalau semua ini perbuatanmu: heimdall terima"
              "\nKalau bukan, kembalikan   : heimdall pulihkan"
              + ("" if args.rinci else "\nLihat baris yang ditambahkan: heimdall periksa --rinci"))
    return 1 if ubah else 0


def terima(args, col):
    jalur, abaikan = muat_pantauan(args.folder)
    pedoman = muat_pedoman(args.folder)
    kini = potret(jalur, abaikan)
    pilih = [os.path.abspath(os.path.expanduser(o)) for o in args.objek]
    ubah = [e for e in banding(pedoman, kini)
            if not pilih or any(di_bawah(e["jalur"], p) for p in pilih)]
    if not ubah:
        print("Tidak ada perubahan untuk diterima.")
        return 0
    cetak_ubah(ubah, col, pedoman)
    if not args.ya:
        jawab = tanya(f"\nTerima {len(ubah)} perubahan ini sebagai pedoman baru?", False)
        if jawab is None:
            raise Galat("butuh persetujuan. Tambahkan --ya kalau yakin")
        if not jawab:
            print("Dibatalkan. Pedoman tidak berubah.")
            return 1
    for e in ubah:
        if e["jalur"] in kini:
            pedoman[e["jalur"]] = kini[e["jalur"]]
        else:
            pedoman.pop(e["jalur"], None)
    simpan(args.folder / "pedoman.json", pedoman)
    print(f"{len(ubah)} perubahan diterima.")
    # File yang sudah dibackup diperbarui otomatis; sisanya hanya disarankan.
    cad = Cadangan(args.folder)
    perlu = cad.perlu({e["jalur"]: pedoman[e["jalur"]] for e in ubah if e["jalur"] in pedoman})
    lama = [x for x in perlu if x[0] in cad.file]
    if lama:
        buat_backup(args.folder, cad, lama, col)
    if len(perlu) > len(lama):
        print(f"{len(perlu) - len(lama)} file belum punya backup. Backup: heimdall backup")
    return 0


def atur(args, col):
    """tambah, hapus, abaikan: ubah daftar pantauan."""
    jalur, abaikan = muat_pantauan(args.folder)
    pedoman = muat_pedoman(args.folder)
    if not args.objek:
        raise Galat(f"pakai: heimdall {args.aksi} <{'pola' if args.aksi == 'abaikan' else 'jalur'}>")
    if args.aksi == "abaikan":
        for o in args.objek:
            if "/" in o or not o.strip("*?"):
                raise Galat(f"{teks(o)}: pola dicocokkan dengan nama file atau folder, mis. '*.log'")
        abaikan = abaikan + [o for o in dict.fromkeys(args.objek) if o not in abaikan]
        pedoman = {p: e for p, e in pedoman.items()
                   if any(di_bawah(p, a) and not terabaikan(p, a, abaikan) for a in jalur)}
        print("Diabaikan: " + "  ".join(map(teks, abaikan)))
    else:
        for o in args.objek:
            p = os.path.abspath(os.path.expanduser(o))
            if os.path.isdir(p):
                p = os.path.realpath(p)
            if args.aksi == "hapus":
                if p not in jalur:
                    raise Galat(f"{pendek(p)} tidak ada di daftar. Lihat: heimdall daftar")
                jalur.remove(p)
                pedoman = {q: e for q, e in pedoman.items() if any(di_bawah(q, a) for a in jalur)}
                print(f"Tidak dijaga lagi: {pendek(p)}")
                continue
            if p in jalur:
                print(f"Sudah dijaga: {pendek(p)}")
                continue
            if di_bawah(str(args.folder.resolve()), p):
                raise Galat(f"{pendek(p)} memuat catatan Heimdall sendiri, yang selalu berubah. "
                            "Pilih folder yang lebih spesifik")
            isi = potret([p], abaikan)
            jalur.append(p)
            for q, e in isi.items():
                pedoman.setdefault(q, e)
            if len(pedoman) > BATAS_ISI:
                raise Galat(f"totalnya melebihi {BATAS_ISI} file")
            print(f"Dijaga: {pendek(p)} ({len(isi)} file dan folder)" if isi else
                  f"Dijaga: {pendek(p)} (belum ada; dikabarkan kalau muncul)")
    # Pedoman dulu, supaya Heimdall yang sedang berjaga tidak salah alarm.
    simpan(args.folder / "pedoman.json", pedoman)
    simpan(args.folder / "pantauan.json", {"jalur": jalur, "abaikan": abaikan})
    if args.aksi == "tambah":
        ingatkan_backup(args, col, [os.path.realpath(p) if os.path.isdir(p) else p
                                    for p in pilih_jalur(args.objek)])
    return 0


def daftar(args, col):
    jalur, abaikan = muat_pantauan(args.folder)
    pedoman = muat_pedoman(args.folder)
    for t in (3, 2, 1):
        isi = [a for a in jalur if tingkat_jalur(a) == t]
        if isi:
            print(f"{col.tingkat(t)}{NAMA_TINGKAT[t].upper()}{col.reset}")
        for a in isi:
            n = sum(di_bawah(p, a) for p in pedoman)
            print(f"  {n or '-':>6}  {pendek(a)}{'' if n else col.gray + '  (belum ada)' + col.reset}")
    print(f"\nTotal {len(pedoman)} file dan folder.  Diabaikan: {'  '.join(map(teks, abaikan))}")
    return 0


def laporan(args, col):
    kejadian = []
    for nama in ("jejak.jsonl.1", "jejak.jsonl"):
        with contextlib.suppress(OSError), open(args.folder / nama, encoding="utf-8") as f:
            for b in f:
                with contextlib.suppress(ValueError):
                    kejadian.append(json.loads(b))
    kejadian = kejadian[-args.jumlah:]
    if args.json:
        print(json.dumps(kejadian, indent=2))
    elif not kejadian:
        print("Belum ada kejadian.")
    else:
        for e in kejadian:
            tamu = "  Loki: " + ", ".join(map(teks, e["tamu"])) if e.get("tamu") else ""
            print(f"{col.gray}{e['waktu'][:19].replace('T', ' ')}{col.reset}  "
                  f"{col.tingkat(e['tingkat'])}{e['jenis']:<8}{col.reset}  "
                  f"{pendek(e['jalur']) if e['jalur'] else ''}  {col.gray}{e['pesan']}{col.reset}"
                  f"{col.red}{tamu}{col.reset}")
    return 0


def notif(args, col):
    if args.objek != ["tes"]:
        raise Galat("pakai: heimdall notif tes   (menyambungkan bot: loki notif)")
    try:
        if not telegram(args.folder_loki, "Heimdall: tes notifikasi."):
            raise Galat("Telegram belum tersambung. Jalankan: loki notif")
    except GalatTelegram as e:
        raise Galat(str(e))
    print("Pesan tes terkirim. Cek Telegram.")
    return 0


# ---------------------------------------------------------------------------
# Latar: layanan systemd milik user
# ---------------------------------------------------------------------------
UNIT = "heimdall.service"


def kutip_unit(s):
    s = str(s).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{s}"'


def isi_unit(args):
    perintah = [sys.executable, Path(__file__).resolve(), "jaga", "--senyap", "--folder",
                args.folder.resolve(), "--folder-loki", args.folder_loki.resolve(),
                "--jeda", args.jeda]
    return ("[Unit]\nDescription=Heimdall, penjaga file\n\n"
            "[Service]\nExecStart=" + " ".join(map(kutip_unit, perintah)) + "\n"
            "Restart=on-failure\nRestartSec=10\nNoNewPrivileges=yes\nNice=10\nMemoryMax=512M\n\n"
            "[Install]\nWantedBy=default.target\n")


def ctl(*a):
    return subprocess.run(["systemctl", "--user", *a], capture_output=True, text=True)


def penjaga_aktif(folder):
    """Nomor proses Heimdall yang sedang berjaga, 0 kalau tidak dikenal, None kalau mati."""
    try:
        with open(folder / "jaga.lock") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return None
            except BlockingIOError:
                isi = f.read().strip()
                return int(isi) if isi.isdigit() else 0
    except OSError:
        return None


def berhenti(args, col):
    """Matikan Heimdall, di latar maupun di terminal lain, sampai `heimdall mulai`."""
    if args.objek:
        raise Galat("pakai: heimdall berhenti")
    if penjaga_aktif(args.folder) is None:
        print("Heimdall memang sedang tidak berjaga. Nyalakan: heimdall mulai")
        return 0
    if not args.ya and tanya("Selama berhenti, perubahan file dan umpan tidak langsung dikabarkan.\n"
                             "Matikan Heimdall?", True) is False:
        print("Dibatalkan. Heimdall tetap berjaga.")
        return 1
    if shutil.which("systemctl") and milik_layanan(penjaga_aktif(args.folder)):
        r = latar_ubah(args, ["disable", "--now", UNIT])
        if r.returncode:
            raise Galat(f"gagal menghentikan layanan: {r.stderr.strip()}")
    elif pid := penjaga_aktif(args.folder):
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGTERM)
    for _ in range(50):
        if penjaga_aktif(args.folder) is None:
            break
        time.sleep(0.1)
    else:
        raise Galat("Heimdall belum mau berhenti. Cek: heimdall latar status")
    ev = {"waktu": datetime.now().astimezone().isoformat(timespec="seconds"), "jenis": "berhenti",
          "jalur": "", "tingkat": 2, "pesan": "Heimdall dihentikan"}
    tulis_jejak(args.folder, ev)
    # Penyusup juga bisa menjalankan perintah ini, jadi pemiliknya selalu dikabari.
    with contextlib.suppress(GalatTelegram):
        telegram(args.folder_loki, "Heimdall: DIHENTIKAN\n\nPenjagaan file dimatikan lewat "
                 f"'heimdall berhenti'.\nWaktu: {ev['waktu'][:19].replace('T', ' ')}\n"
                 "Kalau bukan kamu, periksa komputermu.")
    print(f"{col.yellow}Heimdall berhenti berjaga.{col.reset} Ia tidak akan menyala sendiri.\n"
          "Nyalakan lagi: heimdall mulai")
    return 0


def milik_layanan(pid):
    return bool(pid) and ctl("show", UNIT, "-p", "MainPID", "--value").stdout.strip() == str(pid)


def mulai(args, col):
    """Nyalakan lagi. Kalau belum pernah dipasang di latar, pasang sekalian."""
    if args.objek:
        raise Galat("pakai: heimdall mulai")
    if penjaga_aktif(args.folder) is not None:
        print("Heimdall sudah berjaga. Hentikan: heimdall berhenti")
        return 0
    args.objek = ["mulai"] if letak_unit()[0].exists() else ["pasang"]
    return latar(args, col)


def letak_unit():
    dasar = Path(os.environ.get("XDG_CONFIG_HOME") or RUMAH / ".config")
    unit = dasar / "systemd/user" / UNIT
    return unit, unit.parent / "default.target.wants" / UNIT


def akui(folder):
    """Berkas layanan ini dibuat Heimdall sendiri, jadi langsung masuk pedoman."""
    unit, tautan = letak_unit()
    pedoman = muat_pedoman(folder)
    jalur, _ = muat_pantauan(folder)
    for p in (unit.parent, tautan.parent, unit, tautan):
        if any(di_bawah(str(p), a) for a in jalur):
            e = periksa_satu(str(p), {})
            if e:
                pedoman[str(p)] = e
            else:
                pedoman.pop(str(p), None)
    simpan(folder / "pedoman.json", pedoman)


def latar_ubah(args, perintah):
    r = ctl(*perintah)
    if not r.returncode:
        akui(args.folder)
    return r


def latar(args, col):
    objek = args.objek[0] if args.objek else "status"
    if objek not in ("pasang", "status", "copot", "mulai") or len(args.objek) > 1:
        raise Galat("pakai: heimdall latar pasang | status | copot")

    if not shutil.which("systemctl") or ctl("show-environment").returncode:
        raise Galat("mode latar butuh systemd, dan di sini tidak aktif")
    unit, _ = letak_unit()

    if objek == "copot":
        if not unit.exists():
            print("Heimdall memang tidak terpasang di latar.")
            return 0
        r = ctl("disable", "--now", UNIT)
        if r.returncode:
            raise Galat(f"gagal menghentikan layanan: {r.stderr.strip()}")
        unit.unlink()
        ctl("daemon-reload")
        akui(args.folder)
        print("Heimdall berhenti dan dicopot dari latar. Pedoman dan jejaknya tetap disimpan.")
        return 0
    if objek == "pasang":
        ingatkan_backup(args, col)
        ctl("stop", UNIT)
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text(isi_unit(args))
        for a in (("daemon-reload",), ("enable", UNIT)):
            r = ctl(*a)
            if r.returncode:
                raise Galat(r.stderr.strip())
        akui(args.folder)
        r = ctl("restart", UNIT)
        if r.returncode:
            raise Galat(r.stderr.strip())
        time.sleep(1.5)
    if objek == "mulai":
        r = latar_ubah(args, ["enable", UNIT])
        r = r if r.returncode else ctl("start", UNIT)
        if r.returncode:
            raise Galat(r.stderr.strip())
        time.sleep(1.5)
    if not unit.exists():
        print("Belum terpasang di latar. Pasang: heimdall latar pasang")
        return 0
    aktif = ctl("is-active", UNIT).stdout.strip() == "active"
    print(f"Heimdall di latar: {col.green + 'BERJAGA' if aktif else col.red + 'MATI'}{col.reset}")
    if not aktif:
        print(f"Nyalakan: heimdall mulai\nKalau tidak mau menyala: journalctl --user -u {UNIT} -n 20")
        return 1
    print("Riwayat: heimdall laporan     Hentikan: heimdall berhenti")
    r = subprocess.run(["loginctl", "show-user", getpass.getuser(), "-p", "Linger", "--value"],
                       capture_output=True, text=True) if shutil.which("loginctl") else None
    if r and r.stdout.strip() == "no":
        print("Supaya tetap jalan setelah kamu logout: loginctl enable-linger")
    if "microsoft" in os.uname().release.lower():
        print("Catatan WSL: Heimdall ikut mati kalau WSL berhenti. Perubahan selama itu\n"
              "dikabarkan saat ia menyala lagi.")
    return 0


# ---------------------------------------------------------------------------
# Menu
# ---------------------------------------------------------------------------
LOGO = r"""
                                        @@
                                    @:.........:@
                                    @:..........::@
                                     @::........::-@
                                      +=@--::::---@
                                      **=-:.....
==:                                 %@%++--...
-++=                               #@@#*+-:..
 -=*#*                          *%@#=+**=-.
   *##++=                    *%@@*===--.--
    .=+=++**+           *#%@@%+++=--:..
       :==+=+++*#%%%@@#*+=++++=--:...
          ..-===++++##+===--:....
                 ...--....
"""
EMAS = {**dict.fromkeys(".:", 58), **dict.fromkeys("-=", 94), **dict.fromkeys("+*", 136),
        "#": 178, "%": 179, "@": 222}


def cetak_menu(col):
    c = col
    baris = LOGO.strip("\n").split("\n")
    print()
    if shutil.get_terminal_size().columns >= max(map(len, baris)) + 2:
        for b in baris:
            if c.reset:
                b = "".join(x if x == " " else f"\033[38;5;{EMAS[x]}m{x}" for x in b) + c.reset
            print("  " + b)
    print(f"\n  {c.bold}{c.yellow}H E I M D A L L{c.reset}  {c.gray}v{VERSION} - penjaga file, "
          f"sang pengawas Bifrost{c.reset}\n\n"
          "  Heimdall menjaga banyak file dan folder sekaligus. Begitu ada yang\n"
          "  baru, berubah, atau hilang, ia meniup Gjallarhorn: mencatat dan\n"
          "  mengabarimu lewat Telegram.\n\n"
          f"{c.bold}  PERINTAH{c.reset}")
    for cmd, arti in (
            ("heimdall jaga", "berjaga di terminal ini"),
            ("heimdall latar pasang", "berjaga terus di latar belakang"),
            ("heimdall berhenti", "matikan penjagaan"),
            ("heimdall mulai", "nyalakan lagi"),
            ("heimdall periksa --rinci", "apa saja yang berubah, sampai barisnya"),
            ("heimdall terima", "perubahan itu perbuatanku, jadikan pedoman"),
            ("heimdall backup", "simpan salinan aman semua file yang dijaga"),
            ("heimdall pulihkan", "kembalikan file yang dirusak atau dihapus"),
            ("heimdall umpan pasang", "taruh file password palsu sebagai jebakan"),
            ("heimdall tambah ~/proyek", "jaga folder lain beserta isinya"),
            ("heimdall hapus ~/proyek", "berhenti menjaganya"),
            ("heimdall abaikan '*.log'", "lewati nama file atau folder tertentu"),
            ("heimdall daftar", "semua yang sedang dijaga"),
            ("heimdall laporan", "riwayat kejadian"),
            ("heimdall notif tes", "kirim pesan tes lewat bot Loki")):
        print(f"  {c.green}{cmd:<27}{c.reset}{arti}")
    print()


AKSI = {"jaga": jaga, "latar": latar, "berhenti": berhenti, "mulai": mulai, "periksa": periksa, "terima": terima, "tambah": atur,
        "hapus": atur, "abaikan": atur, "daftar": daftar, "laporan": laporan, "notif": notif,
        "backup": backup, "pulihkan": pulihkan, "umpan": umpan}


def jeda_sah(s):
    n = float(s)
    if not 1 <= n <= 3600:
        raise argparse.ArgumentTypeError("antara 1 dan 3600 detik")
    return n


def main(argv=None):
    ap = argparse.ArgumentParser(prog="heimdall", description="Penjaga file: tahu kalau ada yang berubah.")
    ap.add_argument("aksi", nargs="?", choices=AKSI, metavar="aksi",
                    help=", ".join(AKSI) + ". Kosong = tampilkan menu")
    ap.add_argument("objek", nargs="*", help="jalur, pola, atau sub-perintah")
    ap.add_argument("--rinci", action="store_true", help="periksa: tampilkan baris yang ditambahkan")
    ap.add_argument("--ya", action="store_true", help="terima / pulihkan / berhenti: tanpa bertanya")
    ap.add_argument("--json", action="store_true", help="periksa / laporan dalam JSON")
    ap.add_argument("-n", "--jumlah", type=int, default=50, help="laporan: jumlah kejadian (50)")
    ap.add_argument("--jeda", type=jeda_sah, default=JEDA, help=f"detik antar pemeriksaan ({JEDA})")
    ap.add_argument("--folder", type=Path, default=RUMAH / ".heimdall",
                    help="tempat pedoman dan jejak (~/.heimdall)")
    ap.add_argument("--folder-loki", type=Path, default=RUMAH / ".loki", help="data Loki (~/.loki)")
    ap.add_argument("--senyap", action="store_true", help="jaga: jangan cetak kejadian ke layar")
    ap.add_argument("--no-color", action="store_true", help="matikan warna")
    ap.add_argument("-V", "--version", action="version", version=f"heimdall {VERSION}")
    args = ap.parse_args(argv)
    col = C(sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ)
    if args.aksi is None:
        cetak_menu(col)
        return 0
    if args.objek and args.aksi in ("jaga", "periksa", "daftar", "laporan"):
        ap.error(f"{args.aksi} tidak memakai argumen tambahan")
    try:
        args.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        if args.aksi not in ("laporan", "notif", "berhenti"):
            muat_umpan(args.folder)
            siapkan(args.folder, col)
        return AKSI[args.aksi](args, col)
    except (Galat, GagalPulih, OSError) as e:
        print(f"heimdall: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
