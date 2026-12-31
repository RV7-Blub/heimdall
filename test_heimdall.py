import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

import heimdall as H


class Uji(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.akar = Path(tmp.name).resolve()
        self.data, self.loki, self.rumah = (self.akar / n for n in ("data", "loki", "rumah"))
        self.loki.mkdir()
        (self.rumah / "sub").mkdir(parents=True)
        (self.rumah / "a.txt").write_text("satu\ndua\n")
        (self.rumah / "sub/b.txt").write_text("b")
        self.kirim = mock.Mock(return_value=True)
        for nama, nilai in (("GAWAT", [str(self.rumah / "gawat")]), ("TINGGI", [str(self.rumah)]),
                            ("telegram", self.kirim)):
            p = mock.patch.object(H, nama, nilai)
            p.start()
            self.addCleanup(p.stop)
        self.jawab = mock.Mock(return_value=None)
        p = mock.patch.object(H, "tanya", self.jawab)
        p.start()
        self.addCleanup(p.stop)
        self.cli("periksa")

    def cli(self, *a):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            kode = H.main([*a, "--folder", str(self.data), "--folder-loki", str(self.loki)])
        return kode, out.getvalue()

    def penjaga(self):
        h = H.Heimdall(self.data, self.loki, diam=True)
        self.addCleanup(h.pengintai.tutup)
        h.putaran(0)
        return h

    def jejak(self):
        try:
            return [json.loads(b) for b in (self.data / "jejak.jsonl").read_text().splitlines()]
        except FileNotFoundError:
            return []

    def jenis(self):
        return sorted((e["jenis"], Path(e["jalur"]).name) for e in self.jejak())

    def test_tenang(self):
        self.penjaga().putaran(0)
        self.assertEqual(self.jejak(), [])
        self.assertEqual(self.cli("periksa")[0], 0)

    def test_banyak_perubahan_sekaligus(self):
        h = self.penjaga()
        (self.rumah / "a.txt").write_text("satu\nTIGA\n")
        (self.rumah / "sub/b.txt").unlink()
        (self.rumah / "sub/c.txt").write_text("c")
        (self.rumah / "gawat").write_text("kunci")
        h.putaran(0)
        self.assertEqual(self.jenis(), [("baru", "c.txt"), ("baru", "gawat"),
                                        ("hilang", "b.txt"), ("ubah", "a.txt")])
        self.assertEqual(self.jejak()[0]["tingkat"], 3)
        self.kirim.assert_called_once()
        pesan = self.kirim.call_args[0][1]
        self.assertIn("GAWAT", pesan)
        for n in ("a.txt", "b.txt", "c.txt"):
            self.assertIn(n, pesan)
        self.assertNotIn("TIGA", pesan)
        h.putaran(0)
        self.assertEqual(len(self.jejak()), 4)

    def test_mtime_dipalsukan(self):
        h = self.penjaga()
        f = self.rumah / "a.txt"
        st = f.stat()
        f.write_text("satu\nDUA\n")
        os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
        h.putaran(0)
        self.assertEqual(self.jenis(), [("ubah", "a.txt")])

    def test_simpan_ulang_isi_sama(self):
        h = self.penjaga()
        (self.rumah / "a.txt").write_text("satu\ndua\n")
        h.putaran(0)
        self.assertEqual(self.jejak(), [])

    def test_izin_dan_setuid(self):
        h = self.penjaga()
        (self.rumah / "a.txt").chmod(0o4755)
        h.putaran(0)
        e = self.jejak()[0]
        self.assertEqual(e["tingkat"], 3)
        self.assertIn("SETUID", e["pesan"])

    def test_tautan(self):
        (self.rumah / "t").symlink_to("a.txt")
        self.cli("terima", "--ya")
        h = self.penjaga()
        (self.rumah / "t").unlink()
        (self.rumah / "t").symlink_to("sub/b.txt")
        h.putaran(0)
        self.assertIn(("ubah", "t"), self.jenis())

    def test_berubah_saat_mati_dikabarkan_sekali(self):
        self.penjaga()
        (self.rumah / "a.txt").write_text("x")
        self.penjaga()
        self.penjaga()
        self.assertEqual(self.jenis(), [("ubah", "a.txt")])

    def test_berubah_sebelum_jaga_pertama(self):
        (self.rumah / "a.txt").write_text("x")
        self.penjaga()
        self.assertEqual(self.jenis(), [("ubah", "a.txt")])

    def test_kembali_semula_tidak_dikirim(self):
        h = self.penjaga()
        (self.rumah / "a.txt").write_text("x")
        h.putaran(0)
        (self.rumah / "a.txt").write_text("satu\ndua\n")
        h.pengabar.boleh = 0
        h.putaran(0)
        self.assertEqual(self.jejak()[-1]["jenis"], "cocok")
        self.kirim.assert_called_once()

    def test_terima(self):
        (self.rumah / "a.txt").write_text("satu\nbaru\n")
        (self.rumah / "c.txt").write_text("c")
        kode, out = self.cli("periksa", "--rinci")
        self.assertEqual(kode, 1)
        self.assertIn("2 + baru", out)
        self.assertNotIn("+ satu", out)
        self.assertEqual(self.cli("terima", str(self.rumah / "a.txt"), "--ya")[0], 0)
        ubah = json.loads(self.cli("periksa", "--json")[1])
        self.assertEqual([Path(e["jalur"]).name for e in ubah], ["c.txt"])

    def test_terima_dikabarkan(self):
        h = self.penjaga()
        (self.rumah / "a.txt").write_text("x")
        h.putaran(0)
        self.cli("terima", "--ya")
        h.putaran(0)
        self.assertEqual(self.jejak()[-1]["jenis"], "terima")

    def test_tambah_hapus_saat_berjaga(self):
        lain = self.akar / "lain"
        lain.mkdir()
        (lain / "x").write_text("x")
        h = self.penjaga()
        self.assertEqual(self.cli("tambah", str(lain))[0], 0)
        h.putaran(0)
        self.assertEqual(self.jenis(), [("pantauan", "lain")])
        (lain / "x").write_text("y")
        h.putaran(0)
        self.assertEqual(self.jejak()[-1]["jalur"], str(lain / "x"))
        self.cli("hapus", str(lain))
        h.putaran(0)
        self.assertEqual(self.jejak()[-1]["pesan"], "TIDAK dijaga lagi")
        self.assertEqual(self.cli("periksa")[0], 0)

    def test_tambah_folder_data_sendiri_ditolak(self):
        self.assertEqual(self.cli("tambah", str(self.akar))[0], 2)

    def test_abaikan(self):
        h = self.penjaga()
        (self.rumah / "x.log").write_text("1")
        (self.rumah / "__pycache__").mkdir()
        (self.rumah / "__pycache__/m.pyc").write_text("1")
        self.cli("abaikan", "*.log")
        h.putaran(0)
        self.assertEqual({e["jenis"] for e in self.jejak()}, {"pantauan"})
        self.assertEqual(self.cli("periksa")[0], 0)

    def test_pedoman_dihapus_penyusup(self):
        h = self.penjaga()
        (self.data / "pedoman.json").unlink()
        h.putaran(0)
        h.putaran(0)
        self.assertEqual([e["tingkat"] for e in self.jejak()], [3])
        (self.rumah / "a.txt").write_text("x")
        h.putaran(0)
        self.assertEqual(self.jejak()[-1]["jenis"], "ubah")
        self.assertEqual(self.cli("periksa")[0], 2)

    def catat_loki(self, jenis, menit):
        w = (datetime.now().astimezone() - timedelta(minutes=menit)).isoformat(timespec="seconds")
        with open(self.loki / "jejak.jsonl", "a") as f:
            f.write(json.dumps({"waktu": w, "jenis": jenis, "ip": "203.0.113.7"}) + "\n")

    def test_loki_menaikkan_tingkat(self):
        self.catat_loki("login", 3)
        self.catat_loki("umpan", 2)
        h = self.penjaga()
        (self.rumah / "a.txt").write_text("x")
        h.putaran(0)
        e = self.jejak()[-1]
        self.assertEqual((e["tingkat"], e["tamu"]), (3, {"203.0.113.7": "umpan"}))
        self.assertIn("203.0.113.7 (umpan)", self.kirim.call_args[0][1])

    def test_loki_lama_atau_cuma_sentuh_tidak_dihitung(self):
        self.catat_loki("umpan", 60)
        self.catat_loki("sentuh", 1)
        h = self.penjaga()
        (self.rumah / "a.txt").write_text("x")
        h.putaran(0)
        self.assertNotIn("tamu", self.jejak()[-1])

    def test_kirim_gagal_dicoba_lagi(self):
        self.kirim.side_effect = H.GalatTelegram("putus")
        h = self.penjaga()
        (self.rumah / "a.txt").write_text("x")
        with contextlib.redirect_stderr(io.StringIO()):
            h.putaran(0)
        self.assertEqual(len(h.pengabar.antre), 1)
        self.kirim.side_effect = None
        h.pengabar.boleh = 0
        h.putaran(0)
        self.assertEqual(h.pengabar.antre, [])

    def test_kunci_privat_dan_nama_jahat(self):
        (self.rumah / "k").write_text("-----BEGIN PRIVATE KEY-----\nrahasia\n")
        (self.rumah / "x\x1b[2Jy").write_text("a")
        (self.rumah / os.fsdecode(b"\xff")).write_text("a")
        os.mkfifo(self.rumah / "pipa")
        self.penjaga()
        out = self.cli("periksa", "--rinci")[1]
        self.assertNotIn("rahasia", out)
        self.assertNotIn("\x1b", out)
        out.encode()
        self.assertEqual(self.cli("terima", "--ya")[0], 0)
        self.assertEqual(self.cli("periksa")[0], 0)

    @unittest.skipIf(os.geteuid() == 0, "root bisa membaca semuanya")
    def test_file_tertutup_tetap_terpantau(self):
        f = self.rumah / "a.txt"
        f.chmod(0)
        self.cli("terima", "--ya")
        h = self.penjaga()
        f.chmod(0o600)
        f.write_text("lain")
        f.chmod(0)
        h.putaran(0)
        self.assertEqual(self.jenis(), [("ubah", "a.txt")])

    # --- backup dan pemulihan ---
    def test_backup_lalu_pulihkan(self):
        self.assertEqual(self.cli("backup")[0], 0)
        a, b = self.rumah / "a.txt", self.rumah / "sub/b.txt"
        a.chmod(0o640)
        self.cli("terima", "--ya")
        a.write_text("dirusak")
        a.chmod(0o777)
        b.unlink()
        (self.rumah / "sub").rmdir()
        (self.rumah / "asing").write_text("x")
        kode, out = self.cli("pulihkan", "--ya")
        self.assertEqual(kode, 0, out)
        self.assertEqual((a.read_text(), a.stat().st_mode & 0o777), ("satu\ndua\n", 0o640))
        self.assertEqual(b.read_text(), "b")
        self.assertTrue((self.rumah / "asing").exists())
        bukti = [p.read_text() for p in (self.data / "karantina").rglob("a.txt")]
        self.assertEqual(bukti, ["dirusak"])
        ubah = json.loads(self.cli("periksa", "--json")[1])
        self.assertEqual([Path(e["jalur"]).name for e in ubah], ["asing"])

    def test_pulihkan_butuh_persetujuan(self):
        self.cli("backup")
        a = self.rumah / "a.txt"
        a.write_text("x")
        self.assertEqual(self.cli("pulihkan")[0], 2)
        self.jawab.return_value = False
        self.assertEqual(self.cli("pulihkan")[0], 1)
        self.assertEqual(a.read_text(), "x")

    def test_menolak_backup_lalu_maaf(self):
        self.jawab.return_value = False
        out = self.cli("tambah", str(self.rumah / "a.txt"))[1]
        self.assertIn("tidak\nakan bisa memulihkannya", out)
        (self.rumah / "a.txt").unlink()
        kode, out = self.cli("pulihkan")
        self.assertEqual(kode, 1)
        self.assertIn("Maaf", out)
        self.assertIn("menolaknya", out)
        self.assertFalse((self.rumah / "a.txt").exists())

    def test_file_yang_sudah_dirusak_tidak_dibackup(self):
        (self.rumah / "a.txt").write_text("jahat")
        out = self.cli("backup")[1]
        self.assertIn("terima dulu", out)
        self.assertIn("Maaf", self.cli("pulihkan", "--ya")[1])

    def test_backup_dirusak_tidak_dipakai(self):
        self.cli("backup")
        for p in (self.data / "backup/objek").iterdir():
            p.write_text("racun")
        a = self.rumah / "a.txt"
        a.write_text("x")
        kode, out = self.cli("pulihkan", "--ya")
        self.assertEqual(kode, 1)
        self.assertIn("diutak-atik", out)
        self.assertEqual(a.read_text(), "x")
        self.assertEqual([p.name for p in self.rumah.iterdir() if "heimdall" in p.name], [])

    def test_diganti_tautan_tidak_menimpa_tujuannya(self):
        self.cli("backup")
        a, lain = self.rumah / "a.txt", self.akar / "lain"
        lain.write_text("milik lain")
        a.unlink()
        a.symlink_to(lain)
        self.assertEqual(self.cli("pulihkan", "--ya")[0], 0)
        self.assertEqual((a.is_symlink(), a.read_text(), lain.read_text()),
                         (False, "satu\ndua\n", "milik lain"))

    def test_terima_memperbarui_backup(self):
        self.cli("backup")
        a = self.rumah / "a.txt"
        a.write_text("versi 2")
        self.cli("terima", "--ya")
        a.unlink()
        self.cli("pulihkan", "--ya")
        self.assertEqual(a.read_text(), "versi 2")

    @unittest.skipIf(os.geteuid() == 0, "root bisa menulis ke mana saja")
    def test_butuh_root_memberi_perintah(self):
        self.cli("backup")
        (self.rumah / "sub/b.txt").write_text("x")
        (self.rumah / "sub").chmod(0o500)
        self.addCleanup((self.rumah / "sub").chmod, 0o700)
        self.cli("terima", str(self.rumah / "sub"), "--ya")
        (self.rumah / "sub").chmod(0o700)
        (self.rumah / "sub/b.txt").write_text("y")
        (self.rumah / "sub").chmod(0o500)
        kode, out = self.cli("pulihkan", "--ya")
        self.assertEqual(kode, 1)
        self.assertIn("sudo install", out)

    def test_berhenti_mematikan_penjaga_di_terminal_lain(self):
        import subprocess
        import sys
        self.assertIn("tidak berjaga", self.cli("berhenti")[1])
        p = subprocess.Popen([sys.executable, H.__file__, "jaga", "--folder", str(self.data),
                              "--folder-loki", str(self.loki)], stdout=subprocess.DEVNULL,
                             stdin=subprocess.DEVNULL)
        self.addCleanup(p.kill)
        import time
        habis = time.monotonic() + 10
        while not H.penjaga_aktif(self.data) and time.monotonic() < habis:
            time.sleep(0.05)
        self.assertEqual(H.penjaga_aktif(self.data), p.pid)
        self.jawab.return_value = False
        self.assertEqual(self.cli("berhenti")[0], 1)
        self.assertIsNone(p.poll())
        time.sleep(0.3)
        self.assertEqual(self.cli("berhenti", "--ya")[0], 0)
        self.assertEqual(p.wait(5), 0)
        self.assertEqual(self.jejak()[-1]["jenis"], "berhenti")
        self.assertIn("DIHENTIKAN", self.kirim.call_args[0][1])

    # --- file umpan ---
    def test_umpan_dibuka(self):
        f = self.rumah / "passwords.txt"
        self.assertEqual(self.cli("umpan", "pasang", str(f))[0], 0)
        self.assertEqual(self.cli("periksa")[0], 0)
        self.assertEqual(self.cli("periksa", "--rinci")[0], 0)
        h = self.penjaga()
        h.putaran(0)
        self.assertEqual(self.jejak(), [])      # Heimdall tidak memicu alarmnya sendiri
        isi = f.read_text()
        h.cek_umpan()
        f.read_text()
        h.cek_umpan()
        self.assertEqual([(e["jenis"], e["tingkat"]) for e in self.jejak()], [("umpan", 3)])
        sandi = json.loads((self.loki / "umpan_file.json").read_text())
        self.assertEqual(list(sandi.values()), [str(f)])
        self.assertIn(list(sandi)[0], isi)

    def test_umpan_dibuka_selagi_mati(self):
        f = self.rumah / "passwords.txt"
        self.cli("umpan", "pasang", str(f))
        f.read_text()
        self.penjaga()
        self.assertEqual([e["pesan"] for e in self.jejak()],
                         ["file umpan DIBUKA selagi tidak diawasi"])

    def test_umpan_hilang_dan_tidak_menimpa(self):
        f = self.rumah / "passwords.txt"
        self.assertEqual(self.cli("umpan", "pasang", str(self.rumah / "a.txt"))[0], 1)
        self.assertEqual((self.rumah / "a.txt").read_text(), "satu\ndua\n")
        self.cli("umpan", "pasang", str(f))
        h = self.penjaga()
        f.unlink()
        h.cek_umpan()
        h.cek_umpan()
        self.assertEqual([e["pesan"] for e in self.jejak()], ["file umpan HILANG atau dipindah"])
        self.assertEqual(self.cli("umpan", "hapus", str(f))[0], 0)
        self.assertEqual(self.cli("periksa")[0], 0)


if __name__ == "__main__":
    unittest.main()
