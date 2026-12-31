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
        self.cli("periksa")

    def cli(self, *a):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            kode = H.main([*a, "--folder", str(self.data), "--folder-loki", str(self.loki)])
        return kode, out.getvalue()

    def penjaga(self):
        h = H.Heimdall(self.data, self.loki, diam=True)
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


if __name__ == "__main__":
    unittest.main()
