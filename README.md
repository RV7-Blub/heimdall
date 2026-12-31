# Heimdall

Penjaga file. Heimdall mengawasi banyak file dan folder sekaligus, lalu memberi
tahu begitu ada yang baru, berubah, atau hilang. Ia hanya membaca: file yang
dijaga tidak pernah diubah atau dipulihkan.

Butuh Python 3.11+ di Linux atau WSL, tanpa dependency.

## Menjalankan

```sh
./heimdall                      # menu
./heimdall jaga                 # berjaga di terminal ini
./heimdall latar pasang         # berjaga terus di latar belakang
./heimdall periksa --rinci      # apa saja yang berubah, sampai barisnya
./heimdall terima               # itu perbuatanku, jadikan pedoman baru
./heimdall terima ~/.bashrc     # terima satu file atau folder saja
./heimdall tambah ~/proyek      # jaga folder lain beserta isinya
./heimdall hapus ~/proyek       # berhenti menjaganya
./heimdall abaikan '*.log'      # lewati nama file atau folder tertentu
./heimdall daftar               # semua yang dijaga
./heimdall laporan              # riwayat kejadian
```

Pemakaian pertama merekam keadaan saat itu sebagai **pedoman** yang dianggap aman.

## Yang dijaga sejak awal

| Tingkat | Tempat |
|---|---|
| gawat | `~/.ssh`, layanan systemd, cron, sudoers, `/etc/passwd`, konfigurasi SSH dan PAM, umpan dan token Loki |
| tinggi | `.bashrc` dan sejenisnya, `~/.local/bin`, `/usr/local/bin`, `/etc/profile.d`, setelan Claude Code, kode Heimdall, Loki, dan Hermes |
| sedang | semua yang kamu tambahkan sendiri |

File yang belum ada juga dijaga: kalau `~/.ssh/authorized_keys` tiba-tiba muncul,
kamu dikabari. File yang mendapat izin setuid selalu gawat.

## Kerja sama dengan Loki

- **Telegram:** memakai bot yang disambungkan lewat `loki notif`. Isi pesan hanya
  nama file dan jenis perubahannya, tidak pernah isi file. Perubahan yang
  berdekatan digabung jadi satu pesan. Tes: `heimdall notif tes`.
- **Tamu:** kalau Loki mencatat login, perintah, scan, atau umpan dimakan dalam 15
  menit terakhir, perubahan apa pun naik ke tingkat gawat dan IP-nya disertakan.
  Waktu yang berdekatan adalah petunjuk, bukan bukti. Usut dengan `loki lacak <ip>`.

- **Dashboard:** laporan Heimdall tampil di `loki dashboard`, dan `loki heimdall`
  membuka menunya.

Tanpa Loki, Heimdall tetap jalan, hanya tanpa Telegram.

## Batasan

- Heimdall memberi tahu setelah perubahan terjadi (dicek tiap 5 detik, atur dengan
  `--jeda`). Ia tidak mencegahnya dan tidak tahu siapa pelakunya. File yang dibuat
  lalu dihapus di antara dua pemeriksaan tidak terlihat.
- Penyusup yang sudah masuk sebagai user-mu bisa mematikan Heimdall atau menerima
  perubahannya sendiri. `terima`, `hapus`, dan pedoman yang rusak dikabarkan selama
  Heimdall berjaga, tapi matinya Heimdall tidak.
- File yang hanya bisa dibaca root, seperti `/etc/shadow`, dipantau lewat ukuran dan
  waktu ubahnya saja.
- `.git`, `__pycache__`, `.venv`, `node_modules`, `known_hosts`, dan file sementara
  editor dilewati. Daftarnya ada di `~/.heimdall/pantauan.json`.
- Update resmi ikut dikabarkan, misalnya saat Claude Code memperbarui dirinya atau
  `apt` memasang layanan. Periksa, lalu `heimdall terima`.
- Maksimal 50.000 file dan folder.

Pedoman dan jejak ada di `~/.heimdall`, hanya bisa dibaca olehmu.

## Tes

```sh
python3 -m unittest
```
