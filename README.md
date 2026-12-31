# Heimdall

Penjaga file. Heimdall mengawasi banyak file dan folder sekaligus, lalu memberi
tahu begitu ada yang baru, berubah, atau hilang. Kalau kamu punya backup, ia juga
bisa mengembalikan file yang dirusak. File yang dijaga hanya diubah saat kamu
menyuruhnya memulihkan.

Butuh Python 3.11+ di Linux atau WSL, tanpa dependency.

## Menjalankan

```sh
./heimdall                      # menu
./heimdall jaga                 # berjaga di terminal ini
./heimdall latar pasang         # berjaga terus di latar belakang
./heimdall berhenti             # matikan, di latar maupun di terminal lain
./heimdall mulai                # nyalakan lagi
./heimdall periksa --rinci      # apa saja yang berubah, sampai barisnya
./heimdall terima               # itu perbuatanku, jadikan pedoman baru
./heimdall terima ~/.bashrc     # terima satu file atau folder saja
./heimdall backup               # simpan salinan aman semua file yang dijaga
./heimdall backup daftar        # file apa saja yang punya backup
./heimdall pulihkan             # kembalikan semua yang berubah atau hilang
./heimdall pulihkan ~/.bashrc   # kembalikan satu file atau folder saja
./heimdall umpan pasang         # taruh file password palsu sebagai jebakan
./heimdall tambah ~/proyek      # jaga folder lain beserta isinya
./heimdall hapus ~/proyek       # berhenti menjaganya
./heimdall abaikan '*.log'      # lewati nama file atau folder tertentu
./heimdall daftar               # semua yang dijaga
./heimdall laporan              # riwayat kejadian
```

Pemakaian pertama merekam keadaan saat itu sebagai **pedoman** yang dianggap aman.

## Backup dan pemulihan

Heimdall menyarankan backup saat kamu memasangnya di latar, berjaga di terminal,
atau menambah folder. Boleh ditolak, tapi file tanpa backup tidak bisa dipulihkan.

- Yang dibackup hanya versi yang cocok dengan pedoman, jadi file yang sudah diutak-atik
  penyusup tidak tersimpan sebagai versi aman.
- Setelah `terima`, file yang sudah punya backup diperbarui otomatis. Lima versi disimpan.
- Sebelum menimpa, versi sekarang disalin ke `~/.heimdall/karantina` sebagai bukti.
- File baru yang mencurigakan tidak dihapus. Periksa dan hapus sendiri.
- Untuk file milik root, Heimdall memberi perintah `sudo` yang bisa kamu jalankan.
- Backup ada di `~/.heimdall/backup`, tidak dienkripsi, dan bisa memuat rahasia seperti
  kunci SSH. File di atas 100 MB atau yang hanya bisa dibaca root dilewati.

Backup ini ada di komputer yang sama. Penyusup yang masuk sebagai user-mu bisa
menghapusnya, jadi simpan juga salinan penting di tempat lain.

## File umpan

`heimdall umpan pasang` menaruh `~/passwords.txt`, `~/backup/server-lama.txt`, dan
`~/.env.production`, atau di jalur yang kamu pilih. File asli tidak pernah ditimpa.
Isinya password palsu yang berbeda di tiap file:

1. File dibuka: Heimdall langsung mengabarimu, tingkat gawat.
2. Passwordnya dipakai di Loki: Loki menerimanya, merekam penyusup, dan menyebut file
   mana yang dicuri.

Heimdall tidak tahu siapa yang membuka. Program backup, antivirus, atau `grep -r`
milikmu juga memicunya. Pembacaan dari Windows (`\\wsl$`) belum diuji.
Cabut dengan `heimdall umpan hapus`.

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
  Heimdall berjaga. `heimdall berhenti` juga dikabarkan ke Telegram, tapi kalau
  prosesnya dimatikan paksa, tidak ada kabar.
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
