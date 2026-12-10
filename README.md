# Panduan: assess.sh v5.0 + Trivy + correlate.py di Kali

Alur: server (offline) → salin manual → Kali (ada internet) → Trivy per server → korelasi semua server
→ unggah hasil ke chat Claude.

| Script | Dijalankan di | Fungsi |
|---|---|---|
| `assess.sh` v5.0 | setiap server (WS dan APP) | assessment satu server, read-only |
| `kali_scan.sh` v1.1 | Kali | Trivy offline atas SBOM/config hasil assess |
| `correlate.py` v1.0 (baru) | Kali | menyambungkan hasil SEMUA server: vhost WS → backend → aplikasi → actuator/konsol, lalu memberi severity |

## A. Siapkan Kali — sekali saja

Jalankan sebagai user khusus, bukan root, dan tanpa kredensial produksi di mesin ini.

```bash
sudo useradd -m -s /bin/bash trivyscan && sudo su - trivyscan
mkdir -p ~/trivy && cd ~/trivy

V=0.76.2
curl -fLO https://github.com/aquasecurity/trivy/releases/download/v$V/trivy_${V}_Linux-64bit.tar.gz
curl -fLO https://github.com/aquasecurity/trivy/releases/download/v$V/trivy_${V}_checksums.txt

# WAJIB: harus tertulis "OK". Kalau tidak, hapus file dan jangan dipakai.
sha256sum -c --ignore-missing trivy_${V}_checksums.txt

tar xzf trivy_${V}_Linux-64bit.tar.gz trivy
mkdir -p ~/bin && mv trivy ~/bin/ && export PATH=$HOME/bin:$PATH
echo 'export PATH=$HOME/bin:$PATH' >> ~/.bashrc
trivy --version        # harus 0.76.2
```

Verifikasi tanda tangan (disarankan, butuh `cosign`):

```bash
curl -fLO https://github.com/aquasecurity/trivy/releases/download/v$V/trivy_${V}_Linux-64bit.tar.gz.sigstore.json
cosign verify-blob trivy_${V}_Linux-64bit.tar.gz \
  --bundle trivy_${V}_Linux-64bit.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/aquasecurity/trivy/\.github/workflows/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# harus tertulis: Verified OK
```

Aturan versi:

- Pakai v0.70 ke atas. **Jangan** pakai 0.69.4, 0.69.5, 0.69.6 (versi berbahaya dari insiden Maret 2026).
- Checksum dan tanda tangan hanya membuktikan file sama dengan yang dirilis. Keduanya **tidak** melindungi dari rilis resmi yang disusupi. Karena itu jangan langsung memakai rilis yang baru keluar; tunggu minimal 7 hari dan pastikan tidak ada pengumuman insiden di GitHub `aquasecurity/trivy`.
- Unduh hanya dari GitHub Releases `aquasecurity/trivy`. Jangan dari Docker Hub, `apt`, atau skrip `curl | sh`.
- Jangan pernah memasang Trivy di server produksi/UAT.

Salin `kali_scan.sh` dan `correlate.py` ke `~/trivy/` lalu:

```bash
chmod +x ~/trivy/kali_scan.sh
python3 --version      # correlate.py butuh python3 (bawaan Kali), tanpa library tambahan
mkdir -p ~/trivy/hasil # semua arsip assess dari semua server dikumpulkan di sini
```

Bila file disalin lewat Windows dan muncul error `$'\r'`: `sed -i 's/\r$//' assess.sh kali_scan.sh correlate.py`.

## B. Unduh database — ulangi sebelum tiap sesi pemindaian

```bash
trivy image --download-db-only
trivy image --download-java-db-only
ls ~/.cache/trivy/db/trivy.db ~/.cache/trivy/java-db/trivy-java.db   # keduanya harus ada
```

## C. Di server (WS dan APP)

```bash
sudo bash assess.sh
```

Tidak perlu parameter. Docker rootless (daemon milik user aplikasi, mis. `application`) dikenali otomatis.

Khusus server yang Docker-nya hanya bisa dijalankan oleh user `application`, pakai:

```bash
sudo bash assess.sh --docker-user application
```

Di akhir tercetak dua baris; catat keduanya:

```
RESULT: /tmp/assess-<host>-<waktu>.tar.gz
SHA256: <64 karakter>
```

Opsi yang berguna:

| Opsi | Kegunaan |
|---|---|
| `--anonymize --anon-key <kata-rahasia>` | Samarkan hostname/IP. Pakai kata rahasia yang sama di semua server (WAJIB sama agar correlate.py bisa mencocokkan IP backend). |
| `--docker-user <user>` | Jalankan perintah Docker sebagai user ini (mis. `application`), bila deteksi otomatis gagal. |
| `--docker-host <uri>` | Alamat daemon, mis. `unix:///run/user/1001/docker.sock`. |
| `--no-exec` | Jangan `docker exec`; paket container dibaca dari filesystem saja. |
| `--no-net` | Tanpa request jaringan lokal sama sekali (uji actuator, uji live vhost, uji TCP ke backend dilewati). |
| `--skip-fs` | Lewati cek izin file dan pencarian file heap dump. |
| `--safe` | Beban paling ringan: tanpa scan izin file, tanpa request jaringan lokal, tanpa `docker exec`, perburuan log dibatasi 200 MB. |
| `-o <folder>` | Lokasi arsip hasil (default `/tmp`). |

Request jaringan yang dikirim v5.0 (semua dari server itu sendiri, read-only; matikan dengan `--no-net`):

| Di server | Request |
|---|---|
| APP (Spring Boot/WildFly) | GET ke `127.0.0.1:<port>/<context>/actuator` (halaman daftar endpoint) dan `/env` untuk Spring Boot 1.x. **`/heapdump` tidak pernah diminta.** |
| WS (Apache/Nginx) | Uji per vhost ke `127.0.0.1` dengan SNI/Host: sertifikat, TLS, header (v4.9) dan path management seperti `/<prefix>/actuator`, `/<prefix>/x/..;/manager/html` (maks 160 request, hanya kode status yang dicatat, body dibuang). |
| WS | TCP connect (tanpa HTTP, timeout 2 detik) ke setiap IP:port backend proxy, untuk mendeteksi mapping basi. |

Tambahan durasi v5.0: pencarian file heap dump maks 3 menit, perburuan log management maks 5 menit (maks 2 GB log, 200 MB pada `--safe`).

Salin **satu file** `.tar.gz` itu ke Kali, ke folder `~/trivy/hasil/`.

## D. Di Kali — Trivy per server

```bash
cd ~/trivy
./kali_scan.sh hasil/assess-<host>-<waktu>.tar.gz <SHA256-dari-langkah-C>
```

Skrip ini mencocokkan SHA256, mengekstrak, lalu menjalankan Trivy dengan jaringan diputus. Perintah Trivy yang dijalankan di dalamnya:

```bash
trivy sbom   --skip-db-update --skip-java-db-update --offline-scan sbom/<file>.cdx.json
trivy config --skip-check-update config/
```

## E. Di Kali — korelasi lintas server (baru)

Jalankan setelah arsip dari WS **dan** server APP di belakangnya terkumpul di `~/trivy/hasil/`:

```bash
cd ~/trivy
python3 correlate.py -o korelasi-$(date +%Y%m%d) hasil/
```

- Input boleh `.tar.gz` (langsung dari server) atau `.txt` laporan; folder dibaca rekursif, file `*-trivy.txt` diabaikan.
- Bila satu host punya beberapa laporan, yang dipakai otomatis yang terbaru. Bila satu IP dipakai beberapa nama host (rename/migrasi), dipakai scan terbaru.
- `--max-age-days 14` (default): laporan lebih tua dari ini ditandai "ulangi scan".
- Hanya membaca file; tidak ada koneksi jaringan.

Hasil di folder `korelasi-<tanggal>/`:

| File | Isi |
|---|---|
| `korelasi.md` | Temuan urut severity + rekomendasi lengkap per baris (level [Vhost WS] / [Aplikasi] / [Host backend]); daftar backend yang dipetakan WS tapi belum di-scan; laporan basi; WS yang petanya masih dari v4.x; paparan management port internal di server backend |
| `korelasi.csv` | Baris temuan yang sama untuk tracker/spreadsheet |
| `peta.csv` | Semua mapping WS → backend → server → aplikasi, termasuk yang aman |

Aturan severity correlate.py (paparan publik = tertinggi):

| Severity | Kondisi |
|---|---|
| CRITICAL | Root/context/prefix publik ke aplikasi yang actuator sensitifnya ter-expose (heapdump, env, `*`) |
| HIGH | Seluruh akar backend publik ke app server/Java; context publik ke backend yang belum di-scan; context publik ke WildFly/Tomcat tanpa blok `..;/`; context publik ke aplikasi yang membawa actuator tanpa blok path di vhost; temuan WS `WEB-PROXY-BYPASS-01`, `WEB-MGMT-LIVE-01`, `IOC-MGMT-01` |
| MEDIUM | Context/prefix publik ke aplikasi tanpa actuator; mapping publik ke port backend yang tidak listen; IP sementara di whitelist |
| LOW | Mapping yang dibatasi IP/auth; endpoint exact/regex publik |

## F. Unggah ke chat Claude

Sebelum mengunggah, buka `assess-<host>-<waktu>.txt`, cari bagian `===== FILE: raw/processes.txt =====`, dan hapus password yang mungkin tertulis di argumen proses (mis. `-Ddb.password=...`).

Per server, unggah:

1. `assess-<host>-<waktu>.txt`
2. `assess-<host>-<waktu>-trivy.txt`

Untuk analisa lintas server (reverse proxy → backend), unggah juga `korelasi.md` (atau `korelasi.csv`).

## Isi arsip

| File | Isi |
|---|---|
| `<nama>.txt` | Laporan lengkap: temuan, aplikasi berjalan, inventaris library, paket OS, akses Docker, indikasi kompromi |
| `sbom/host.cdx.json` | Paket OS host + semua library (Java, Node.js, Python, PHP) di host |
| `sbom/container-<nama>.cdx.json` | Paket OS + library tiap container yang berjalan |
| `sbom/RINGKASAN.txt` | Jumlah paket/library per SBOM, termasuk yang tidak bisa dicocokkan Trivy |
| `config/NNN/…` | Salinan Dockerfile/Compose, nilai secret sudah diganti `REDACTED` |
| `config/INDEX.txt` | Nomor folder → path asli di server |
| `BACA-SAYA.txt` | Penjelasan singkat isi arsip |
| `SHA256SUMS` | Sidik jari tiap file di dalam arsip |

Bagian `raw/` baru di dalam `<nama>.txt`:

| Bagian | Versi | Isi |
|---|---|---|
| `raw/web_proxy_map.tsv` | 5.0 | Peta mesin vhost → backend (akses, kelas root/ctx/prefix/exact/regex, blok management, blok `..;`, jangkauan TCP); dibaca correlate.py |
| `raw/app_contexts.tsv` | 5.0 | Peta aplikasi: jenis, port, context-path, library actuator/jolokia, exposure efektif, management port/address; dibaca correlate.py |
| `raw/sb_mgmt_effective.txt` | 5.0 | Config actuator Spring Boot yang berlaku saat runtime beserta sumbernya (file/env/argumen) dan profil aktif |
| `raw/sb_actuator.txt` | 5.0 | Hasil uji actuator di path yang benar per aplikasi |
| `raw/web_mgmt_probe.txt` | 5.0 | Hasil uji live path management lewat setiap vhost publik (kode status) |
| `raw/web_mgmt_hunt.txt` | 5.0 | Request ke actuator/heapdump/konsol di access log + arsip `.gz` s.d. 120 hari, dengan ukuran respons |
| `raw/web_backend_reach.txt` | 5.0 | Hasil TCP connect ke setiap backend proxy |
| `raw/heapdump_files.txt` | 5.0 | File `.hprof`/core dump/javacore yang ditemukan (izin, pemilik, ukuran, tanggal) |
| `raw/web_vhost_live.txt` | 4.9 | Uji per vhost: sertifikat & SAN, TLS, header, TRACE |
| `raw/web_bypass_tests.txt` | 4.9 | Perintah `curl --path-as-is` siap pakai untuk uji bypass dari IP di luar whitelist |

## Temuan penting untuk dicek pertama

| Kode | Arti |
|---|---|
| `IOC-MGMT-01` | **Respons 2xx berukuran besar ke heapdump/env/jolokia di access log: perlakukan sebagai insiden** (rotasi token/secret aplikasi itu) |
| `WEB-MGMT-LIVE-01` | Path actuator/konsol backend dijawab 200 lewat vhost publik (uji live) |
| `SB-ACT-03` | Endpoint actuator berbahaya (env/heapdump/jolokia/shutdown) terbuka tanpa autentikasi |
| `WEB-EXPOSE-ROOT-01` | Seluruh akar aplikasi backend dipublikasikan lewat reverse proxy (`ProxyPass /`, prefix ke root backend) |
| `WEB-PROXY-BYPASS-01` | Path yang di-whitelist IP di reverse proxy bisa dicapai lewat path publik lain (prefix ProxyPass), termasuk lintas vhost |
| `IOC-WEB-01` | Pola serangan berisiko tinggi di access log yang dijawab 2xx: wajib diinvestigasi (rincian di `raw/web_log_ioc.txt`) |
| `SB-ACT-01` / `SB-ACT-06` | Actuator `exposure.include=*` / endpoint sensitif di-expose lewat config efektif (termasuk override env/argumen) |
| `JAVA-HPROF-01` | File heap dump/core dump bisa dibaca semua user (berisi token & secret) |
| `JAVA-JOLOKIA-01` | Agen Jolokia (JMX lewat HTTP) listen di jaringan |
| `WF-MGMT-01` | Management console/API WildFly dapat diakses dari jaringan |
| `WF-LEGACY-01` | Konsol JBoss lama (jmx-console/web-console/invoker) terpasang |
| `WEB-EXPOSE-CTX-01` | Seluruh context aplikasi backend dipublikasikan (semua endpoint di `/context/` ikut terbuka) |
| `WEB-NO-MGMT-BLOCK-01` | Vhost publik tidak memblok path actuator/manager/jmx-console |
| `WEB-NO-PATHPARAM-BLOCK-01` | Vhost publik tidak menolak `..;/` dan `;x` (bisa keluar dari prefix ke backend Java) |
| `WEB-ACL-01` | IP sementara (pentest/uji/vendor) masih di whitelist, termasuk lewat file ACL yang di-Include |
| `WEB-BACKEND-DEAD-01` | Mapping proxy ke backend yang tidak merespons (config basi / service pindah) |
| `WEB-MGMT-LIVE-02` / `IOC-MGMT-03` | Konsol/endpoint management ada di balik vhost publik (dijawab 401) |
| `SB-ACT-07` | Port management actuator terpisah tapi listen di jaringan |
| `JAVA-JMX-02` | JMX remote listen di jaringan |
| `JAVA-HPROF-02` | File heap dump/core dump tersimpan di server |
| `JAVA-HEAPACCESS-01` | User yang menjalankan JVM bisa login SSH (jcmd heap dump tanpa jejak per orang) |
| `TC-AJP-01` / `TC-AJP-02` | Connector AJP Tomcat tanpa secret / listen di semua interface |
| `TC-DEF-01` | Webapp bawaan Tomcat (examples, docs, ROOT) masih terpasang |
| `WF-SBACT-01` | Ada WAR berisi Spring Boot Actuator di WildFly |
| `WEB-VER-02` | Apache hasil kompilasi sendiri di bawah versi aman (`APACHE_MIN` di awal script) |
| `WF-DEPST-00` | WildFly berjalan tanpa aplikasi ter-deploy: yang dinilai baru platform |
| `WF-DEPST-01` | Daftar aplikasi yang ter-deploy + context web-nya |
| `WF-DEPST-02` | Ada deployment yang gagal |
| `CNT-FS-02` | Isi container tidak terbaca: library di container itu TIDAK diperiksa |
| `DKR-NOACCESS-01` | Docker tidak bisa ditanya: jalankan ulang dengan `--docker-user` |
| `DKR-DATA-01/02` | Folder data Docker (mis. `/data/docker`) bisa ditulis/dibaca user lain |
| `DKR-BIND-01` | Isi bind mount (mis. `/data/apps`) bisa diubah semua user |
| `DKR-MNT-01` | Folder data/bind mount tanpa opsi `nosuid,nodev` |

## Yang dikenali otomatis

- **Jalur kebocoran memori aplikasi (baru di v5.0, konteks FINTEL actuator/heapdump):**
  - Config actuator Spring Boot yang **berlaku saat runtime**: file di dalam jar, file eksternal (folder kerja, `config/`, `spring.config.location`), profil aktif, environment variable (`MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE` dll.), `-D` dan `--argumen`. Termasuk Spring Boot 1.x (`management.context-path`, `endpoints.*.enabled`, `management.security.enabled`).
  - Uji actuator di path yang benar: `/<context-path>/<base-path>` atau management port terpisah. Aplikasi tanpa library `spring-boot-actuator` dicatat "tidak ada actuator" dan tidak diuji.
  - JMX remote, agen Jolokia, `-XX:HeapDumpPath`, file heap dump/core dump di `/tmp`, `/var/tmp`, `/data`, `/opt`, `/home`, folder kerja aplikasi dll., dan user JVM yang bisa login SSH.
  - WildFly: config dari `-c`, `--server-config`, `--read-only-server-config`; konsol JBoss lama; actuator di dalam WAR (diuji per context). Tomcat: AJP semua interface, webapp bawaan.
- **Reverse proxy (v4.9, diperdalam di v5.0):**
  - Akses dihitung seperti Apache: blok `<Location>`/`<LocationMatch>`/`<Proxy>` terakhir yang cocok yang berlaku (global dulu, lalu vhost). `<Proxy *>` dengan `Order/Deny/Allow` dikenali. `Require` di dalam `<If>` dianggap **bersyarat** (tidak dihitung membatasi). `Require ip` + `Require all granted` dalam satu blok = **publik**. `Require method` saja = publik. File ACL yang di-Include di beberapa `<Location>`/`<RequireAny>` dibaca di setiap tempat. Nginx: pemilihan location `=`, prefix terpanjang, `^~`, lalu regex.
  - Kelas paparan per mapping: root, ctx (seluruh context), prefix, exact, regex.
  - Crossing antar vhost lewat ProxyPassMatch/RewriteRule [P] dan nama backend berbeda yang menunjuk alamat sama (`/etc/hosts`, `getent`); trik normalisasi (`nocanon`, `AllowEncodedSlashes`, nginx off-by-slash, `..;/` dan `;param` ke backend Java); vhost default per IP:port.
  - Uji live per vhost dengan SNI/Host: sertifikat & SAN, TLS 1.0/1.1, cipher lemah, header, TRACE (v4.9), dan path management (v5.0).
  - Perburuan akses ke actuator/heapdump/konsol di semua access log termasuk arsip `.gz` s.d. 120 hari, dengan ukuran respons.
- **Firewall host (v4.8):** dinilai dari aturan yang benar-benar berlaku di kernel, bukan sekadar status service. Mencakup `nft -j list ruleset` (firewalld, nftables manual, iptables-nft) dan `iptables-legacy`/`iptables` untuk CentOS 7, ditambah ufw. Setiap port yang listen diberi status DIBLOK / DIBATASI (IP sumber) / TERBUKA UNTUK SEMUA, ditulis di `raw/firewall_analysis.txt`.
  - `HRD-FW-01` (MEDIUM): tidak ada aturan yang memfilter sama sekali.
  - `HRD-FW-02` (MEDIUM): firewall aktif, tetapi ada port yang terbuka untuk semua IP.
  - `HRD-FW-03` (LOW): aturan tidak persisten (service tidak enabled, atau runtime firewalld berbeda dari permanent).
  - Temuan `JAVA-PORT-01` dan `DB-LISTEN-01` tidak dimunculkan atau diturunkan bila port-nya sudah dibatasi firewall.
- **Web server (v4.7):** semua file config Apache yang benar-benar dimuat, di folder sedalam apa pun (`httpd -t -D DUMP_INCLUDES`, dengan cadangan penelusuran `Include`/`IncludeOptional`). Termasuk beberapa instance httpd dengan `-f`/`-d` custom, ServerRoot di luar lokasi bawaan (mis. `/usr/local/apache2`), dan `.htaccess` di DocumentRoot. Nginx dibaca lewat `nginx -T`, termasuk instance dengan `-c` custom.
  - `raw/httpd_config_full.txt`: isi config lengkap dengan nomor baris dan komentar (secret disamarkan).
  - `raw/web_proxy_analysis.txt`: peta path depan → backend → status akses (PUBLIK / PUBLIK (bersyarat) / DIBATASI / DITOLAK).
- **Lokasi log (v4.7):** log web (termasuk lewat `rotatelogs`/pipe) dan log aplikasi Java (logback/log4j2, `logging.file.*`, WildFly `standalone/log`, Tomcat `logs/`). Untuk tiap lokasi: izin file, kapasitas disk, jumlah, dan umur file, ditulis di `raw/log_locations.txt`.
- **Jejak serangan di access log (v4.7):** file 8 hari terakhir, maks 40 MB terakhir per file (5 MB pada `--safe`): log4shell, traversal, webshell, SQLi, file sensitif, konsol admin, tool scanner. Hasilnya di `raw/web_log_ioc.txt`, ditambah top IP.
- **Jar backup dengan nama tidak standar (v4.7):** `*.jar_bk`, `*.jar.bak`, `*.jar__backup`, `*.war.20261127`. Hanya diambil bila memang file zip, dan masuk kategori backup.
- OS: Rocky Linux 9/10 (juga CentOS/RHEL 7). Trivy mendukung Rocky 8, 9, dan 10.
- Docker rootless milik user aplikasi, socket `/run/user/<uid>/docker.sock`.
- Data-root Docker di luar lokasi bawaan (mis. `/data/docker`): tidak ikut scan disk agar tidak terbaca ganda.
- File di folder bind mount (mis. `/data/apps`) yang dipakai container ditandai *berjalan*, bukan aset host yang menganggur.

## Batasan yang perlu diketahui

- Analisis web, config actuator efektif, dan uji WildFly butuh python (python3, python2, atau `/usr/libexec/platform-python` di RHEL 8; dideteksi otomatis). Tanpa python: analisis proxy dilewati (`WEB-ANA-00`) dan config actuator hanya dibaca dari file dengan grep (tanpa YAML, profil, dan override env/argumen).
- Uji live path management dilakukan **dari WS itu sendiri** ke `127.0.0.1`. Hasilnya bisa berbeda dari internet bila ada WAF/Palo Alto di depan, dan mapping yang dibatasi IP tidak diuji. Uji dari luar tetap perlu (mis. perintah di `raw/web_bypass_tests.txt` atau scan VA eksternal).
- `/heapdump` sengaja tidak pernah diminta. Keberadaannya disimpulkan dari daftar endpoint actuator dan config efektif.
- Status "tidak merespons" pada `WEB-BACKEND-DEAD-01` bisa juga berarti diblok firewall; konfirmasi di server backend.
- Kelas `ctx` ditebak dari bentuk path (satu segmen, huruf kecil/tanda hubung, atau garis miring akhir). Endpoint jPOS/REST tunggal bisa ikut terbaca `ctx`; correlate.py menyempurnakannya dengan context-path aplikasi yang sebenarnya.
- correlate.py hanya akurat bila WS **dan** server backend di-scan dalam rentang waktu berdekatan. Laporan WS dari v4.x masih membawa label akses lama (bisa keliru untuk `<If>`, `<Proxy>` Order/Allow, dan Include ACL berulang); ulangi assess v5.0 di WS tersebut. Bila memakai `--anonymize`, kata rahasia harus sama di semua server agar IP backend tetap cocok.
- Logika aplikasi (umur JWT, replay token, parameter tampering, step-up auth) tidak bisa dinilai dari scan host; butuh review kode/pentest API.
- Library Java tanpa `groupId` di dalam jar (mis. Spring, Tomcat, POI) diberi `groupId` dari tabel nama artifact umum, ditandai `assess:groupIdSource=tebakan-nama-artifact` di SBOM (temuan `SBOM-03`). Library internal yang tidak dikenali tetap tidak bisa dicocokkan Trivy (temuan `SBOM-02`); jumlahnya ada di `sbom/RINGKASAN.txt`.
- Trivy tidak memeriksa Docker Compose. Compose diperiksa oleh `assess.sh` sendiri (temuan `CMP-*`).
- Image yang tersimpan tetapi tidak berjalan hanya didaftar (`CNT-IDLE-01`), isinya tidak dipindai.
- Bila perintah Docker tidak bisa dipakai sama sekali, container dibaca dari file di disk (`DKR-FSONLY-01`); image dan riwayat build tidak diperiksa.
- Biner Go/native hanya ditandai (`APP-UNK-01`), library di dalamnya tidak terbaca.
- Symlink absolut di dalam container tidak diikuti (jarang terjadi pada image WildFly/Java).
- Dockerfile belum dibandingkan dengan isi container yang berjalan.
- Kubernetes belum dicakup.
