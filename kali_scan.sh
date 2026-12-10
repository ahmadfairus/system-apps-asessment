#!/usr/bin/env bash
# kali_scan.sh v1.2 - pindai arsip hasil assess.sh dengan Trivy di Kali, lalu jalankan korelasi lintas server.
#
# Struktur folder (dibuat otomatis di folder tempat script ini berada, mis. ~/trivy):
#   masuk/              taruh arsip .tar.gz / .tar dari server di sini
#   masuk/sha256.txt    (opsional) SHA256 yang dicetak assess.sh, format: <sha256>  <nama-file-arsip>
#   masuk/selesai/      arsip yang sudah diproses dipindah ke sini
#   hasil/              <nama>.txt, <nama>-trivy.txt, <nama>-trivy/ (JSON) untuk SEMUA server
#   korelasi/           korelasi.md, korelasi.csv, peta.csv (dibuat ulang setiap kali, dari seluruh isi hasil/)
#
# Pakai:
#   ./kali_scan.sh                           proses SEMUA arsip di masuk/, lalu korelasi
#   ./kali_scan.sh <arsip> [SHA256]          proses satu arsip (di mana pun letaknya), lalu korelasi
#   ./kali_scan.sh --korelasi                hanya jalankan ulang korelasi dari isi hasil/
#   Opsi: --no-korelasi (lewati korelasi), --base <folder> (ganti folder dasar)
#
# Syarat: trivy terpasang dan database SUDAH diunduh (lihat PANDUAN). correlate.py di folder yang sama
# dengan script ini (bila tidak ada, korelasi dilewati). Pemindaian Trivy dijalankan TANPA jaringan (unshare -rn).
set -u
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
BASE="${KALI_BASE:-$SELF_DIR}"
DO_KOR=1; ONLY_KOR=0; ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --no-korelasi) DO_KOR=0 ;;
    --korelasi) ONLY_KOR=1 ;;
    --base) BASE="${2:?folder}"; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) ARGS+=("$1") ;;
  esac
  shift
done
MASUK="$BASE/masuk"; SELESAI="$MASUK/selesai"; HASIL="$BASE/hasil"; KOR="$BASE/korelasi"
mkdir -p "$MASUK" "$SELESAI" "$HASIL" || exit 2
CACHE="${TRIVY_CACHE_DIR:-$HOME/.cache/trivy}"

korelasi() {
  [ "$DO_KOR" -eq 1 ] || return 0
  if [ ! -f "$SELF_DIR/correlate.py" ]; then
    echo "Catatan: correlate.py tidak ada di $SELF_DIR, korelasi dilewati."; return 0
  fi
  command -v python3 >/dev/null 2>&1 || { echo "Catatan: python3 tidak ada, korelasi dilewati." >&2; return 0; }
  ls "$HASIL"/assess-*.txt >/dev/null 2>&1 || { echo "Belum ada laporan di $HASIL, korelasi dilewati."; return 0; }
  echo
  echo "== Korelasi lintas server dari seluruh isi $HASIL"
  rm -rf -- "$KOR.tmp"
  if python3 -I "$SELF_DIR/correlate.py" -o "$KOR.tmp" "$HASIL"; then
    rm -rf -- "$KOR"; mv "$KOR.tmp" "$KOR"
    echo "Hasil korelasi: $KOR/korelasi.md (juga korelasi.csv, peta.csv)"
  else
    rm -rf -- "$KOR.tmp"; echo "PERINGATAN: korelasi gagal (hasil Trivy tetap tersimpan)." >&2
  fi
}

if [ "$ONLY_KOR" -eq 1 ]; then korelasi; exit 0; fi

command -v trivy >/dev/null 2>&1 || { echo "trivy tidak ditemukan di PATH" >&2; exit 2; }
[ -f "$CACHE/db/trivy.db" ] || { echo "Database Trivy belum ada di $CACHE/db. Jalankan: trivy image --download-db-only" >&2; exit 2; }
[ -f "$CACHE/java-db/trivy-java.db" ] || echo "PERINGATAN: Java DB belum ada ($CACHE/java-db). Jalankan: trivy image --download-java-db-only" >&2
if unshare -rn true 2>/dev/null; then NONET="unshare -rn"
else NONET=""; echo "PERINGATAN: unshare -rn tidak tersedia. Putus koneksi jaringan Kali secara manual sebelum lanjut." >&2; fi
COMMON="--cache-dir $CACHE --skip-version-check --disable-telemetry --quiet"

# scan_one ARSIP [SHA256] -> 0 sukses, 1 gagal
scan_one() {
  local ARC="$1" WANT="${2:-}" GOT LIST TOP NAME WORK SRC OUTD OUTT f b RC=0
  echo
  echo "== $(basename "$ARC")"
  GOT=$(sha256sum "$ARC" | awk '{print $1}')
  echo "SHA256 arsip : $GOT"
  if [ -z "$WANT" ] && [ -f "$MASUK/sha256.txt" ]; then
    WANT=$(awk -v n="$(basename "$ARC")" '{f=$2; sub(/^\*/,"",f); sub(/.*\//,"",f); if (f==n) print $1}' "$MASUK/sha256.txt" | head -n1)
  fi
  if [ -n "$WANT" ]; then
    if [ "$GOT" = "$WANT" ]; then echo "SHA256 cocok."
    else
      case "$ARC" in
        *.tar) echo "PERINGATAN: SHA256 berbeda, wajar bila arsip .tar hasil dekompres otomatis (S3/browser). Keutuhan dicek dengan SHA256SUMS di dalam arsip." >&2 ;;
        *) echo "GAGAL: SHA256 tidak cocok dengan yang dicetak assess.sh. Salin ulang arsip." >&2; return 1 ;;
      esac
    fi
  else
    echo "PERINGATAN: SHA256 pembanding tidak diberikan; cocokkan manual dengan keluaran assess.sh (atau isi masuk/sha256.txt)." >&2
  fi

  # Tolak arsip dengan path berbahaya, lalu ekstrak ke folder kerja sementara
  LIST=$(tar tf "$ARC" 2>/dev/null) || { echo "GAGAL: file bukan arsip tar/tar.gz yang valid" >&2; return 1; }
  if printf '%s\n' "$LIST" | grep -qE '^/|(^|/)\.\.(/|$)'; then echo "GAGAL: arsip berisi path absolut atau '..'" >&2; return 1; fi
  TOP=$(printf '%s\n' "$LIST" | sed 's#^\./##' | cut -d/ -f1 | grep -v '^$' | sort -u)
  [ "$(printf '%s\n' "$TOP" | wc -l)" = 1 ] || { echo "GAGAL: arsip harus berisi tepat 1 folder (ditemukan: $(echo $TOP))" >&2; return 1; }
  NAME="$TOP"
  case "$NAME" in assess-*) ;; *) echo "GAGAL: nama folder di arsip tidak dikenal ($NAME)" >&2; return 1 ;; esac
  WORK=$(mktemp -d "${TMPDIR:-/tmp}/kali_scan.XXXXXX") || return 1
  tar xf "$ARC" -C "$WORK" --no-same-owner --no-same-permissions || { echo "GAGAL ekstrak" >&2; rm -rf -- "$WORK"; return 1; }
  SRC="$WORK/$NAME"
  [ -d "$SRC" ] || { echo "GAGAL: struktur arsip tidak dikenal (folder $NAME tidak ada)" >&2; rm -rf -- "$WORK"; return 1; }
  ( cd "$SRC" && sha256sum -c SHA256SUMS >/dev/null ) || { echo "GAGAL: isi arsip tidak cocok dengan SHA256SUMS" >&2; rm -rf -- "$WORK"; return 1; }
  echo "Isi arsip utuh (SHA256SUMS cocok)."

  OUTD="$HASIL/${NAME}-trivy"; OUTT="$HASIL/${NAME}-trivy.txt"
  rm -rf -- "$OUTD"; mkdir -p "$OUTD"
  {
    echo "HASIL TRIVY untuk $NAME"
    echo "Trivy : $(trivy --version 2>/dev/null | head -n1)"
    echo "DB    : $(grep -o '"UpdatedAt":"[^"]*"' "$CACHE/db/metadata.json" 2>/dev/null)"
    echo "Waktu : $(date '+%F %T %z')"
  } > "$OUTT"
  for f in "$SRC"/sbom/*.cdx.json; do
    [ -f "$f" ] || continue
    b=$(basename "$f" .cdx.json)
    echo "Memindai SBOM: $b"
    $NONET trivy sbom $COMMON --skip-db-update --skip-java-db-update --offline-scan \
        --format json --output "$OUTD/$b.json" "$f" 2> "$OUTD/$b.err" || { RC=1; echo "  gagal, lihat $OUTD/$b.err" >&2; }
    { echo; echo "===== SBOM: $b ====="
      if [ -s "$OUTD/$b.json" ]; then
        trivy convert --format table --quiet "$OUTD/$b.json" 2>> "$OUTD/$b.err"
      else echo "(tidak ada hasil)"; cat "$OUTD/$b.err"; fi
    } >> "$OUTT"
  done
  if [ -d "$SRC/config" ]; then
    echo "Memindai konfigurasi (Dockerfile)"
    $NONET trivy config $COMMON --skip-check-update --format json --output "$OUTD/config.json" "$SRC/config" 2> "$OUTD/config.err" || RC=1
    { echo; echo "===== CONFIG (Dockerfile/Compose) ====="
      echo "Nomor folder -> path asli di server:"; cat "$SRC/config/INDEX.txt" 2>/dev/null; echo
      $NONET trivy config $COMMON --skip-check-update --format table "$SRC/config" 2>> "$OUTD/config.err"
    } >> "$OUTT"
  fi
  echo >> "$OUTT"; echo "===== END =====" >> "$OUTT"
  find "$OUTD" -name '*.err' -empty -delete 2>/dev/null
  cp "$SRC/$NAME.txt" "$HASIL/" || RC=1
  rm -rf -- "$WORK"
  echo "Tersimpan: $HASIL/$NAME.txt dan $OUTT"
  return $RC
}

TOTAL=0; OK=0; FAIL=""; WHERE=""
if [ "${#ARGS[@]}" -gt 0 ]; then
  [ -f "${ARGS[0]}" ] || { echo "Arsip tidak ditemukan: ${ARGS[0]}" >&2; exit 2; }
  TOTAL=1
  if scan_one "${ARGS[0]}" "${ARGS[1]:-}"; then OK=1; else FAIL="$(basename "${ARGS[0]}")"; fi
else
  WHERE=" (tetap di $MASUK)"
  shopt -s nullglob
  ARCS=("$MASUK"/*.tar.gz "$MASUK"/*.tgz "$MASUK"/*.tar)
  shopt -u nullglob
  if [ "${#ARCS[@]}" -eq 0 ]; then
    echo "Tidak ada arsip baru di $MASUK. Salin arsip .tar.gz dari server ke folder itu, lalu jalankan lagi."
  fi
  for a in "${ARCS[@]}"; do
    TOTAL=$((TOTAL+1))
    if scan_one "$a"; then
      OK=$((OK+1)); mv -f -- "$a" "$SELESAI/"
    else
      FAIL="$FAIL $(basename "$a")"
    fi
  done
fi

echo
[ "$TOTAL" -gt 0 ] && echo "Trivy selesai: $OK dari $TOTAL arsip berhasil.${FAIL:+ Gagal:$FAIL$WHERE}"
korelasi
echo
echo "Kirim ke analis:"
echo "  per server : $HASIL/assess-<host>-<waktu>.txt dan $HASIL/assess-<host>-<waktu>-trivy.txt"
[ -f "$KOR/korelasi.md" ] && echo "  lintas server : $KOR/korelasi.md"
[ -z "$FAIL" ]
