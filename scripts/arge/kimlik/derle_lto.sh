#!/bin/bash
# PK-6c — yapılandırması eşlenmiş LTO deneyi: V1'in derleme düzeni (``d0_derle.py`` ``derle`` + ``hazirla``), TEK FARK
# LTO. Aynı kaynak (``~/karadul_olcum/kimlik_v1/x_<paket>``; Debian 13 kaynak sürümü, Debian yamaları uygulanmış),
# aynı derleyici (Homebrew GCC 16 ya da Apple clang), aynı ``-O2`` ve aynı make hedefi. ``lto`` kipinde ``-flto``
# derleme bayraklarına (zstd: ``CFLAGS``, bağlamaya da ``FLAGS`` ile gider) ve tree'de ``LDFLAGS``'a eklenir.
# ``yok`` kipi V1'in birebir aynısıdır (çıktısı V1'in ``ozgun/`` ikilisiyle sha256 eşitse V1 koşusu kullanılabilir).
#
# Kullanım: derle_lto.sh <paket: tree|libzstd> <derleyici: gcc|clang> <kip: lto|yok> <kök>
# Çıktı:   <kök>/<derleyici>_<kip>/{korpus.json, ozgun/<ikili>, corpus/<ikili>/{orig,bin,gt}} (macho_measure düzeni)
#          <kök>/src/<derleyici>_<kip>/<paket>/ (kaynak kopyası, APFS klonu; kapanışta silinir)
#          <kök>/gunluk/derle_<derleyici>_<kip>_<paket>.log, <kök>/<derleyici>_<kip>/kunye_<paket>.json
# Derleme ``sandbox-exec`` altında ağ KAPALI koşar. Derlenen ikili ÇALIŞTIRILMAZ (make hedefi yalnız derler / bağlar).
set -euo pipefail

paket=${1:?paket}; derleyici=${2:?derleyici}; kip=${3:?kip}; kok=${4:?kök}
REPO=$(cd "$(dirname "$0")/../../.." && pwd)
V1_KOK="$HOME/karadul_olcum/kimlik_v1"
AG_KAPALI=(/usr/bin/sandbox-exec -p '(version 1)(allow default)(deny network*)')
OPT="-O2"
case "$derleyici" in
  gcc) cc=/opt/homebrew/bin/gcc-16 ;;
  clang) cc=/usr/bin/clang ;;
  *) echo "bilinmeyen derleyici: $derleyici" >&2; exit 2 ;;
esac
case "$kip" in
  lto) lto="-flto" ;;
  yok) lto="" ;;
  *) echo "bilinmeyen kip: $kip" >&2; exit 2 ;;
esac
case "$paket" in
  tree) ikili=tree; yol=tree ;;
  libzstd) ikili=zstd; yol=programs/zstd ;;
  *) echo "bu deneyde yalnız tree ve libzstd: $paket" >&2; exit 2 ;;
esac
case "$kok" in
  "$HOME"/karadul_olcum/runs/dalga1-2026-11-23/PK6c/*) ;;
  *) echo "kök PK6c koşu kökünün altında olmalı: $kok" >&2; exit 2 ;;
esac

kaynaklar=("$V1_KOK/x_$paket"/*/)
[ ${#kaynaklar[@]} -eq 1 ] || { echo "tek kaynak dizini bekleniyordu: ${kaynaklar[*]}" >&2; exit 2; }
kaynak=${kaynaklar[0]%/}
kol="$kok/${derleyici}_${kip}"
src="$kok/src/${derleyici}_${kip}/$paket"
gunluk="$kok/gunluk/derle_${derleyici}_${kip}_${paket}.log"
mkdir -p "$kol/ozgun" "$(dirname "$src")" "$kok/gunluk"
rm -rf "$src"
cp -c -R "$kaynak" "$src"

ortam=(env -i PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin HOME="$HOME" LANG=C TMPDIR="${TMPDIR:-/tmp}" MAKEFLAGS=)
cikis=0
{
  echo "\$ $(date +%FT%T) paket=$paket derleyici=$derleyici kip=$kip cc=$cc"
  cd "$src"
  if [ "$paket" = tree ]; then
    "${AG_KAPALI[@]}" "${ortam[@]}" make "CC=$cc" "CFLAGS=$OPT${lto:+ $lto} -std=c11 -Wall -D_DARWIN_C_SOURCE" \
      "LDFLAGS=$lto" "OBJS=tree.o list.o hash.o color.o file.o filter.o info.o unix.o xml.o json.o html.o strverscmp.o" \
      tree || cikis=$?
  else
    "${AG_KAPALI[@]}" "${ortam[@]}" make -j4 -C programs "CC=$cc" "CFLAGS=$OPT${lto:+ $lto}" HAVE_ZLIB=1 \
      HAVE_LZMA=0 HAVE_LZ4=0 HAVE_THREAD=1 zstd || cikis=$?
  fi
} >> "$gunluk" 2>&1
[ "$cikis" -eq 0 ] && [ -f "$src/$yol" ] || { echo "derleme başarısız ($cikis): $gunluk" >&2; exit 1; }

cp "$src/$yol" "$kol/ozgun/$ikili"
sha=$(shasum -a 256 "$kol/ozgun/$ikili" | cut -d' ' -f1)
/opt/anaconda3/bin/python -I - "$kol" "$derleyici" "$kip" <<'PY'
import hashlib, json, sys
from pathlib import Path
kol, derleyici, kip = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
b = {}
for o in sorted((kol / "ozgun").iterdir()):
    b[o.name] = {"set": "gelistirme", "orig": {"path": str(o), "sha256": hashlib.sha256(o.read_bytes()).hexdigest()}}
k = {"schema": "karadul-macho-corpus/1",
     "not": f"PK-6c LTO deneyi: V1 düzeni (d0_derle.py), {derleyici} -O2, LTO {kip}. Geliştirme seti; kilitli set yok.",
     "binaries": b}
(kol / "korpus.json").write_text(json.dumps(k, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
PY
PYTHONDONTWRITEBYTECODE=1 /opt/anaconda3/bin/python "$REPO/scripts/measurement/macho_measure.py" --data-dir "$kol" \
  --corpus "$kol/korpus.json" prepare --only "$ikili" >> "$gunluk" 2>&1

ccs=$("$cc" --version | head -1)
/opt/anaconda3/bin/python -I - "$kol/kunye_$paket.json" "$paket" "$ikili" "$derleyici" "$kip" "$ccs" "$sha" "$kaynak" "$OPT" "$lto" <<'PY'
import json, sys, time
from pathlib import Path
y, paket, ikili, derleyici, kip, ccs, sha, kaynak, opt, lto = sys.argv[1:]
Path(y).write_text(json.dumps({"paket": paket, "ikili": ikili, "derleyici": derleyici, "cc_surumu": ccs, "kip": kip,
                               "bayrak": {"OPT": opt, "LTO": lto}, "kaynak": kaynak, "ozgun_sha256": sha,
                               "tarih": time.strftime("%Y-%m-%dT%H:%M:%S")}, ensure_ascii=False, indent=1) + "\n",
                   encoding="utf-8")
PY
echo "$paket $derleyici $kip $sha"
