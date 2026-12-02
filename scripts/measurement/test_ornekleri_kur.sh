#!/usr/bin/env bash
# test_ornekleri_kur.sh — depo dışındaki gerçek test örneklerinin kalıcı kökünü sıfırdan kurar (TS-1, 2026-12-02).
#
# Kök: tests/_dis_ornek.py'deki tek tanım (öntanım ~/karadul_olcum/test_ornekleri; KARADUL_TEST_ORNEKLERI ile değişir).
# Kök bir koşu kökü DEĞİLDİR: temizlikte silinmez. İçindekiler depoya girmez (depo herkese açık).
#
# Kullanım (depo / worktree kökünden):
#   bash scripts/measurement/test_ornekleri_kur.sh [p02] [p02b] [p20] [saglamlik] [gk0]   # argümansız: hepsi
# Her bölüm kendi alt dizinini (<kök>/<bölüm>/) siler ve yeniden kurar; kaynağı yoksa nedenini yazar,
# o bölümü atlar ve sonda çıkış kodu 1 olur. Her bölüm <kök>/<bölüm>/kaynak.json künyesini yazar
# (kaynak yollar, kopyalanan her dosyanın sha256'sı).
#
# Kurallar: hiçbir hedef ikili çalıştırılmaz (UPX ile paketlenen kopyalar dahil); ağa çıkılmaz, indirme yok;
# koşu kökleri salt okunur, kopyalar APFS klonu (cp -c). Ghidra yalnız P02B_GHIDRA=1 verilirse ve
# yalnız Ghidra kuyruğundan (~/karadul_olcum/ghidra_kuyruk.sh) koşulur.
#
# Bölümler ve kaynakları:
#   p02        scripts/measurement/p02_pozitif/uret.sh: kendi C kaynaklarımız (clang), sentetik PE, masum
#              ikililerin (pip distlib w32 / t64-arm, pnpm fastlist, Debian coreutils pwd) UPX'li KOPYALARI.
#              PATH'in başına /usr/bin konur (conda lipo yerine Apple lipo).
#   p02b       iki urun_kos koşusunun static/ghidra_output'undan yalnız testin okuduğu dosyalar: call_graph.json
#              + anti-debug detektörünün okuduğu decompile dosyaları (okuma kümesi kurulurken ölçülür).
#              Kaynak koşular: P02B_TIMEOUT_KOSU (debian/coreutils/timeout), P02B_TMUX_KOSU (debian/tmux/tmux);
#              ikili girdiler ~/karadul_olcum/n1_debian13/ altında kalır (test onları oradan okur).
#              Kaynak koşu yoksa: P02B_GHIDRA=1 ile ürün (P02B_AGAC, öntanım bu depo) kuyruktan koşulur.
#   p20        Electron Fiddle 0.39.0 zip'inin YEREL kopyası (FIDDLE_ZIP; ~/karadul_olcum/dogrulama_native,
#              sha256 denetimli): app.asar Karadul'un Python ASAR açıcısıyla (extract_asar) açılır, yalnız
#              .webpack/main/index.js kalır. Zip yoksa yeniden indirme kararı ana oturumundur: betik indirmez.
#   saglamlik  bir urun_kos koşusunun (SAGLAMLIK_KOSU) debian/tree/tree'sinden sağlamlık denetiminin açtığı
#              dosyalar + listelediği dizinlerin dosyaları (okuma kümesi kurulurken ölçülür) ve kökün künyesi.
#   gk0        test_gk_derlenebilirlik'in girdisi (cat'in out/src'si, GK0_CAT_SRC) + testin OKUMADIĞI aday referans
#              (GK0_ADAY). Testin istediği GK-0 24 Kasım kayıtları silindi ve kurulamaz: test atlanır (iletisi nedenli).
set -uo pipefail

DEPO="$(cd "$(dirname "$0")/../.." && pwd)"
PY=/opt/anaconda3/bin/python
export PYTHONDONTWRITEBYTECODE=1
KOK="$(cd "$DEPO" && "$PY" -m tests._dis_ornek)" || { echo "kök okunamadı (tests/_dis_ornek.py)" >&2; exit 2; }
OLCUM="$HOME/karadul_olcum"

P02B_TIMEOUT_KOSU="${P02B_TIMEOUT_KOSU:-$OLCUM/runs/dalga1-2026-11-23/TS1/p02b_timeout}"
P02B_TMUX_KOSU="${P02B_TMUX_KOSU:-$OLCUM/runs/dalga1-2026-11-23/ANA/s8_taban_82595172}"
P02B_AGAC="${P02B_AGAC:-$DEPO}"
P02B_GHIDRA="${P02B_GHIDRA:-0}"
FIDDLE_ZIP="${FIDDLE_ZIP:-$OLCUM/dogrulama_native/electron/Electron.Fiddle-darwin-arm64-0.39.0/Electron.Fiddle-darwin-arm64-0.39.0.zip}"
FIDDLE_SHA256=98206b1b49729c0bb011c3302f06bc84c1b79bd8805c908f43a8dc196eaf7fda   # dogrulama_native/MANIFEST.json
SAGLAMLIK_KOSU="${SAGLAMLIK_KOSU:-$OLCUM/runs/dalga1-2026-11-23/ANA/s8_taban_82595172}"
GK0_CAT_SRC="${GK0_CAT_SRC:-$OLCUM/runs/dalga1-2026-11-23/ANA/s8_taban_534e252b/debian/coreutils/cat/out/src}"
GK0_ADAY="${GK0_ADAY:-$OLCUM/runs/dalga1-2026-11-23/GKA/k0}"

mkdir -p "$KOK"
echo "kök: $KOK"

# Klon listesini (kaynak kök + göreli yollar, satır başına bir) hedefe APFS klonuyla kopyalar.
klonla() {  # $1 kaynak kök, $2 hedef kök, stdin: göreli yollar
  local kaynak=$1 hedef=$2 g
  while IFS= read -r g; do
    [[ -z "$g" ]] && continue
    mkdir -p "$hedef/$(dirname "$g")"
    cp -c "$kaynak/$g" "$hedef/$g" || return 1
  done
}

kur_p02() {
  local d="$KOK/p02"
  rm -rf "$d"
  PATH="/usr/bin:/bin:$PATH" bash "$DEPO/scripts/measurement/p02_pozitif/uret.sh" || return 1
  (cd "$DEPO" && "$PY" - "$d" <<'PYEOF'
import hashlib, json, sys, datetime
from pathlib import Path
d = Path(sys.argv[1])
dosyalar = {p.relative_to(d).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(d.rglob("*")) if p.is_file() and p.name != "kaynak.json"}
json.dump({"bolum": "p02", "kuruldu": datetime.datetime.now().isoformat(timespec="seconds"),
           "uretici": "scripts/measurement/p02_pozitif/uret.sh", "sha256": dosyalar},
          open(d / "kaynak.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
PYEOF
  )
}

# urun_kos koşusu: <kök>/<anahtar>/ws/workspaces/<ad>/<zaman>/static/ghidra_output
p02b_ghidra_kos() {  # $1 anahtar, $2 koşu kökü
  local anahtar=$1 kosu=$2
  mkdir -p "$kosu"
  (cd "$DEPO" && PYTHONHASHSEED=0 KARADUL_CACHE_DIR="$kosu/cache" \
    GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-$HOME/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC}" \
    "$OLCUM/ghidra_kuyruk.sh" TESTORNEK "p02b:$anahtar" "$PY" scripts/measurement/urun_kos.py \
      --agac "$P02B_AGAC" --kok "$kosu" --paralel 1 --zaman-asimi 1200 \
      --taban-debian "$OLCUM/runs/urun-onarim-a62f15e/debian" \
      --taban-mac "$OLCUM/runs/urun-onarim-a62f15e/mac" --yalniz "$anahtar" >> "$kosu/kos.log" 2>&1)
}

kur_p02b() {
  local d="$KOK/p02b" gecici="" anahtar kosu
  rm -rf "$d"; mkdir -p "$d"
  for anahtar in debian/coreutils/timeout debian/tmux/tmux; do
    case $anahtar in */timeout) kosu=$P02B_TIMEOUT_KOSU ;; *) kosu=$P02B_TMUX_KOSU ;; esac
    if ! compgen -G "$kosu/$anahtar/ws/workspaces/*/*/static/ghidra_output/call_graph.json" >/dev/null; then
      if [[ "$P02B_GHIDRA" == 1 ]]; then
        gecici="$d/_kosu"; kosu="$gecici"
        echo "p02b: $anahtar için kaynak koşu yok; Ghidra kuyruğundan koşuluyor ($P02B_AGAC)" >&2
        p02b_ghidra_kos "$anahtar" "$kosu" || { echo "p02b: $anahtar koşusu başarısız" >&2; return 1; }
      else
        echo "p02b: kaynak koşu yok: $kosu/$anahtar (P02B_GHIDRA=1 ile kuyruktan yeniden üretilir)" >&2
        return 1
      fi
    fi
    echo "$anahtar $kosu"
  done > "$d/.kaynaklar"
  # Okuma kümesi: testin yaptığı taramayı koşup GhidraCallSites'ın okuduğu decompile dosyalarını kaydet.
  (cd "$DEPO" && "$PY" - "$d" <<'PYEOF'
import hashlib, json, sys, datetime, shutil, subprocess
from pathlib import Path
from karadul.analyzers.anti_debug_detector import AntiDebugDetector, GhidraCallSites
d = Path(sys.argv[1])
okunan = []
orj = GhidraCallSites.function_text
def kaydet(self, ad):
    metin = orj(self, ad)
    if metin is not None:
        okunan.append(ad)
    return metin
GhidraCallSites.function_text = kaydet
kunye = {"bolum": "p02b", "kuruldu": datetime.datetime.now().isoformat(timespec="seconds"), "kaynaklar": {}}
for satir in (d / ".kaynaklar").read_text(encoding="utf-8").splitlines():
    anahtar, kosu = satir.split(" ", 1)
    kosu = Path(kosu)
    gd = sorted((kosu / anahtar / "ws" / "workspaces").glob("*/*/static/ghidra_output"))[-1]
    program = anahtar.split("/")[1]
    ikili = anahtar.split("/")[-1]
    # testteki gibi: ~/karadul_olcum/n1_debian13/<program>/<ikili>/ws/workspaces/*/*/raw/<ikili>
    hamlar = sorted((Path.home() / "karadul_olcum/n1_debian13" / program / ikili)
                    .glob(f"ws/workspaces/*/*/raw/{ikili}"))
    ham = hamlar[0] if hamlar else None
    okunan.clear()
    if ham is not None:
        AntiDebugDetector(binary_path=ham, callsites=GhidraCallSites.from_ghidra_output(gd)).scan()
    goreli = ["call_graph.json"] + [f"decompiled/{a}.c" for a in sorted(set(okunan))]
    hedef = d / gd.relative_to(kosu)
    dosyalar = {}
    for g in goreli:
        (hedef / g).parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["cp", "-c", str(gd / g), str(hedef / g)], check=True)
        dosyalar[g] = hashlib.sha256((hedef / g).read_bytes()).hexdigest()
    kunye_kosu = {}
    try:
        k = json.loads((kosu / "kosu_kunyesi.json").read_text(encoding="utf-8"))
        kunye_kosu = {"agac": k.get("agac", {}).get("agac"), "commit": k.get("agac", {}).get("commit"),
                      "karadul_surumu": k.get("agac", {}).get("karadul_surumu")}
    except (OSError, ValueError):
        pass
    kunye["kaynaklar"][anahtar] = {
        "ghidra_output": str(gd), "urun": kunye_kosu,
        "ikili": str(ham) if ham else None,
        "ikili_sha256": hashlib.sha256(ham.read_bytes()).hexdigest() if ham else None,
        "okunan_islevler": sorted(set(okunan)), "kopya": str(hedef), "sha256": dosyalar}
    if ham is None:
        print(f"p02b: {anahtar} ikilisi n1_debian13'te yok; okuma kümesi ölçülemedi", file=sys.stderr)
        sys.exit(1)
json.dump(kunye, open(d / "kaynak.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(json.dumps({a: v["okunan_islevler"] for a, v in kunye["kaynaklar"].items()}, ensure_ascii=False))
PYEOF
  ) || return 1
  rm -f "$d/.kaynaklar"
  [[ -n "$gecici" ]] && rm -rf "$gecici"
  return 0
}

kur_p20() {
  local d="$KOK/p20" acik
  rm -rf "$d"
  if [[ ! -f "$FIDDLE_ZIP" ]]; then
    echo "p20: Fiddle zip'i yok: $FIDDLE_ZIP (yeniden indirme kararı ana oturumun; betik indirmez)" >&2
    return 1
  fi
  local sha; sha=$(shasum -a 256 "$FIDDLE_ZIP" | cut -d' ' -f1)
  if [[ "$sha" != "$FIDDLE_SHA256" ]]; then
    echo "p20: zip sha256 uyuşmuyor: $sha" >&2; return 1
  fi
  mkdir -p "$d"
  acik="$(mktemp -d "$d/.acik.XXXXXX")"   # güvenilmeyen arşiv: kendi boş dizininde açılır
  unzip -q "$FIDDLE_ZIP" "Electron Fiddle.app/Contents/Resources/app.asar" \
    "Electron Fiddle.app/Contents/Resources/app.asar.unpacked/*" -d "$acik" || { rm -rf "$acik"; return 1; }
  (cd "$DEPO" && "$PY" - "$acik" "$d" "$FIDDLE_ZIP" "$sha" <<'PYEOF'
import hashlib, json, sys, datetime, shutil
from pathlib import Path
from karadul.analyzers.electron import extract_asar
acik, d, zip_yol, zip_sha = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]
asar = acik / "Electron Fiddle.app/Contents/Resources/app.asar"
cikti = acik / "fiddle_app"
cikti.mkdir()
rapor = extract_asar(asar, cikti, max_total_bytes=512 * 1024 * 1024)
kaynak = cikti / ".webpack" / "main" / "index.js"
if rapor.get("status") != "calisti" or not kaynak.is_file():
    print(f"p20: ASAR açılamadı: {rapor.get('status')} {rapor.get('status_reason')}", file=sys.stderr)
    sys.exit(1)
hedef = d / "fiddle_app" / ".webpack" / "main" / "index.js"
hedef.parent.mkdir(parents=True)
shutil.copyfile(kaynak, hedef)
json.dump({"bolum": "p20", "kuruldu": datetime.datetime.now().isoformat(timespec="seconds"),
           "kaynak": {"zip": zip_yol, "zip_sha256": zip_sha,
                      "url": "https://github.com/electron/fiddle/releases/download/v0.39.0/"
                             "Electron.Fiddle-darwin-arm64-0.39.0.zip (dogrulama_native/MANIFEST.json; "
                             "bu betik indirmez)",
                      "asar_ici": "Electron Fiddle.app/Contents/Resources/app.asar -> .webpack/main/index.js",
                      "acici": "karadul.analyzers.electron.extract_asar",
                      "asar_raporu": {k: rapor.get(k) for k in ("status", "files_written", "unpacked_files")}},
           "sha256": {"fiddle_app/.webpack/main/index.js": hashlib.sha256(hedef.read_bytes()).hexdigest()}},
          open(d / "kaynak.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
PYEOF
  )
  local rc=$?
  rm -rf "$acik"
  return $rc
}

# GK-0 karşılaştırması: test GK-0'nun 24 Kasım dosya kayıtlarını (onsoz / urun_s8 × debian__cat) ister.
# O kayıtlar 30 Kasım'da silindi; kopyası yok. Betik yalnız girdiyi (cat'in out/src'si, S8 tabanı 534e252b)
# ve testin OKUMADIĞI aday referansı (GK-A'nın K0 sınamasında GK-0 betiğiyle 28 Kasım'da yeniden üretilen
# kayıtlar; 24 Kasım kayıtlarıyla 109 / 109 aynı bulunmuştu) klonlar. Adayı testin okuduğu yere koymak
# (gk0/{onsoz,urun_s8}/debian__cat/) ana oturumun kararıdır: TS-1.md "GK derlenebilirlik".
kur_gk0() {
  local d="$KOK/gk0" g
  rm -rf "$d"
  if [[ ! -d "$GK0_CAT_SRC" ]]; then
    echo "gk0: cat çıktısı yok: $GK0_CAT_SRC" >&2; return 1
  fi
  mkdir -p "$d"
  cp -cR "$GK0_CAT_SRC" "$d/cat_src" || return 1
  for g in onsoz urun; do
    if [[ -f "$GK0_ADAY/eski_$g/debian__cat/dosyalar.jsonl" ]]; then
      mkdir -p "$d/aday_gka_k0/$g/debian__cat"
      cp -c "$GK0_ADAY/eski_$g/debian__cat/dosyalar.jsonl" "$d/aday_gka_k0/$g/debian__cat/" || return 1
    fi
  done
  (cd "$d" && find . -type f ! -name kaynak.json | LC_ALL=C sort | while IFS= read -r f; do shasum -a 256 "$f"; done) > "$d/sha256.txt"
  cat > "$d/kaynak.json" <<JSON
{"bolum": "gk0",
 "cat_src": "$GK0_CAT_SRC",
 "aday_gka_k0": "$GK0_ADAY/eski_{onsoz,urun}/debian__cat/dosyalar.jsonl (GK-0 betiğiyle 28 Kasım; testin okuduğu yer DEĞİL)",
 "test_okur": "gk0/onsoz/debian__cat/dosyalar.jsonl, gk0/urun_s8/debian__cat/dosyalar.jsonl (GK-0'nun 24 Kasım kayıtları; silindi, kurulmaz)",
 "sha256": "sha256.txt"}
JSON
}

kur_saglamlik() {
  local d="$KOK/saglamlik"
  rm -rf "$d"
  if [[ ! -d "$SAGLAMLIK_KOSU/debian/tree/tree/out" ]]; then
    echo "saglamlik: kaynak koşu yok: $SAGLAMLIK_KOSU/debian/tree/tree (bir urun_kos kökü ver: SAGLAMLIK_KOSU=…)" >&2
    return 1
  fi
  mkdir -p "$d"
  # Okuma kümesi: denetimi kaynak kökte koş, açılan dosyaları ve listelenen dizinlerin dosyalarını kaydet.
  (cd "$DEPO" && "$PY" - "$SAGLAMLIK_KOSU" "$d" <<'PYEOF'
import hashlib, importlib.util, json, os, sys, datetime
G, d = os.path.abspath(sys.argv[1]), sys.argv[2]
alt = os.path.join("debian", "tree", "tree")
acilan, listelenen = set(), set()
def hook(ev, args):
    if ev == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
        p = os.path.abspath(os.fsdecode(args[0]))
        if p.startswith(G + os.sep):
            acilan.add(os.path.relpath(p, G))
    elif ev in ("os.listdir", "os.scandir") and args and args[0] is not None:
        p = os.path.abspath(os.fsdecode(args[0]))
        if p.startswith(G + os.sep):
            listelenen.add(os.path.relpath(p, G))
spec = importlib.util.spec_from_file_location("sd", "scripts/measurement/saglamlik_denetle.py")
sd = importlib.util.module_from_spec(spec); sys.modules["sd"] = sd; spec.loader.exec_module(sd)
sys.addaudithook(hook)
kosu = next(k for k in sd.kosulari_bul(G, [alt]))
s, _ = sd.kosu_denetle_guvenli(kosu)
kume = {g for g in acilan if g == sd.KUNYE_DOSYASI or g.startswith(alt + os.sep)}
for dz in listelenen:
    if dz == alt or dz.startswith(alt + os.sep):
        for ad in os.listdir(os.path.join(G, dz)):
            if os.path.isfile(os.path.join(G, dz, ad)) and not os.path.islink(os.path.join(G, dz, ad)):
                kume.add(os.path.join(dz, ad))
kume = sorted(g for g in kume if os.path.isfile(os.path.join(G, g)))
with open(os.path.join(d, ".liste"), "w", encoding="utf-8") as f:
    f.write("\n".join(kume) + "\n")
json.dump({"bolum": "saglamlik", "kuruldu": datetime.datetime.now().isoformat(timespec="seconds"),
           "kaynak_kok": G, "anahtar": alt, "kaynakta_kusur": dict(s["kusur"]),
           "dosya_sayisi": len(kume), "listelenen_dizin": len(listelenen)},
          open(os.path.join(d, "kaynak.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(f"saglamlik: {len(kume)} dosya klonlanacak")
PYEOF
  ) || return 1
  klonla "$SAGLAMLIK_KOSU" "$d" < "$d/.liste" || return 1
  rm -f "$d/.liste"
}

secim=("$@")
[[ ${#secim[@]} -eq 0 ]] && secim=(p02 p02b p20 saglamlik gk0)
hata=0
for b in "${secim[@]}"; do
  case $b in
    p02|p02b|p20|saglamlik|gk0) echo "== $b"; if "kur_$b"; then echo "== $b: kuruldu"; else echo "== $b: KURULAMADI" >&2; hata=1; fi ;;
    *) echo "bilinmeyen bölüm: $b (p02 p02b p20 saglamlik gk0)" >&2; hata=1 ;;
  esac
done
du -sh "$KOK" 2>/dev/null
exit $hata
