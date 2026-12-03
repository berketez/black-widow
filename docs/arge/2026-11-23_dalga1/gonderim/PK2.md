# PK2 — PK-2: çapalı eşleyiciyi ürün modülü yap (kitaplık; davranış değişmez) (kimlik hattı; A-51; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§12), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-3, A-13, A-14, A-17, **A-51**), **`docs/arge/2026-11-19_mythos/kimlik/PLAN.md` (§0–§2 ve §3'ün "PK-2" bölümü: BAĞLAYICI; adımlar, kabul, ön kayıt metni, sınama ve mutantlar orada yazılı)**, `kimlik/BULGULAR.md` (§3.1, §3.5, §3.6, §3.8 tabloları), `kimlik/DEFTER.md` (§5.12 belirlenimcilik), `kimlik/PK-1.md` (yeni paketin `__init__.py`'si ve yöntem kapısı main'de), `scripts/arge/kimlik/{veri,esle,ikiz,ciftler,yayilim_olc}.py` (taşınacak prototip; plandaki `A/` bu dizindir), `karadul/reconstruction/kimlik/`.

## Neden

Soyulmuş C / C++'ta işlev adı kapsamı %5,7. Onu kapatacak tek ölçülmüş aday kimlik hattı: sembollü bir başvuru derlemesi varsa çapalı yayılım eşleyicisi aynı sürümde kapsam %80–88, doğruluk 0,990 veriyor (19 Kasım araştırma turu). Eşleyici bugün yalnız araştırma betiği; ürüne girmesinin ilk adımı onu GT'siz, sınanmış bir ürün modülüne taşımak. Hat 23 Kasım'dan beri bekliyordu; A-51 ile yeniden sıraya girdi. Zincir: PK-2 → PK-3 (ortak ölçüm) → PK-4 (ürün kanalı, bayrak arkasında).

## Ana oturumun hükümleri (PLAN §3 "PK-2"ye ek; çelişkide bu bölüm geçerli)

1. **Girdi envanteri ÖNCE (plan 19 Kasım'da yazıldı; o günden beri disk temizliği yapıldı):** `scripts/arge/kimlik/veri.py`'nin okuduğu kökler: `runs/urun-onarim-a62f15e` (duruyor), `runs/aday-f893d72` (duruyor), `downloads/debian13`, `corpus`, `workspaces/olcum_mac`; **`runs/arge-2026-11-19/kimlik` (araştırma turunun çıktı kökü: GCC derlemeleri, düzey derlemeleri, BSim depoları) ve `runs/onarim-2026-11-18` 30 Kasım'da SİLİNDİ.** Kabul ölçütündeki 12 grubun her biri için: girdi çalışma alanları yerinde mi, eksikse hangi betik üretiyordu (`derle_gcc.sh`, `derle_gcc_duzey.sh`, `kos_gcc.sh`, `kos_duzey.sh`, `kos_ek.sh`), yeniden üretimin bedeli (derleme + Ghidra kuyruğu süresi, disk). Tabloyu ilerleme dosyasına yaz.
2. **Eksik girdinin yeniden üretimi:** toplam ≤ 3 GB ve ≤ 40 dk Ghidra kuyruğu ise üret (kendi koşu kökünde; betiklerin çıktı yolunu ortam değişkeni / argümanla kendi köküne çevir, betiği değiştirmeden yapılamıyorsa kopyasını koşu kökünde düzenle; `scripts/arge/kimlik/`'e yazma). Daha pahalıysa ÜRETME: o grupları "girdi yok" diye yaz; kabul, girdisi yerinde olan gruplarda aranır (en az `kesif_htop`, `sinama_tmux`, `sinama_cu_ic` ve bir derleyici / düzey grubu olmalı; bunlar da yoksa DUR ve bildir). Hiçbir şey indirme.
3. **Eşdeğerlik asıl kabuldür:** ürün modülünün eşlemesi (q → r, aşama, tur) araştırma betiğininkiyle aynı küme, grup × dört nokta; fark 0. Türetilen sayıların (`tmux kural 2 276 / 158` …) `BULGULAR.md` ile eşitliği ikinci ölçüttür: girdi yeniden üretildiyse ya da taban değiştiyse sayı oynayabilir — fark varsa nedeni gösterilir (girdi mi, taşıma mı); araştırma betiği değiştirilmez.
4. **Ürüne giriş yok:** yalnız kitaplık; hiçbir akış çağırmaz (PK-4 bağlar). `karadul/reconstruction/kimlik/__init__.py`'ye yalnız dışa aktarım satırı.
5. **ÖK-4a denetimi** (plan adım 2): `grep -rn "R_AARCH64_RELATIVE\|chained" karadul` — yuva okuyucusu main'de varsa oradan al; ikinci tam okuyucu yazma.
6. Depoya gerçek ad dökümü girmez (GT adları, eşleme listeleri): yalnız sayı.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `kimlik/PK-2_on_kayit.md`)

PLAN'daki ön kayıt metni + girdi envanteri sonucu (hangi gruplar ölçülecek, hangileri "girdi yok").

## Yazabileceğin dosyalar

Yeni `karadul/reconstruction/kimlik/{olgu,esleyici,ad_ailesi}.py`; `karadul/reconstruction/kimlik/__init__.py` (yalnız dışa aktarım satırı); yeni `tests/test_pk2_kimlik_esleyici.py`; yeni `scripts/measurement/mutation_specs_pk2.json`; yeni `scripts/arge/kimlik/esdegerlik.py` (plandaki `A/esdegerlik.py`); yeni `docs/arge/2026-11-19_mythos/kimlik/PK-2.md` (ilerleme) ve `PK-2_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/PK2/`.

## Dokunma

`scripts/arge/kimlik/` altındaki var olan betikler (karşılaştırma tabanı), ürünün başka her dosyası (`_feedback_naming_*.py`, `config.py`, `naming_labels.py`: PK-4'ün), `karadul/reconstruction/tarif/`, `ANA/`, `runs/urun-onarim-a62f15e` (salt okunur).

## Sıra

1. Girdi envanteri (hüküm 1) → gerekirse yeniden üretim (hüküm 2). 2. Ön kayıt → commit. 3. `olgu.py` → commit. 4. `esleyici.py` → commit. 5. `ad_ailesi.py` → commit. 6. `esdegerlik.py` + eşdeğerlik ölçümü (A-42: önce tek grup, tek nokta). 7. Birim testleri, belirlenimcilik (`PYTHONHASHSEED` 0 / 1). 8. Mutasyon (plandaki m1–m6 + senin ekleyeceklerin; ≥ 10). 9. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır: eşdeğerlik farkı (grup × nokta; kaç grupta ölçüldü / 12) ve anahtar sayılar (tmux kural, htop kural, `derleyici` kural; `BULGULAR.md` ile aynı mı). Sonra: girdi envanteri tablosu (yerinde / yeniden üretildi / girdi yok), ÖK-4a denetimi, "bilinen ad" ölçütünün iki tanımda aynı kümeyi verip vermediği, belirlenimcilik, test / mutant sayıları, PK-3 için notlar (eksik gruplar, ölçüm betiklerinin taşınması), commit listesi, koşu kökü, silinen ara ürün ve kalan `ozet/` boyutu, `## Ayak izi`.
