# PK3 — PK-3: ortak ölçüm aracı `kimlik_olc` (kimlik hattı; A-51; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§12 ve "09:1x güncellemesi"), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-3, A-13, A-14, A-17, **A-51**), **`docs/arge/2026-11-19_mythos/kimlik/PLAN.md` (§0–§2 ve §3'ün "PK-3" bölümü: BAĞLAYICI; adımlar, kabul, ön kayıt metni, sınama ve mutantlar orada yazılı)**, `kimlik/BULGULAR.md` (yeniden üretilecek tablolar: §2.1–§2.3, §3.1, §3.3, §3.5–§3.9, §4, §5), `kimlik/DEFTER.md`, **`kimlik/PK-2.md` (bugün main'e girdi: ürün modülü `karadul/reconstruction/kimlik/{olgu,esleyici,ad_ailesi}.py`; girdi envanteri; "PK-3 için notlar")**, `scripts/arge/kimlik/` (taşınacak ölçüm betikleri; plandaki `A/` bu dizindir), `scripts/measurement/{ks1_olc,function_f1}.py` (içe aktarılır).

## Neden

Kimlik hattının ölçümleri bugün araştırma betiklerine dağınık. PK-4 (eşleyicinin ürüne bağlanması: soyulmuş C / C++'ta işlev adı kapsamını %5,7'den yukarı taşıyacak kanal) ölçümünü tek, kalıcı ve yinelenebilir bir araçla yapmalı: `scripts/measurement/kimlik_olc.py`, ürün modülünü (PK-2) çağırır. Zincir: PK-2 (bitti) → **PK-3** → PK-4.

## Ana oturumun hükümleri (PLAN §3 "PK-3"e ek; çelişkide bu bölüm geçerli)

1. **Girdi envanteri PK-2'den devralınır:** PK-2'nin `PK-2.md`'sindeki tabloyu oku; her alt komutun (envanter, yayilim, hata, ciplak, ayni-derleyici, urun-yolu, bsim, tanik, denge, ayar) girdisi yerinde mi, yaz. BSim depoları (`K/bsim/`) ve silinmiş başka girdiler varsa: o alt komutun yeniden üretimi "girdi yok" diye raporlanır; BSim deposunu yeniden KURMA (pahalı; ayrı karar). Hiçbir şey indirme.
2. **Yeniden üretim asıl kabuldür:** girdisi yerinde olan her tabloda yeni araç ↔ `BULGULAR.md` farkı 0. Fark çıkarsa nedeni gösterilir (girdi mi, taşıma mı); araştırma betiği değiştirilmez. A-42: önce tek grup (`kesif_htop`), tek alt komut.
3. **Olgu çıkarımı ve eşleme yalnız ürün modülünden** (`karadul.reconstruction.kimlik`); ölçüm betiğinde eşleyici kopyası kalmaz. GT bağlama ölçüm tarafında (`kimlik_veri.py`).
4. **`urun-yolu` alt komutu** (ürünün bugünkü `BinaryDiffer` / `ReferenceDiffer` yolu; PK-1'in yöntem kapısıyla): ürün kodunu İÇE AKTARIR, değiştirmez; kapı açık / kapalı iki sütun.
5. **"Tam + biçim" satırı (A-3):** ÖLÇÜ hattının P-Ö1 işlevi main'de mi, `grep` ile bak; yoksa satır "P-Ö1 yok" (uydurma tanım yazılmaz).
6. **PK-4'ün ön işi (yalnız ölç, yazma):** yeni araçla, bugünkü S8 tabanındaki soyulmuş Debian ikililerinde (`ANA/s8_taban_716ae688`) çapalı eşleyicinin, sembollü başvuru olarak aynı programın Mac / başka derleyici derlemesi verildiğinde vereceği kapsam ve kesinlik (PK-2'nin grupları bunu zaten içeriyorsa hangi grup olduğunu yaz) — PK-4'ün ön kayıt beklentisi için tek tablo.
7. Depoya gerçek ad dökümü girmez: yalnız sayı.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `kimlik/PK-3_on_kayit.md`)

PLAN'daki ön kayıt metni + girdi envanteri (hangi tablolar yeniden üretilecek, hangileri "girdi yok").

## Yazabileceğin dosyalar

Yalnız yeni dosyalar: `scripts/measurement/{kimlik_veri,kimlik_ciftler,kimlik_olc}.py`, `tests/test_pk3_kimlik_olc.py`, `scripts/measurement/mutation_specs_pk3.json`, `docs/arge/2026-11-19_mythos/kimlik/PK-3.md` (ilerleme) ve `PK-3_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/PK3/`.

## Dokunma

`karadul/` (ürün kodunun tamamı; PK-2'nin modüllerinde kusur bulursan yama + bildir), `scripts/arge/kimlik/` (karşılaştırma tabanı), `scripts/measurement/{ks1_olc,urun_olc,function_f1}.py` ve `macho_*.py` (içe aktar), `ANA/`, `runs/urun-onarim-a62f15e`.

## Sıra

1. PK-2'nin envanteri + alt komut başına girdi durumu. 2. Ön kayıt → commit. 3. `kimlik_veri.py`, `kimlik_ciftler.py` → commit. 4. `kimlik_olc.py` alt komutları (her biri ayrı commit; her birinden sonra ilgili tablonun yeniden üretimi). 5. Birim testleri (sentetik iki "ikili"). 6. Hüküm 6 tablosu. 7. Mutasyon (plandaki m1–m4 + eklerin; ≥ 8). 8. Tam takım (yalnız yeni dosya yazdığın için kendi test dosyan + `tests/test_pk2_kimlik_esleyici.py` yeter; bunu açıkça yaz).

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır: yeniden üretilen tablo sayısı / toplam ve fark (0 olmalı); anahtar sayılar (tmux kural, `derleyici` kural, `BinaryDiffer` tmux; `BULGULAR.md` ile aynı mı). Sonra: alt komut başına girdi durumu, yeniden üretim tablosu, "girdi yok" kalanlar, P-Ö1 durumu, hüküm 6 tablosu (PK-4 için beklenti), test / mutant sayıları, PK-4 için notlar, commit listesi, koşu kökü, silinen ara ürün ve kalan `ozet/` boyutu, `## Ayak izi`.
