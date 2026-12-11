# PK6c — PK-6c: platform farklı merdiven (Debian ↔ Mac) ve yapılandırması eşlenmiş LTO deneyi (kimlik; Opus; orta; yalnız ölçüm)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-2, A-14, A-17, A-42), `docs/arge/2026-11-19_mythos/kimlik/PLAN.md` (§3 PK-4'ün açılma koşulu, PK-6; veri tablosu), `kimlik/PK-6b.md` (tamamı; özellikle hüküm 3–5 ve "PK-4 bayrağı için kalanlar") ve `PK-6b_on_kayit.md`, `kimlik/PK-4.md` ("Açılma kararı için öneri"), `kimlik/PK-4d.md` (yön kapısı; Mach-O ← Mach-O ve ELF ← Mach-O sayıları), `kimlik/PK-9b.md` (sürüm okuma), `docs/arge/2026-11-23_dalga1/gonderim/PK6b.md`, `scripts/arge/kimlik/{d0_kos,d0_veri,d0_olc,merdiven_olc,surum_olc,pk4d_olc,derle_gcc.sh}` ve `scripts/measurement/kimlik_ciftler.py`.

## Neden

PK-4'ün çapalı başvuru kanalı (`binary_reconstruction.enable_anchored_reference_matching`, kapalı) başvurulu soyulmuş ikilide tam ad kapsamını %7'den %64 – 87'ye çıkarıyor. PK-6b (7 Aralık) aynı platformda ölçtü: havuz kesinliği 0,957 (zayıf yön alt), 8 programın 5'i eşiğin (0,909) üstünde; sürüm uzaklığı kesinliği sıralamıyor. Bayrağın açılması için kalanlar:
- kanalın **asıl kullanımı platform farklı** (başvuru Mac derlemesi, hedef Debian ikilisi ya da tersi): en az 3 programda ölçüm yok (A-14);
- yapılandırma farkı (LTO) kesinliği düşürüyor görünüyor; **yapılandırması eşlenmiş** deney yok;
- `naming_labels`'ın güven satırları tek programdan; aynı platform için PK-6b önerisi (dizgi 0,972, yayılım 0,964) uygulanmadı;
- ürünün "aynı sürüm" tanıması (PK-9 `surum_karsilastir`) çiftlerde ölçülmedi.

Bu paket ÜRÜN KODUNA DOKUNMAZ: ölçer, hüküm verir, yama bırakır.

## Ana oturumun hükümleri

1. **Envanter (önce say; indirme yok):** elde hangi programın hem Debian (ELF, AArch64) hem Mac (Mach-O, arm64) derlemesi var ya da kaynağından yerelde Mac derlemesi üretilebilir? Bakılacak yerler: `~/karadul_olcum/kimlik_v1/` (`x_tree`, `x_sqlite3`, `x_libzstd`, `x_redis`, `gnupg`; kaynak ve kendi derlemelerimiz), `~/karadul_olcum/n1_debian13/`, `n2_tabaka/` (salt okunur), Dalga 0 ve PK-6b kökleri, S8'in `mac/tmux` ↔ `debian/tmux` çifti, PK-4 / PK-4d'nin Mach-O başvuruları. Program başına: sürümler eşit mi, derleyici, DWARF / simge (GT kaynağı). Hedef ≥ 3 bağımsız program (tmux dışında en az 2). Kaynaktan Mac derlemesi gerekiyorsa yalnız yerel `clang` ile, kaynağın kendi derleme düzeniyle, ağa çıkmadan; derlenen ikili ÇALIŞTIRILMAZ. Üç programa ulaşılamıyorsa DUR değil: eldekiyle ölç, "A-14 sağlanmadı, eksik: …" yaz.
2. **Küçük sınama (A-42):** tek çift (tree), iki yön (ELF ← Mach-O başvuru; Mach-O ← ELF başvuru), `d0_olc` ölçütüyle. Sayılar anlamsızsa (ör. `_` öneki yüzünden eşleşme 0) nedenini ayır; ölçüm aracının kusuruysa onar (ayrı commit), ürünün kusuruysa say ve yama / bulgu olarak yaz.
3. **Platform farklı merdiven:** her çift ve iki yön için çapalı kanalın `kural` ve `tutucu_v2` kesinliği, kapsam, aşama kırılımı (dizgi / yayılım), Wilson alt (zayıf yön); program düzeyi ve havuz; PK-6b'nin aynı platform sayılarıyla yan yana. Tek taraflı yanlış payı. Eşik A-14 (0,909) değişmez.
4. **Yapılandırması eşlenmiş LTO deneyi:** aynı kaynak, aynı sürüm, aynı derleyici, tek fark LTO (var / yok); en az 2 program (kaynağı elde olanlardan); aynı platformda. Soru: PK-6b'de eşik altı kalan programların ortak özelliği LTO mu? Kesinlik farkı güven aralığıyla.
5. **"Aynı sürüm" tanıması:** hüküm 3 ve 4'ün çiftlerinde ürünün `kimlik/surum.py` okuması ve `surum_karsilastir` hükmü ↔ gerçek sürüm eşitliği (karışıklık tablosu; okunamayan ayrı).
6. **Güven satırları:** aynı platform satırları için `yamalar/PK6c__naming_labels.py.patch` + sınaması (yama olarak; uygulanmaz) ve platform farklı satırlar için öneri tablosu (A-14'ü sağlayan / sağlamayan). Açılma kararı ana oturumun ve Berke'nin: "bayrağın açılması için kalanlar"ı yaz.

## Ön kayıt (yeni koşulardan ÖNCE ayrı commit: `kimlik/PK-6c_on_kayit.md`)

Envanter ve küçük sınama keşiftir. Ön kayıtta: platform farklı havuz kesinliği ve eşik üstü program sayısı (TAHMİN, aralıklı; yön beklentisi: aynı platformdan düşük), LTO'nun kesinlik farkı (yön ve aralık), sürüm tanıma isabeti, mutant listesi (≥ 6).

## Yazabileceğin dosyalar

- `scripts/arge/kimlik/d0_kos.py`, `d0_veri.py`, `d0_olc.py`, `merdiven_olc.py` (yalnız kök / çift / yön parametresi ve hata onarımı; ölçüm davranışını değiştiren her düzeltme ayrı commit + gerekçe);
- yeni `scripts/arge/kimlik/platform_merdiven_olc.py`, yeni derleme betikleri (`scripts/arge/kimlik/derle_*.sh`);
- `scripts/measurement/kimlik_ciftler.py` (yalnız yeni grup tanımı);
- yeni `tests/test_pk6c_*.py`; yeni `scripts/measurement/mutation_specs_pk6c.json`;
- yeni `docs/arge/2026-11-19_mythos/kimlik/PK-6c.md` (ilerleme) ve `PK-6c_on_kayit.md`;
- yamalar `docs/arge/2026-11-23_dalga1/yamalar/PK6c__*.patch`.

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/PK6c/`. Ürün ağacı: `~/karadul_olcum/urun-0b27481e` (PK-6b'nin kullandığı `urun-6e0d919d` ile kimlik ölçümünde fark bekleniyorsa küçük sınamada göster).

## Dokunma

- `karadul/` (ürün kodunun tamamı; `kimlik/kanal.py`, `kimlik/surum.py`, `naming_labels.py`, `config.py` dahil: yama).
- `scripts/arge/gerikurma/`, `karadul/reconstruction/gerikurma/` (F1 paketi), `c_namer.py`, `engineering/semantic_namer.py`, `c_comment_generator.py` (B2I2 paketi).
- `~/karadul_olcum/runs/dalga0-2026-11-20/`, `runs/dalga1-2026-11-23/PK6b/`, `n2_tabaka/`, `kimlik_v1/` (salt okunur; derleme çıktısı kendi koşu kökünde), `ANA/`, kilitli setler.
- Hiçbir hedef ikili çalıştırılmaz; indirme yok.

## Sıra

1. Okuma, ilerleme dosyası.
2. Envanter (hüküm 1).
3. Küçük sınama (hüküm 2).
4. Ön kayıt (commit).
5. Eksik derlemeler ve Ghidra koşuları (genişlik önce: program başına ilk çift; her ikili ayrı kuyruk çağrısı).
6. Hüküm 3, 4, 5.
7. Hüküm 6 (yama + sınama).
8. Mutasyon, tam takım.
9. Kapanış ve temizlik (derleme ağaçları ve Ghidra projeleri silinir; `ozet/` kalır).

## Dönüş mesajı

İlk satır: platform farklı çapalı kanalın havuz kesinliği (Wilson alt, zayıf yön) ve eşik üstü program sayısı / ölçülen program; ardından aynı platform (PK-6b) sayısı ve LTO farkı. Ürün kodu değişmediği için ORTAK §5'in "iki sayı" kuralı bu biçimde karşılanır. Sonra ORTAK §8'deki kalemler ve `## Ayak izi`.
