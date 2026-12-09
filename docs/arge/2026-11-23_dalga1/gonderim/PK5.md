# PK5 — PK-5: build-id ile ayrık hata ayıklama dosyasından ad (kimlik; Opus; orta)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/kimlik/PLAN.md` (özellikle "### PK-5" ve O8), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-14), `karadul/analyzers/dwarf_extractor.py` (yeniden kullanılır), `karadul/pipeline/steps/_feedback_naming_candidates.py` (K-4 kanalları: `K4_CHANNEL_FLAGS`, `add_k4_channels`), `karadul/pipeline/steps/_feedback_naming_merger.py` (K-4 bayraklarının okunduğu yer), `karadul/config.py` (`enable_separate_debug_naming`, `debug_file_dirs`; ETKİSİZ kaydı).

## Neden

Dağıtım ikilisinde GNU build-id aynı derlemenin ayrık `.debug` dosyasını gösterir (O8). Analist bu dosyaları verdiğinde soyulmuş ELF'in işlev adları eşlemesiz, aynı derlemeden okunabilir. Bugün üründe bu yol yok. `enable_separate_debug_naming` ayarı var ama ETKİSİZ kayıtlı.

## Ana oturumun hükümleri (PLAN.md §PK-5 bağlayıcı)

1. **Okuyucu (yeni `karadul/analyzers/ayrik_debug.py`):**
   - hedefin `.note.gnu.build-id`'sini okur;
   - analistin verdiği dizinlerde (`debug_file_dirs`) `.build-id/xx/yyyy.debug` düzenini ve düz eşleşmeyi arar;
   - eşleşen dosyanın build-id'sini doğrular;
   - adları `DwarfExtractor(path).extract_functions()` ile okur.
   - Build-id yoksa ya da eşleşmezse sessizce hiçbir şey yazmaz (sayaç tutar). Ağ yok (debuginfod ayrı karar).
2. **Kanal:** K-4 kanal düzenine yeni kanal `dwarf_ayrik` (`_feedback_naming_candidates.py`; `_add_separate_debug`).
   - Merger'da yalnız K-4 bayraklarının okunduğu satırın çevresi değişir, başka satıra dokunulmaz.
   - Kanalın köken kaydı (build-id, dosya yolu) yazılır.
3. **Bayrak:** `enable_separate_debug_naming` öntanım `False` kalır. ETKİSİZ kaydından çıkarılması yama ile (`yamalar/PK5__config.py.patch`). Kapalıyken ürün çıktısı bayt eşit (S8).
4. **Ölçüm** (indirme yok):
   - Diskte bulunan Debian 13 dbgsym `.debug` dosyalarıyla (ölçüm verisinde GT için kullanılanlar; `~/karadul_olcum` altında) en az 3 soyulmuş ikilide (ör. `cat`, `tree`, `htop`).
   - Ölçülecekler: bayrak kapalı ↔ açık işlev adı kapsamı ve doğruluk (aynı derleme: yanlış 0 beklenir; Wilson alt), build-id eşleşme sayaçları.
   - Ayrıca yanlış build-id'li `.debug` verildiğinde ad yazılmadığının sınaması.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `kimlik/PK-5_on_kayit.md`)

Beklentiler TAHMİN ve aralıklı yazılır:
- kapsam;
- yanlış 0;
- yanlış build-id'de ad 0;
- kapalı bayt eşit;
- mutant listesi (≥ 8).

## Yazabileceğin dosyalar

- yeni `karadul/analyzers/ayrik_debug.py`;
- `karadul/pipeline/steps/_feedback_naming_candidates.py` (yalnız yeni K-4 kanalı);
- `karadul/pipeline/steps/_feedback_naming_merger.py` (YALNIZ K-4 bayraklarının okunduğu ve `add_k4_channels`'ın çağrıldığı satırların çevresi);
- yeni `tests/test_pk5_ayrik_debug.py`, ilgili var olan testler (yalnız bayatlayan sınamalar, ör. ETKİSİZ ayar listesi; adlarını listele);
- yeni `scripts/arge/kimlik/ayrik_debug_olc.py`;
- yeni `scripts/measurement/mutation_specs_pk5.json`;
- yeni `docs/arge/2026-11-19_mythos/kimlik/PK-5.md` ve `PK-5_on_kayit.md`;
- yama `docs/arge/2026-11-23_dalga1/yamalar/PK5__config.py.patch`.

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/PK5/`. İlerleme dosyan `PK-5.md`.

## Dokunma

- `karadul/config.py` (yama), `karadul/analyzers/dwarf_extractor.py` (yeniden kullan).
- `_feedback_naming_bindiff.py`, `karadul/reconstruction/kimlik/`.
- `xtride_typer.py`, `_feedback_typing_extras.py` (T2B), `karadul/reconstruction/gerikurma/` ve `c_project_builder.py` (KE3, EOE1).
- `c_namer.py`, `semantic_namer.py`, `karadul/ghidra/`, `ANA/`.
- Kilitli setler (`targets/test_seti`, `targets/dogrulama_seti`).

## Sıra

1. Okuma.
2. Diskte `.debug` envanteri (yalnız sayı ve yol).
3. Ön kayıt (commit).
4. Okuyucu ve sınama (commit).
5. Kanal ve merger (commit).
6. Küçük sınama (`cat`).
7. Üç ikili ölçümü.
8. Kapalı bayt eşitliği (S8).
9. Mutasyon.
10. Tam takım.
11. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: ürünün kendi çıktısıyla bayrak kapalı → açık işlev adı kapsamı ve doğruluk (ikili başına ve toplam, Wilson alt). Sonra ORTAK §8'deki kalemler ve `## Ayak izi`.
