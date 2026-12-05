# PK4b — PK-4b: birleştiricinin uyguladığı işlev adları ölçüm aracında ve çıktı haritasında görünsün (kimlik hattı; A-17, A-27, A-51; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§14), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-13, A-14, A-17, A-27, A-51), **`docs/arge/2026-11-19_mythos/kimlik/PK-4.md` (tamamı; özellikle "ölçüm aracında kör nokta" bölümü, koddan ad ölçümünün tanımı ve "eski yolların etkisi")**, `docs/arge/2026-11-23_dalga1/DURUM.md` "PK-4" bölümü (bulgu 1, 2, 5), `scripts/measurement/urun_olc.py` (`HARITA_REL`, `haritayi_oku`, `degerlendir_elf`, `olc`), `karadul/core/output_formatter.py` (temiz ad haritasının kurulduğu yer; `src_iterN` haritalarının okunduğu blok), `karadul/pipeline/steps/_feedback_naming_merger.py` ve `_feedback_naming_bindiff.py` (birleştirici kararının koda nasıl gittiği; YALNIZ okuma), `karadul/reconstruction/cikti_agaci.py` ve `c_project_builder.py` (`function_index.json`'ın `ad` / `birim` / `dosya` alanları; YALNIZ okuma, hüküm 3'e kadar), `scripts/arge/gerikurma/ad_bagi_olc.py`, `~/karadul_olcum/runs/dalga1-2026-11-23/PK4/ozet/betik/kod_adi_olc.py` (PK-4'ün koddan ad ölçen betiği; depoda değil).

## Neden

PK-4 (5 Aralık) şunu buldu: `urun_olc` adları `reconstructed/src/naming_map.json`'dan (Faz 2'nin İLK yinelemesinde c_namer'ın haritası) okuyor; birleştiricinin uyguladığı BinDiff / başvuru adları o haritada yok ama KODA gidiyor. Sonuç: (a) ölçüm aracı bu adları görmüyor (bayrak kapalı ve açık kol aynı sayıyı veriyor); (b) kullanıcıya verilen `out/naming_map.json` ve `out/src/function_index.json` da göstermiyor: dosyanın içindeki tanım yeni adla, harita ve dizin `FUN_…` ile. S8 tabanında birleştirici kararı 0 olduğu için bugüne dek görünmedi. PK-4'ün başlık sayıları bu yüzden depoda olmayan ayrı bir betikle (koddaki tanım adı) alındı.

Bu, kimlik kanalının açılma önkoşullarından biri ve ondan bağımsız bir ürün kusuru: çıktının haritası çıktının koduyla çelişiyor.

## Ana oturumun hükümleri

1. **Önce say (kod değişmeden; A-42):** PK-4'ün bulgusu senin için hipotezdir. Başvurulu küçük hedefte (Debian htop ← GCC htop başvurusu, ya da Debian tmux ← sembollü Mac tmux: başvuru `~/karadul_olcum/kimlik_girdi_v2/ek/macsym/tmux/…`; PK-4.md'deki "düz" başvuru düzeni) bayrak `enable_anchored_reference_matching` kapalı ve açık birer ürün koşusunda üç yeri karşılaştır: (i) koddaki tanım adı (`out/src` dosyaları), (ii) `out/naming_map.json`, (iii) `out/src/function_index.json` (`ad`, `birim`, `dosya`) ve (iv) `urun_olc`'un okuduğu harita. Uyuşmazlık sınıflarını say (koda giden ama haritada olmayan; haritada olup koda gitmeyen; `_` önekli). Birleştiricinin kararı hangi dosyaya yazılıyor (köken kaydı, yineleme haritası), hangi adım haritayı kuruyor: tek cümleyle yaz. Ana oturumun elindeki doğrulama sayıları (Debian tmux, bugünkü main; koddan ölçüm): bayrak kapalı tam ad 136 / 1 851, açık 1 190 / 1 851; `kod=harita` 1 809 / `kod=_+harita` 100 (kapalı), 1 903 / 0 (açık).
2. **Ölçüm aracı (asıl teslimat 1):** `urun_olc` ürünün SON adını ölçsün. Tercih sırası: ürünün yazdığı tek bir "son ad haritası" varsa (hüküm 3'ten sonra olacak) onu okur; yoksa koddaki tanım adını okur (PK-4'ün betiğinin yöntemi depoya, `urun_olc`'un içine ya da yanına taşınır; testli). Eski davranış bir seçenekle korunur (`--harita ilk` gibi; öntanım yeni yöntem) ve iki yöntemin farkı raporda ayrı satırdır. **Geriye dönük denetim:** S8 tabanında (`ANA/s8_taban_46847c4f`; başvurusuz, birleştirici kararı 0 bekleniyor) eski ↔ yeni yöntem sayıları eşit mi (sekiz ikili); eşit değilse fark sınıflarını yaz — bu, geçmiş ölçümlerin hangilerinin etkilendiğini söyler (yalnız say; geçmişi yeniden ölçme).
3. **Ürün çıktısı (asıl teslimat 2):** `out/naming_map.json` ve `function_index.json`'ın `ad` alanı koddaki tanım adıyla aynı olsun (birleştiricinin uyguladığı adlar dahil). Kapsam sınırı: **dosya adları ve `birim` alanı DEĞİŞMEZ** (çıktı ağacının yolu ÇA hattının işi; yalnız öner ve say), şema değişmez (alan ekleme yok; `geri_kurma` adımı ve GK-V2 `function_index.json`'ın `ad` / `birim` / `dosya` / `grup` / `yol_kaynagi` alanlarını okuyor). Kusurun yeri okuma listesindeki "yalnız okuma" dosyalarından birindeyse: o dosya için YAMA bırak (uygulama), gerekçesiyle; `output_formatter.py`'de çözülebiliyorsa orada çöz.
4. **Öntanımda bayt eşitlik koşulu:** birleştirici kararı 0 olan koşuda (S8'in sekiz ikilisi, başvurusuz) ürün çıktısı bugünküyle BAYT EŞİT. Fark yalnız birleştiricinin ad uyguladığı koşularda ve yalnız harita / dizin dosyalarında (kod değişmez). Bunu ölç; tutmuyorsa DUR ve yaz.
5. **Eski `BinaryDiffer` yolunun `_` önekli adları (PK-4 bulgu 2):** bu paketin onarım kapsamı DIŞINDA; yalnız hüküm 1'in sayımında ayrı sınıf olarak ver ve yeni ölçüm yönteminde nasıl yargılandığını yaz (bugün "yanlış ad": doğru mu).
6. **Ad hattı / geri kurma kapısı:** harita / dizin değişikliği `geri_kurma` adımının girdisini değiştirir (`function_index.json`'ın `ad`'ı; GK-V2'nin saplama adları). Başvurulu hedefte `geri_kurma=onsoz` ve `=donusum` ölçüm kolu K4P / K5P'yi değişiklik öncesi ↔ sonrası say (düşmemeli; PK-4: K4P 447, K5P 636 Debian tmux).
7. Depoya gerçek ad dökümü girmez: yalnız sayı (öğe kaydında ad yerine sha256'nın ilk 12 hanesi; PK-4'ün kuralı).
8. Hiçbir hedef ikili çalıştırılmaz. Ürün koşuları Ghidra kuyruğundan; kendi dalının ürün ağacı `~/karadul_olcum/urun-<kısa-hash>` (bağlar `urun-46847c4f`'deki gibi).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `kimlik/PK-4b_on_kayit.md`)

Hüküm 1'in sayımı ön kayıttan önce yapılabilir (keşif; öyle etiketle). Ön kayıtta: yeni ölçüm yönteminin tanımı (tanım adı nasıl okunur, ayrıştırılamayan dosya ne olur), S8'de eski ↔ yeni beklentisi (eşit), başvurulu hedeflerde beklenen sayılar (yukarıdaki doğrulama sayıları ± 0: aynı ürün, aynı tanım), harita / dizin ↔ kod uyuşmazlığı önce → sonra (sonra 0 bekleniyor; kalan sınıf varsa önceden adlandır), hüküm 4 ve 6'nın beklentisi, mutant listesi.

## Yazabileceğin dosyalar

`scripts/measurement/urun_olc.py`, yeni `scripts/measurement/kod_adi.py` (koddan tanım adı okuyan ortak yardımcı; gerekiyorsa), `karadul/core/output_formatter.py` (yalnız temiz ad haritasının ve dizinin `ad` alanının kurulduğu yer), yeni `tests/test_pk4b_son_ad.py`, `tests/test_urun_olc*.py` (bayatlayan; adını yaz), yeni `scripts/measurement/mutation_specs_pk4b.json`, yeni `docs/arge/2026-11-19_mythos/kimlik/PK-4b.md` (ilerleme; son satır `## PAKET BİTTİ`) ve `PK-4b_on_kayit.md`, yamalar `docs/arge/2026-11-23_dalga1/yamalar/PK4b__<dosya>.patch`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/PK4b/`.

## Dokunma

`karadul/pipeline/steps/_feedback_naming_*.py`, `karadul/reconstruction/kimlik/`, `c_namer.py`, `karadul/reconstruction/cikti_agaci.py`, `c_project_builder.py`, `karadul/pipeline/steps/{project_build,geri_kurma}.py`, `karadul/reconstruction/gerikurma/` (GK-V2'nin sahası), `karadul/ghidra/` (S-1'in sahası), `karadul/config.py`, `karadul/analyzers/bindiff.py`, var olan öbür ölçüm betikleri (içe aktar), `~/karadul_olcum/kimlik_girdi_v2/`, `ANA/`.

## Sıra

1. Okuma. 2. Hüküm 1 sayımı (bir başvurulu hedef, iki kol). 3. Ön kayıt → commit. 4. Koddan ad yardımcı + `urun_olc` yöntemi + testler → commit; S8 eski ↔ yeni. 5. Harita / dizin onarımı + testler (ya da yama) → commit. 6. Başvurulu hedef(ler)de önce → sonra; hüküm 4 (S8 bayt eşitliği); hüküm 6. 7. Mutasyon (≥ 10). 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: başvurulu hedefte `urun_olc`'un (yeni yöntem) verdiği tam ad kapsamı bayrak kapalı → açık (PK-4'ün koddan ölçümüyle eşit mi), ve harita / dizin ↔ kod uyuşmazlığı önce → sonra. Sonra: hüküm 1'in tek cümlelik düzeneği ve sınıf sayımı (PK-4'ün bulgusu tuttu mu), S8'de eski ↔ yeni yöntem (geçmiş ölçümler etkilenmiş mi), öntanımda bayt eşitliği, K4P / K5P, `_` önekli adların sınıfı, dosya adı / `birim` için önerin (sayısıyla), yamalar, test / mutant sayıları, commit listesi, koşu kökü, temizlik (§14 kuralıyla), `## Ayak izi`.
