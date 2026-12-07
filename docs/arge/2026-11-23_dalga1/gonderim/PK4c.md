# PK4c — PK-4c: eski `BinaryDiffer` yolunun `_` önekli adları + `olc()` öntanımı (kimlik; bugünkü öntanımda yanlış ad kaynağı; Opus, küçük)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-2, A-13, A-14, A-19, A-42), **`docs/arge/2026-11-19_mythos/kimlik/PK-4.md` ("Hüküm 5 — eski yollar ve tohum", "Açılma kararı için öneri") ve `kimlik/PK-4b.md` ("Hüküm 5", "Açık kalanlar")**, `kimlik/PK-1.md` (yöntem kapısı: `string_refs` ad yazar, öbürleri kanıt satırı), `karadul/pipeline/steps/_feedback_naming_bindiff.py`, `karadul/analyzers/bindiff.py`, `karadul/reconstruction/kimlik/{olgu,yontem_kapisi,kanal}.py` (`olgu.ad_normal`: çapalı kanal öneki bununla soyuyor), `scripts/measurement/{urun_olc,kod_adi}.py`.

## Neden

Başvuru ikilisi verilip `enable_anchored_reference_matching` kapalıyken (bugünkü öntanım) eski `BinaryDiffer` yolu çalışıyor. Başvuru Mach-O ise adları `_` önekiyle geliyor ve hedef ELF'in koduna `_foo` diye yazılıyor: Debian tmux ← Mac tmux'ta kodda `_` önekli 100 ad, 0'ı doğru (94'ü doğru işlevi gösteriyor, yalnız yazımı yanlış); htop + 14, sort + 5. Yani bugünkü öntanımda başvuru vermek yalnız yanlış ad ekliyor. Ayrıca aynı adlar ikinci yinelemenin c_namer haritasında öneksiz duruyor ve koda gitmiyor (harita ↔ kod uyuşmazlığı).

## Ana oturumun hükümleri

1. **Önce say (A-42; kod değişmeden; Debian tmux ← sembollü Mac tmux, bayrak kapalı; PK-4b'nin `urun_olc --harita son` yöntemi):** kodda `_` önekli ad sayısı ve doğrusu (beklenen 100 / 0); önekin koda hangi adımda girdiği (başvurunun Ghidra adı mı, `BinaryDiffer` çıktısı mı, birleştirici mi); hedef Mach-O iken (mac/tmux ← aynı başvuru) aynı yol doğru yazıyor mu (önek orada meşru olabilir: ölç).
2. **Onarım:** önek, hedefin ikili biçimine göre normalleştirilir (var olan `olgu.ad_normal`'i kullan; kopya kural yazma). Kural biçimden bağımsız doğru olmalı: ELF hedefe Mach-O başvuru, Mach-O hedefe Mach-O başvuru, ELF ↔ ELF. Önekin gerçekten adın parçası olduğu durum (`_start`, `_init`, `__libc_…`) bozulmamalı: sınamasını yaz ve Debian tmux'ta say.
3. **Bayrak yok** (bu bir hata onarımı; yanlış ad yazan yolu düzeltir). Başvuru verilmeyen koşuda çıktı bayt eşit olmalı (S8'in sekiz ikilisi; başvuru yokken bu yol çalışmıyor: göster). Başvurulu koşuda değişen her ad raporlanır.
4. **Kabul (ön kayıtta):** Debian tmux'ta kodda `_` önekli yanlış ad 100 → 0; bu adların doğru yazımla doğru sayısı (TAHMİN: 94'e yakın; ölç); kanal dışı başka adın değişmemesi; htop ve sort'ta aynı ölçüm (14, 5). Yeni yazılan adların kesinliği (Wilson alt) A-14 eşiğiyle (0,909) kıyaslanır; altındaysa bunu açıkça yaz (o zaman yol ad yazmamalı: öneri ver, kendin kapatma).
5. **Harita ↔ kod tutarlılığı:** onarımdan sonra `out/naming_map.json` / `function_index.json` ile koddaki ad uyuşmazlığı (PK-4b: bayrak kapalı 103 → 3) kaç.
6. **İkinci kalem (küçük; ölçüm araçları):** `urun_olc.olc()` işlevinin öntanımı hâlâ `ilk`; onu içe aktaran betikler (`taban_dok.py`, `catisma.py`, `olgu_tablosu.py`, `ustveri_*`) birleştiricinin adlarını görmüyor. Öntanımı `son` yap ya da çağıranlara açık parametre ver; hangi geçmiş sayının değişeceğini S8 tabanında (`ANA/s8_taban_21583a47`) say (PK-4b'nin geriye dönük denetimi: ad verilen − 13, nüfus içi doğru 0 fark; aynısı beklenir). Değişen sınamaları listele.
7. Ad hattı kapısı: başvurusuz koşuda fark 0'ı göster; başvurulu koşuda `ad_bagi_olc.py` yerine hüküm 4'ün kod düzeyi sayımı yeter (gerekçesini yaz).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `kimlik/PK-4c_on_kayit.md`)

Hüküm 1 keşiftir. Beklentiler: hüküm 4'ün sayıları; korunan meşru `_` adları; başvurusuz bayt eşitlik; `olc()` değişikliğinin etkilediği sayı; mutant listesi.

## Yazabileceğin dosyalar

`karadul/pipeline/steps/_feedback_naming_bindiff.py` (yalnız `BinaryDiffer` yolunun ad yazdığı yer; çapalı kanalın dalına dokunma), `karadul/analyzers/bindiff.py` (yalnız gerekiyorsa; gerekçesiyle), `scripts/measurement/urun_olc.py` ve hüküm 6'daki çağıran betikler, yeni `tests/test_pk4c_onek.py`, `tests/test_pk4b_son_ad.py` ve `tests/test_olcum_araci_d0.py` (yalnız hüküm 6'nın bayatlattığı sınamalar), yeni `scripts/arge/kimlik/onek_olc.py`, yeni `scripts/measurement/mutation_specs_pk4c.json`, `mutation_specs_{pk4,pk4b}.json` (yalnız bayatlayan `find`), yeni `docs/arge/2026-11-19_mythos/kimlik/PK-4c.md` ve `PK-4c_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/PK4c/`.

## Dokunma

`karadul/config.py`, `karadul/reconstruction/kimlik/` (hepsi; `olgu.ad_normal` içe aktarılır), `c_namer.py`, `karadul/core/output_formatter.py`, `karadul/reconstruction/gerikurma/`, `karadul/ghidra/`, `xtride_typer.py`, `_feedback_typing_extras.py`, `ANA/`, `~/karadul_olcum/kimlik_*` (salt okunur).

## Sıra

1. Okuma. 2. Hüküm 1. 3. Ön kayıt → commit. 4. Onarım + testler → commit. 5. Küçük sınama (htop). 6. Debian tmux, sort (Ghidra kuyruğu; başvuru analizleri kalıcı girdi kökünde hazırsa onları kullan). 7. Başvurusuz bayt eşitliği. 8. Hüküm 6. 9. Mutasyon (≥ 8). 10. Tam takım.

## Dönüş mesajı

İlk satır: Debian tmux'ta (başvurulu, bayrak kapalı; ürünün kendi çıktısı, koddan) `_` önekli yanlış ad önce → sonra ve doğru ad önce → sonra; ardından başvurusuz S8 bayt eşitliği. Sonra ORTAK §8'deki kalemler + yeni adların kesinliği ve A-14 kıyası, harita ↔ kod uyuşmazlığı, hüküm 6'nın etkisi.
