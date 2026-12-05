# PK-4b ön kayıt — birleştiricinin uyguladığı işlev adları ölçüm aracında ve çıktı haritasında

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK4b.md`. Ajan: Opus 5.5. Taban main `bab69442` (ürün kodu
`d2b19ec8` ile aynı). Bu belge ölçümden (teslimat 1 / 2'nin ürün ve S8 sayıları) ÖNCE commit'lenir. Aşağıdaki
"keşif" sayıları ön kayıttan önce, kod değişmeden alındı (hüküm 1; A-42'nin küçük sınaması yerine geçmez).

## 0. Keşif (hüküm 1; kod değişmeden; ÖN KAYIT DEĞİL)

Koşular: Debian tmux 3.5a ← sembollü Mac tmux 3.8 ("düz" başvuru düzeni), bugünkü main'in sabit ürün ağacı
`~/karadul_olcum/urun-a2bdba99`, bayrak `enable_anchored_reference_matching` kapalı (K0) ve açık (A0); koşu kökü
`~/karadul_olcum/runs/dalga1-2026-11-23/PK4b/kol/{K0,A0}`. Sayım betiği `ozet/betik/uyusmazlik_say.py` (yalnız sayı).
Ölçülen işlev: Ghidra adı `FUN_`, `function_index.json`'da dosyası var, birleşik dosyada değil, tanım okundu
(1 913; tanımı okunamayan 3, birleşik dosyada 668).

| Kaynak ↔ koddaki tanım adı | K0 | A0 |
|---|---|---|
| `out/naming_map.json` (`mappings`): kod = harita / kodda ad, haritada yok / farklı | 1 810 / 102 / 1 | 1 903 / 10 / 0 |
| `out/src/function_index.json` (`ad`): kod = dizin / kodda ad, dizinde yok (`ad_yazilmadi: ad_kodda_yok`) | 1 810 / 103 | 1 903 / 10 |
| `urun_olc`'un okuduğu ilk harita (`reconstructed/src/naming_map.json`): kod = harita / kodda ad, haritada yok | 1 813 / 100 | 754 / 1 159 |
| PK-4'ün "son harita"sı (c_namer katmanları + kararlar, sonuncusu kazanır): kod = / kod = `_` + / farklı / haritadaki ad kodda yok | 1 809 / 100 / 3 / 1 | 1 903 / 0 / 10 / 0 |
| Birleştiricinin uyguladığı karar (o yinelemenin c_namer adından farklı) | 100 (hepsi `bindiff_string_refs`) | 1 160 (`basvuru_dizgi` 264, `basvuru_yayilim` 896) |
| Kodda Ghidra adından farklı ad / bunların `_` önekli olanı | 264 / 100 | 1 323 / 0 |

Ana oturumun doğrulama sayıları (`kod=harita` 1 809 / `kod=_+harita` 100 kapalı; 1 903 / 0 açık) son harita
satırında birebir yeniden üretildi.

## 1. Yeni ölçüm yönteminin tanımı (teslimat 1)

- `scripts/measurement/kod_adi.py`: koşunun çıktı dizini `<ikili dizini>/out`; `out/src/function_index.json`'da
  adres → dosya; dosyanın tanım adı PK-4'ün kuralıyla (ilk tek başına `{` satırından önceki en çok 8 dolu satırlık
  imza bloğundaki ilk `ad(`; yorum / önişlemci satırında ya da `*/`, `;`, `}` ile biten satırda durur).
- Ayrıştırılamayan dosya (tanım bulunamadı), birleşik dosya, dosyasız kayıt ve dizinde olup diskte olmayan dosya
  ölçüye GİRMEZ (ad verilmemiş sayılır; ad uydurulmaz) ve sayaçta ayrı satırdır.
- Anahtar `FUN_<adres:08x>` (c_namer'ın yer tutucu biçimi); hüküm `urun_olc.degerlendir_elf` (aynı GT, nüfus,
  atlama kuralları). Etiket / kanal kırılımı için köken kaydı: kod adının ilk göründüğü kaynak (c_namer katmanı ya da
  birleştirici kararı; kararın kanalı `birlestirici:<kaynaklar>`). Kararlar (a)–(c) bundan etkilenmez.
- `urun_olc olc --harita son|ilk` (CLI öntanımı `son`; `ilk` eski davranış). Kitaplık işlevi `olc(..., harita=…)`
  öntanımı `ilk` kalır: öbür ölçüm betikleri (`taban_dok.py`, `catisma.py`, `olgu_tablosu.py`, `ustveri_*`) `haritayi_oku`
  ile ilk haritayı okumayı sürdürür (dokunma listesinde; bu pakette değişmez, kör noktaları ilerleme dosyasında).
- Raporda iki yöntemin farkı ayrı satır: ikili başına öbür yöntemin ad / doğru / nüfusta doğru sayısı ve adres
  başına fark sınıfları (`ayni`, `yalniz_son`, `yalniz_ilk`, `ad_farkli_alt_cizgi`, `ad_farkli`).

## 2. Beklentiler (ölçümden önce)

- **B1 (S8 geriye dönük denetim):** `ANA/s8_taban_46847c4f`'in sekiz ikilisinde eski ↔ yeni yöntem fonksiyon adı
  sayıları (ad verilen, doğru, nüfusta doğru) **eşit**. Eşit değilse fark sınıfları yazılır; geçmiş yeniden ölçülmez.
  TAHMİN (gerekçe: keşifte birleştiricisiz kaynaklı fark sınıfları var: sonraki yinelemenin c_namer adı koda gitmemiş,
  `_` önekli c_namer adı koddan farklı): fark 0–10 ad / ikili; S8'de uygulanan karar 0 (PK-4 denetimi).
- **B2 (başvurulu hedef, yeni yöntem):** Debian tmux tam ad kapsamı K 136 / 1 851, A 1 190 / 1 851 (ana oturumun
  doğrulaması ve PK-4 ± 0; aynı ürün, aynı tanım). Eski yöntem K ve A'da aynı sayı (PK-4: 136).
- **B3 (teslimat 2, harita / dizin ↔ kod):** `out/naming_map.json` `mappings` ve `out/src/function_index.json` `ad`
  birleştiricinin uyguladığı adları taşır. Uyuşmazlık önce (yukarıdaki keşif) → sonra: **birleştirici kaynaklı sınıf
  0**. Önceden adlandırılan, onarım kapsamı DIŞINDA kalabilecek sınıf: **c_namer kaynaklı** uyuşmazlık (sonraki
  yinelemenin c_namer adı koda gitmedi ya da c_namer haritasındaki ad koddan farklı; keşifte A0'da 10, K0'da ≤ 3).
  Bu sınıf hüküm 4 gereği onarılmaz (birleştirici kararı 0 olan S8 çıktısı değişirdi). Beklenen sonra: K 0 + ≤ 3,
  A 0 + 10 (yalnız c_namer sınıfı).
- **B4 (hüküm 4):** birleştirici kararı 0 olan koşuda (S8'in sekiz ikilisi, başvurusuz) çıktı bayt eşit: yeni
  biçimleyici S8 tabanının çalışma alanından `naming_map.json`'ı ve dizini tabanınkiyle bayt eşit üretir. Başvurulu
  koşuda fark yalnız `naming_map.json`, `src/function_index.json` ve sayısını gösteren `README.md` / `report.*`
  satırlarında; kod dosyaları bayt eşit (koşudan koşuya değişen bilinen dosyalar hariç: PK-4'ün listesi).
- **B5 (hüküm 6):** `geri_kurma` adımı çalışma alanının `reconstructed/project/function_index.json`'ını okur; bu paket
  yalnız temiz çıktının kopyasını (`out/src/function_index.json`) ve `out/naming_map.json`'ı değiştirir → geri kurma
  girdisi değişmez, K4P / K5P düşmez (PK-4: 447 / 636). Kök onarım (`cikti_agaci.karar_kaydi`) yama olarak bırakılır;
  uygulanırsa geri kurma girdisi değişir (ayrı ölçüm).
- **B6 (`_` önekli adlar, hüküm 5):** K'de birleştiricinin uyguladığı 100 `bindiff_string_refs` adı kodda Mach-O öneki
  `_` ile; yeni yöntemde ad olarak ölçülür ve tam eşitlikte "yanlış" sayılır (ELF hedefte GT'de `_` yok); eski yöntem
  bunları hiç görmüyordu. Bugün ürün çıktısında yanlış ad oldukları için bu yargı doğrudur (öneki soymak ayrı paket).

## 3. Mutantlar (en az 10; `scripts/measurement/mutation_specs_pk4b.json`)

m1 tanım adı satırı `{` koşulu; m2 imza satır sınırı; m3 durak sonları; m4 birleşik dosya atlama; m5 anahtar biçimi
(`08x`); m6 çıktı dizini (`parents[3]`); m7 `--harita` öntanımı; m8 fark sınıfı `_` öneki; m9 köken seçimi (ilk ↔ son);
m10 biçimleyicide karar kaydının kod denetimi; m11 biçimleyicide yalnız uygulanmış karar (`applied_name`); m12 dizin
hizalamasında `ad_yazilmadi` silme; m13 dizin hizalamasında birleşik dosya atlama.
