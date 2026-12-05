# GKV2 — GK-V2: veri biriminin ürüne bağlanması + saplama birimi (bayrak arkasında) (PLAN G-3; A-41, A-42, A-50; Opus)

> GK-V0'ın (Mythos) taslağından; ana oturum 5 Aralık'ta güncelledi. GK-V1 ve GK-M2 main'de (`geri_kurma.py` ve `birim.py`'nin bugünkü hâli GK-M2 sonrasıdır: `analysis.geri_kurma = kapali | onsoz | donusum`). Beklenti sayıları 3 Aralık'ın S8 tabanı (`ANA/s8_taban_716ae688`; GK-V0 ölçüm kolu, önsöz basamağı) içindir; bugünkü taban `ANA/s8_taban_46847c4f` (ORTAK_D1 §13). "Önce" sayılarını bugünkü tabanda ve İKİ basamakta (`onsoz`, `donusum`) yeniden ölç: derlenen birim sayısı basamağa göre değişir (1 945 / 2 869), çözülmeyen ad sayıları da.

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§13), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md` (Ghidra kuyruğu, sabit ürün ağacı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-19, A-23, A-41, A-42, A-46, A-50), `docs/arge/2026-11-23_dalga1/PLAN_KOTU_HABERLER.md` (§0, P0, G), **`docs/arge/2026-11-19_mythos/gerikurma/GK-V0_VERI_TASARIM.md` (tamamı; özellikle §2.3, §3.2 "saplama birimi", §3.6, §4, §8)**, `gerikurma/GK-V1.md` (modülün arayüzü ve sayıları), `gerikurma/GK-M1.md` (adım, `geri_kurma/` ağacı, bayrak, yamalar), **`gerikurma/GK-M2.md` (dönüşüm basamağının bağlanması; adımın bugünkü hâli; `--hedef urun`)**, `gerikurma/GK-H0.md` (bağlama sayımı ve sınıfları), `karadul/pipeline/steps/geri_kurma.py`, `karadul/reconstruction/gerikurma/{birim,veri_birimi}.py`, `scripts/arge/gerikurma/{baglama_yokla,baglama_olc,veri_birimi_olc}.py`.

## Neden

GK-V1 veri birimini üreten saf modülü yazdı; ürün onu çağırmıyor. PLAN §0'ın dersi: ölçüm kolundaki kazanç ürünün kazancı değildir. Bu paket bağı kurar: ürün, bayrak açıkken `geri_kurma/veri/` altına veri birimini, saplama birimini ve veri haritasını yazar. Bugünkü durum (GK-V0, ölçüm kolu): S8'de derlenen 1 913 birimde çözülmeyen adresli veri adı 192; veri nesnesi eklenince 0. Veri, adresi tablolarda duran ve henüz derlenmeyen işlevlere başvurduğu için toplam çözülmeyen ad 677 → 1 711'e çıkıyor; saplama birimiyle 439'a iniyor (sayım senaryosu; saplama 1 272).

## Ana oturumun hükümleri

1. **Çıktı ağacı (tasarım §3.6):** `geri_kurma/veri/veri.c`, `geri_kurma/veri/eksik_islev.c`, `geri_kurma/veri/veri_haritasi.json`; `geri_kurma/compile_commands.json`'a iki kayıt (birimlerle aynı hedef üçlüsü ve bayraklar; veri birimi önsöz `-include` almaz). `src/` ağacına ve ad hattına hiçbir şey yazılmaz. Özgün ikilinin yolu çalışma alanından (`raw/`) alınır; yoksa adım "atlandı: özgün ikili yok" der, uydurmaz.
2. **Bayrak:** yeni alan `analysis.geri_kurma_veri = "kapali"` (öntanım) | `"bolum"`; yalnız `analysis.geri_kurma != "kapali"` iken etkili. `karadul/config.py`'ye DOKUNMA: yama (`yamalar/GKV2__config.py.patch`; A-19). Kapalıyken ürün çıktısı bugünküyle bayt eşit. Alan adı için daha iyi önerin varsa ön kayda yaz.
3. **Saplama birimi (yeni saf modül `gerikurma/saplama.py`):** içe aktarım taslağı OLMAYAN her program işlevi (`function_index.json`) için zayıf tuzak tanımı (`__attribute__((weak))`, gövde `__builtin_trap()`). Küme derleme sonucuna bağlı DEĞİLDİR (ürün nesne derleyemez; A-50): bütün program işlevleri saplama alır, birimi derlenen işlevin gerçek tanımı zayıf olanın yerine geçer. Böylece adım belirlenimci kalır. Ölçüm betiği "saplamada KALAN işlev" sayısını verir (gerçek tanımı bağlamaya girmeyenler); raporda görünen sayı budur. Ön kayıtta doğrula: çift tanım 0; zayıf tanım iki biçimde de (ELF, Mach-O) gerçek tanıma yenik düşüyor (kendi yazdığın iki satırlık C ile; çalıştırma yok, simge çizelgesinden). İçe aktarım taslakları saplama almaz ve bağlama kümesinden çıkarılır (GK-H0 önerisi 3): taslak birimlerinin derleme kaydı yazılmaz ya da "bağlama dışı" işaretlenir; hangisi, ön kayıtta.
4. **Öz denetim üründe, nesne denetimi ölçümde:** adım `veri_birimi.oz_denetim`'i çağırır ve sonucu `geri_kurma.json`'a yazar (temiz değilse veri birimi yazılmaz, neden yazılır). A-50 gereği ürün nesne derlemez; (a) ölçütü `veri_birimi_olc.py` ile ölçümde.
5. **Rapor sayaçları** (`geri_kurma.json` ve rapor): taşınan bölüm / bayt / yuva / takma ad, taşınmayan sınıflar, saplama sayısı. Saplama sayısı ayrı satırdır; "bağlanıyor" hükmü yazan her yerde "saplamalı" sözcüğü geçer. `sure_sn` kayda yazılmaz (GK-M1'in kuralı: iki koşu bayt eşit).
6. **Büyük ikili kapısı:** veri baytı bir eşiği aşarsa (öneri 64 MiB; ön kayıtta gerekçelendir) adım veri birimini yazmaz, "atlandı: veri büyük" der. Eşiğin ötesi (baytı dosyadan alma) bu paketin işi değil.
7. **Ölçüm (A-42: önce `cat` ve `tree`, sonra S8; Ghidra kuyruğu; sabit ürün ağacı; yamalar ağaca `patch -p1` ile):**
   - bayrak kapalı (`geri_kurma_veri=kapali`; `geri_kurma` üç değerinde de): çıktı ağacı tabanla bayt eşit (GK-M1'in gürültü maskesiyle);
   - bayrak açık (`geri_kurma=onsoz` ve `=donusum` ile ayrı ayrı): `src/`, `include/`, ad hattı ve birimlerin kendisi bayt eşit; fark yalnız `geri_kurma/veri/`, iki derleme kaydı ve sayaçlar;
   - ürünün yazdığı komutlarla `veri.c` ve `eksik_islev.c` derlenir (ölçüm betiği `-c` ile derler), 8 / 8;
   - (a): bayt, işaretçi, takma ad %100 (GK-V1'in sayıları);
   - (b): `baglama_yokla.py` sayımı, birimler + veri + saplama: çözülmeyen adresli veri adı → 0; çift tanım 0; toplam çözülmeyen ad ve bağlanabilir çekirdek önce → sonra;
   - (a') Mach-O: `/usr/bin/ld -r` (birimler + veri + saplama) çıkış 0; birleşik nesnede (a) yine %100; ayrıca `-dead_strip`'li bir `ld -r` denemesi (takma adlar yerinde mi; çıktı çalıştırılmaz);
   - süre ve bellek: adımın eklediği süre ikili başına, en büyük ikilide tepe bellek ("yük altında");
   - Ghidra'sız yeniden üretim: `geri_kurma/veri/` ürünle bayt eşit.
8. **Ölçüm bütünlüğü (P0 main'de):** kendi worktree'nden ürün koşusu yapabilirsin; künyedeki `isci_koku`'nun worktree'ni gösterdiğini dönüş mesajında yaz. Bu paket işçi süreçte koşan kodu değiştirmiyor (adım ana süreçte).
9. **Hiçbir şey çalıştırılmaz** (A-23, A-46). Bağlama yalnız `ld -r`; çıkan nesne çalıştırılmaz.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-V2_on_kayit.md`)

| | Ölçüt | Beklenti (S8; GK-V0 ölçüm kolu) |
|---|---|---|
| W1 | Bayrak kapalı bayt eşit | 8 / 8 (gürültü maskesi dışında fark 0) |
| W2 | Bayrak açık: `src/`, `include/`, ad hattı bayt eşit | 8 / 8 |
| W3 | Ürünün komutlarıyla veri ve saplama birimi derlenir | 8 / 8 |
| W4 | (a) bayt / işaretçi / takma ad | 724 879 / 724 879; 13 481 / 13 481; koddaki ad 2 473 / 2 473 + adlı kayıtlar (GK-V1'in sayısı) |
| W5 | (b) çözülmeyen adresli veri adı | 192 → 0 |
| W6 | (b) çift tanım (birimler + veri + saplama) | 0 |
| W7 | (b) toplam çözülmeyen ad | 677 → TAHMİN 400–480 (sayım senaryosu 439; fark saplama kümesinin tanımından); `donusum` basamağı için beklentini ölçümden ÖNCE yaz |
| W8 | Saplamada kalan işlev (gerçek tanımı bağlamaya girmeyen ve başvurulan) | TAHMİN 1 250–1 300 (sayım senaryosu 1 272) |
| W9 | Bağlanabilir çekirdek (GK-H0 tanımı; saplama çekirdeğe SAYILMAZ) | önce ölç (bugünkü taban), beklentini yaz; düşmez |
| W10 | (a') Mach-O `ld -r` çıkış 0; birleşik nesnede (a) %100 | evet (GK-V0: 709 / 709, 6 225 / 6 225) |
| W11 | `-dead_strip` denemesi | beklentini yaz (GK-V0'da ölçülmedi) |
| W12 | Öz denetim temiz; süre; belirlenimcilik; Ghidra'sız yeniden üretim | 8 / 8; süre beklentin; bayt eşit |
| W13 | Mutant ≥ 12 (bayrak kapısı, yol, saplama kümesi, taslak dışlama, sayaçlar, büyük ikili kapısı), hepsi ölür; `mutation_specs_gk_m1.json` yine ölür | — |

## Yazabileceğin dosyalar

`karadul/pipeline/steps/geri_kurma.py` (yalnız veri ve saplama biriminin yazıldığı yer, sayaçlar), `karadul/reconstruction/gerikurma/birim.py` (yalnız derleme kaydı ve kayıt alanları), yeni `karadul/reconstruction/gerikurma/saplama.py`, yeni `tests/test_gk_v2_urun.py`, `tests/test_gk_m1_birim.py` (yalnız yeni alanların gerektirdiği satırlar), yeni `scripts/arge/gerikurma/veri_baglama_olc.py`, `scripts/measurement/mutation_specs_gk_{v2,m1}.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-V2.md` (ilerleme; son satır `## PAKET BİTTİ`) ve `GK-V2_on_kayit.md`, yama `docs/arge/2026-11-23_dalga1/yamalar/GKV2__config.py.patch`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKV2/`.

## Dokunma

`karadul/config.py` (yama), `karadul/reconstruction/gerikurma/veri_birimi.py` (içe aktar; değişiklik gerekiyorsa DUR, yama bırak), `gerikurma/{bildirim,donusum,goruntu,karsilastir_komut}.py`, `karadul/ghidra/`, `c_project_builder.py`, var olan ölçüm betikleri, `ANA/`.

## Sıra

1. Okuma; GK-V1'in ölçümünü `cat`'te yinele. 2. Çıktı biçimi + saplama kümesi kuralı + ön kayıt → commit. 3. `saplama.py` + testleri → commit. 4. Adım + yama + testleri → commit. 5. `cat`, `tree` uçtan uca (W1–W6). 6. S8 (W1–W12). 7. Mutasyon. 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır iki sayı (PLAN §0): **ürünün kendi çıktısıyla** S8'de çözülmeyen adresli veri adı ve toplam çözülmeyen ad, bayrak kapalı → açık (ürünün yazdığı komutlarla derlenen nesnelerde; saplama sayısıyla birlikte); ölçüm koluyla aynı sayılar ve fark. Sonra: çıktı biçimi, saplama kümesinin kuralı, W1–W13, (a') ve `-dead_strip` sonucu, adımın süresi, bırakılan yamalar, test / mutant sayıları, commit listesi, sabit ürün ağacının ve koşu kökünün yolu, silinen ara ürün ve kalan `ozet/` boyutu, `## Ayak izi`.
