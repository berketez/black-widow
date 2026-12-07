# KE — K-E: Ghidra'nın kısmi erişim yazımının (`x._O_S_`) geçerli C'ye çevrilmesi (geri kurma; Opus)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-42, A-47, A-50), `docs/arge/2026-11-19_mythos/gerikurma/GERI_KURMA_TASARIM.md` (§1; dönüşüm katmanı), **`gerikurma/GK-G1.md` (tamamı; özellikle P-code işleç başlığı ve "zstd'de + 5 903 `uye_erisimi_tip`" bulgusu)**, `gerikurma/GK-KT2.md` ve `GK-M2.md` (dönüşüm katmanının ürün yolu, `--hedef urun`), `gerikurma/GK-E1.md` (K2'nin hükümleri), `karadul/reconstruction/gerikurma/{donusum,pcode_baslik,birim}.py`, `scripts/arge/gerikurma/{urun_onsoz_olc,derlenebilirlik,donusum_olc,ad_bagi_olc,k2_aday_olc,k2_kucuk_olc}.py`.

## Neden

Ghidra bir değişkenin parçasına erişimi `x._O_S_` biçiminde yazıyor (`O` bayt ofseti, `S` bayt boyu; ör. `NEON_sri_ret._14_2_`: 16 baytlık değerin 14. baytından başlayan 2 bayt). Bu geçerli C değil. GK-G1 P-code işleçlerini başlıkla tanımlayınca örtülü kalan hatalar göründü: **zstd'de `uye_erisimi_tip` + 5 903 hata** (`FUN_0015fc20.c` 41 → 778), ZEXT taşıyan 17 dosya ve zstd'nin SIMD dosyaları yalnız bu yüzden derlenmiyor. Kurtarılmış kod bugün bu sözdiziminde takılıyor; çeviri mekanik (ofset, boy ve küçük sonlu bayt düzeni Ghidra'nın tanımından), ama yanlış çeviri derlenip farklı davranan kod üretir. Bu yüzden asıl kanıt K2'dir.

## Ana oturumun hükümleri

1. **Önce say (A-42; kod değişmeden; `ANA/s8_taban_6e0d919d` ve `geri_kurma = donusum` kolunun ürün çıktısı):** S8'de `._O_S_` geçişlerinin sayısı, dosya / işlev dağılımı ve bağlamı: rvalue / lvalue (atamanın sol yanı), tabanın türü (yazmaç değişkeni, yerel, küresel, yapı / dizi üyesi, işlev dönüşü, 16 baytlık SIMD tipi), `O` + `S` ≤ taban boyu mu. Bu sözdizimi yüzünden ilk hatası `uye_erisimi_tip` olan dosya sayısı (yalnız bu sınıfın engellediği dosyalar: kazancın üst sınırı).
2. **Anlam (kaynaktan):** Ghidra'nın kısmi erişim tanımını kaynak kodundan yaz (`docs/` ya da `printc.cc` / `PieceNode`; GK-G1'in yaptığı gibi satır künyesiyle): bayt düzeni, işaret, `S` 1 / 2 / 4 / 8 / 16 dışında olabilir mi. Varsayımla yazma.
3. **Tasarım + kural:** en az iki adayı karşılaştır: (A) adreslenebilir tabanda bellek görünümü (`*(uintS_t *)((uint8_t *)&x + O)`; lvalue'da da geçerli; takma ad kuralı: ürünün derleme komutunda `-fno-strict-aliasing` var mı, yoksa `memcpy` biçimi); (B) değer tabanında kaydırma + maske (`(uintS_t)(x >> (8*O))`; lvalue için oku-değiştir-yaz). Adreslenemeyen taban (işlev dönüşü, ifade) için hangisi. Biri ya da bileşimi seçilir; gerekçe ölçümden. Çeviri saf bir modülde (öneri: yeni `karadul/reconstruction/gerikurma/kismi_erisim.py`), dönüşüm katmanına (`donusum.py`) bağlanır; decompile metni (`out/src`) DEĞİŞMEZ (ad kanallarının girdisi aynı kalsın).
4. **Bayrak:** yeni alan (önerin; ör. `analysis.geri_kurma_kismi = "kapali" | "acik"`), öntanım kapalı; yalnız `geri_kurma != kapali` iken etkili. Kapalıyken `onsoz` ve `donusum` çıktısı bayt eşit. `config.py`'ye DOKUNMA: yama `yamalar/KE__config.py.patch`; kod alanı `getattr(…, "kapali")` ile okur, alan yokken de sınanır.
5. **Ölçüm (gerçek ürün koşusu, S8; `geri_kurma = donusum`):** iki kol: bayrak kapalı ↔ açık. K5P ve K4P (`--hedef urun`; ürünün kendi çıktısı = ölçüm kolu), kazanılan / düşen dosya (düşen her dosya incelenir), `uye_erisimi_tip` hata sayısı (zstd 5 903 → ?), çevrilen geçiş sayısı ve çevrilemeyenlerin sınıfı.
6. **Davranış (asıl kanıt):** çevirinin değdiği işlevlerden tohumlu örneklemde (en az 30; zstd'nin SIMD işlevleri dahil) K2 hükmü önce → sonra. Main'deki K2'yi içe aktar (GK-E5b'nin dalına bakma). Bilinen gerçek fark (N1): bilerek yanlış ofsetle çevrilmiş birkaç mutant işlev `fark_var` vermeli; vermiyorsa K2 bu sınıfı göremiyor demektir, yaz. K2 `hükümsüz` kalırsa kanıt nesne kodundaki erişim (yükleme / saklama komutunun ofseti ve boyu ↔ özgün komut): onu ölç.
7. **Ad hattı:** decompile metni değişmediği için `ad_bagi_olc.py` farkı 0 olmalı: ölç, varsayma.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/K-E_on_kayit.md`)

Hüküm 1 keşiftir. Beklentiler (TAHMİN, aralıklı): K5P kazancı (üst sınır hüküm 1'in sayısı), düşen 0, `uye_erisimi_tip` azalışı, K2'de yeni `fark_var` 0, N1 mutantlarının hepsi `fark_var`, ad hattı farkı 0; mutant listesi (≥ 8).

## Yazabileceğin dosyalar

yeni `karadul/reconstruction/gerikurma/kismi_erisim.py`, `karadul/reconstruction/gerikurma/donusum.py` (yalnız çağrı yeri ve bayrak okuması), `karadul/reconstruction/gerikurma/pcode_baslik.py` (yalnız çeviri bir başlık makrosu gerektirirse; var olan makroların çıktısı değişmez), yeni `tests/test_ke_kismi_erisim.py`, dönüşüm katmanının var olan testleri (yalnız bayatlayan; adlarını listele), yeni `scripts/arge/gerikurma/kismi_erisim_olc.py`, yeni `scripts/measurement/mutation_specs_ke.json`, `scripts/measurement/mutation_specs_gk_*.json` (yalnız `donusum.py` / `pcode_baslik.py`'ye bakan bayatlayan `find`), yeni `docs/arge/2026-11-19_mythos/gerikurma/K-E.md`, `K-E_on_kayit.md`, yama `docs/arge/2026-11-23_dalga1/yamalar/KE__config.py.patch`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/KE/`.

## Dokunma

`karadul/config.py` (yama), `karadul/reconstruction/gerikurma/{oykun,yerlestir,goruntu,bildirim,birim,saplama,veri_birimi}.py`, `karadul/ghidra/`, `karadul/pipeline/steps/`, `c_namer.py` ve ad kanalları, `xtride_typer.py`, `c_type_recoverer.py`, `karadul/reconstruction/kimlik/`, var olan ölçüm betikleri (içe aktar), `ANA/`.

## Sıra

1. Okuma. 2. Hüküm 1 ve 2. 3. Tasarım + ön kayıt → commit. 4. Kural + testler + yama → commit. 5. Yeniden oynatma (dönüşüm katmanı Ghidra'sız koşabiliyorsa, GK-M2'nin `yeniden_m2.py` düzeni) ve küçük sınama (zstd'nin bir SIMD dosyası, `cat`). 6. S8 iki kol. 7. K2 örneklemi + N1. 8. Ad hattı, bayt eşitliği. 9. Mutasyon. 10. Tam takım. 11. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: **ürünün kendi çıktısıyla** S8'de K5P (ve K4P) bayrak kapalı → açık ve ölçüm kolu; hemen ardından zstd'de `uye_erisimi_tip` önce → sonra ve K2 örnekleminde yeni `fark_var` (0 olmalı). Sonra ORTAK §8'deki kalemler + hüküm 1'in sayımı, anlamın kaynak künyesi, seçilen aday ve gerekçe, çevrilemeyen sınıflar, N1 sonucu, öntanım önerin.
