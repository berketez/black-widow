# VI — V-İ: önsözde işaret kaybı (`dokum_boylu` veri bildirimi `undefined4` → işaretsiz) (geri kurma; Opus)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-19, A-42, A-47, A-50), **`docs/arge/2026-11-19_mythos/gerikurma/GK-E5.md` ("Sonuç", §4.3, "Anahtarlar ve yeniden ölçüm")**, `gerikurma/GK-VT2.md` ve `GK-VT3.md` (veri bildirimleri: `dokum_boylu`, tip seçimi), `gerikurma/GERI_KURMA_TASARIM.md` (önsöz bölümü), `karadul/reconstruction/gerikurma/bildirim.py` (tamamı), `karadul/pipeline/steps/geri_kurma.py` (önsözün çağrıldığı yer), `scripts/arge/gerikurma/{urun_onsoz_olc,donusum_olc}.py`. GK-E5'in saklı örneklemi: `~/karadul_olcum/runs/dalga1-2026-11-23/GKE5/ozet/` (`tanik/vt3_kaynak/`, `vt3_isaret.py`, yeniden ölçüm komutları raporda).

## Neden

Önsöz, tipi bilinmeyen genel veriyi dökümdeki boyuyla bildiriyor: `extern undefined4 DAT_…; /* dokum_boylu */`, ve `undefined4` işaretsiz tamsayıya eşleniyor. Özgün kod aynı veriyi işaretli karşılaştırıyor (elle okunan çift: zstd `FUN_0012d928`, özgün `cmp w2,#0x3; b.gt`, aday `3 < DAT_00250010`). Sonuç: **derlenen ama farklı davranan kod.** GK-E5'te GK-VT3 örnekleminin 27 yeni `fark_var`'ının 23'ü bu izi taşıyor (1'i elle doğrulandı, 22'si mekanik iz). K2 doğru reddediyor; kök önsözde.

## Ana oturumun hükümleri

1. **Önce say (A-42; kod değişmeden):** (i) GK-E5'in işaret izini saklı örneklemde yeniden üret (beklenen sıkı iz 23 / 27). (ii) **Asıl soru: Ghidra `undefinedN` işlenenli karşılaştırmayı nasıl yazıyor?** P-code'da `INT_SLESS` / `INT_SLESSEQUAL` ↔ `INT_LESS` / `INT_LESSEQUAL` ile C metnindeki yazımı karşılaştır (S8 tabanının `pcode.jsonl` dökümü; `cat`, `tree`, sonra zstd): işaretli karşılaştırma C metninde dönüşümsüz `a < b` olarak mı çıkıyor? Yani yitirilen bilgi dökümde var mı, nerede? (iii) S8'de kapsam: `dokum_boylu` bildirim sayısı (boya göre); bunların karşılaştırmada / aritmetik sağa kaydırmada / bölmede / genişletmede (işaretin davranışı değiştirdiği işlemler) kullanılanı; kullanımların işaretli / işaretsiz / karışık dağılımı. (iv) Aynı kayıp yerel değişken ve parametrelerde var mı: YALNIZ say (o alan `c_type_recoverer`'ın: T-3 paketi), onarma.
2. **Kural yalnız kanıtla seçilir; ön kayıtta karar tablosu:** aday kurallar (a) bildirim, verinin işarete duyarlı bütün kullanımları işaretliyse işaretli, hepsi işaretsizse işaretsiz yazılır; karışıksa bugünkü yazım kalır ve sayılır; (b) Ghidra'nın yazıcısının varsaydığı işaret küresel öntanım olur. Hangisinin ölçümle seçileceğini ve eşiği ön kayıtta yaz. Karışık kullanım için dönüşüm eklemek (decompile metnine dokunmak) bu paketin dışı: sayısını ver.
3. **Bayrak:** yeni alan (önerin; ör. `analysis.geri_kurma_isaret = "kapali" | "kanit"`), öntanım kapalı; `config.py`'ye DOKUNMA: yama `yamalar/VI__config.py.patch`. Kapalıyken önsöz bayt eşit (S8, `geri_kurma=onsoz` ve `donusum`).
4. **Kabul (K2; öykünme hedef ikiliyi çalıştırmak değildir, GK-E5'in yoluyla):** GK-E5'in 27 `fark_var` çiftinde bayrak açıkken hüküm: 23 izli çiftin kaçı `fark_yok` oluyor (beklenti ön kayıtta); **geriye gitme denetimi (N1): bayrak kapalıyken `fark_yok` olan çiftlerin hiçbiri `fark_var` olmaz.** Aday nesneleri yeniden derlemen gerekir (önsöz değişiyor): GK-E5'in "saklanan aday" yolu yalnız "önce" kolu içindir. K2 belirlenimci bütçeyle koşulur (`KARADUL_K2_E5=a,b`).
5. **Derlenebilirlik:** ürünün kendi çıktısıyla S8'de derlenen dosya, bayrak kapalı → açık (`onsoz` 1 945, `donusum` 2 869 tabanı); düşen dosya 0 beklenir, her düşen incelenir (işaretli / işaretsiz karşılaştırma uyarıları hata sayılıyor mu: ölç).
6. **Ad hattı kapısı:** önsöz decompile metnini ve ad kanallarının girdisini değiştirmiyorsa bunu göster (fark 0) ve `ad_bagi_olc.py`'yi koşma; değiştiriyorsa koş.
7. İsabet (DWARF; Debian 7): işareti değiştirilen veri bildirimlerinde kaynak tipinin işareti (yargılanabilen pay ayrı yazılır).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/V-I_on_kayit.md`)

Hüküm 1 keşiftir. Beklentiler: karar tablosu ve eşik; işareti değişen bildirim sayısı (TAHMİN, aralıklı); 23 çiftin kaçı düzelir; N1 geçiş 0; düşen dosya 0; DWARF isabeti; mutant listesi.

## Yazabileceğin dosyalar

`karadul/reconstruction/gerikurma/bildirim.py`, `karadul/pipeline/steps/geri_kurma.py` (YALNIZ yeni alanın okunup önsöze geçirildiği satırlar), yeni `tests/test_vi_isaret.py`, `bildirim.py`'nin var olan testlerinde yalnız değişen yazımı sabitleyen sınamalar (adlarını raporda listele), yeni `scripts/arge/gerikurma/isaret_olc.py`, yeni `scripts/measurement/mutation_specs_vi.json`, yeni `docs/arge/2026-11-19_mythos/gerikurma/V-I.md` ve `V-I_on_kayit.md`, yama `docs/arge/2026-11-23_dalga1/yamalar/VI__config.py.patch`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/VI/`.

## Dokunma

`karadul/config.py` (yama), `karadul/reconstruction/gerikurma/`'nın öbür dosyaları (`oykun.py` dahil: K2'ye kural YOK, kabul yönlü olur ve gerçek tip hatasını gizler), `karadul/ghidra/` (S-2'nin), `karadul/reconstruction/{xtride_typer,c_type_recoverer}.py` ve `_feedback_typing_extras.py` (T-2 / T-3'ün), `karadul/reconstruction/kimlik/`, var olan ölçüm betikleri (içe aktar), `ANA/`, `GKE5/`.

## Sıra

1. Okuma. 2. Hüküm 1 (keşif). 3. Ön kayıt → commit. 4. Kural + testler + yama → commit. 5. Küçük sınama (`cat`, `tree`; zstd `FUN_0012d928` çifti). 6. K2 kabulü (hüküm 4). 7. S8 derlenebilirlik ve bayt eşitliği (hüküm 3, 5). 8. Mutasyon (≥ 8). 9. Tam takım.

## Dönüş mesajı

İlk satır: **ürünün kendi çıktısıyla** S8'de derlenen dosya bayrak kapalı → açık (`onsoz`, `donusum`) ve ölçüm kolu; hemen ardından K2: 23 izli çiftin kaçı düzeldi, N1 geçiş. Sonra ORTAK §8'deki kalemler + hüküm 1 (ii)'nin cevabı (bilgi dökümde nerede), yerel / parametre sayımı (T-3 için), karışık kullanım sayısı, öntanım önerin.
