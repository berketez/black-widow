# OP1 — OP-1: opak yüklem kuralının yanlış "ölü kod" / "her zaman doğru" yorumları (ürün hatası; küçük paket; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-34, A-35; "kapsam küçültülmez"), `docs/arge/2026-11-19_mythos/gerikurma/GK-TK.md` ("yoklama" bölümü: 535 yorum, 20 / 20 yanlış), `karadul/deobfuscators/opaque_predicate.py` (tamamı), `karadul/deobfuscators/binary_deobfuscator.py` (`eliminate_in_code`'un çağrıldığı yer).

## Neden

Ürün çıktısı canlı koda "ölü kod" yorumu düşüyor. GK-TK'nin yoklaması (ajanın sayısı): S8 çıktısında `OPAQUE_PRED … DEAD CODE` yorumu **535**, içlerinde gerçek opak yüklem **0**; elle incelenen 20 örneğin 20'si yanlış. Kural kodu silmiyor, yalnız satır sonuna yorum ekliyor: davranış değişmiyor, ama yorum okuyanı (ve ileride yerel modeli) yanıltıyor.

Ana oturumun okuduğu kök neden (doğrula): `ALWAYS_FALSE_PATTERNS`'taki `self_inequality` kalıbı `(\w+)\s*!=\s*\1\b` başında kelime sınırı istemiyor. `DAT_00222a00 != 0` satırında adın son rakamı `0` ile sağdaki `0` eşleşiyor; koşul `0 != 0` sanılıyor. Aynı kusur `ALWAYS_TRUE_PATTERNS`'taki `self_equality`'de (`(\w+)\s*==\s*\1\b`): `param_1 == 1` "her zaman doğru" çıkar.

## Ana oturumun hükümleri

1. **Önce say (kod değiştirmeden; ön kayıtla):** S8 çıktısında (`~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_82595172/`) iki yorum türünün (`always-true … simplified`, `always-false … DEAD CODE`) sayısı, **kalıp adına göre**; her kalıptan tohumlu örneklemle (kalıp başına en çok 20) elle sınıf: gerçek opak yüklem / yanlış eşleşme (nedeniyle). GK-TK'nin 535'ini yeniden üret.
2. **Onarım: kuralı silme, doğrult.** Bütün kalıpları tek tek gözden geçir (yalnız ikisini değil): kelime sınırı, belirteç bütünlüğü (`\w+` bir tanımlayıcının ya da sayının parçasını yakalamamalı; alan erişimi `a->x == b->x`, dizi dizini, onaltılık sabit, ek `U` / `L`), ve geri başvurunun aynı **ifadeyi** gösterdiği. Bir kalıp güvenli hâle getirilemiyorsa neden getirilemediğini yaz ve yorum yazmayan "aday" sayacına indir (kural kalır, iddia etmez). Kapsam küçültme yok: yeni kalıp da yok.
3. **Yorum metni:** `DEAD CODE` iddiası yalnız kalıp koşulun tamamını (bütün `if` / `while` koşulunu) kapsıyorsa yazılır; koşulun bir alt ifadesinde eşleşme "ölü kod" demek değildir (`a != a || b` ölü değildir). Bunu sına.
4. **Ölçüm (S8, önce → sonra):** yorum sayısı kalıp kalıp; kalan her yorum elle incelenir (sayı küçükse hepsi). Yorum dışında çıktı **bayt eşit** olmalı (yorum satır sonuna eklendiği için: yorumlar soyulduktan sonra önce = sonra). "Sonra" kolunu en ucuz dürüst yolla üret: `binary_deobfuscator`'ın o adımını S8 tabanının bu adımdan önceki girdisi üstünde yeniden koşabiliyorsan öyle; yoksa `cat`'i Ghidra kuyruğundan bir kez koş, farkın yalnız yorumlar olduğunu göster, sonra 8 ikiliyi koş (≈ 14 dk; kuyruk).
5. **Testler ve mutasyon:** her kalıp için olumlu (gerçek opak yüklem) ve olumsuz (yanlış eşleşme sınıfları) test; mutant ≥ 8, hepsi ölür.
6. Hiçbir hedef ikili çalıştırılmaz.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `docs/arge/2026-11-23_dalga1/OP-1_on_kayit.md`)

O1 S8'de yorum sayısı önce (535 beklenir; `always-true` sayısı bilinmiyor: önce ölç). O2 sonra kalan yorum sayısı (beklentin) ve kalanların hepsi gerçek opak yüklem. O3 yorumlar soyulunca çıktı bayt eşit (8 / 8). O4 mutant ≥ 8, hepsi ölür.

## Yazabileceğin dosyalar

`karadul/deobfuscators/opaque_predicate.py`, yeni `tests/test_op1_opak_yuklem.py`, yeni `scripts/measurement/{opak_yorum_say.py,mutation_specs_op1.json}`, yeni `docs/arge/2026-11-23_dalga1/OP-1.md` (ilerleme dosyası) ve `OP-1_on_kayit.md`. Kuralın sayaçlarını okuyan var olan test bayatlarsa adını yaz ve düzelt. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/OP1/`.

## Dokunma

`karadul/deobfuscators/binary_deobfuscator.py` ve öbür deobfuscator dosyaları (çağrı yeri değişmez), `karadul/reconstruction/`, `karadul/ghidra/`, `karadul/config.py`, `ANA/` (salt okunur).

## Sıra

1. Sayım ve örneklem sınıflaması. 2. Ön kayıt → commit. 3. Onarım + testler → commit. 4. S8 önce → sonra. 5. Mutasyon. 6. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: S8'de yorum sayısı önce → sonra (iki tür ayrı), kalanların kaçı gerçek opak yüklem. Sonra: kalıp kalıp tablo, her kalıpta bulunan kusur ve düzeltmesi, iddia etmeyen sayaca indirilen kalıp (varsa, nedeniyle), O1–O4, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
