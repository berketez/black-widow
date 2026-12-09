# B2I — B-2'nin kalanı, I-1 ve I-3: c_namer'da yanlış ad yazan üç durum (ad / analiz; Opus; küçük-orta)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/gerikurma/GK-AD2.md` (§5 ve §9: B-2 önerileri, köken kaydı), `docs/arge/2026-11-23_dalga1/arsiv/PLAN_KOTU_HABERLER.md` (B-2, I-1, I-3 satırları), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-14, A-50 madde 3), `karadul/reconstruction/c_namer.py` (`api_param`, `body_param`, `string_context/oz_ad`, adın koda yazıldığı yer), `karadul/reconstruction/tarif/alt_kanal.py`.

## Neden

Üç bilinen yanlış ad yolu açık:
- **B-2:** `api_param` ile `body_param` çelişiyorsa ikisinin isabeti ≈ %10. Çağrı yerleri farklı ad veriyorsa (tutarsız) `api_param` %5. Köken kaydında `api_param` adayının çağrılanı, argüman sırası ve çağrı yerlerinin önerdiği adlar yok (GK-AD2 §9.4).
- **I-1:** `string_context/oz_ad`'da bir dizgi birçok ayrı çağıranda geçiyorsa (çağrılanın değil çağıranın adı: `__func__` kalıbı) çağrılana ad kanıtı sayılıyor.
- **I-3:** ürün bazen yeni işlev adını yalnız çağrı yerine yazıyor; tanım ve bildirim eski adda kalıyor ("çağrıda geçen ama tanımı / bildirimi olmayan ad"; derlemeyi de bozar).

## Ana oturumun hükümleri

1. **Önce say** (bugünkü main, `ANA/s8_taban_e5205d18`; kod değişmeden):
   - B-2: çelişkili `api_param` ↔ `body_param` değişken sayısı ve isabeti; tutarsız çağrı yerli `api_param` sayısı.
   - I-1: birden çok çağıranda geçen dizgiden gelen `oz_ad` adları ve isabeti.
   - I-3: çağrıda geçip tanımı / bildirimi olmayan ad sayısı ve hangi kanaldan geldiği.
2. **Kurallar:**
   - B-2a: çelişkili değişkende hiçbir ad koda girmez (öneri satırına iner).
   - B-2b: tutarsız çağrı yerli `api_param` koda girmez.
   - B-2c: köken kaydına `api_param`'ın çağrılanı, argüman sırası ve çağrı yerlerinin adları yazılır (yalnız kayıt; davranış değişmez).
   - I-1: birden çok ayrı çağıranda geçen dizgi çağrılana ad kanıtı sayılmaz; kanıt çağıranın adı için kullanılır (kural yazılıysa; yoksa yalnız çağrılan tarafı).
   - I-3: yeni işlev adı tanım, bildirim ve bütün başvurularla birlikte yazılır ya da hiçbiri yazılmaz.
3. **Bayrak** (KARARLAR A-50 madde 3; ders `feedback-gonderimde-ontanim-bayrak`):
   - Ad kararını değiştiren kurallar (B-2a, B-2b, I-1) yeni bir ayarın arkasında, öntanımda kapalı (yama `yamalar/B2I__config.py.patch`; ör. kural listesi alan).
   - I-3 derlemeyi bozan bir tutarsızlık onarımı; o da bayrak arkasında başlar.
   - B-2c yalnız köken kaydı: öntanımda çalışabilir, ama ad haritası ve `.c` çıktısı bayt eşit kalmalı.
   - I-3'ün düzeltme yeri `c_project_builder.py` ise DOKUNMA (EOE1 paketi çalışıyor): yama bırak `yamalar/B2I__c_project_builder.py.patch`.
4. **Ölçüm** (S8 ürün koşusu: kapalı ↔ açık; ad doğruluğu DWARF ile `ad_bagi_olc dogruluk`):
   - doğru → yanlış, yanlış → doğru, doğru → yok;
   - kanal kanal sayılar;
   - I-3 sayacı → 0;
   - derlenebilirlik K4P (`--hedef urun`; düşen 0).
   - Kurallar ölçüm verisine bakılarak kurulursa programların yarısında kur, öbür yarısında ölç (GK-AD2 §9.1).

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/B2I_on_kayit.md`)

Hüküm 1 keşiftir. Beklentiler TAHMİN ve aralıklı yazılır:
- kural başına doğru → yanlış azalışı ve doğru → yok bedeli;
- I-3 sayacı 0;
- K4P düşen 0;
- `kapali` bayt eşit;
- mutant listesi (≥ 8).

## Yazabileceğin dosyalar

- `karadul/reconstruction/c_namer.py` (yalnız bu üç kuralın yeri ve köken kaydı; öbür kanalların davranışına dokunma);
- `karadul/reconstruction/tarif/alt_kanal.py` (yalnız I-1 gerekirse);
- c_namer'ın var olan testleri (yalnız bayatlayan sınamalar; adlarını listele) ve yeni `tests/test_b2i_*.py`;
- yeni `scripts/arge/gerikurma/b2i_olc.py` (gerekirse; `ad_bagi_olc.py`'yi içe aktarır);
- yeni `scripts/measurement/mutation_specs_b2i.json` ve `mutation_specs_gk_ad{1,2,4}.json` (yalnız bayatlayan `find`);
- yeni `docs/arge/2026-11-19_mythos/gerikurma/B2I.md` ve `B2I_on_kayit.md`;
- yamalar `docs/arge/2026-11-23_dalga1/yamalar/B2I__*.patch`.

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/B2I/`. İlerleme dosyan `B2I.md`.

## Dokunma

- `karadul/config.py` (yama), `c_project_builder.py` (yama).
- `semantic_namer.py`, `karadul/reconstruction/gerikurma/`, `karadul/ghidra/`.
- `xtride_typer.py`, `c_type_recoverer.py`, `_feedback_naming_*.py`, `karadul/analyzers/`, `ANA/`.

## Sıra

1. Okuma.
2. Hüküm 1.
3. Ön kayıt (commit).
4. B-2c (kayıt), B-2a / B-2b, I-1, I-3 (her biri sınamayla, ayrı commit).
5. Küçük sınama.
6. S8 iki kol.
7. Ölçüm.
8. Mutasyon.
9. Tam takım.
10. Kapanış ve temizlik.

## Dönüş mesajı

İlk satır: ürünün kendi çıktısıyla S8'de doğru → yanlış / yanlış → doğru / doğru → yok (kapalı → açık) ve I-3 sayacı; ölçüm kolu olarak K4P. Sonra ORTAK §8'deki kalemler ve `## Ayak izi`.
