# GKV1 — GK-V1: veri birimi üreticisi (saf modül; ürüne bağlanmaz) (PLAN G-2; A-41, A-42; Opus)

> GK-V0'ın (Mythos) taslağından; ana oturum 3 Aralık 09:3x'te onayladı (değişiklik: yalnız bu not ve okuma listesi). Sayılar `GK-V0_VERI_TASARIM.md` §1–§2'den, S8 tabanı `ANA/s8_taban_716ae688` içindir; ana oturum yoklamayı main'in betiğiyle baştan koştu: 724 879 / 13 481 / 2 473 aynı.

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§12 ve "09:1x güncellemesi"), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-19, A-23, A-41, A-42, A-46, A-50), **`docs/arge/2026-11-19_mythos/gerikurma/GK-V0_VERI_TASARIM.md` (tamamı; özellikle §2.2, §3.1, §3.2, §3.4–§3.6, §4)**, `gerikurma/GK-V0.md`, `GK-V0_on_kayit.md`, `scripts/arge/gerikurma/veri_tasima_yokla.py` ve `tests/test_gk_v0_veri_yokla.py` (yoklama: bu paketin başvuru uygulaması), `karadul/reconstruction/gerikurma/{karsilastir_komut,goruntu,birim,bildirim}.py` (ikiliyi okuyan saf okuyucu ve yeniden yerleştirme çözümü; `birim.py`'nin girdi düzeni), `gerikurma/GK-VT1.md` (dökümün şeması), `gerikurma/GK-M1.md` (çıktı ağacı ilkesi).

## Neden

Çıktı yalnız kod taşıyor; `DAT_…` / `PTR_…` adları bildiriliyor ama tanımlanmıyor. GK-V0 temsili seçti ve yoklamayla sınadı: her veri bölümü tek C nesnesi (bayt koşuları + işaretçi yuvaları), koddaki adlar birleştirici takma adı. S8'de bayt 724 879 / 724 879, işaretçi 13 481 / 13 481, ad 2 473 / 2 473 eşit. Bu paket yoklamadaki üreticiyi ürünün içe aktaracağı SAF bir modüle çevirir. Ürüne bağlamak sonraki paketin (GK-V2) işidir.

## Ana oturumun hükümleri

1. **Yeni kural yazma; yoklamanın yaptığını modüle taşı.** Temsil `GK-V0_VERI_TASARIM.md` §3.1'deki V-A katmanıdır: paketlenmiş yapı, özgün bölüm hizası, `.set` takma adı (Mach-O'da `.alt_entry`), sıfır bölüm açık ilk değerle, GOT yuva bölümü yalnız başvuruluyorsa. Farklı bir biçim öneriyorsan ön kayda yaz, gerekçesini ölçümle ver; kendiliğinden değiştirme.
2. **Ürün `lief`'e bağlanmaz.** Modül ikiliyi `karsilastir_komut.Nesne` + `goruntu.Goruntu` ile okur (bölümler, baytlar, `duzeltmeler`). GK-V0 iki okuyucuyu karşılaştırdı: 14 771 / 14 771 yuva ve hedefleri eşit. `lief` yalnız ölçüm betiğinde, bağımsız ikinci okuyucu olarak kalır. `goruntu.py` / `karsilastir_komut.py`'de değişiklik gerekiyorsa DUR, yama bırak.
3. **Modül saf:** süreç başlatmaz, dosya yazmaz (yazımı çağıran yapar), Ghidra istemez. Arayüz önerisi: `plan_kur(ikili_yolu, adlar, islevler, dokum, secenekler) → Plan`; `kaynak(plan) → str`; `harita(plan) → dict`; `oz_denetim(plan) → dict`. Bölüm sınıflaması tek tabloda (ELF ve Mach-O), sınamada görünür.
4. **Takma ad kümesi (yoklamadan FARKLI, tasarım §3.6):** (koddaki adresli adlar) ∪ (dökümde koddan başvurulan ve taşınan bölüme düşen kayıtların adı; adlı genel veri dahil). Aynı adrese birden çok ad olabilir. C adı ↔ simge adı dönüşümü (Mach-O `_`) tek işlevde.
5. **İşaretçi hedefi dört sınıf, sırayla** (tasarım §3.2): içe aktarılan simge (`__asm__` etiketi; zayıfsa `weak`), işlev başı (C adı `function_index.json`'dan), taşınan bölüm içi ya da tam sonu, taşınmayan (bayt kalır + sayaç). İçe aktarım taslağının adı içe aktarılan işlevle aynıysa hedef içe aktarılan simgedir (yoklamadaki doğrulayıcı hatasının dersi).
6. **Derleyicisiz öz denetim** (`oz_denetim`): her bölümün her baytı tam bir kez (bayt koşusu ya da yuva olarak) yazıldı mı; alan boylarının toplamı bölüm boyuna eşit mi; her yuvanın hedefi çözüldü mü; her takma adın ofseti [0, bölüm boyu] içinde mi. Ürün adımı bunu çağıracak (A-50: ürün nesne derleyemez).
7. **Veri haritası** (`veri_haritasi.json` içeriği): ad → bölüm, ofset, kaynak (kod / döküm); bölüm başına boy, bayt, yuva sayısı; hedef sınıfı sayaçları; taşınmayanların listesi (ad, neden). Şemaya sürüm yaz. Belirlenimci: iki üretim bayt eşit.
8. **Kapsam dışı (yalnız say ve reddet):** iş parçacığı yerel verisi, kurucu dizileri, dil üst veri bölümleri, kod bölümüne gömülü veri, kayıtsız ikilide sezgi, yerleşim grubu, dizgi kimliği. Görülürse sayaç + harita satırı; uydurma yok.
9. **Hiçbir şey çalıştırılmaz** (A-23, A-46). Derleme yalnız ölçüm betiğinde, `clang -c`; `ld -r` yalnız Mach-O'da ve çıktısı çalıştırılmaz.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-V1_on_kayit.md`)

Önce küçük sınama (A-42): `debian/coreutils/cat`, sonra S8.

| | Ölçüt | Beklenti (GK-V0 yoklamasının sayısı) |
|---|---|---|
| V1 | Modülün ürettiği veri birimi derlenir (`clang -c`, hedef üçlüsü biçimden) | `cat` evet; S8 8 / 8 |
| V2 | Yuva dışı bayt eşitliği (nesne ↔ özgün; bağımsız okuyucu `lief`) | `cat` 3 871 / 3 871; S8 724 879 / 724 879 |
| V3 | İşaretçi sözcüğü eşitliği | `cat` 37 / 37; S8 13 481 / 13 481; taşınmayan hedef 0 |
| V4 | Koddaki adresli adların takma adı | S8 2 473 / 2 473 (taşınan bölüm dışında 3 ad) |
| V5 | Dökümdeki adlı kayıtların takma adı (yeni) | sayısını önce ölç ve ön kayda yaz (GK-V0: taşınan bölümlerde koddan başvurulan adlı kayıt 120); hepsi eşit |
| V6 | Modül ↔ yoklama: aynı girdide üretilen bölüm baytları, yuva hedefleri ve koddaki adların ofsetleri | fark 0 (takma ad kümesinin büyümesi dışında) |
| V7 | İki okuyucu: `goruntu.Goruntu` ↔ `lief` yuva kümesi | 14 771 / 14 771 |
| V8 | Öz denetim S8'de temiz; bozulmuş planı yakalar (test) | 8 / 8 temiz |
| V9 | Belirlenimcilik: iki üretim | kaynak ve harita sha256 eşit, 8 / 8 |
| V10 | Mutant ≥ 15 (sınıflama, parçalama sınırı, hedef sırası, takma ad ofseti, Mach-O öneki, sıfır bölüm ilk değeri, yuva kipi, öz denetim), hepsi ölür | — |

Çürütme: V2, V3 ya da V4 %100 değilse DUR; farkın sınıfını yaz, kural uydurma.

## Yazabileceğin dosyalar

Yalnız yeni dosyalar: `karadul/reconstruction/gerikurma/veri_birimi.py`, `tests/test_gk_v1_veri_birimi.py`, `scripts/arge/gerikurma/veri_birimi_olc.py` (ölçüm: derle + (a) ölçütü; `veri_tasima_yokla.py`'yi içe aktarabilir, değiştirmez), `scripts/measurement/mutation_specs_gk_v1.json`, `docs/arge/2026-11-19_mythos/gerikurma/GK-V1.md` (ilerleme; son satır `## PAKET BİTTİ`) ve `GK-V1_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKV1/`.

## Dokunma

Ürün kodunun kalanı (`geri_kurma.py`, `birim.py`, `config.py`, `headless.py` dahil), `scripts/arge/gerikurma/veri_tasima_yokla.py` ve testi, `ANA/`. Ghidra kuyruğuna girme (bu paket Ghidra'sız).

## Sıra

1. Okuma; yoklamayı `cat`'te koş ve sayıları doğrula. 2. Arayüz + ön kayıt → commit. 3. Modül + testler → commit. 4. Ölçüm betiği; `cat` (V1–V4, V6). 5. S8 (V1–V9). 6. Mutasyon. 7. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır iki sayı (PLAN §0): **ürünün kendi çıktısı: değişmedi (modül ürüne bağlı değil; bağlama GK-V2'de)**; ölçüm kolu: S8'de bayt / işaretçi / takma ad eşit olan pay. Sonra: arayüz, V1–V10, modül ↔ yoklama farkı, taşınmayan sınıfların sayımı, test / mutant sayıları, commit listesi, koşu kökü, silinen ara ürün ve kalan `ozet/` boyutu, `## Ayak izi`.
