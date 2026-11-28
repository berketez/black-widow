# GK-C — birim önsözü: bildirim üretimi (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKC.md`; teknik tanım `GERI_KURMA_TASARIM.md` §8.3; bugünün koşulları `ORTAK_D1.md` §8. Sert son 2026-11-28 15:30.

## Künye

- Dal: `worktree-agent-aa0d2c60650ad04b0`; ilk iş `git merge --ff-only main` → `8083d079`.
- `import karadul` → worktree (`…/agent-aa0d2c60650ad04b0/karadul/__init__.py`); komutlar worktree kökünden.
- Ölçüm aracı: `scripts/arge/gerikurma/derlenebilirlik.py` (main'de; sha256 `f30a2753…d1289`, GK-0 koşusundakiyle aynı; değiştirilmedi). GK-A'nın `scripts/measurement/gk_derlenebilirlik.py`'si bu dalda yok, kullanılmadı.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKC/`.
- Girdiler (salt okunur; 12:39'da yerinde görüldü): `ANA/s8_taban_534e252b/` 8 çıktı + çalışma alanları, `ANA/ollama_ba_kapali/` çıktı + çalışma alanı.
- Başlangıç: 12:35; `uptime` 12:39 yük 8,38 / 6,42 / 4,92 (üç ajan birlikte); boş alan 174 GiB.

## Kalemler

(her kalem bitince aşağıya eklenir)

### Kalem 1 — envanter (12:50; ölçümden önce)

- Gerçek çalışma alanlarında sayıldı (`onsoz_olc.py envanter`, 9 çıktı, 19,5 sn); tablolar ön kayıtta (§3). Ham çıktı `GKC/envanter/envanter.json`.
- Bulgular: veri simgelerinin hiçbirinin tipi dökümlerde yok (`DAT_00120270` cat'in hiçbir JSON dökümünde geçmiyor); `symbols.json` yalnız ad + tür harfi (U/B/T…) veriyor. Taslakların (thunk) önemli kısmında Ghidra imzası bilgisiz (dönüş `undefined`, parametre yok): bunlar yazılmıyor. Önsöz kipinde `FILE`, `ssize_t`, `ID`, `SEL` … tanımlı değil: bu tipleri anan bildirimler yazılmıyor (`tip_eksik`).
- Ölçümden önce kendi sınama dosyamla (`GKC/kesif/t1.c`) görüldü: `extern undefined1 AD[];` biçiminde `&AD + n` hata, `AD == 0` yalnız uyarı, `*(long *)AD` hatasız → tasarım kalem 4'ün "değer olarak kullanım derlenmez" cümlesi her bağlamda doğru değil. Ön kayıtta E1 ayrımı bunun için.
- Keşif açıklaması: cat'in bildirimsiz kolu bir kez elle derlendi (987 hata = §1.3), ad iletileri okundu; bildirimli kol koşulmadı.

### Kalem 2–4, 6 — saf işlev, çelişki kuralı, veri biçimi, testler, mutasyon (13:05)

- `karadul/reconstruction/gerikurma/bildirim.py` (yeni; saf, hiçbir yerden çağrılmıyor): `evren_kur(birimler, ghidra_islevleri, semboller, bilinen_tipler)` → `Evren`; `birim_onsozu(metin, evren)` → `BirimOnsozu` (önsöz metni, kaynaklı bildirimler, yazılmayanlar + neden, veri kullanım biçimleri, çağrılan adlar). Kurallar ön kayıt §2'deki gibi; `definition_signatures` `c_project_builder.py`'den içe aktarıldı (değiştirilmedi).
- Birimin kendi tanımı da bildirilir (çok işlevli birimde ileri başvuru için; tanımın kopyası olduğundan çelişmez).
- Ön kayıttan sonra kodda tek değişiklik: belirteç ayırıcıda sayılar tek belirteç (`[16]` → `[ 16 ]`; karşılaştırma anahtarı, iki taraf aynı yoldan geçtiği için karar değişmez). Envanter yeniden koşuldu: 9 / 9 çıktıda envanter JSON'u bayt bayt aynı (`GKC/envanter_2/`). Ölçümün kod künyesi: `bildirim.py` `da7ff470…5b39`, `onsoz_olc.py` `9dbc98b6…f1362`.
- `scripts/arge/gerikurma/onsoz_olc.py` (yeni): `envanter`, `olc --kol bildirimsiz|bildirimli`, `belirlenimci`. Her dosya `derlenebilirlik.dosyayi_olc` ile ölçülür (betik değiştirilmedi, `importlib` ile yüklenir); yalnız dosya başına `-include` eklenir. Ham tanı metni ek atıf için `_clang` sarmalayıcısıyla saklanır (hüküm ve sınıflama yine `dosyayi_olc`'nin). Eşzamanlı clang üst sınırı 4 (betikte denetleniyor).
- `tests/test_gk_c_bildirim.py`: 36 test (kaynak, iki tür çelişki, bilgisiz taslak, `...`, tip eksik, nitelikli ad, Ghidra'da olup tanımı olmayan ad, p-code, üye adı / yorum / dizgi dışlama, sıra, veri biçimi ve kaynakları, kullanım biçimleri, yardımcılar, clang ile uçtan uca: önsözle derleniyor, bilgisiz taslak çağrısı derlenmiyor).
- Mutasyon `scripts/measurement/mutation_specs_gk_c.json`: 18 / 18 öldü; `git status` yalnız yeni dosyalar (mutasyon sonrası testler yeniden yeşil, sha256 aynı).
- Başka paketin mutasyon tanımı: bu paket var olan hiçbir ürün dosyasına dokunmadığı için yeniden koşulacak eski tanım yok.

### Kalem 5 — ölçüm (başladı 13:08)

- Şu an bekleniyor: `GKC/kos.sh` (cat iki kol + S0 denetimi → S8 kalan 7 çıktı iki kol → Ollama iki kol → H4). TAHMİN bitiş 13:25–13:40 (yük altında; üç ajan clang koşuyor). Kod künyesi `aa81a0c0`.
- Ön deneme (12:51, ön kayıt commit'inden sonra, sayı ayırıcı düzeltmesinden önceki kodla): cat bildirimsiz K 5 / G 39 / hata 987 / `ebi` 389 (= §1.3), bildirimli K 34 / G 52 / hata 673 / `ebi` 184 → S0 tuttu. Resmî S0 `kos.sh` içinde yeniden koşuluyor.
