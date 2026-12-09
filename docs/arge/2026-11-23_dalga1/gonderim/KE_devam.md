# KE_devam — K-E'nin devamı: kısmi erişim çevirisinin ürüne bağlanması ve gerçek ürün ölçümü (geri kurma; Opus; devam paketi)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı; özellikle §2 "devam paketi"), `docs/arge/2026-11-23_dalga1/gonderim/KE.md` (asıl gönderim: hükümleri ve dosya sınırları aşağıdaki değişikliklerle geçerli), `docs/arge/2026-11-23_dalga1/DURUM.md` "K-E" bölümü, dalı aldıktan sonra kendi ağacında `docs/arge/2026-11-19_mythos/gerikurma/K-E.md` ve `K-E_on_kayit.md`, yamalar `docs/arge/2026-11-23_dalga1/yamalar/KE__{config,birim,geri_kurma}.py.patch`.

## Neden

K-E 7 Aralık'ta yarım kaldı (sert son). Çeviri (`x._O_S_` → bellek görünümü, aday A) yazıldı ve sınandı. Ghidra'sız yeniden oynatmada `donusum` 2 869 → 2 873 (+4, düşen 0) ve zstd `uye_erisimi_tip` 8 937 → 192 ölçüldü. Eksikler şunlar: bağlama yamaları uygulanmadı (ürün adımı bayrağı okumuyor), bayrak açık gerçek ürün koşusu yok, ad hattı kapısı ölçülmedi, ke-2 ile S8'in tamamı ve büyük K2 örneklemi yok. Bu paket K-E'yi main'e girebilecek hâle getirir.

## Başlangıç (devam paketi; ORTAK §2)

- `git merge --ff-only main`, sonra `git cherry-pick fbfd197dc8e45b81a25fab0cbc13b1fc3cd9bf2a..5b709b8d`. Bu 14 commit; eski dal `worktree-agent-a8b38f9bf4e9ccb84` ve eski worktree salt okunur. Ana oturum 9 Aralık'ta denetledi: `git merge-tree` çakışmasız, üç yama bugünkü main'e `git apply --check` ile uyuyor.
- `K-E.md`'nin başına "Devam (oturum 13)" bölümünü ekle; ilerleme bu dosyada sürer.
- Eski ajanın iddiaları hipotezdir. Kendi dalında yeniden koş: `tests/test_ke_kismi_erisim.py`, dönüşüm katmanı testleri (`tests/test_gk_do1_donusum.py` ve ilgili), `mutation_specs_ke.json`, `mutation_specs_gk_do1.json`.

## Ana oturumun hükümleri

1. **Bağlama yamaları koda.** Bu pakette `birim.py` ve `geri_kurma.py`'ye yazma izni var; bu dalgada o iki dosyaya başka ajan dokunmuyor.
   - `KE__birim.py.patch` ve `KE__geri_kurma.py.patch`'i incele ve uygula; her yama ayrı commit.
   - Yama dosyalarını silme; ilerleme dosyasına "uygulandı: <kısa hash>" yaz.
   - `KE__config.py.patch` yine yama kalır (A-19). Kod alanı `getattr(…, "kapali")` ile okur; alan yokken de varken de sınanır.
2. **Bayrak kapalı eşitlik (gerçek ürün koşusu):** kendi dalının ürünüyle S8'de bayrak kapalı çıktı `ANA/s8_taban_6e0d919d` ile bayt eşit olmalı (`scripts/arge/hiz/s8_esitlik.py`; 8 / 8). Bu taban 9 Aralık'ta b1a76c34 koduyla yeniden ölçülüyor; fark çıkarsa ana oturum bildirir.
3. **Bayrak açık gerçek ürün koşusu** (S8; `analysis.geri_kurma: donusum` + `analysis.geri_kurma_kismi: acik`).
   - Ürün ağacını kendi dalının hash'inden kur: `git -C /Users/apple/Black_Widow worktree add --detach ~/karadul_olcum/urun-<kısa-hash> <hash>` + altı bağ.
   - Config yamasını YALNIZ o ürün ağacına uygula; commit'leme ve künyeye yaz.
   - Bayrak ikili başına `karadul.yaml` ile verilir (örnek `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/dogrulama/s1_s8/kos_A.sh`).
   - Önce küçük sınama: `cat` ve zstd (A-42).
   - Ölçülecekler:
     - K5P ve K4P (`--hedef urun`; ürünün kendi çıktısı) bayrak kapalı → açık;
     - kazanılan ve düşen dosyalar (düşen her dosya incelenir);
     - zstd `uye_erisimi_tip` önce → sonra;
     - çevrilen ve çevrilemeyen geçiş sayısı.
   - Yeniden oynatmanın +4'ü gerçek koşuyla tutuyor mu: yaz.
4. **Ad hattı kapısı:** `scripts/arge/gerikurma/ad_bagi_olc.py` ile taban ↔ kol karşılaştırılır. Decompile metni (`out/src`) değişmediği için fark 0 beklenir; ölç, varsayma.
5. **K2 (asıl kanıt):** ke-2 ile S8'in tamamında çeviriye değen işlevlerden tohumlu örneklem alınır.
   - Örneklem en az 30 işlev; zstd'nin SIMD işlevleri ve eski ajanın 4 işlevi dahil.
   - Çeviriye bağlanan yeni `fark_var` 0 beklenir.
   - N1 bulgusu (K2 bu sınıfta zayıf: 8 mutanttan 1'i ayırt edildi) yeniden koşulmaz; olduğu gibi raporda kalır.
   - K2'nin göremediği yerde kanıt nesne kodudur: örneklemin en az 10 işlevinde yükleme / saklama komutunun ofset ve boyunu özgün ikilinin komutuyla karşılaştır.
6. **Zaman kalırsa** (öncelik sırasıyla; 10:45'ten sonra başlama):
   - (a) S ∉ {1, 2, 4, 8, 16} olan 105 geçiş için çeviri (bayt dizisi + `memcpy` görünümü), aynı sınama ve ölçümle;
   - (b) önsözde dizi dönen işlev bildirimi (`uint8_t [16] FUN_…()`): yalnız SAYIM. Onarım bu paketin işi değil; `bildirim.py` başka pakette.

## Ön kayıt

Eski ön kayıt (`K-E_on_kayit.md`, E1–E11) geçerli; eşik ve beklentiler değişmez. Gerçek ürün koşusu için ek beklentiler (E12 …) ölçümden ÖNCE ayrı commit olarak yazılır: K5P önce → sonra (TAHMİN aralığı), düşen 0, ad hattı farkı 0, K2'de çeviriye bağlı yeni `fark_var` 0, nesne kodu erişim eşleşmesi.

## Yazabileceğin dosyalar

`KE.md`'deki liste ve ek olarak:
- `karadul/reconstruction/gerikurma/birim.py` (yalnız K-E yamasının içeriği: `DonusumAyari.kismi`, deneme kapısı, sayaçlar);
- `karadul/pipeline/steps/geri_kurma.py` (yalnız bayrak okuması);
- bu iki dosyanın var olan testleri (yalnız bayatlayan sınamalar; adlarını listele);
- `scripts/measurement/mutation_specs_gk_*.json` (yalnız `birim.py`, `geri_kurma.py` ya da `donusum.py`'ye bakan bayatlayan `find`).

Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/KE2/`.

## Dokunma

- `karadul/config.py` (yama kalır).
- `karadul/reconstruction/gerikurma/{oykun,yerlestir,goruntu,bildirim,saplama,veri_birimi}.py`, `karadul/ghidra/`, `imza_isleme.py`.
- `c_namer.py` ve ad kanalları, `semantic_namer.py`, `xtride_typer.py`, `c_type_recoverer.py`, `karadul/reconstruction/kimlik/`.
- Var olan ölçüm betikleri (içe aktar), `ANA/`, eski K-E worktree'si ve dalı.

## Sıra

1. Okuma ve başlangıç (ff + cherry-pick).
2. Eski testler ve mutasyon yeniden.
3. Yamalar koda (commit).
4. Ön kayıt eki (commit).
5. Yeni yollar için sınama ve mutasyon.
6. Küçük sınama: `cat` ve zstd, gerçek ürün.
7. S8 iki kol.
8. Ad hattı ve bayt eşitlik.
9. K2 ve nesne kodu.
10. Tam takım (yamasız).
11. Kapanış ve temizlik (ORTAK §7).

## Dönüş mesajı

İlk satırda ürünün kendi çıktısıyla S8 K5P (ve K4P) bayrak kapalı → açık ve ölçüm kolu; hemen ardından zstd `uye_erisimi_tip` önce → sonra ve K2 örnekleminde çeviriye bağlı yeni `fark_var`. Sonra ORTAK §8'deki kalemler; uygulanan yamalar (commit), öntanım önerin ve `## Ayak izi`.
