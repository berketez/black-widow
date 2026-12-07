# T2_devam — T-2'nin kapanışı (devam paketi; ad / analiz doğruluğu; Opus)

Bu metin `gonderim/T2.md`'nin üstüne gelir: hükümler, dosya sahipliği ve "Dokunma" listesi aynen geçerli. Önce oku: `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı; §2'deki "Devam paketi" kuralı dahil), `gonderim/T2.md`, sonra önceki ajanın ilerleme dosyası `docs/arge/2026-11-19_mythos/gerikurma/T-2.md` (eski dalda; cherry-pick'ten sonra senin dalında), `T-2_TASARIM.md`, `T-2_on_kayit.md`.

## Neden devam

Önceki ajan (Mythos) 7 Aralık 10:2x'te sunucu tarafı aşırı yükle (529) düştü; durduruldu. İşin neredeyse tamamı bitmiş ve dalında commit'li: tasarım (aday A), ön kayıt `a4901420`, kural `tip_kapisi = "tutarli"` (`9992805b`), 94 sınama, mutasyon 18 / 18 (+ T-1'in eski tanımları 26 / 26), yeniden oynatma, küçük sınama, S8'in dört kolu (ürünün kendi çıktısıyla `a14` + `tutarli` K4P 1 962 / K5P 2 871, düşen 0; öntanım + `tutarli` 1 962 / 2 871), ad hattı kapısı, "doğru ama kırıyor" 79 / 79, tam takım `744f9ae5`'te 13 690 / 73 / 0. Commit'siz kalan son ilerleme satırını ana oturum eski dalda commit'ledi (`49c0798e`).

## Başlangıç

1. `git merge --ff-only main`; `git log --oneline -1` = `git rev-parse main`.
2. `git cherry-pick 4a0f72dc..worktree-agent-a638b0d3f21f10aab` (14 commit). Çakışma → `--abort`, DUR, bildir.
3. Eski worktree `/Users/apple/Black_Widow/.claude/worktrees/agent-a638b0d3f21f10aab` salt okunur.

## Kalan kalemler (sıralı)

1. **Doğrulama (önceki ajanın kodu bugünkü main'in üstünde):** `tests/test_t2_kullanim_tutarliligi.py`, `tests/test_t1_tip_kapisi.py`, `tests/test_xtride_typer.py` ve XTRIDE / tip adımını çağıran testler; mutasyon `mutation_specs_t2.json` ve `mutation_specs_t1.json` (yalıtılmış: aynı worktree'de başka koşu yokken). Bayatlayan `find` varsa düzelt, ayrı commit.
2. **§8 bayrak kapalı ürün koşusunun eşitliği:** kol hazır: `~/karadul_olcum/runs/dalga1-2026-11-23/T2/s8_ontanim/` (`BITTI` var; paketin ürün ağacı `urun-t2-9992805b`, ayar dosyası yok). `T2/ozet/ontanim_esitlik.py` (yoksa `scripts/arge/hiz/s8_esitlik.py`) ile `ANA/s8_taban_21583a47`'ye karşı: JSON, `.c`, ad haritası farkı. Bilinen gürültüyü ayır (BSim sırası, `sure_sn`, zstd'de koşudan koşuya `@algorithm` açıklaması ve büyük işlevde Ghidra geçici değişken numarası: `DURUM.md` 7 Aralık "Ölçüm bütünlüğü bulgusu"). `T-2.md` §8'deki `ONTANIM_ESITLIK_SATIRI` ve §9'daki `B15_HUKUM` yer tutucularını ölçümle doldur.
3. **Kod sağlaması:** `urun-t2-9992805b` ile senin dalının ürün kodu arasında `karadul/` farkı var mı (`git diff 9992805b HEAD -- karadul/`): yalnız bugünkü main'den gelenler olmalı (PK-9, V-İ, S-2, PK-4c: tip adımına dokunmuyorlar). Başka fark varsa yaz; ölçümlerin geçerliliğini o farka göre değerlendir.
4. **Kapanış belgesi:** `T-2.md`'yi son hâline getir (durum tablosu, ilk satır, ön kayıt kıyası, öneri, riskler, kalan). Önceki ajanın "Kalan" bölümündeki öneriler (aday B, kuralın `t2/2` genişlemesi) iş listesi adayıdır: yapma, yalnız yaz.
5. **Tam takım** (bugünkü main + T-2; yamasız): `PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider`. Kalan test varsa T-2'den mi değil mi ayır.
6. **Temizlik:** `T2/` altında `ozet/` dışını sil (ORTAK §7; bir kez dene). Ürün ağacı `urun-t2-9992805b`'yi SİLME (ana oturum karar verir).

Yeni ölçüm, yeni kural, yeni Ghidra koşusu bu paketin işi DEĞİL. Eşitlik için yeni koşu gerekirse (kol eksik / bozuk) önce bildir.

## Sert son

**14:30.** Bitirdiysen son satır `## PAKET BİTTİ`.

## Dönüş mesajı

İlk satır: ürünün kendi çıktısıyla S8'de K4P / K5P (öntanım → öntanım + `tutarli`; `a14` → `a14` + `tutarli`) ve ölçüm kolu (önceki ajanın sayıları; yeniden ölçmediysen "önceki ajanın ölçümü" diye etiketle). Sonra: cherry-pick sonucu (commit sayısı, çakışma), doğrulama testleri ve mutasyon sayıları, §8 eşitlik hükmü, tam takım, öntanım önerisi, `a14`'ün kalan önkoşulları, commit listesi (kısa hash + başlık), `## Ayak izi`.
