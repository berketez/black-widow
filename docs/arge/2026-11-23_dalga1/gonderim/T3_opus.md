# T3_opus — T-3'ün Opus'la yeniden başlatılması (devam paketi; ad / analiz doğruluğu; Opus)

Bu metin `gonderim/T3.md`'nin üstüne gelir: yedi hüküm, ön kayıt, dosya sahipliği ve "Dokunma" listesi aynen geçerli. Önce oku: `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı; §2 "Devam paketi"), `gonderim/T3.md` ve onun okuma listesi, sonra önceki ajanın ilerleme dosyası `docs/arge/2026-11-19_mythos/gerikurma/T-3.md` (yalnız okuma notları).

## Neden yeniden

Önceki ajan (Mythos) 7 Aralık 10:3x'te sunucu tarafı aşırı yükle (529) düştü; durduruldu. Yalnız okuma bitmişti. Dalında 2 commit: ilerleme dosyası (`2aca0526`; okuma notları: eşlemenin iki kullanım yeri `_apply_types_to_text` ve `_propagate_types_v2`, süreç havuzu işçisi `_apply_types_worker`'a kip argümanla taşınmalı; ürünün `types.h`'si `typedef uint8_t undefined;` ve `typedef uint32_t undefined4;` diyor: eşleme projenin kendi başlığıyla çelişiyor; `Config.load` bilinmeyen anahtarda hata veriyor) ve sınanmamış ölçüm betiği taslağı `scripts/arge/gerikurma/tip_esleme_olc.py` (`bf2d13b4`; commit'siz kalmıştı, ana oturum commit'ledi). Okuma notları hipotezdir: koddan doğrula. Betiği kullanmak zorunda değilsin; kullanırsan önce sına.

## Başlangıç

1. `git merge --ff-only main`; doğrula.
2. `git cherry-pick b8e408dd..worktree-agent-a2903d4067a7e05a7` (2 commit). Çakışma → `--abort`, DUR, bildir.
3. Eski worktree `/Users/apple/Black_Widow/.claude/worktrees/agent-a2903d4067a7e05a7` salt okunur. Koşu kökü `T3/` (içinde yalnız boş `ozet/` var).

## Bugünün değişen bağlamı (T3.md yazıldığından beri)

- **T-2 paralel sürüyor** (kapanış; `xtride_typer.py` ve `_feedback_typing_extras.py` onun). `tip_kapisi` kipleri `eski` / `olculmus` / `tutarli`: T-2'nin dalında, main'de değil. İki adımın birlikte değiştirdiği bildirimleri ayrı say (T3.md hüküm 6).
- **GK-E5b paralel sürüyor** (`karadul/reconstruction/gerikurma/{oykun,yerlestir,goruntu}.py` onun). K2'yi main'deki sürümüyle içe aktar; onun dalına bakma.
- **S-2c paralel** (`karadul/ghidra/`). PK-6b paralel (kimlik; ürün koduna dokunmuyor).
- `scripts/measurement/mutation_specs_t1.json`'a T-2 de dokunabilir: yalnız `c_type_recoverer.py`'ye bakan mutantların bayatlayan `find`'ını düzelt, ayrı commit'te, mesajında "T-2 ile aynı dosya" yaz.
- Sabit ürün ağacı `~/karadul_olcum/urun-6e0d919d`; S8 tabanı `ANA/s8_taban_21583a47` (bugünkü kodla yenisi `ANA/s8_taban_6e0d919d` koşuluyor; ORTAK §6). T-1'in kayıtları `T1/ozet/` salt okunur.
- Ghidra kuyruğu bugün kalabalık: S8'in yeni kipli kolu en sona; önce yeniden oynatma ve küçük sınama (`cat`, zstd'nin dört bellek erişimli işlevi).

## Sert son

**15:45.** O saatte dur, bitmeyeni "kalan" diye yaz, commit'le, dön. Öncelik sırası (zaman yetmezse): hüküm 1 sayımı → hüküm 2 "önce" → tasarım + ön kayıt → (G) genişlik onarımının kodu + testleri + yama → yeniden oynatma → küçük sınama → S8 kolu. S8'e varılamazsa ilk satırda "ürün koşusu yok, yeniden oynatma sayısı" diye açıkça yaz. Bitirdiysen son satır `## PAKET BİTTİ`.

## Dönüş mesajı

`T3.md`'deki gibi.
