# Durum (güncel; 2026-12-07'den itibaren)

Giriş noktası bu dosyadır. Üç güncel belge: bu dosya (durum + oturum kayıtları), `IS_LISTESI.md` (açık işler), `ORTAK.md` (ajan brifi). 23 Kasım – 5 Aralık'ın oturum kayıtları (322 KB), 2 Aralık planı ve on dört ekli eski brif `arsiv/` altındadır; **gündelik işte okunmaz**, yalnız belirli bir paketin geçmişi gerekince `grep` ile bakılır.

## Bugünkü durum (5 Aralık kapanışından)

- **main = origin/main `304b8b04`.** Ürün kodu ve testler `21583a47`'deki gibi. Tam takım **13 595 / 74 / 0**.
- **Merdiven (S8, 7 127 dosya; derlenen):** 906 (bayrak kapalı) → 1 945 (`geri_kurma=onsoz`) → 2 869 (`donusum`; ürünün kendi çıktısı) → 3 918 (imza işleme açık; yalnız ölçüm kolu).
- **Öntanımda olmayan ölçülmüş kazançlar:** S-1 açıkken `donusum` 2 869 → 3 049 (34 dosya düşüyor; açılamaz: S-2); XTRIDE kapalıyken `onsoz` + 17.
- **Kimlik:** PK-4 ile başvurulu soyulmuş ikilide tam ad kapsamı %7 → %64 – 87 (bayrak kapalı; sürüm farkında kanal eşik altı: PK-9).
- **Yerel adlar:** eşik geçen kanal yok (isabet %7); `a14` açılamaz (T-2).
- **Veri bağlama:** S8 `onsoz`'da çözülmeyen ad 674 → 432 saplamalı; saplamada kalan 1 267.
- Bayrakların öntanımları ve açılma koşulları: `IS_LISTESI.md` §6.
- Sabit ürün ağacı `~/karadul_olcum/urun-21583a47`; S8 tabanı `ANA/s8_taban_46847c4f` (kök `~/karadul_olcum/runs/dalga1-2026-11-23/`).

## 7 Aralık (uygulama oturumu 11; 08:04 – )

Berke: "kaldığımız yerden devam edelim, aynı anda 4 ajanla"; 08:0x: "eskiyen dökümanları arşivle, eski bilgiler odağımızı dağıtmasın, gereksiz kontrol yaparsın."

- **Arşivleme (ana oturum; 08:1x):** `DURUM.md` → `arsiv/DURUM_2026-11-23_2026-12-05.md`; `PLAN_KOTU_HABERLER.md` → `arsiv/`; `ORTAK_D1.md` → `arsiv/`. Yerlerine bu dosya, `IS_LISTESI.md` ve `ORTAK.md` (`ORTAK_D0` + `ORTAK_D1`'in geçerli kuralları tek dosyada). Koddan bu üç dosyaya erişim yok (yalnız eski raporların metninde geçiyorlar; o metinler tarihsel, değiştirilmedi). `gonderim/` ve `yamalar/` yerinde (kod yorumlarında yolları geçiyor).
- **Hafıza ve proje kartı da kısaltıldı:** hafıza indeksinin 61 eski satırı `arsiv-indeks.md`'ye indi (48 güncel satır kaldı); proje kartı 74 KB → 4 KB (eskisi `~/.claude/project-cards/arsiv/black-widow_2026-12-07.md`).
- **Yeni sabit taban (ana oturum; 08:16 – 08:31; 8 / 8 çıkış 0):** `ANA/s8_taban_21583a47` (bugünkü main'in ürün kodu, bayraklar öntanımda). `s8_esitlik.py` ile `s8_taban_46847c4f`'e karşı: **8 / 8 ikilide fark yok** (JSON 0 / 25, `.c` 0 / 10 316, ad haritası 0 / 3; `esitlik.md` `ANA/dogrulama/s8_esitlik_1207/`). `out/naming_map.json` ve `function_index.json` üç ikilide (`cat`, Debian tmux, mac/tmux) bayt eşit: PK-4b birleştirici kararı yokken `out/` haritasını değiştirmiyor (5 Aralık'ın açık (4) maddesi kapandı). 5 Aralık'ın beş paketi öntanımda ürün çıktısını değiştirmiyor: ölçüldü.
- **S-1'in S8 sayıları ana oturumca yeniden üretildi (08:16 – 08:46; `dogrulama/s1_s8/`):** bayrak açık gerçek ürün koşusu (ürün ağacı `urun-21583a47`, 8 / 8 çıkış 0; kök `ANA/dogrulama/s1_s8/s8_A`), K = bugünkü taban; sayım ajanın betiğiyle (`stack_chk_olc.py`; 5 Aralık'ta okunmuştu). **Her sayı ajanınkiyle eşit:** `onsoz` 1 945 → 2 007 (kazanılan 67, düşen 5), `donusum` 2 869 → 3 049 (kazanılan 209, düşen 29), ikili ikili eşit; metin: eşit 9 111, yalnız çağrı ve koruma karşılaştırması 451, başka satırı da değişen 754; dönüş ↔ DWARF: `void` → değer 321 doğru + 3 kaynakta `void`, → 16 bayt 149 (kaynak boyu 8 bayt 109, 4 bayt 36, 1 bayt 3, 24 bayt 1), değer → değer 56. S-1 için 5 Aralık tablosundaki "S8 sayıları yinelenmedi" notu kapandı.
- **Küçük kusur (S-1'in betiği):** `stack_chk_olc.py`, çıktı kökü girdi kökünün içindeyken iletiyi basıyor ama çıkış kodu 0 veriyor (ilk denemede sekiz adım "çıkış 0" ile hiçbir şey yazmadan bitti). Ret sıfır dışı çıkış vermeli; `IS_LISTESI.md` §5'e yazıldı.
- **İlan edilen ajan sayısı:** toplam 8 (iki dalga × 4), aynı anda en çok 4. İlk dalga: S-2 (Opus), V-İ (Opus), T-2 (Mythos), PK-9 (Opus).
