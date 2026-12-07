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
- **İlan edilen ajan sayısı:** toplam 8 (iki dalga × 4), aynı anda en çok 4. İlk dalga: S-2 (Opus), V-İ (Opus), T-2 (Mythos), PK-9 (Opus).
