# T-2 ön kaydı — XTRIDE'da kullanım tutarlılığı (`tip_kapisi = "tutarli"`)

**Tarih:** 2026-12-07, 08:3x (ölçümden önce; ayrı commit). **Tasarım:** `T-2_TASARIM.md` (aday A). **Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/T2.md`.

## 0. Bu ön kayıttan ÖNCE görülenler (keşif; beklenti sayılmaz)

- Öntanım kolunun hakem ve kural sayımı (`T-2.md` §1): 250 değişiklik; hakem 18 tutarlı / 232 tutarsız; kural 17 yazıyor; uyuşma 222 / 223. Kural bu 250 değişikliğe bakılarak yazıldı: öntanımdaki uyuşma oranı bir sınama değil, yapım verisidir.
- Öntanım yeniden oynatmasının (gölge kök → K4P) koşusu bu ön kayıt yazılırken arka planda başlamıştı; günlüğünden yalnız iki satır görüldü: `tutarli` gölgesinde htop K4P 160, sqlite3 106. S8 toplamı ve K5P görülmedi.
- `a14` kolunun hiçbir gövdesi görülmedi (T-1'in ağaçları silinmiş). Aşağıdaki `a14` beklentilerinin hepsi kuralın GÖRMEDİĞİ veriye aittir.

## 1. Beklentiler (TAHMİN; aralıklı)

| No | Nicelik | Beklenti |
|---|---|---|
| B1 | Öntanım yeniden oynatması (gölge kök), `kapali` öykünmesi: K4P / K5P | 1 962 / 2 871 (T-1'in gerçek XTRIDE-kapalı koşusuyla birebir; öykünmenin sağlaması) |
| B2 | Öntanım yeniden oynatması, `tutarli`: K4P / K5P | 1 962 / 2 871; düşen 0 (tabana göre) |
| B3 | `a14` taban kolunun yeniden koşusu (ürün ağacı `urun-21583a47`): XTRIDE değişikliği; K4P / K5P | 4 105 ± 40; 1 603 ± 6 / 2 835 ± 6 (T-1'in sayıları; koşu belirlenimsizliği payı) |
| B4 | `a14`'te derleyici hakem: tutarlı pay | %3 – %15 (öntanımda %7,2) |
| B5 | `a14`'te kural ↔ hakem uyuşması (kullanım ölçütüne giren değişikliklerde) | ≥ 0,97 |
| B6 | `a14`'te kural tutarlı ∧ hakem tutarsız (derlemeyi kırabilecek yanlış kabul) | ≤ 20 değişiklik (≤ kullanım ölçütüne girenlerin %0,5'i) |
| B7 | `a14`'te bildirimde kalan tip (kural; yeniden oynatma) | 120 – 600; öneriye inen: kalan (kullanım) + 108 ± 10 (isabet tablosu: `ulong`) |
| B8 | "Doğru ama kırıyor" 79 değişiklik (T-1'in yargısıyla eşlenenler) | ≥ 72'si hakemde tutarsız ve kuralda öneri; hakemde tutarlı çıkan ≤ 7 (aynı dosyada asıl kıran başka bir değişiklik) |
| B9 | **`a14` + `tutarli`, ürün koşusu, S8: K4P** | **1 945 – 1 962** (taban 1 603; XTRIDE kapalı 1 962); `a14` tabanına göre düşen 0 |
| B10 | `a14` + `tutarli`, ürün koşusu: K5P | 2 860 – 2 871; düşen 0 |
| B11 | **Öntanım + `tutarli`, ürün koşusu, S8: K4P / K5P** | 1 955 – 1 962 / 2 869 – 2 871 (taban 1 945 / 2 869); düşen 0 |
| B12 | Ürün koşusunda bildirimde kalan / öneriye inen (ilk yineleme; öneri kaydından) | öntanım: 17 ± 2 / 233 ± 4; `a14`: B7'nin aralığı |
| B13 | Bildirimde kalan tiplerin isabeti (`a14` + `tutarli`; DWARF, Debian 7; sınıf düzeyi) | yargılanan 0 – 60 (kalanların çoğu giriş yazmacı / ilklenmemiş yığın yeri: DWARF'ta yerel aday yok); yargılanan ≥ 10 ise kesinlik ≥ 0,85; Wilson alt sınırının 0,909'u geçmesi BEKLENMİYOR (n küçük) |
| B14 | Ad hattı kapısı (`ad_bagi_olc.py`; taban ↔ `tutarli`, iki bayrak durumunda) | değişen işlev adı 0; yeni kanal ateşlemesi 0; doğru → yanlış 0 |
| B15 | Bayt eşitliği: `eski` ve `olculmus` kiplerinin dosya işlevi çıktısı (S8 `typed`, yeniden oynatma; bu dalın koduyla ↔ tabanın `typed`'ı) | `eski`: 163 / 163 değişiklikli dosya ve öntanım ürün koşusunda cat / htop `typed` farkı 0 |
| B16 | Küçük sınama (ürün koşusu, cat + htop): `a14` + `tutarli` K4P | cat 47; htop 157 – 160 (`a14` tabanı 143; XTRIDE kapalı 160) |
| B17 | `adim_olcegi` nedeniyle öneriye inen (`a14`) | 0 – 27 |

## 2. Karar ölçütü

Yeni kip `a14`'ün önkoşulunu karşılar sayılır ⇔ **`a14` + `tutarli` K4P ≥ 1 945 ve düşen 0** (ürünün kendi çıktısıyla, S8). Ölçüm koluyla (`urun_onsoz_olc.py … --hedef urun`) aynı sayı ayrıca verilir.

Küçük sınama tutmazsa (B16: htop K4P < 157 ya da cat < 47) S8 kolları koşulmaz; bulgu yazılır.

Öntanım önerisi bu paketten çıkmaz: `tip_kapisi` öntanımı `"eski"` kalır; `tutarli`'nın öntanım olması ana oturumun ve hedef seti ölçümünün işidir.

## 3. Mutant listesi (≥ 8; `scripts/measurement/mutation_specs_t2.json`)

1. `tutarli` kip dalı hiç çalışmıyor (kip kapısı).
2. `tutarli` kipte isabet tablosu atlanıyor.
3. Tutarsız değişiklik öneriye inmek yerine yazılıyor (kullanım kapısı ters).
4. Öneri kaydında neden alanı yanlış sabit.
5. Atama denetimi: her atama kabul.
6. Toplam terimi denetimi: bilinmeyen terim tamsayı sayılıyor.
7. Adım ölçeği denetimi kapalı.
8. Doğrudan dönüşüm dalı: dönüşüm tipi denetimi kapalı.
9. Kullanımı olmayan değişken tutarlı sayılıyor.
10. Öneri dosyası `tutarli` kipte yazılmıyor.
11. `bit_islemli` / çarpım ayrımı: terim sınıflayıcının bir dalı ters.
12. `TIP_KAPISI_KIPLERI`'nden `tutarli` çıkarılmış (bilinmeyen kip hatası).

## 4. Sayım tanımları

- **Tutarlı (hakem):** yalnız o değişkenin bildirimi yeni tipteyken birimde, bildirimlerin hepsi eski tipteyken olmayan hata yok ((yer, satır, sınıf) çoklu kümesi farkı boş). Ölçüm kolu K4P, `--hedef urun`.
- **Düşen / kazanılan dosya:** `tip_adimi_olc.py derle`'nin tanımı (dosya geçti = durum tamam ve K hatası 0).
- **Bildirimde kalan / öneriye inen:** ürün koşusunda `xtride_tip_onerileri.json`'ın `bildirime_yazilan` / `oneri_sayisi` alanları (ilk yineleme); yeniden oynatmada `tip_tutarlilik_olc.py kural`.
- **İsabet:** T-1'in tanımı (`tip_adimi_olc.py isabet`; sınıf düzeyi; göz yd + dd doğru).
- Tutmayan beklenti silinmez; eşik sonradan değişmez.
