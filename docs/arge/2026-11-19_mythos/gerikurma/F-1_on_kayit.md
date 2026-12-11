# F-1 ön kayıt — ilk dilim: fazla argümanın atılması (S-A + S-B)

Yazıldığı an: 11 Aralık 2026, sayım (keşif; `F-1.md` "Hüküm 1") ve tasarım (`F-1_TASARIM.md`, `7d5e35f5`) bittikten SONRA, ilk dilimin kodu ve ölçümü başlamadan ÖNCE. Eşikler sonradan değişmez; tutmayan beklenti silinmez.

Kollar: K = `geri_kurma = donusum` (bugünkü ürün; S8 Ghidra'sız yeniden oynatmada 2 870 dosya), T = K + `geri_kurma_cagri = fazla_tablo`, M = K + `geri_kurma_cagri = fazla`. Zemin S8 (7 127 dosya), taban `ANA/s8_taban_0b27481e`. "Yeniden oynatma" = aynı `out/src` + `static` üstünde `geri_kurma` adımı (Ghidra'sız); "gerçek koşu" = `urun_kos.py` ile uçtan uca.

## Beklentiler

| No | Beklenti | Eşik / aralık |
|---|---|---|
| P1 | Bayrak kapalıyken çıktı bayt eşit: bu dalın koduyla K kolu `geri_kurma/` ağacı = main koduyla K kolu (fark yalnız `geri_kurma.json` `modul_surumleri` özetleri) | 8 / 8 ikili |
| P2 | Düşen dosya (K'da derlenip T ya da M'de derlenmeyen) | **0** (yapım gereği; biri bile çıkarsa DUR) |
| P3a | T kolunda derlenen dosya kazancı (K → T) | TAHMİN +140 … +167 (üst sınır 167: yalnız "çok → kitaplık" hatası kalan dosya) |
| P3b | M kolunda kazanç (K → M) | TAHMİN +200 … +330 (üst sınır 408) |
| P4a | T'de yazılan uzlaşma (çağrı yeri) | TAHMİN 1 150 … 1 209 (U'da 1 209 hata; 1 203'ü D = 0) |
| P4b | M'de makine kanıtıyla yazılan uzlaşma: "çok → program (sabit)" 1 397 hatasının payı | TAHMİN %25 … %55 (350 … 770). Keşif: örneklemde 70 çağrılanın 5'i doğrudan, 46'sı kapanışa bağlı, 19'u okuyor |
| P5 | Uzlaşma yazılan çağrılanlar ∩ değişken argümanlı tanımlar (makine tanıyıcısı ∪ DWARF) | **0** |
| P6 | Bağımsız çapraz: ürünün metin tabanlı tüketim kararıyla uzlaşma yazılan program çağrılanları için Capstone tabanlı (özgün ikili) kapanış "o yazmaç tüketiliyor" diyor | **0** çağrılan (biri bile çıkarsa kural yazmaz: DUR, bulguyu yaz) |
| P7 | Yeni tohumlu örneklem (tohum 20261212, M'de makine kanıtıyla uzlaşma yazılan çağrı yerleri, ≥ 100 ya da hepsi; Debian, klon ve değişken hariç): DWARF parametre sayısı T | "tanım doğru" (D = T) payı ≥ %50; "çağrı doğru" (T > D: kaynakta var, makinede okunmuyor) ≤ %50; **makinede okunan yazmacı atılan 0** |
| P8 | K2 (uzlaşma yazılan VE yeni derlenen işlevlerden tohumlu ≥ 30; azsa hepsi): kurala bağlı yeni `fark_var` | **0**. Negatif kontrol (bir argüman fazla atılmış) yakalanır (K2 ya da nesne kodu) |
| P9 | Ad hattı: `out/src` ağacı ve `naming_map.json` K ↔ T ↔ M dosya kıyasıyla eşit (kural yalnız `geri_kurma/`'ya yazar) | eşit |
| P10 | Belirlenimcilik: M kolu iki yeniden oynatma, `geri_kurma/` ağacı | eşit |
| P11 | Gerçek koşu ↔ yeniden oynatma (M): derlenen dosya sayısı | eşit ya da fark Ghidra'nın decompile oynaklığına bağlanır (K-E3'te 7 / 8 ikili eşitti) |
| P12 | Küçük sınama (A-42; cat + tree, yeniden oynatma): T'de kazanç | TAHMİN +4 … +6 (üst sınır cat 2 + tree 4), düşen 0. Tutmazsa S8 koşulmaz |

## Mutant listesi (≥ 10; `scripts/measurement/mutation_specs_f1.json`)

1. Tablo kanıtında `...` denetimi kalkar (değişken argümanlı kitaplık işlevine kural yazılır).
2. Çağrı yeri koşulu `C > D` → `C >= D`.
3. Makine kanıtında `C ≤ 8` sınırı kalkar.
4. Saflık denetimi: çağrı içeren atılan argüman kabul edilir.
5. Saflık denetimi: atama içeren atılan argüman kabul edilir.
6. Hizalama denetimi (D ≥ 1'de kalan argümanlar kayan olamaz) kalkar.
7. Tüketim: giriş değeriyle okuma kümeye eklenmez.
8. Tüketim: çağrıdan sonra x0–x7 "giriş" durumunda kalır (çağrı bozmuyor) → sahte geçiş / tersine: çağrı geçişi kaydedilmez.
9. Kapanış: bilinmeyen hedefli çağrı hiçbir şey tüketmez.
10. Kapanış: iç çağrının tüketimi çağırana taşınmaz.
11. Komut modeli: `cmp` / `str` ilk işlenenini yazılmış sayar (okuma kaçar).
12. Mimari kapısı (`AARCH64`) kalkar.
13. Yazım: atılan aralık D yerine D − 1'den başlar (bir argüman fazla atılır).
14. Birim kabulü: dönüşüm dışı hata sayısı azalmasa da uzlaşma tutulur.
15. Bayrak: `kapali` iken adım çalışır.
16. Tanı eşlemesi: "too many arguments" tanısı olmayan çağrıya da yazılır.
17. `stack0x` izi denetimi kalkar.
18. Taslak imzası: kayan parametreli içe aktarım v yazmaçlarını tüketmez sayılır.
