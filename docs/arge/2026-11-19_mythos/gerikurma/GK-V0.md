# GK-V0 — veri bölümlerinin taşınması: tasarım turu + küçük sınama (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKV0.md`; koşullar `ORTAK_D1.md` §10–§12, `ORTAK_D0.md`.
- Dal: `worktree-agent-aac12d3a1bc34ab00`; `git merge --ff-only 5d88c026` → `5d88c026` (08:53). `import karadul` worktree'yi gösteriyor.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKV0/` (yalnız `ozet/` kaldı).
- Girdi (salt okunur): `ANA/s8_taban_716ae688/` (8 ikili; `BITTI` var). Özgün ikili her çalışma alanında `raw/` altında.
- Başlangıç 08:53, bitiş 09:3x; sert son 11:00. Ürün kodu yazılmadı; var olan hiçbir dosya değişmedi; yama yok. Hiçbir hedef ikili ve ondan üretilen hiçbir şey çalıştırılmadı; Ghidra kuyruğuna girilmedi.
- **Asıl çıktı: `GK-V0_VERI_TASARIM.md`.** Ön kayıt: `GK-V0_on_kayit.md`. Gönderim taslakları: `docs/arge/2026-11-23_dalga1/gonderim/taslak_GKV1.md`, `taslak_GKV2.md`.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti |
| 2 | Envanter (S8) | bitti (tasarım §1) |
| 3 | Tasarım soruları, ilk taslak | bitti (ön kayıt §1) |
| 4 | Küçük sınamanın ön kaydı | bitti: `0f23e160`; S8 eki `2437c768` |
| 5 | Yoklama betiği + `cat` sınaması; sonra `mac/tmux` ve S8'in tamamı | bitti (tasarım §2) |
| 6 | Tasarım, doğrulayıcı, dilim planı, iki gönderim taslağı | bitti |
| 7 | Testler | bitti: 23 geçti |

## Kalem 1 — okuma (özet)

- Bugünkü çıktı veri taşımıyor: önsöz `DAT_…` adlarını bildiriyor (`bildirim.py`), tanım yok.
- Veri dökümü (`static/ghidra_data.json`, GK-VT1) ad, adres, ilk öğenin boyu, tip, blok adı ve başvuru sayısı veriyor. Bayt, nesne sınırı, yeniden yerleştirme kaydı ve bölüm çizelgesi vermiyor.
- **K2 bugün veriyi ÖZGÜN ikiliden okuyor** (gönderim hükmü 4 c'nin sorusu): `yerlestir.UrunCozucu` adayın `DAT_…` başvurusunu özgün adrese çözüyor (`kk.addan_adres`), baytları ve yeniden yerleştirmeleri `goruntu.Goruntu` özgün ikiliden veriyor. Adayın kendi veri nesnesi bugün hiç sınanmıyor (aday veri tanımı da taşımıyor).
- Makinede ELF bağlayıcısı yok (GK-H0); `lief` 0.17.6 kurulu; `/usr/bin/{nm,ld,otool,objdump}` var, `llvm-readelf` yok.

## Kalem 2 — envanter (S8; 09:01–09:02 ve 09:13; yük 5,85 / 6,99 / 7,62; koşu ≈ 8 sn)

Komut: `python -m scripts.arge.gerikurma.veri_tasima_yokla envanter --s8-taban ANA/s8_taban_716ae688 --cikti GKV0/ozet`. Çıktı `ozet/envanter.json`, okunur özet `ozet/envanter_tablo.txt`. Tablolar tasarım §1'de.

- Koddaki adresli veri adı 2 476 (2 455 ayrı adres): salt okunur 709, yazılabilir 377, yüklemeden sonra salt okunur 262, sıfır 872, GOT yuvası 232 (hepsi mac/tmux), kod bölümü 2, bölüm dışı 1.
- Dökümde `tanimsiz` 1 651, `isaretci` 627, `dizgi` 5, dökümde yok 172; boyu yazılı 1 450 (ilk öğenin boyu).
- Özgün ikililerde yeniden yerleştirme yuvası 14 771: hedef program içi veri 11 738, işlev başı 1 719, içe aktarılan simge 1 314; desteklenmeyen tür 0; hedefi kod içi ya da taşınmayan bölüm olan 0.
- İlk sürümde metin taraması yorum satırlarını da sayıyordu (`// adres  adrp x0,0x…` dökümleri): "doğrudan adres sabiti" 209 değer / 31 219 geçiş çıkmıştı. Yorumlar atılınca 24 değer / 60 geçiş; işaretçiye dönüştürülmüş olanı 11 / 26. Ad sayısı 2 478 → 2 476. Düzeltme ön kayıttan ÖNCE yapıldı.

## Kalem 5 — küçük sınama (09:04–09:17; yük 2,7–9,6 / 14 çekirdek, "yük altında")

Hükümler tasarım §2.1 (B0–B7, M1–M2) ve §2.3'te (E1–E6). Kronoloji ve dürüstlük notları:

1. **B0 ilk denemede tutmadı** (09:04): üretici ileri bildirim yazmıyordu (`.data.rel.ro`'daki yuva daha sonra tanımlanan `.data` nesnesini gösteriyor). Düzeltme `77a7f7c0`.
2. **B3 ilk ölçümde 49 / 116** (09:04): hata doğrulayıcıdaydı. Çıktıda içe aktarım taslağı (PLT saplaması) içe aktarılan işlevle aynı adı taşıyor; doğrulayıcı nesnedeki `memcpy` başvurusunu saplamanın adresine çeviriyordu. Kural "ad özgün ikilide içe aktarılan simgeyse hedef odur" olunca 116 / 116. Düzeltme `77a7f7c0`. Üretilen C değişmedi.
3. **B7 tasarımı değiştirdi:** `.got`'u bütün taşımak 54 yeni tanımsız ad getiriyor (toplam 44 → 77). Yeni kip `--yuva basvurulan` (`a8a7d1d8`): `cat`'te 44 → 23, yeni tanımsız 0.
4. **M2 tutmadı** (09:07): Mach-O'da sıfır bölümlerdeki 286 takma adın 286'sı tanımsız kaldı (ilk değersiz dizi ortak simge oluyor). Sıfır nesneye açık ilk değer verilince 709 / 709 (`a8a7d1d8`).
5. Mach-O'da bayt ve işaretçi karşılaştırması ön kayıtta "bu pakette yok" denmişti; süre kaldığı için eklendi. `lief`'in nesne dosyasındaki yeniden yerleştirme adresi bölümün dosya ofsetini içeriyor (ölçüldü: 181 616); kayıtlar bu yüzden `/usr/bin/otool -rv`'den okunuyor (6 225 kayıt: uzunluk 3, dış simgeli). Sonuç 248 723 / 248 723 bayt, 6 225 / 6 225 işaretçi.
6. `mac/tmux`'ta gerçek bağlayıcı (09:11): `/usr/bin/ld -r` 616 birim → çıkış 0, tanımsız 220; + veri nesnesi → çıkış 0, tanımsız 745; tanımsız adresli veri adı 62 → 0. Birleşik nesnede bayt / işaretçi / takma ad hâlâ %100.
7. S8'in tamamı ek ön kayıttan sonra (09:14–09:17): 8 / 8 derlendi; bayt 724 879 / 724 879; işaretçi 13 481 / 13 481; takma ad 2 473 / 2 473; çözülmeyen adresli veri adı 192 → 0; yeni tanımsız 1 226. Birim nesneleri GK-H0'ın aracıyla (`baglama_yokla.py olc`, değiştirilmedi): 1 913 nesne.
8. İki okuyucu (09:20): `lief` ↔ `karsilastir_komut.Nesne` + `goruntu.Goruntu`: 14 771 / 14 771 yuva, hedefler eşit; bölüm baytı 843 159 / 843 159 (`ozet/okuyucu_capraz.json`).
9. Saplama sayımı (09:23; saplama üretilmedi): 1 272 saplama ile toplam çözülmeyen ad 677 → 439 olurdu (`ozet/saplama_sayim.json`). Zayıf tanım araç denemesi `ozet/zayif_saplama.txt`.

Bilerek yapılmayan: `cat` için Ghidra koşusu (dökümde olmayan bir bilgiyi doğrulamak gerekmedi); mutasyon tanımı (gönderimin dosya listesinde yok; doğrulayıcının bozuk baytı ve bozuk yuvayı yakaladığı testle gösterildi).

## Kalem 7 — testler (09:13, 09:27, 09:30)

`PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider tests/test_gk_v0_veri_yokla.py` → **23 geçti** (0,9 sn). Saf kısımlar (sınıflama, ad ayrıştırma, yorum atma, parçalama, hedef çözme, yuva kipi, üretim, bayt karşılaştırma, `nm` / `otool` ayrıştırma, bağlama sayımı) + dört bütünleşik test (yapay ikili → üret → `clang -c` → doğrula; ELF ve Mach-O; doğrulayıcının bozuk baytı, bozuk yuvayı ve taşınmayan hedefli yuvanın bozuk baytını yakalaması) + süreç başlatan çağrıların durağan sınaması.

**Tam takım koşulmadı:** bu paket ürün koduna ve var olan hiçbir dosyaya dokunmadı (yalnız yeni dosyalar); gönderim sıra 7 "yalnız yeni test dosyan koşsa yeter" diyor.

## Bilinen kusurlar (yoklama betiği; ürün değil)

- İşlev adı `dogrula_elf` Mach-O'yu da doğruluyor (ad bayat kaldı).
- Yoklama, dökümdeki adlı (adresli olmayan) kayıtlara takma ad yazmıyor (S8'de 120 kayıt); GK-V1'in işi.
- Mach-O'da bölüm nesnesinin hizalaması ve boyu ölçülmüyor (simge boy taşımıyor).
- Sezgi ölçümü PIE ikilide yanlış alarmı olduğundan yüksek gösterir (dosya değerleri küçük); PIE olmayan ikili ölçülmedi.

## Koşu kökü ve disk

`~/karadul_olcum/runs/dalga1-2026-11-23/GKV0/`: ara ürünler silindi (üretilen `kv.c` / `kv.o` dosyaları, birim nesneleri ve K4 önsözleri, `ld -r` çıktıları, keşif betikleri: 65 052 KB ≈ 64 MB). Kalan `ozet/` 304 KB: `envanter.json` + tablo, `s8/` (ikili başına üretim / doğrulama / bağlama kayıtları), `s8_ozet.json`, `okuyucu_capraz.json`, `saplama_sayim.json`, `mactmux_ldr.json`, `cat_*` (iki yuva kipi), günlükler, `kunye.json`, yeniden üretme betikleri (`kos.sh`, `s8_kos.sh`, `s8_baglama.sh`, `ek_sayim.py`, `okuyucu_capraz.py`, `saplama_sayim.py`, `envanter_tablo.py`). `ozet/s8_ozet.json`'da adlı kayıtların ad ÖNEKİ sayımı var (üçüncü taraf adının ilk altı harfi); depoya girmedi. Yeniden üretmek: envanter 8 sn, S8 sınaması ≈ 3 dk.

## Commit'ler (dal `worktree-agent-aac12d3a1bc34ab00`, taban `5d88c026`)

- `c9f2dd29` Araç: yoklama betiği (envanter kolu) + ilerleme dosyası
- `0f23e160` **Ön kayıt** (`cat`: B0–B7, M1–M2)
- `77a7f7c0` Araç: iki düzeltme (ileri bildirim; doğrulayıcıda ad çözme sırası)
- `a8a7d1d8` Araç: yuva kipi, Mach-O doğrulaması, sıfır bölüme açık ilk değer + 22 test
- `2437c768` **Ön kayıt eki** (S8: E1–E6)
- `2cb21bae` Araç: envantere dizgi kimliği ve bitişik bölüm sayımları (S8 sınamasından sonra commit'lendi; sınamanın kolları değişmedi)
- `57c58cb5` Belge: tasarım
- `46864a63` Belge: GK-V1 ve GK-V2 gönderim taslakları
- `0bee1a68` Belge: kapanış
- (bu commit) Araç: doğrulayıcı taşınmayan hedefli yuvanın baytını da karşılaştırır (kullanılmayan değişken bunu gizliyordu; S8'de böyle yuva 0, sayılar değişmedi) + 1 test

## PAKET BİTTİ
