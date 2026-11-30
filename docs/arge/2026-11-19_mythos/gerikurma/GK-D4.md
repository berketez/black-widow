# GK-D4 — K1'de belgeli dönmez hedef kabulü ve arm64e saplama çözücüsü (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKD4.md`. Taban main `2f06699b` (dal `worktree-agent-a39dfa0851d6c1898`). Ön kayıt: `GK-D4_on_kayit.md` (`369b90b4`). Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKD4/` (+ A kümesi çıktısı `GKD/gkd4_aday/`). Sert son 13:20.

## Durum

| Adım | Durum |
|---|---|
| 1. Ön kayıt | bitti (`369b90b4`, 11:42) |
| 2. Kalem 4 (saplama) | bitti (`a108a9b7`, 11:44) |
| 3. Kalem 1 (dönmez hedef) | bitti (`1d4a7920`, 11:49) |
| 4. Küçük sınama | bitti (11:51 – 11:52; aşağıda) |
| 5. Dondurulmuş kümeler | sürüyor (`GKD4/kos_son.sh`, 11:53'te başladı) |
| 6. A kümesi | sürüyor (aynı betik) |
| 7. Mutasyon | bekliyor |
| 8. Tam takım | bekliyor |

## Kalemler

- **Kalem 4 — arm64e saplaması (`a108a9b7`).** `BagliCozucu.yuva_adi`'nin saplama taraması, `adrp`'den sonra ve `ldr`'den önce Rd [4:0] ya da Rn [9:5] alanı sayfa yazmacı olan bir komut görürse `None` döner (yazan komut: `add`, `sub`, `mov`, yazmaca yükleme; geri yazmalı adresleme Rn'den). Bu bilerek geniş tutuldu: yalnız güvenli yöne gider (`None` → hedef eşlenemedi → `hükümsüz`). Düz saplama (`adrp`; `ldr`; `br`) ve araya başka yazmaca dokunan komut girmiş saplama eskisi gibi çözülür. Test +6 (`TestGKD4Saplama`: arm64e saplaması, dört ara komut türü, başka yazmaca dokunan ara komut), mutant +2.
- **Kalem 1 — belgeli dönmez hedef (`1d4a7920`).** `sonlandiriciyla_biter(g)`: son sözcük sonlandırıcıysa ya da `donmez_cagriyla_biter(g)` bir başvuru döndürüyorsa `True`. `donmez_cagriyla_biter`: son sözcük `bl`; son sözcüğe dokunan tek başvuru, türü `dal26`, uzunluğu 4; hedef `adlı_genel`, ek 0, `Hedef.donmez_ice_aktarim`. Bu işaret okuyucuda konur: simge **tanımsızsa** (`Simge.tanimsiz`: Mach-O `N_UNDF` ve değer 0 — değerli `N_UNDF` ortak simgedir; ELF `SHN_UNDEF`) ve `belgeli_donmez_ad(ham ad, Nesne.bicim)` doğruysa; bu işlev `imza_tablosu.c_adi`'yi nesnenin biçimiyle çağırır ve sonucu `imza_tablosu.DONMEYEN_ADLAR`'da arar (küme içe aktarıldı, kopyalanmadı; 12 ad). Bağlı kipte `_bagli_sonlandiriciyla_biter`: ya iki tarafın son sözcüğü sonlandırıcıdır ya da aday yukarıdaki koşulla biter VE özgündeki aynı son `bl`'nin hedef adresi `yuva_adi` ile çözüldüğünde adayın ham simge adını verir (`_yuva_es`). Ad haritası bu denetimde kullanılmaz; hedef eşlemesi (`esle`) ayrıca ve değişmeden geçerli. `komut_eş`, maskeler, hedef eşleme, parça karşılaştırması değişmedi.
  - **Dosyanın izin verilen bölgesinin dışına taşan iki ek (zorunlu veri):** kural "hedef simgesi tanımsız olmalı" diyor ama `Hedef` ve `Simge` bunu taşımıyordu; `Simge.tanimsiz` (iki okuyucuda birer satır) ve `Hedef.donmez_ice_aktarim` (`_hedef_kur`'un `adlı_genel` satırı) alanları eklendi. İkisi de öntanımlı `False`; hedef eşlemesi (`hedef_karsilastir`, `esle`) bu alanlara bakmaz. `imza_tablosu` yalnız içe aktarıldı.
  - Test +24 (`TestGKD4DonmezHedef` 10, `TestGKD4Bagli` 7, `TestGKD4Derleyiciyle` 7 — parametreli olanlar ayrı sayılır): kabul edilen her durum (sentetik; derlenmiş Mach-O `_abort`, `_exit`, `___stack_chk_fail`, soğuk parça `_abort` ile; ELF `abort`, `exit`; bağlı dylib saplamasıyla) ve edilmeyen her durum için ayrı test: `blr`; başvurusuz `bl`; tür `dal26` değil; iki başvuru; `bl` son sözcük değil; ekli hedef; yerel (`static`) hedef; işaretsiz (tabloda olmayan) içe aktarım; derlenmiş `_hata` ve `_FUN_100001234`; aynı birimde tanımlı `abort` (Mach-O ve ELF); Mach-O'da öneksiz `abort` simgesi (`__asm__` etiketi); ELF'te `_abort`; ortak simge tanımsız sayılmaz; bağlı kipte çıktının ad haritası program içi işleve `abort` demiş (hedef eşlemesi eş, kural reddeder — sentetik ve derlenmiş dylib); ad haritası saplamayı gösterse de yuvanın adı denetlenir; yuva başka ada bağlı (`geçmedi`); `__exit` ↔ `_exit` (ikisi de dönmez ama ayrı işlev: `geçmedi`); arm64e saplamasında `hükümsüz` (kalem 4 ile birlikte). Mutant +15. Eski `gkd3_i5_bagli` mutantının `find` metni bayatladı (çağrı satırı değişti), düzeltildi.

## Küçük sınama (A-42; 11:51 – 11:52, `uptime` yük 4,89 / 5,71 / 6,25 → 6,36; yük altında)

- `kume_kucuk_tree`, üç sürüm hücre hücre (`GKD4/gecis_kucuk.json`, 41,3 sn): taban sürüm GK-D3'ün sayılarını birebir verdi (P(c) 414 / 500, 86 `hükümsüz`; P(a) 262; N1 0 / 90; N2 0 / 57). Kalem 4: hiçbir hücre değişmedi. Kalem 1: P(c) **51** ve P(a) 31 hücre `hükümsüz (işlev sonlandırıcıyla bitmiyor)` → `geçti`; başka geçiş yok; `geçmedi` → `geçti` 0; izinsiz hücre 0. **N1 0 / 90, N2 0 / 57.** P(c)'de kalan 35 `hükümsüz`ün hepsinde tetiklenen görüntü bir ayrılmış parça ve son sözcüğü program içi (yerel) `_OUTLINED_FUNCTION_1` (5) / `_OUTLINED_FUNCTION_2` (30) işlevine `bl` (kural bilerek kabul etmez: program içi hedef).
- Resmî sayı (`k1_olc.py cift`, `GKD4/kucuk_son.json`): P(c) 465 / 500 `geçti`, 0 `geçmedi`, 35 `hükümsüz`; N1 0 / 90; N2 0 / 57.
- A kümesinden `debian/cat` (`GKD/gkd4_aday/debian__cat`, 2,4 sn): `geçti` 1 / 34 derlenebilen (GK-D3 ile aynı).
- Beklentiyle uyumlu: büyük ölçüme geçildi.
