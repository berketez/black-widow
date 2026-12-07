# V-İ — önsözde işaret kaybı (`dokum_boylu` veri bildirimi `undefinedN` → işaretsiz) (ilerleme dosyası)

Görev metni `docs/arge/2026-11-23_dalga1/gonderim/VI.md`; ortak brif `docs/arge/2026-11-23_dalga1/ORTAK.md`.

## Künye

- Dal `worktree-agent-af6283428e9378089`; `git merge --ff-only main` → `4a0f72dc` (08:15). `import karadul` worktree'yi gösteriyor. Python `/opt/anaconda3/bin/python`.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/VI/`. Başlangıç 08:15; sert son 11:15.
- Yük 08:20: 7,41 / 6,32 / 6,15 (14 çekirdek). Bütün süreler "yük altında".
- Aynı anda çalışan paketler: S-2, T-2, PK-9 (dosyalarına dokunulmaz).

## Sıra 1 — okuma (08:15 – 08:30)

ORTAK, gönderim metni, GK-E5 ("Sonuç", §4.3, "Anahtarlar"), `bildirim.py`, `geri_kurma.py`, `birim.py`'nin önsöz yolu, `stack_chk_olc.py urun`, `donusum_olc.py k2`, GK-E5'in `vt3_isaret.py` / `vt3_aday.py` okundu.

## Sıra 2 — hüküm 1 (keşif; kod değişmeden) (08:20 – 08:27)

Ayrıntı ve sayılar ön kayıt §0'da (`V-I_on_kayit.md`). Kısaca: GK-E5'in izi yeniden üretildi (sıkı iz 23 / 27); işaret P-code dökümünde YOK (`pcode_selective_ops` karşılaştırmaları dökmüyor; `vars` yalnız yerel); C metninde çıplak karşılaştırma iki işareti de taşıyor; ürün çıktısında bilgi yalnız birimlerin sonundaki komut dökümünde. S8'de C'de duyarlı kullanımı olan tekil `dokum_boylu` 113 ad: yazmaç izi hepsi işaretli 28, hepsi işaretsiz 36, karışık 2, kanıtsız 47.

## Sıra 3 — ön kayıt (commit `237a8490`, 08:28)

Kural (a) seçildi (keşif ölçütüyle (b) elendi: "çıplak = işaretli" küresel öntanımı 36 adı yanlış çevirirdi). Beklentiler E1–E9.

## Sıra 4 — kural + testler + yama (08:28 – 08:31)

- `bildirim.py`: `isaret_kanitlari` / `blok_kanitlari` (ARM64 doğrusal yazmaç izi: `adrp` / `add`, GOT yuvası, yükleme → `cmp` + koşullu komut, `tbz`/`tbnz` #31/#63, genişleten yükleme, `asr`/`lsr`/`sdiv`/`udiv`/`sxt*`/`uxt*`/`scvtf`/`ucvtf`), `isaret_karari` (karar tablosu), `isaret_uygula` (yalnız kural 3 → `3i`, `intN_t`). Bayrak girdisi veri dökümüne eklenen `ISARET_ANAHTARI`'ndan okunur (birim.py değişmeden).
- `geri_kurma.py`: `isaret_bayragi` (alan yoksa `kapali`), `isaret_girdisi_ekle` (bayrak `kanit`'ta özgün ikilinin GOT yuvaları `veri_birimi.ikili_oku` ile; ikili yoksa yalnız doğrudan adresleme), `agaci_yaz(..., isaret)` ve `run`'da bayrağın okunması.
- Testler `tests/test_vi_isaret.py` 47 (IR sınaması: kapalı `icmp u…`, kanıt `icmp s…`). İlgili takım (VT2, C, M1, V2, VT3 + V-İ) 194 geçti.
- Yama `docs/arge/2026-11-23_dalga1/yamalar/VI__config.py.patch` (`git apply --check` geçti; uygulanmadı).
- Commit'ler: `29a53b5b` (kural + bağlama + test), `75c4a8ae` (yama), `8e86b87f` (ölçüm betiği `isaret_olc.py`).

## Sıra 5 — küçük sınama (08:31 – 08:35)

- Ürün yeniden oynatması cat + tree (`onsoz`): bayrak kapalı 78 / 229, kanıt 78 / 229; işareti çevrilen ad cat 3, tree 4.
- K2, zstd `FUN_0012d928` tek çift (`KARADUL_K2_E5=a,b`): önce `fark_var` (kanal a, `çağrı:fputc ↔ dönüş:`, girdi 2; imza `a91bf054fb0a2ea1`) → sonra **`fark_var_arayuz`** (kanal b: `FUN_0012a508` çağrısında x2 farkı — `FUN_0012a508`'in tek parametresi var, x2 argüman değil; önce kolunda da aynı kanal b kaydı vardı, kanal a onu örtüyordu). İşaret ayrışması kalktı; `fark_yok` olmadı.

## Sıra 6–7 — K2 ve S8 (08:33 – )

- S8 `onsoz` (ürünün kendi yolu, `geri_kurma.agaci_yaz` yeniden oynatması; taban `ANA/s8_taban_46847c4f`): main kodu (`~/karadul_olcum/urun-21583a47`, `stack_chk_olc.py urun`) **1 945 / 7 127**; V-İ kodu bayrak kapalı ↔ main: önsöz 0 fark, birim kopyası 0 fark, `compile_commands.json` kök yolu dışında eşit (8 / 8), kayıt (`geri_kurma.json`) yalnız `modul_surumleri.bildirim.py` özetinde farklı (8 / 8); bayrak `kanit`: **1 945 / 7 127, düşen 0, kazanılan 0**; işareti çevrilen ad **28** (E1 = 28 tuttu); önsözü değişen birim 403 (zstd 370).
- K2 önce kolu (GK-E5'in saklı nesneleri): imza `55659189d0b35b63` (GK-E5'le aynı). Sonra kolu koşuyor.
