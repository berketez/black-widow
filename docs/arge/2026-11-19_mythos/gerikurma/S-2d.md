# S-2d — dönüş daraltmasında kalan sınıflar (dar boy, sort q0), A6'nın tek ağaçtan temiz koşusu ve P-a2'nin tip bedeli — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/S2d.md`. **Kurallar:** `ORTAK.md` (2026-12-09). **Taban:** main `551be063` (`--ff-only`; ürün kodu `b1a76c34`). **Dal:** `worktree-agent-a5eed4be2a9f1648c`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/S2d/`. **Sert son:** 11:30 (9 Aralık); hüküm 5'e 10:30'da başlanmadıysa yalnız sayım + tasarım notu. Başlangıç 08:34; `uptime` 08:37 yük 8,61 / 4,54 / 3,86; dolu 691,6 GB.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 08:34–08:37 |
| 2 | Hüküm 1 (keşif, Ghidra'sız) | bitti 08:38 (aşağıda) |
| 3 | Ön kayıt | sürüyor |
| 4 | Kural D, kural Q' + testler | bekliyor |
| 5 | Küçük sınama (cat, sort) → A6 S8 | bekliyor |
| 6 | Ölçüm + K2 listeleri | bekliyor |
| 7 | Hüküm 5 (P-a2) | bekliyor |
| 8 | Mutasyon | bekliyor |
| 9 | Tam takım | bekliyor |
| 10 | Kapanış | bekliyor |

**A5 kolu (yeniden üretim):** ürün kodu main'deki `acik_donus` (= S-2c'nin A5'i) olduğu için kuyruk kalabalığından önce 08:37'de sabit ürün ağacı `~/karadul_olcum/urun-b1a76c34`'ten (bu dalın tabanıyla `imza_isleme.py` bayt eşit) tek köke (`S2d/s8_A5`) kuyruğa girdi; bu paketin kodu bu kolu etkilemez. Künyeler ikili başına `ozet/kunye/A5/<ikili>/` (Python ile, glob yok).

## Hüküm 1 — keşif (kod değişmeden, Ghidra'sız; S-2c'nin A5 kayıtlarından: `S2c/ozet/{gkanit_A5,h1e_param_tip_K_A5}.json`, `rapor_tam/A5/`; betik `ozet/betikler/h1_say.py`, çıktı `ozet/kesif/h1_A5_S2c.json`)

Main'in `acik_donus`'u S-2c'nin A5'iyle aynı kural kümesi ve aynı ürün kodu (S-2c'nin A5 koşuları `urun-bd96febe`'den `acik_donus_olcum:` değeriyle; `68dccfe4` aynı kümeyi adlı değere bağladı). Bu yüzden sayım S-2c'nin kaydından; A5'in bu paketteki yeniden üretimi ayrıca karşılaştırılacak.

- **Dar boy sınıfı** (daraltılan, boyu 8'in altında, en az bir dönüş yolunda x0'a son yazan 64 bitlik yazım): **2 işlev**, ikisi de DWARF'a göre 8 bayt:
  - htop `00128e40` (Z2, boy 4; x0 sınıfları yalnız `x0`): gönderimin kuralı D (bütün yollar 64 bit) bunu düzeltir;
  - tmux `00121ba0` (`daralt`, boy 4; x0 sınıfları `cagri` + `x0`: bir yolda x0 çağrının dönüşü): D'nin katı biçimi buna DOKUNMAZ; "hiçbir yol 32 bit değil + en az bir yol 64 bit" (D-geniş) dokunur.
  - Daraltılan 181'in x0 sınıfı × boy × DWARF: hep `x0` boy 8 → kaynak 8: 127; hep `w0` boy 4 → 4: 39; hep `w0` boy 8 → kaynak 1: 3, kaynak 4: 3 (çağıranlar 8 okuyor; W dışı); x0 + yazmayan (çağrı / kuyruk) boy 8 → 8: 6; **hep `x0` boy 4 → kaynak 8: 1 (htop)**; **x0 + çağrı boy 4 → kaynak 8: 1 (tmux)**; w0 + kuyruk boy 4 → 4: 1. Hep `x0` olup kaynakta 8'den dar işlev: **0** (D'nin bozacağı aday yok).
- **q0'lı işlevler:** 5 (sort `0010eba0` 3 çağıran / 3 okuyan, **`0010ec80` 1 çağıran / 0 okuyan** — sort'un `[16]` dosyası `FUN_0010ed8c.c` bunda; htop `001323e0` 2 / 2, `0013c140` 1 / 1, `0013cb80` 1 / 1). Hepsi A5'te `depo_x0x1_degil` (Q A5'te yok). S-2c'ye göre DWARF beşi de `double`. v0'a son yazan komutun sınıfı kayıtlarda yok (Ghidra gerekir): küçük sınamada (sort) ölçülecek.
- **P-a2'nin tip bedeli** (S-2c `h1e_param_tip_K_A5.json`; Debian 7, çağıranlı daraltılanların `param_N`'leri): yargılanan 439; sınıf doğru K 264 → A5 **79** (%60,1 → %18,0); işaretçi → tamsayı 189 (kaynakta 187'si işaretçi, 2'si tamsayı).
