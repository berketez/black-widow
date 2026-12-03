# GK-G1 — P-code işleçleri için başlık (ilerleme)

- Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKG1.md`; koşullar `ORTAK_D1.md` §12 (3 Aralık eki). Model: Opus.
- Dal: `worktree-agent-a174489ddb5b2fba4`; `git merge --ff-only 2c6b9f57` → `2c6b9f57` (08:08). `import karadul` worktree'yi gösteriyor; komutlar worktree kökünden, `PYTHONDONTWRITEBYTECODE=1`, `/opt/anaconda3/bin/python`.
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKG1/` (özet `ozet/`).
- Girdi (salt okunur): `ANA/s8_taban_716ae688/` (S8; bayrak kapalı ürün çıktısı; `BITTI` 08:17'de var), Go ağırlıklı kök `ANA/ollama_ba_kapali/` (yalnız sayım).
- Başlangıç 08:08; `uptime` 08:08 yük 4,03 / 5,06 / 7,35 (14 çekirdek; dört paket birlikte). Sert son 09:45.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Envanter (S8 + Go kökü) | bitti 08:18 (ön kayıt §1; `ozet/envanter/`) |
| 2 | Anlam kaynakları | bitti 08:24 (aşağıda) |
| 3 | Ön kayıt | yazıldı 08:23; taban kolları K4 / K5 ölçüldü (08:19–08:22) |
| 4 | Başvuru gerçeklemesi + sınama tablosu | — |
| 5 | `pcode_baslik.py` + anlam sınaması | — |
| 6 | Ölçüm kolu → S8 (A-42: önce cat, sort) | — |
| 7 | `birim.py` bağlaması → ürün çıktısı = kol | — |
| 8 | K2 örneklemi | — |
| 9 | Mutasyon | — |
| 10 | Tam takım | — |

## Anlam kaynakları (kurulu Ghidra 12.1.2; ağ kapalı, bellekten alınmadı)

Kök `~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC/`. C++ kaynakları `Ghidra/Features/Decompiler/src/decompile/cpp/`.

sha256:
- `typeop.cc` `fe420fa6…1d8`
- `opbehavior.cc` `b8a1363a…10e`
- `printc.cc` `1b492992…f807`
- `docs/languages/html/pcodedescription.html` `be654242…9c9b`

| İşleç | Ad + genişlik eki (`typeop.cc`) | Anlam (`opbehavior.cc`) | Biçimsel tanım (`pcodedescription.html`) | Çıktı / girdi metatipi (`typeop.cc`) |
|---|---|---|---|---|
| CONCAT*xy* (PIECE) | `TypeOpPiece::getOperatorName` 2050: `CONCAT` + boy(in0) + boy(in1) | `OpBehaviorPiece::evaluateBinary` 753: `in1 << 8·boy(in2) \| in2` (in0 en anlamlı) | PIECE 535–583 | `TypeOpPiece::getOutputToken` 2065–2073: düğüm int / uint ise o, değilse `TYPE_UINT` |
| SUB*xy* (SUBPIECE) | `TypeOpSubpiece::getOperatorName` 2129: `SUB` + boy(in) + boy(out); ikinci argüman bayt kaydırma sabiti | `OpBehaviorSubpiece::evaluateBinary` 760: `(in1 >> 8·in2) & maske(out)`; `in2 ≥ 8` ise 0 (64 bit modeli) | SUBPIECE 584–634 | `TypeOpSubpiece::getOutputToken` 2144–2160: tipsiz düğümde `TYPE_INT` |
| ZEXT*xy* | `TypeOpIntZext::getOperatorName` 1124: girdi + çıktı boyu | `OpBehaviorIntZext::evaluateUnary` 252: değer aynen | INT_ZEXT 1012–1055 (çıktı girdiden büyük) | 1118: çıktı `TYPE_UINT`, girdi `TYPE_UINT` |
| SEXT*xy* | `TypeOpIntSext::getOperatorName` 1150 | `OpBehaviorIntSext::evaluateUnary` 267: `sign_extend(in, 8·boy(in)−1)` | INT_SEXT 1056–1100 | 1144: çıktı `TYPE_INT`, girdi `TYPE_INT` |
| CARRY*x* | `TypeOpIntCarry::getOperatorName` 1342: girdi boyu | `OpBehaviorIntCarry::evaluateBinary` 324: `in1 > ((in1 + in2) & maske)` (işaretsiz taşma) | INT_CARRY 1203–1251 | 1335: çıktı `TYPE_BOOL`, girdi `TYPE_UINT` |
| SCARRY*x* | `TypeOpIntScarry::getOperatorName` 1358 | `OpBehaviorIntScarry::evaluateBinary` 331: işaret bitleri; aynı işaretli iki girdinin toplamının işareti farklıysa 1 | INT_SCARRY 1252–1300 | 1351: çıktı `TYPE_BOOL`, girdi `TYPE_INT` |
| SBORROW*x* | `TypeOpIntSborrow::getOperatorName` 1374 | `OpBehaviorIntSborrow::evaluateBinary` 347: işaretleri farklı iki girdinin farkının işareti in1'inkinden farklıysa 1 | INT_SBORROW 1301–1351 | 1367: çıktı `TYPE_BOOL`, girdi `TYPE_INT` |
| LZCOUNT | eksiz (`TypeOpLzcount` 2618–2619) | `OpBehaviorLzcount::evaluateUnary` 789: `count_leading_zeros(in) − 8·(8 − boy(in))`; `address.cc` 1029 `count_leading_zeros` (0 → 64) | LZCOUNT 679–721 | 2619: çıktı `TYPE_INT`, girdi `TYPE_UNKNOWN` |
| POPCOUNT | eksiz (2612) | `OpBehaviorPopcount` 783 | POPCOUNT 635–678 | yazılmadı: S8'de çağrı yok (K2 ile sınanamaz) |
| NAN / ABS / … | kayan nokta | — | — | yazılmadı; `printc.cc` 1464: `NAN` ayrıca NaN sabiti olarak da basılır |

Basım (`printc.cc` / `cast.cc`): SUB ofset 0 ve basit tipte işlev değil dönüşüm olarak basılır (`cast.cc` `isSubpieceCast` 411); ZEXT / SEXT de `isZextCast` / `isSextCast` tutunca dönüşüm. Yani işlev biçimi daha çok ofset ≠ 0, 16 baytlık ya da yapı / dizi düğümlerinde görünür.

İşaret seçimi: CONCAT / SUB'un çıktı tipi adda yazmaz. Başlık Ghidra'nın tipsiz düğüm öntanımını kullanır: CONCAT işaretsiz, SUB işaretli. Kalan risk ön kayıt §3'te; K2 örnekleminde ölçülür.
