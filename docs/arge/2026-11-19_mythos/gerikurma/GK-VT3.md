# GK-VT3 — kitaplık verileri için imza tablosu (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKVT3.md`. Taban: main `b8513c67` (`git merge --ff-only` 12:32; `karadul.__file__` worktree'yi gösteriyor). Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKVT3/`. Sert son 14:00.

## Kalem 1 — sayım (12:39; kod değiştirilmeden)

- Araç: yeni `scripts/arge/gerikurma/veri_tablosu_olc.py sayim`; girdi `ANA/s8_taban_9f346e41` (`BITTI` var; bugünkü ürün, GK-MÖ1 dahil, bayrak kapalı). Önsöz bugünkü main'in K4 evreni. Süre 11 sn (`uptime` 12:39 yük 4,14).
- Sonuç ön kayıt §0'da (yazımlar, anlamları, ad başına başvuru / birim, bugünkü K4 bildirimi). Özet `GKVT3/ozet/sayim_taban9f.json`.
- GK-MÖ1 veri adlarına dokunuyor mu (koddan, `c_project_builder.plan_import_renames`): aday kümesi `symbols.json`'daki BÜTÜN `U` simgeleri ∩ koddaki belirteçler; işlev / veri ayrımı yok. Yani Mach-O'da çıplak `___stderrp` belirteci olsaydı `__stderrp`'ye dönerdi. S8 mac/tmux'ta tablo adayı veri adları kodda yalnız yuva yazımının (`PTR____stderrp_1000f0a78`) parçası: belirteç `___stderrp` değil, dönüşmüyor. Sonuç: S8'de veri adında Mach-O öneki dönüşümü yok; kural yine de Mach-O C adı yazımını (`__stderrp`) kapsıyor (ön kayıt §2 madde 2).
- "Önce" ölçümleri için main'in kodu dondurulmuş kopyada: `GKVT3/once_kod` (`git archive b8513c67 karadul scripts`; `PYTHONPATH` ile, `karadul.__file__` oradan; bu paketin değişikliği önce kolunu etkilemez).
