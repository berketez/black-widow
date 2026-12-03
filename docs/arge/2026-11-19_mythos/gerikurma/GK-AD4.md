# GK-AD4 — eşik altı yerel / parametre adı koda değil öneri satırına (bayrak `analysis.yerel_ad_esigi`) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/GKAD4.md`. **Taban:** main `4ba6f282` (worktree `716ae688`'den `--ff-only`). **Ön kayıt:** `GK-AD4_on_kayit.md`. **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/GKAD4/`. **Sert son:** 11:15. Başlangıç 09:30; `uptime` 09:34 yük 4,47 / 4,81 / 5,71.

## Durum

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | Okuma + envanter | bitti (aşağıda) |
| 2 | Ön kayıt | bitti |
| 3 | Ölçülmüş tablo + karar kuralı | sürüyor |
| 4 | c_namer kapısı (R2), R1 kapısı | bekliyor |
| 5 | Öneri satırı | bekliyor |
| 6 | Ürün koşuları (`cat` önce) | bekliyor |
| 7 | Ad hattı kapısı, derlenebilirlik, 596 doğru adın izi | bekliyor |
| 8 | Okunabilirlik örneği | bekliyor |
| 9 | Mutasyon | bekliyor |
| 10 | Tam takım | bekliyor |

## 1. Adın koda girdiği yollar (envanter)

- **R2 (`c_namer.analyze_and_rename`):** aday anahtarı `işlev::ad` (yerel; `_is_local_name_key`) → karar döngüsünde en güvenli aday → çakışma eki (`_name_validity.unique_name`, işlev kapsamlı `local_used`) → `per_func_maps[işlev][ad]` → `AhoReplacer` ile dosyaya (dosya adı = Ghidra işlev adı). Kanallar: `type_based`, `api_param`, `body_param`, `dataflow`, `local_var` (işçide), `passthrough` (ana süreçte, `_propagate_passthrough_params`), Fortran stratejileri. Köken kaydı `per_function[işlev][ad]` (`add_rename`).
- **R1 (`semantic_namer.rename`):** c_namer'ın (ve tip / birleştirme adımlarının) yazdığı kodu okur; Faz 1 işçide (`algorithm_template`, `signature_based`, `struct_context`, `type_heuristic`, `call_context`), Faz 2 ana süreçte `call_graph_propagation` (yalnız adı hâlâ otomatik / jenerik olan parametreye: `_is_auto_or_generic_name`); `_resolve_conflicts` → `all_names` → `_apply_names_to_code`. Kayıt `param_naming_map.json` + köken kaydının `semantic_params` bölümü.
- **Sonraki adımlar:** R1 yayılımı c_namer'ın yazdığı parametre adına bakar (ad varsa atlar) → `a14`'te c_namer adı yazmayınca R1 aynı parametrelerde ateşler (öneriye iner; sayılacak). Çakışma eki yalnız koda yazılan adlar arasında (öneriye inen ad `local_used`'a girmez).
- **Köken kaydı okuyucuları:** (ürün içi) `pipeline/steps/semantic_naming.py` (`_latest_c_namer_dir`, bölüm ekler), `ui/` ve `karadul/lm/tools/` (aşağıda, kalem 4'te `grep` ile listelenir); ölçüm betikleri `ad_bagi_olc.py`, `ad_kanal_olc.py`, `ad_uzlasma_olc.py`.
