# GK-D3 — K1 karşılaştırıcısının sertleştirilmesi (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/GKD3.md`. Taban main `0616c7da` (dal `worktree-agent-a895b685f8aa9eb01`). Ön kayıt: `GK-D3_on_kayit.md`. Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKD3/` (+ A kümesi çıktısı `GKD/gkd3_aday/`).

## Durum

| Adım | Durum |
|---|---|
| 0. Sekiz durum kırmızı test + ön kayıt | bitti (10:40; 8 / 8 bugünkü kodla `geçti`) |
| 1–9. Kalemler | sürüyor |
| Küçük sınama | — |
| Dondurulmuş kümeler (H2) | — |
| A kümesi (H3) | — |
| Mutasyon (H4) | — |
| Tam takım (H5) | — |

## Kalemler

- **Kalem 1 — İ-1 (10:45).** İçerik nesnenin başından (simgenin adresi; simgesiz kayıtta ve ELF bölüm simgesinde önceki sınır: dizgide önceki sonlandırıcının ardı, sabitte öğe sınırı, öbür bölümlerde önceki simge) sıradaki sınıra kadar; ek `Hedef.ek`'te (OZEL dahil) ve `hedef_karsilastir`'da ayrıca karşılaştırılır. Ek negatif / nesnenin dışında → `eksik`. Kısmen örtüşen iç başvuru → `eksik`. Bağlı kip: özgün `adres − ek`'ten tam boyla okunur. `Simge.bolum_simgesi` alanı eklendi (ELF STT_SECTION). Sekiz durumdan dördü (İ-1) artık `geçmedi`. Test +6 (H1'in 8'i dahil değil), mutant +5 (5 / 5 öldü).
- **Kalem 2 — İ-2 (10:52).** ELF `SHF_MERGE | SHF_STRINGS` bölümünün `sh_entsize`'ı `Bolum.oge`'de; sonlandırıcı öğe genişliğinde ve hizalı sıfır öğe; önceki sınır da öğe adımıyla. Genişlik 1, 2, 4 dışında ya da başlangıç hizasızsa `eksik`. Sekiz durumdan ikisi (İ-2) artık `geçmedi`. Test +3, mutant +3 (3 / 3 öldü).
- **Kalem 3 — İ-3 (10:58).** `_yuva_es(yuva, ham_ad)`: `yuva == hedef.ad` (ham simge); iki yönlü kabul kalktı; `_ciplak` yalnız `ad_adresi` / `addan_adres` aramasında. Önsöze dokunulmadı (GK-H). Sekiz durumun sekizi de artık `geçmedi` (H1 testleri yeşil). Test +2, mutant +2 (2 / 2 öldü).
