# ALT — Test ve ölçüm altyapısının küçük işleri (altyapı; Opus; küçük)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı; §2 "Worktree veri bağları"), `docs/arge/2026-11-23_dalga1/IS_LISTESI.md` §5, `karadul/config.py` (`resolve_data_root`, `resolve_sig_lmdb_path`; ortam değişkenleri), `tests/conftest.py`, `scripts/arge/gerikurma/urun_onsoz_olc.py`.

## Neden

Her ajan tam takım için worktree'ye yedi veri bağı kuruyor; kurmazsa 4–7 sınama ortam yüzünden kalıyor. Ölçüm araçlarında da kararı verilmiş ama koda girmemiş öntanımlar ve küçük kusurlar var.

## Kalemler (öncelik sırasıyla; her biri ayrı commit)

1. **Testlerin veri bağları:**
   - Hangi sınamalar hangi veriyi (`vendor`, `sigs`, `signatures*.json`, `signatures.lmdb`, `scripts/node_modules`) nereden arıyor: önce say. Yöntem: bağsız temiz worktree'de tam takım ya da hedefli koşu.
   - Testler veriyi ortam değişkeniyle / var olan çözücülerle (`resolve_data_root` vb.) bulsun. Bağ yoksa ana depodaki veriye düşülsün (yol `KARADUL_DATA_ROOT` benzeri tek değişkenle verilir).
   - Ürün kodunun davranışı değişmez; yalnız test altyapısı.
   - Kabul: bağsız worktree'de tam takım 0 kalan.
2. **`urun_onsoz_olc.py --hedef` öntanımı `urun`** (karar verilmiş). Çağıran betikleri listele; açık `--hedef` vermeyenleri, eski davranışa dayanıyorsa açık argümanla düzelt.
3. **`mutation_specs_p05b.json`:** `p05b_k2_macho_onek_yok`'un `find` metni tekil değil. Tekilleştir (niyet aynı) ve takımı koş.
4. **`tests/test_source_matcher_core.py::…highlight_js` ağa çıkıyor:** ağ isteyen sınamayı var olan işaretle (ör. `network` / `deselect` düzeni; projedeki kalıbı bul) ayır. Ağsız koşuda seçilmez.
5. **`-std` sabitinin tek yere toplanması** (CLAUDE.md §11): derleme komutlarındaki C standardı sabiti birden çok yerde mi? Tek tanıma topla, kullananlar içe aktarsın. Ürün çıktısı bayt eşit (S8'de `geri_kurma/compile_commands.json` dahil).
6. **KR-1'in `scripts/arge/kripto/kripto_tanima_olc.py`'sinde Mach-O önek varsayımı:** önek yalnız Mach-O'da soyulsun. Ölçüm betiği; ürün değil.

## Kural

- Ürün davranışı değişmez. Kalem 5'te ürün çıktısının S8'de bayt eşit kaldığı gösterilir: `s8_esitlik.py` ya da Ghidra'sız yeniden oynatma.
- Ön kayıt gerekmez (ölçüm değil altyapı). Kalem 1'in "önce say" sonucu ilerleme dosyasına yazılır.

## Yazabileceğin dosyalar

- `tests/conftest.py` ve veri bağı yüzünden kalan sınamaların dosyaları (yalnız veri yolunun bulunduğu yer; adlarını listele);
- `scripts/arge/gerikurma/urun_onsoz_olc.py` ve onu çağıran betikler (yalnız açık `--hedef`);
- `scripts/measurement/mutation_specs_p05b.json`;
- `tests/test_source_matcher_core.py` (yalnız işaret) ve gerekirse `pytest.ini` / `pyproject.toml`'daki işaret tanımı;
- `-std` sabitinin bulunduğu dosyalar (yalnız sabitin tanımı ve içe aktarımı; KE3'ün ve EOE1'in dosyalarıysa DOKUNMA, yama bırak `yamalar/ALT__<dosya>.patch`);
- `scripts/arge/kripto/kripto_tanima_olc.py`;
- yeni `docs/arge/2026-11-19_mythos/ALT.md`.

İlerleme dosyan `ALT.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/ALT/`.

## Dokunma

- `karadul/config.py` (yama).
- Ürünün ad / tip / geri kurma mantığı.
- `gerikurma/{kismi_erisim,donusum,bildirim,birim}.py` (KE3), `c_project_builder.py` (EOE1), `c_namer.py` (B2I), `pcode_baslik.py` (NANABS).
- `ANA/`.

## Dönüş mesajı

İlk satır: bağsız worktree'de tam takım kalan sayısı (önce → sonra) ve S8 bayt eşitliği (kalem 5). Sonra kalem kalem durum, commit listesi ve `## Ayak izi`.
