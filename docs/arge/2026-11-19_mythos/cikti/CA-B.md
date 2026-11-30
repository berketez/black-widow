# ÇA-B — dizin dosyası her düzende (ilerleme)

Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/CAB.md`; tanım `cikti/CIKTI_AGACI_TASARIM.md` §9.2; girdi sözleşmesi `cikti/CA-A.md` "ÇA-B için notlar"; bugünün koşulları `ORTAK_D1.md` §10. Sert son 2026-11-30 12:20.

## Ortam

- Dal `worktree-agent-a2e563e2bb4c3ad4e`; başlangıçta HEAD `98462fd7` idi, `git merge --ff-only 1d90a683` ile tabana gelindi.
- `PYTHONPATH=$PWD python -c "import karadul; print(karadul.__file__)"` → worktree'nin `karadul/__init__.py`'si. Bütün koşular worktree kökünden `PYTHONPATH=$PWD`, `PYTHONDONTWRITEBYTECODE=1`, `/opt/anaconda3/bin/python`.
- Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/CAB/`. Ghidra yok, ikili çalıştırılmadı, ağ yok, model çağrısı yok.

## Kalemler

| # | Kalem | Durum | Commit |
|---|---|---|---|
| 1 | Ön kayıt (`on_kayit_CA_B.md`) | yazıldı | `f12caeff` |
| 2a | Okuyucu: `cikti_agaci.koken_kayitlari_kur` (saf) + `c_project_builder._read_name_records` (dosya okuma) | bitti | `1e8aa80f` (çekirdek), `3a9b2806` (kurucu) |
| 2b | Dizin yazımı (`_build_function_index`), `_check_placement` dizin denetimi, iki sayaç | bitti | `3a9b2806` |
| 2c | Testler (`tests/test_ca_b_dizin.py`, 23) + ölçüm betiği (`scripts/measurement/dizin_olc.py`) + CA-A saflık testi yaması | bitti | `e5930fda` |
| 3 | Küçük sınama (cat) | bitti: H1 / H2 / H4 tuttu; H5 TAHMİN'i TUTMADI (2; neden ayrıldı, aşağıda) | (bu commit) |
| 4 | 8 + Ollama (H1–H5) | sürüyor | |
| 5 | Mutasyon | | |
| 6 | Tam takım | | |

## Taban yeniden oynatması (kod değişmeden önce; 10:34)

`dizin_olc.py oynat --kol taban` taban commit'inin (`1d90a683`) ürün koduyla (ürün dosyalarında `git status` temizken) koşuldu: dokuz girdinin dokuzunda kurulum başarılı, `functions_total` = ANA raporundaki `project_functions_total` (cat 296, sort 625, tree 250, sqlite3 1 144, htop 1 148, debian/tmux 2 588, zstd 1 444, mac/tmux 2 821, Ollama 13 688). Süre: Ollama 14,9 sn, S8 toplam ≈ 10 sn (yük altında: `uptime` 5,11 → 5,95). Çıktı `CAB/taban/<anahtar>/proje`, sonuçlar `CAB/ozet/oynat_taban.json`.

Yöntem notu: iki kol da AYNI çalışma yoluna (`CAB/oynat/<anahtar>/proje`) kurulup kendi dizinine taşınıyor; böylece mutlak yol taşıyan `compile_commands.json` ve `.vscode/c_cpp_properties.json` kollar arasında aynı ve "bilinen fark" listesi gerekmiyor.

## Kalem 3 — küçük sınama (A-42; `debian/coreutils/cat`, 10:3x)

| Beklenti (ön kayıt) | Ölçülen | Hüküm |
|---|---|---|
| taban ↔ sonra yalnız `function_index.json` farkı | 137 ↔ 138 dosya; değişen 0, yalnız tabanda 0, yalnız sonrada `function_index.json` | tuttu |
| dizinde işlev 296 = `functions_total` | 296 = 296; `dosya` dolu 296, `null` 0 | tuttu |
| her kaydın dosyası diskte, başlık tutuyor | diskte olmayan 0, başlığı tutmayan 0 | tuttu |
| çekirdekle çapraz denetim | `agac_oku` 296 adres; yolu farklı 0; sayım farkı yok | tuttu |
| `ad_kodda_yok` 0 (TAHMİN) | **2** (uygun etiketli 0) | **TUTMADI** |

**`ad_kodda_yok` = 2'nin nedeni (ayrıldı):** iki kayıt da c_namer'ın `doğrulanmadı` etiketli, `on_ad:elf_onyuk` kanallı adı: `00103340` → `_start` (birimin kodundaki tanım `entry`, `src/main.c`) ve `0010340c` → `__do_global_dtors_aux` (koddaki tanım `_FINI_0`). Ghidra bu iki işleve decompile anında ad vermiş; c_namer'ın `FUN_<adres>` anahtarlı kaydı koda hiç uygulanmamış. Ürünün biçimleyicisi de aynı iki kaydı `out/naming_map.json` `candidates`'e `not_in_code` gerekçesiyle koyuyor. Yani denetim doğru çalışıyor; ön kayıttaki TAHMİN uygun olmayan (eşik altı / `doğrulanmadı`) kayıtları hesaba katmamıştı (ÇA-A'nın köken kıyası yalnız uygun kümeyi karşılaştırmıştı). Uygun etiketli kayıtlarda `ad_kodda_yok` 0. Beklenti silinmedi.

**Büyük ölçüme geçme kararı:** H1–H4'ün küçük sınaması tuttu; H5'in sapması kuraldan değil tahminden ve nedeni ölçümle gösterildi (biçimleyiciyle aynı iki adres). Büyük ölçüm H5'i sayı olarak ölçecek; ek olarak her girdide `ad_kodda_yok` adresleri biçimleyicinin `not_in_code` adresleriyle karşılaştırılıyor (`dizin_olc.py` `bicimleyici_kiyasi`).
