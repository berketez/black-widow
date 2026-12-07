# PK-4c — eski `BinaryDiffer` yolunun `_` önekli adları + `olc()` öntanımı (ilerleme)

Gönderim metni: `docs/arge/2026-11-23_dalga1/gonderim/PK4c.md`. Ajan: Opus 5.5. Başlangıç 2026-12-07 08:55 (taban main
`e40ab619`, `git merge --ff-only main`; ürün kodu `21583a47` + PK-9 `kanal.py` yaması `d3d7d788`). Sert son 11:30.
Ön kayıt: `kimlik/PK-4c_on_kayit.md` (`8cb7bb6e`, ölçümden önce).
Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/PK4c/` (özetler ve betikler `ozet/`; yalnız sayı, ad listesi yok).

## Durum

| Kalem | Durum | Commit |
|---|---|---|
| 1 okuma | bitti | — |
| 2 hüküm 1 sayımı (keşif) | Debian tmux, sort bitti; htop, Mac tmux kuyrukta | — |
| 3 ön kayıt | bitti | `8cb7bb6e` |
| 4 onarım + testler | bitti | `16b4fd2b` |
| 5 küçük sınama | sort (htop başvurusu kuyrukta olduğu için; aşağıda) — kuyrukta | — |
| 6 Debian tmux, htop, Mac tmux | kuyrukta | — |
| 7 başvurusuz bayt eşitliği | kod gereği + birim sınaması; S8 yeniden koşusu zaman kalırsa | — |
| 8 hüküm 6 | kod bitti (`69802ac0`); S8 sayımı bekliyor | `69802ac0` |
| 9 mutasyon | bitti: 14 / 14 öldü | `9a2b6e44` |
| 10 tam takım | bekliyor | — |

## Koşu düzeni

- "Önce" kolu `B`: sabit ürün ağacı `~/karadul_olcum/urun-21583a47` (main'in ürün kodu; PK-9'un `kanal.py` yaması bayrak
  kapalıyken çalışmayan yol). "Sonra" kolu `S`: dalın ürünü `git archive 16b4fd2b` → `~/karadul_olcum/urun-16b4fd2b`
  + altı veri bağı (`urun-21583a47`'deki gibi; git deposu değil, `isci_koku` künyesi alınmadı).
- Komut PK-4 / PK-4b ile aynı biçim (`ozet/betik/kol_kos.sh`): `python -m karadul analyze <girdi> --skip-dynamic
  --config <kol>/karadul.yaml` (`reference_binary` + `enable_anchored_reference_matching: false`), cwd koşu dizini,
  `PYTHONPATH` ürün ağacı, `PYTHONHASHSEED=0`, koşuya özel `KARADUL_CACHE_DIR`, `ghidra_kuyruk.sh PK4c`.
- Başvurular "düz" düzende (`ozet/betik/basvuru_hazirla.sh`): sembollü Mac tmux 3.8 kalıcı girdi kökünden
  (`kimlik_girdi_v2/ek/macsym/tmux`), GCC htop 3.5.3 ve Homebrew gsort 9.12 `--stage static` ile yeniden (PK-4'ünkiler
  silinmişti): üçü de ince arm64 Mach-O (`cf fa ed fe`).
- Ölçüm `scripts/arge/kimlik/onek_olc.py` (ürünün kendi çıktısı: `urun_olc.harita_oku(…, "son")` + `degerlendir_elf`).

## Hüküm 1 — keşif (kod değişmeden; "önce" kolu)

Debian tmux ← Mac tmux (`ozet/olcum/onek_B_ara.json`): kodda `_` önekli ad **100, doğru 0** (hepsi kanal
`birlestirici:bindiff_string_refs`); biçim düzeyinde doğru 94 (PK-4b ile aynı). Toplam ad verilen / doğru / nüfusta doğru
264 / 146 / 136. Harita ↔ kod uyuşmazlığı 3 / 3 (PK-4b'nin c_namer sınıfı). Debian sort ← gsort: 5 önekli, 0 doğru,
5 biçim doğru; toplam 15 / 9 / 7.

**Önek hangi adımda giriyor:** başvurunun Ghidra adında (Mac tmux başvurusunun 2 810 işlevinden 2 793'ü `_` önekli).
`BinaryDiffer.transfer_names_with_confidence` adı dönüştürmeden verir (kod okuması), `_config_source` yöntem kapısından
geçeni yazar, birleştirici uygular: ilk yinelemenin kararlarında `bindiff` kaynaklı 100 karar, 100'ü uygulanmış, 100'ü
`_` önekli. Kanıt satırları (79) da özgün `_` önekli adı taşıyor (78). İkinci yinelemenin c_namer haritası bu
anahtarlara öneksiz ad yazıyor ama anahtar artık kodda yok (PK-4b'nin "harita ↔ kod" sınıfı). Onarımın yeri: kapıdan
geçen adlar ile `bindiff_confidence_map` arası (`_config_source`).

**Mach-O hedef (S8 mac/tmux, ürünün adları):** S8 tabanında (`ANA/s8_taban_21583a47`) ürünün `FUN_` anahtarlı 236 adının
236'sı öneksiz; `urun_olc` Mac GT'sini öneksize indirip karşılaştırır. Yani Mach-O hedefte de koddaki doğru yazım C
adıdır; kural hedefin biçimine bağlı değil. (mac/tmux ← Mac tmux başvurulu koşusu kuyrukta.)

## Hüküm 6 — `olc()` öntanımı ve haritayı okuyan betikler (`69802ac0`)

- **Seçim: "çağıranlara açık parametre".** Betikler `olc()`'u değil `haritayi_oku`'yu doğrudan çağırıyordu; `olc()`'un
  öntanımını `son` yapmak onları düzeltmezdi. Yeni `urun_olc.harita_oku(kosu, harita="son")` tek giriş noktası; beş betik
  (`scripts/arge/olcu/{taban_dok,catisma}.py`, `scripts/arge/olgu/olgu_tablosu.py`, `scripts/measurement/ustveri_olc.py`
  `urun`, `scripts/measurement/ustveri_urun.py` `urun`) `--harita` seçeneğiyle okur, **öntanım `son`**; `ilk` eski
  davranış. Eski ürün ağacında (`harita_oku` yok) `son` istenirse betik durur (sessizce eskiye düşmez).
- **`olc()`'un kitaplık öntanımı `ilk` kaldı:** denendi, `son` yapılınca `tests/test_urun_olc.py`'nin 9 sınaması ve
  `tests/test_olcum_araci_d0.py::test_urun_olc_bitmislik_ozeti` kırılıyor (sentetik köklerde yalnız ilk harita var).
  `test_urun_olc.py` bu paketin dosya listesinde değil; CLI öntanımı zaten `son` (PK-4b). Ana oturum isterse öntanım
  değişikliği o dosyanın yamasıyla birlikte yapılır (ayrı küçük iş).
- `ustveri_urun.urun`'un `nufusta_dogru.c_namer` alanı `son`da koda giden BÜTÜN adları sayar (alan adı tarihsel;
  docstring'de yazılı).
- Değişen sınama yok (öntanımı değişen işlevlerin sınaması yoktu); `tests/test_pk4c_onek.py`'ye 4 sınama eklendi.
- **S8 sayımı (B10; `ANA/s8_taban_21583a47`, sekiz ikili, `ozet/olcum/s8_{son,ilk}.json`):** `ilk` 505 ad / 399 doğru /
  nüfusta doğru 363 → `son` **492 / 386 / 363**: ad verilen ve doğru **−13**, nüfusta doğru **0 fark**. Fark sınıfı tek:
  `yalniz_ilk` 13 (PK-4b'nin `entry` / `_FINI_0` sınıfı, `46847c4f` tabanıyla aynı sayı). **B10 tuttu.** Yani bu
  betiklerin geçmiş çıktılarında, birleştiricisiz kollarda tam ad kapsamı değişmez; ad verilen ve doğru Debian ikilisi
  başına 1–2 eksilir. Birleştirici kararı olan (başvurulu) kollarda betikler artık koda giden adı görür (geçmiş yeniden
  ölçülmedi).
