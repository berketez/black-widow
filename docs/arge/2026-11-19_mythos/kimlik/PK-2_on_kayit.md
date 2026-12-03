# PK-2 ön kaydı (ölçümden ÖNCE; 2026-12-03 08:5x)

Plan: `kimlik/PLAN.md` §3 "PK-2". Gönderim: `docs/arge/2026-11-23_dalga1/gonderim/PK2.md`. Taban main `95966047`.
Bu belge eşdeğerlik ölçümünden ve ürün modülünün kodundan önce commit'lenir. Tutmayan beklenti silinmez, eşik
sonradan değişmez.

## 1. Plan metni (aynen)

> PK-2 ön kaydı. Taşıma paketidir; davranış değişmez. Beklenen: `A/esdegerlik.py` farkı 12 grupta × 4 noktada 0;
> tmux kural 2 276 doğru / 158 yanlış, kural_v2 2 566 / 172; htop kural 515 / 16, kural_v2 583 / 19;
> coreutils içi kural 1 026 / 13; `derleyici` kural 3 908 / 38, tutucu_v2 4 170 / 26; `iyilestirme_o0` kural
> 3 547 / 110. Fark çıkarsa taşıma hatasıdır; araştırma betiği değiştirilmez.

## 2. Girdi envanteri (gönderim hüküm 1–2; ölçümden önce, yalnız yüklenebilirlik ve GT sayısı)

Araştırma yükleyicisi (`scripts/arge/kimlik/veri.py`, değiştirilmeden) her kimliği yükleyebiliyor mu
(`PK2/ozet/envanter_yokla.py`). Silinen kökler (`runs/arge-2026-11-19/kimlik`, `runs/onarim-2026-11-18`) yerine bu
paketin kökü kullanılır: modül sabitleri (`veri.CIKTI`, `veri.ONARIM18`, `veri.MAC_VERI`) eşdeğerlik betiğinde
çalışma anında yönlendirilir; araştırma betiklerine dokunulmaz. `MAC_VERI` = ana deponun `workspaces/olcum_mac`'ı
(salt okunur; worktree'ye bağ gerekmedi).

| Grup | Girdi | Durum | Not |
|---|---|---|---|
| `kesif_htop` | `urun-onarim-a62f15e` (Debian + Mac htop) | yerinde | turun aynı girdisi |
| `sinama_tmux` | `urun-onarim-a62f15e` (Debian + Mac tmux) | yerinde | aynı girdi |
| `sinama_cu_ic` | `urun-onarim-a62f15e` coreutils (22 ikili) | yerinde | aynı girdi |
| `surum` | coreutils + `aday-f893d72` korpus 9.4 | yerinde | aynı girdi |
| `derleme` | `aday-f893d72` korpus (Debian ↔ Ubuntu 9.4) | yerinde | aynı girdi |
| `sinama_cu_mac` | `macgnu/{gcat,gsort,gmktemp}` (onarim-2026-11-18 P-S3 / P-S3b) | **yeniden üretildi** | Homebrew coreutils 9.12_1 kopyası, `/usr/bin/strip`, GT özgün `nm`'den (`PK2/ozet/hazirla_cu.py`); gcat GT 137 fonksiyon / 125 program (P-S3.md ile aynı sayı); özgünün sha256'sı kayıtlı değildi → aynı ikili olduğu DOĞRULANAMAZ. Koşu bugünkü ağaçla, `--stage static` (özgün: eski kuşak ağaç, tam koşu) |
| `derleyici`, `derleyici_htop`, `surum_gcc`, `iyilestirme_o3`, `iyilestirme_o0` | `macgcc/{tmux,htop,tmuxO3,tmuxO0}` | **yeniden üretildi** | `derle_gcc.sh` + `derle_gcc_duzey.sh`'in kopyası (`PK2/ozet/derle.sh`; yalnız çıktı kökü farklı): GCC 16, aynı kaynak ağaçları; GT `macho_measure.py prepare`: tmux 2 422, htop 597, `-O0` 3 265, `-O3` 2 335 fonksiyon (BULGULAR §3.6 / §3.8 ile aynı sayı). Derleme yolu farklı olduğu için ikililer bayt düzeyinde özgünle aynı DEĞİL |
| `sembollu` | `macsym/tmux` (Mac tmux 3.8 sembollü özgün) + `debian/tmux` + `macgcc/tmux` | **yeniden üretildi** | özgün ikili ana deponun `workspaces/olcum_mac/corpus/tmux/orig/tmux`'ında (sha256 GT ile denetlenir) |

- Yeniden üretim bedeli: derleme 1 dk 3 sn (dört ikili); disk TAHMİN < 1 GB; Ghidra kuyruğu 8 koşu, `--stage static`,
  sabit ürün ağacı `~/karadul_olcum/urun-716ae688` (`a62f15e` ağacı yok; `kos_kuyruk.sh`'in kopyası
  `PK2/ozet/kos.sh`, `kos_cu.sh`; `urun_kos.py` yalnız S8 / 119 anahtarlarını koşuyor, keyfi ikili almıyor).
  macgcc/htop koşusu 27 sn (küçük sınama; yükleyici 638 fonksiyon, nüfus 582 → `derleyici_htop` iki yön nüfusu
  597 + 582 = 1 179, BULGULAR §3.6 ile aynı).
- **12 grubun 12'si ölçülecek** (ölçümden önce hepsinin girdisi ya yerinde ya üretiliyor; üretim başarısız olan grup
  "girdi yok" diye yazılır).

## 3. Beklentiler ve hükümler

| # | Beklenti | Tuttu sayılır |
|---|---|---|
| E1 (asıl kabul) | Ürün modülünün eşlemesi (q → r, aşama, tur) araştırma betiğininkiyle aynı küme; her grup × dört nokta (`kural`, `tutucu`, `kural_v2`, `tutucu_v2`) × iki yön; ayrıca kapıda kalan aday listesi ve ad ailesi kümesi | fark 0, 12 grupta |
| E2 (türetilen sayılar, girdisi değişmeyen gruplar) | `sinama_tmux` kural 2 276 / 158, kural_v2 2 566 / 172; `kesif_htop` kural 515 / 16, kural_v2 583 / 19; `sinama_cu_ic` kural 1 026 / 13; `surum` kural 481 / 26; `derleme` kural 119 / 23 | BULGULAR ile birebir |
| E3 (türetilen sayılar, yeniden üretilen gruplar) | `derleyici` kural 3 908 / 38, tutucu_v2 4 170 / 26; `iyilestirme_o0` kural 3 547 / 110; `derleyici_htop`, `surum_gcc`, `iyilestirme_o3`, `sembollu`, `sinama_cu_mac` raporlanır | birebir aynıysa "aynı"; farklıysa neden ayrılır: E1 farkı 0 iken fark **girdiden** (yeni derleme + bugünkü ağaç + `--stage static`), taşımadan değil. Eşik yok |
| E4 ("bilinen ad" ölçütü) | Ürünün `_feedback_naming_candidates._is_unnamed`'i ile ölçümdeki `function_f1.is_generic_name` dört çalışma alanında (Debian / Mac htop ve tmux) aynı "bilinen" kümesini VERMEZ (`_INIT_` / `_FINI_` / `entry` biçimleri ürün tanımında jenerik değil). Ölçüldü (`PK2/ozet/bilinen_denetim.txt`, bu kayıttan önce): fark 3 / 0 / 4 / 1 fonksiyon, hepsi "ürün tanımında bilinen, ölçüm tanımında jenerik" yönünde | plan gereği ölçümdeki tanım esas alınır: `olgu.py` kendi `jenerik_ad` işlevini taşır (ürün kodu ölçüm betiğini içe aktaramaz); sınama işlevin `function_f1.is_generic_name` ile aynı sonucu verdiğini gösterir |
| E5 (ÖK-4a) | `karadul/reconstruction/tarif/veri_sozcukleri.py` main'de YOK; `grep -rn "R_AARCH64_RELATIVE\|chained" karadul` main'de bir yuva okuyucusu buluyor: `karadul/reconstruction/gerikurma/goruntu.py` (GK-E2). Yuva listesi oradan alınır (konumlamalar, `Duzeltme.ad` boş); ikinci okuyucu yazılmaz. Ölçüldü (bu kayıttan önce, `PK2/ozet/yuva_denetim.py`): yedi ikilide (Debian htop, tmux, cat, korpus cat; Mac htop, tmux; GCC htop) (yuva, hedef) kümesi lief okuyucusununkiyle aynı (1 512, 1 250, 4 267, 5 993, 45, 45, 1 248; fark 0) | E1'in v2 noktalarında farkın 0 olması bu seçimin yeterliğini de sınar |
| E6 (belirlenimcilik) | `PYTHONHASHSEED` 0 ve 1 ile ürün modülünün çıktısı aynı (en az `kesif_htop` ve `sinama_tmux`, dört nokta) | fark 0 |
| E7 (mutasyon) | plan m1–m6 + en az 4 ek; hepsi ölür | ≥ 10 / ≥ 10 |
| E8 (ürüne giriş yok) | hiçbir ürün akışı yeni modülleri içe aktarmaz; `kimlik/__init__.py`'ye yalnız dışa aktarım satırı | `grep` ile gösterilir |

Fark E1'de çıkarsa taşıma hatasıdır: ürün modülü düzeltilir, araştırma betiği değiştirilmez.
