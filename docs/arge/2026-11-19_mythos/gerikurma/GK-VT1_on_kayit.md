# GK-VT1 — ön kayıt (ölçümden ÖNCE, ayrı commit)

**Yazıldı:** 2026-11-30 11:3x. Bu dosyadaki beklentiler sonradan değiştirilmez; tutmayan silinmez. Sonuç `GK-VT1.md`'ye yazılır.

**Olasılık hükmü (A-42):** bilinmiyor (dökümün çıktıdaki adlarla ne kadar örtüştüğü hiç ölçülmedi). Bu yüzden önce `debian/coreutils/cat` (süre, kapsam, eşitlik); tutarsa 8 ikili.

## Ölçüm tanımları

- **Kapsam (hüküm 6 b):** ikili başına, çıktının `src/**/*.c` birimlerinde `bildirim.birim_onsozu`'nun `tur="veri"` saydığı adlar (evren `bildirim.evren_kur`; bilinen tip kümesi o çıktının `types.h`'sinden, `tip_kumesi.tip_kumesi`; yani GK-C2'nin K2 kolu). Bir ad dökümde "var" = bir kaydın `ad`'ı ile birebir aynı. Ayrıca ayrı sütun: Ghidra'nın örtüşme öneki (`_` + kayıt adı) ile eşleşen. Sayılar ikili düzeyinde tekil adla verilir.
- **Süre (hüküm 6 a):** `ghidra_status.json` → `adim_sureleri["ghidra.data"]` / Ghidra adımlarının toplamı (aynı sözlükteki bütün adımlar). Yük altında, `uptime` künyeli.
- **Doğruluk (hüküm 6 c):** `tree-2.2.1` kaynağını koşu kökünde Mach-O arm64 olarak derlerim (`/usr/bin/clang -O2 -g`, `dsymutil`); simgesiz kopya `/usr/bin/strip`. Hiçbiri çalıştırılmaz. Gerçek: `.dSYM`'deki DWARF genel değişkenleri (adres, tip zinciri çözülmüş boyut, işaretçi mi). Döküm simgesiz kopyanın ürün koşusundan. Eşleme adresle.
- **Eşitlik (hüküm 6 d):** A kolu (bu worktree, `14dc9d88`, köprü değişmeden) ↔ B kolu (yeni kod) üstünde `static/` altındaki var olan dökümler (`ghidra_functions.json`, `ghidra_types.json`, `symbols.json`, `ghidra_xrefs.json`, `ghidra_strings.json`, `ghidra_call_graph.json`, `ghidra_cfg.json`) ve ham decompile çıktısı (`static/ghidra_output/decompiled/*.c` + `ghidra_decompiled.json`) bayt bayt.

## Beklentiler (sayıyla)

| Kimlik | Beklenti |
|---|---|
| E1 (kapsam, birebir ad) | S8 toplamında çıktıda geçen veri adlarının **≥ %90**'ı dökümde birebir; her ikilide ≥ %80 |
| E2 (kapsam, `_` öneki dahil) | S8 toplamında ≥ %95 |
| E3 (`tanimsiz` payı) | çıktıda geçen ve dökümde bulunan veri adlarının **%50–%80**'i `tanimsiz` (Ghidra veri tipini çoğu yerde bilmez); ana oturumun tahmini "yarısından fazlası" ile aynı yön |
| E4 (boyut biliniyor) | çıktıda geçen ve dökümde bulunan adların %20–%60'ında `boyut` dolu (`tanimsiz` ama tanımlı `undefined4/8` olanlar dahil) |
| E5 (`erisim_genislikleri`) | `tanimsiz` ve boyutu bilinmeyen kayıtların ≥ %50'sinde alan dolu |
| E6 (süre oranı) | her ikilide `ghidra.data` / Ghidra adımları toplamı **< %3**; en yüksek ikili < %5 |
| E7 (doğruluk, boyut) | tree'de DWARF'ta adresi olan genel değişkenlerden dökümde kaydı ve boyutu bilinenlerin **≥ %90**'ında boyut doğru; boyutu bilinmeyen pay %30–%70 |
| E8 (doğruluk, işaretçi) | dökümde `isaretci` / `islev_isaretcisi` denen kayıtların ≥ %95'i DWARF'ta da işaretçi; DWARF'ta işaretçi olan ve dökümde tipi biliniyor olanların ≥ %80'i dökümde işaretçi |

## Kabul (gönderimdeki H1–H5; eşik sonradan değişmez)

- **H1:** eşitlik 8 / 8 (var olan dökümler ve ham decompile çıktısı A ↔ B bayt eşit).
- **H2:** adım belirlenimci: aynı ikili (`debian/coreutils/cat`) iki B koşusunda `ghidra_data.json` bayt eşit.
- **H3:** kapsam ve doğruluk tabloları dolu (8 ikili + tree).
- **H4:** bütçe aşımı (`kesildi`, kayıt listesi boş, `step_errors["data"]`) ve hata yolu (dosya yazılmaz, hata kayda geçer, analiz düşmez) testle.
- **H5:** mutant ≥ 8, hepsi ölür.

## Bu ön kayıttan önce yapılan (ölçüm değil)

- Köprü okundu; A kolu (taban) kuyruğa verildi (köprü değişmeden). Yeni dökümün hiçbir çıktısı görülmedi; çıktıdaki veri adları bu paket için sayılmadı.
