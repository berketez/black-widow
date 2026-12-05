# GK-V2 — ön kayıt (ölçümden ÖNCE; PLAN G-3; A-41, A-42, A-50)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKV2.md`; tasarım `GK-V0_VERI_TASARIM.md` (§3.2 saplama birimi, §3.6 çıktı ağacı, §4 doğrulayıcı, §8 riskler); modül `GK-V1.md`. Taban main `bf54afaf` (ürün kodu `46847c4f`'deki gibi). Girdi (salt okunur) `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_46847c4f/`; sabit ürün ağacı `~/karadul_olcum/urun-46847c4f`. Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKV2/`.

Bu belge kod yazılmadan ve hiçbir ölçüm yapılmadan yazıldı (5 Aralık 13:3x). Aşağıdaki beklentilerin "önce" sayıları 3 Aralık tabanının (`716ae688`, GK-V0 ölçüm kolu, önsöz basamağı, 1 913 birim) sayılarıdır; bugünkü tabanda ve iki basamakta (`onsoz`, `donusum`) YENİDEN ölçülecek. Tutmayan beklenti silinmez.

## 1. Çıktı biçimi (hüküm 1, 4, 5)

Bayrak açıkken (`analysis.geri_kurma != "kapali"` VE `analysis.geri_kurma_veri == "bolum"`) `geri_kurma` adımı, `birim.yaz`'ın yazdığı ağaca ek olarak:

| Dosya | İçerik | Ne zaman yazılır |
|---|---|---|
| `geri_kurma/veri/veri.c` | `veri_birimi.kaynak(plan)` (GK-V1; değişmeden) | özgün ikili bulundu, veri baytı eşiğin altında, `oz_denetim` temiz |
| `geri_kurma/veri/veri_haritasi.json` | `veri_birimi.harita(plan)`, `json.dumps(…, ensure_ascii=False, sort_keys=True, indent=1) + "\n"` (GK-V1 notu 3) | `veri.c` ile birlikte |
| `geri_kurma/veri/eksik_islev.c` | saplama birimi (§2) | `function_index.json` okunabiliyor ve biçim (ELF / Mach-O) biliniyor; veri biriminden BAĞIMSIZ (veri atlansa da yazılır) |
| `geri_kurma/compile_commands.json` | birim kayıtlarından SONRA en çok iki kayıt: önce `veri.c`, sonra `eksik_islev.c` (yalnız yazılan dosya için) | yukarıdaki gibi |
| `geri_kurma/geri_kurma.json` | yeni üst düzey bölüm `"veri"` (§4) | bayrak açıkken her durumda (atlansa da, nedeniyle) |

- Derleme kaydı: `["clang", "--target=<üçlü>", "-std=c11", "-Iinclude", "-c", "geri_kurma/veri/<dosya>"]`, `directory` = proje kökü. Birimlerle aynı hedef üçlüsü ve bayraklar (`derleme_argumanlari`'nın gövdesi), iki `-include` YOK (veri ve saplama birimi önsöz almaz; `types.h`'a ihtiyaçları yok).
- `src/`, `include/`, ad haritaları, birim önsözleri ve birim kayıtları DEĞİŞMEZ. Bayrak açık ↔ kapalı (aynı `geri_kurma` değerinde) farkı yalnız `geri_kurma/veri/`, `compile_commands.json`'ın sonundaki iki kayıt ve `geri_kurma.json`'ın `"veri"` bölümü + `modul_surumleri`'ne eklenen iki satır (`veri_birimi.py`, `saplama.py`).
- Özgün ikili: yalnız çalışma alanından. Sıra: `static/universal_slice.json`'un seçtiği dilim (`raw/<ad>`), sonra `raw/target_info.json`'daki ad (`raw/<ad>`); `target_info.json`'daki mutlak yol (çalışma alanı dışı) KULLANILMAZ. Bulunamazsa `"durum": "atlandı: özgün ikili yok"`.
- Büyük ikili kapısı (hüküm 6): taşınan, sıfır OLMAYAN bölümlerin bayt toplamı (`sum(b.boy for b in plan.bolumler if b.sinif != S_SIFIR)`) **64 MiB**'ı aşarsa `"atlandı: veri büyük"`. Gerekçe: üretilen kaynak S8'de veri baytının ≈ 7 katı (GK-V0 §2.3); 64 MiB → TAHMİN 350–450 MB `veri.c`. S8'in en büyüğü 0,25 MB (mac/tmux): eşik S8'den ≈ 260 kat uzak, S8'i etkilemez. Eşiğin doğru olup olmadığı S8'de ÖLÇÜLEMEZ; ölçümde bayt başına süre ve bellek yazılır, 64 MiB'a ölçek kestirimi "TAHMİN" etiketiyle verilir. Kestirim adımın kabul edilemez olduğunu gösterirse bulgu olarak yazılır, eşik bu paket içinde DEĞİŞMEZ.
- Öz denetim (hüküm 4): `veri_birimi.oz_denetim(plan)`'ın sonucu `"veri"."oz_denetim"`'e yazılır; `temiz` değilse `veri.c` ve harita yazılmaz, `"durum": "atlandı: öz denetim temiz değil"`, hata sınıfları kayıtta. (GK-V1 notu 1'in "taşınmayan hedefli yuvada kısmi yaz" önerisi uygulanmadı: gönderimin hükmü 4 açık.)
- Bilinmeyen `geri_kurma_veri` değeri: adım `hata` (ValueError), `birim.yaz`'dan ÖNCE denetlenir (yarım ağaç yazılmaz).

## 2. Saplama kümesinin kuralı (hüküm 3)

- Yeni saf modül `karadul/reconstruction/gerikurma/saplama.py`: süreç başlatmaz, dosya yazmaz, ikili okumaz.
- **Küme:** `function_index.json`'daki her işlev kaydı; **içe aktarım taslağı** olanlar hariç. Taslak = `grup == "import_thunks"` YA DA `yol_kaynagi == "taslak"` (GK-V0'ın sayım senaryosunun kuralı, `ozet/saplama_sayim.py`). Ad = `ad`, yoksa `birim` (veri biriminin işlev başı adıyla aynı kural, `veri_birimi.islev_adlari`); geçerli C belirteci olmayan ad sayılır, saplama almaz. Aynı ad iki kayıtta: tek saplama. Sıra: ada göre.
- Küme derleme sonucuna bağlı DEĞİL (A-50: ürün nesne derlemez): bütün taslak dışı program işlevleri saplama alır.
- **Biçim:** her ad için
  ```c
  __attribute__((weak)) void kx_<n>(void) __asm__("<simge adı>");
  void kx_<n>(void) { __builtin_trap(); }
  ```
  `<simge adı>` = `veri_birimi.c_adi_simge(ad, biçim)` (Mach-O'da `_` öneki). C tarafında ad YAZILMAZ, simge `__asm__` etiketiyle verilir: saplama birimi `types.h` / önsöz almadığı için `main`, derleyicinin yerleşik işlevleri (`memcpy`, `abort` …) ya da Ghidra'nın verdiği başka adlarla tip çakışması ve "yerleşik işlevin uyumsuz yeniden bildirimi" tanısı doğmaz. Veri birimi işlevlere `extern void <ad>();` ile başvuruyor; nesne dosyasındaki simge iki tarafta aynı.
- **İçe aktarım taslakları bağlama kümesinden çıkarılır (GK-H0 önerisi 3): "bağlama dışı" işaretlenir, derleme kaydı SİLİNMEZ.** Gerekçe: kayıt silinirse bayrak açık ↔ kapalı farkı `compile_commands.json`'ın birim kayıtlarına da yayılır (W2'nin "fark yalnız iki kayıt" ölçütü bozulur) ve taslak birimlerin sözdizimi denetimi (B1) kaybolur. İşaret `geri_kurma.json` → `"veri"."saplama"."baglama_disi"` listesinde: YALNIZ taslak işlev taşıyan birim dosyaları (`function_index.json`'ın `dosya` alanı, sıralı). Hem taslak hem taslak dışı işlev taşıyan dosya listeye girmez, ayrıca sayılır. Ölçüm betiği bağlama sayımında bu listeyi dışlar.
- Ölçümde doğrulanacak (kendi yazdığım iki satırlık C ile; hiçbir şey çalıştırılmaz, yalnız simge çizelgesi): (i) ELF nesnesinde saplama `nm`'de zayıf (`W`); (ii) Mach-O'da `ld -r` güçlü + zayıf iki sırada da güçlü olanı tutar, çıkış 0, çift tanım iletisi yok. ELF'te bağlayıcı yok: ELF'te "zayıf yenik düşer" yalnız simge türünden çıkarsanır, **bağlanarak ölçülmez**.

## 3. Bayrak

- Alan adı `analysis.geri_kurma_veri: str = "kapali"` (öntanım) | `"bolum"`; tasarım §3.6'nın önerisi, daha iyi önerim yok (`geri_kurma`'ya yeni değer eklemek GK-M2'nin değerleriyle çarpışır; `"bolum"` V-A'nın "bölüm nesnesi" temsilini adlandırır, V-B gelirse yeni değer eklenebilir).
- `config.py`'ye dokunulmaz: yama `docs/arge/2026-11-23_dalga1/yamalar/GKV2__config.py.patch`; adım alanı `getattr` ile okur (yamasız config'de `kapali`).

## 4. Rapor sayaçları (hüküm 5)

`geri_kurma.json` → `"veri"`: `surum`, `durum`, `ozgun_ikili` (dosya adı + sha256), `bayt_siniri`, `oz_denetim`, `sayaclar` (taşınan bölüm / sıfır bölüm / bayt / yuva / takma ad (kod, döküm) / içe aktarılan simge / hedef sınıfı / taşınmayan ad neden başına / kapsam dışı sınıflar), `saplama` (`saplama` sayısı, `taslak_islev`, `gecersiz_ad`, `baglama_disi` listesi ve sayısı, `karisik_birim`), `not` ("saplama sayısı bağlanan işlev değildir; bağlama sayımı saplamalıdır"). `sure_sn` YAZILMAZ (iki koşu bayt eşit).
Adım sayaçları (`ctx.stats`, rapora geçer): `geri_kurma_veri` (durum), `geri_kurma_veri_bolum`, `_bayt`, `_yuva`, `_takma_ad`, `_tasinmayan_ad`, `geri_kurma_saplama` (ayrı satır), `geri_kurma_baglama_disi`.

## 5. Ölçütler ve beklentiler (S8; gönderimin W1–W13'ü)

Ölçüm sırası (A-42): önce `cat` ve `tree`, sonra S8. Ana yol Ghidra'sız yeniden oynatma: S8 tabanının APFS klonunda (`out/src` + çalışma alanı `static/`, `raw/`) adımın KENDİ işlevi (`geri_kurma.py`'deki üretim işlevi; adımın `run`'ı da onu çağırır). Gerçek ürün koşusu (Ghidra kuyruğu, `urun-<hash>` ağacı + `patch -p1` ile config yaması) `cat` ve `tree`'de; yeniden oynatmayla bayt eşitliği gösterilir. Nesne derlemesi ölçüm betiğinde (`scripts/arge/gerikurma/veri_baglama_olc.py`): ürünün `compile_commands.json` komutları, `-c` korunur, `-o <koşu kökü>` eklenir, korumalı düzende (`cift_kumesi.korumali`; ağ kapalı, yazma yalnız koşu köküne). Derleyici `/usr/bin/clang`. Birimler: ürünün kendi komutuyla `-fsyntax-only` geçen birimler (basamak `onsoz` ve `donusum` ayrı ayrı) `-c` ile derlenir.

| | Ölçüt | Beklenti |
|---|---|---|
| W1 | Bayrak kapalı bayt eşit: `geri_kurma=kapali` (gerçek koşu `cat`, `tree` ↔ taban; gürültü maskesiyle); `geri_kurma=onsoz`/`donusum` + `geri_kurma_veri=kapali` (yeniden oynatma, ürün `46847c4f` kodu ↔ bu dal; 8 ikili × 2 basamak) | fark 0; 8 / 8 her basamakta |
| W2 | Bayrak açık (`onsoz` ve `donusum` ayrı): `src/`, `include/`, ad haritaları, önsözler, birim kayıtları bayt eşit; fark yalnız `veri/`, iki kayıt, `"veri"` bölümü ve `modul_surumleri`'nin iki satırı | 8 / 8 her basamakta |
| W3 | Ürünün komutlarıyla `veri.c` ve `eksik_islev.c` `-c` derlenir | 8 / 8 (16 / 16 nesne; basamaktan bağımsız) |
| W4 | (a) derlenen `veri.o` ↔ özgün: bayt / işaretçi / takma ad (GK-V1'in doğrulayıcısı) | 724 879 / 724 879; 13 481 / 13 481; koddaki ad 2 473 / 2 473 + döküm adı 120 / 120. Veri birimi decompile metnine bağlı olduğu için bugünkü tabanda koddaki ad sayısı değişebilir: pay %100 beklenir, sayı TAHMİN 2 460–2 490 |
| W5 | (b) çözülmeyen adresli veri adı (birimler → birimler + veri + saplama) | `onsoz`: TAHMİN 185–200 → 0; `donusum`: TAHMİN 230–330 → 0 |
| W6 | (b) çift tanım (yalnız GÜÇLÜ tanımlar sayılır; zayıf saplama + güçlü tanım çift değildir) | 0 (iki basamakta); ayrıca güçlü tanım ile saplamanın çakıştığı ad sayısı yazılır (= saplamadan çıkan, gerçek tanımı olan) |
| W7 | (b) toplam çözülmeyen ad, önce → saplamalı sonra | `onsoz`: önce TAHMİN 660–720 → sonra 400–480 (dispatch; GK-V0 sayım senaryosu 439); `donusum`: önce TAHMİN 750–1 000 → sonra TAHMİN 420–540 (kalan: içe aktarım, Mach-O öneki, `_` + içe aktarılan veri; birim arttıkça içe aktarım başvurusu artar) |
| W8 | Saplamada kalan işlev (başvurulan, güçlü tanımı bağlamada yok) | `onsoz`: TAHMİN 1 250–1 300 (dispatch); `donusum`: TAHMİN 1 100–1 400. Ürünün yazdığı saplama sayısı (bütün taslak dışı işlevler) ayrı satır: TAHMİN S8 8 000–9 500 |
| W9 | Bağlanabilir çekirdek (GK-H0 tanımı: birim kümesi; çözülür = içe aktarım ∪ kümede tanımlı; saplama SAYILMAZ). "Sonra" kolunda veri nesnesinin tanımladığı adlar da çözülür sayılır (veri nesnesinin kendi işlev başvuruları çekirdek koşulu değildir; bu yüzden "sonra" çekirdeği bir üst sınırdır) | önce: bugünkü tabanda ölç (GK-H0'ın 82595172 sayısı 1 210 / 1 807; 1 945 birimde TAHMİN 1 230–1 330); sonra ≥ önce (düşmez), TAHMİN +100–+200 (GK-H0'ın D8 senaryosu +152). `donusum` için aynı kural, sayı önce ölçülür |
| W10 | (a') Mach-O: `/usr/bin/ld -r` (birimler + veri + saplama) çıkış 0; birleşik nesnede (a) yine %100 | evet; 248 723 / 248 723, 6 225 / 6 225, takma ad %100 (her iki basamak) |
| W11 | `-dead_strip`'li `ld -r` | TAHMİN: çıkış 0; `-r` kipinde bütün dış simgeler kök sayıldığı için hiçbir takma ad, bölüm nesnesi ya da saplama atılmaz; (a) yine %100. Tutmazsa (takma ad ya da bayt kaybı) bulgu olarak yazılır. Çıktı çalıştırılmaz |
| W12 | Öz denetim temiz; süre; belirlenimcilik; Ghidra'sız yeniden üretim | öz denetim 8 / 8; adımın eklediği süre ikili başına TAHMİN 0,1–3 sn, mac/tmux ≤ 6 sn, tepe bellek eki ≤ 150 MB (yük altında); iki koşu `geri_kurma/veri/` bayt eşit 8 / 8; gerçek ürün koşusu ↔ yeniden oynatma `cat`, `tree` bayt eşit |
| W13 | Mutant ≥ 12 (bayrak kapısı, yol, saplama kümesi, taslak dışlama, sayaçlar, büyük ikili kapısı), hepsi ölür; `mutation_specs_gk_m1.json` (ve dokunulan dosyaya bakan öbür eski tanımlar) yine ölür | — |

Ek ölçüm (beklentisiz sayım): GK-V1 notu 2'nin bölüm sınırı simgesine benzeyen döküm adı; ELF'te bağlayıcı olmadığı için **ölçülmez**, yalnız sayılır.

## 6. Sınırlar (önceden yazılı)

- Ürün nesne derlemez, bağlamaz, hiçbir şey çalıştırmaz (A-23, A-46, A-50). Bağlama sayımı nesne simge çizelgesinden (`/usr/bin/nm -P`); gerçek bağlayıcı yalnız Mach-O'da `ld -r`. ELF'te bağlayıcı yok.
- "Bağlanıyor" sayıları saplamalıdır: saplamada kalan işlev sayısı her yerde ayrı satırdır.
- `ad_bagi_olc.py` sayımı gerekmez: paket decompile metnini ve ad kanallarının girdisini değiştirmiyor (W2 bunu bayt düzeyinde gösterir).
