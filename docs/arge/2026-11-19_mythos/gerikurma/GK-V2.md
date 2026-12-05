# GK-V2 — veri biriminin ürüne bağlanması + saplama birimi (ilerleme)

- Gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKV2.md`; kurallar ORTAK_D1 §13; tasarım `GK-V0_VERI_TASARIM.md`; ön kayıt `GK-V2_on_kayit.md` (`ee43915c`, ölçümden önce).
- Taban: worktree `716ae688`'den `git merge --ff-only main` → `bf54afaf` (12:59). `import karadul` worktree'yi gösteriyor.
- Dal `worktree-agent-a55f40bde0063bbc5`; worktree `/Users/apple/Black_Widow/.claude/worktrees/agent-a55f40bde0063bbc5`.
- Girdi (salt okunur) `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_46847c4f/` (`BITTI` 13:02). Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKV2/`.
- Sabit ürün ağacı (bu dalın ürünü): `~/karadul_olcum/urun-8b8e193c` (`git worktree add --detach`, altı veri bağı `urun-46847c4f`'deki gibi, `GKV2__config.py.patch` `patch -p1` ile). Silinmedi.
- Sert son 15:30.

## Çıktı biçimi ve kurallar (kod; ön kayıt §1–§4 ile aynı, iki sapma aşağıda)

- Bayrak `analysis.geri_kurma_veri = "kapali"` (öntanım) | `"bolum"`; yalnız `analysis.geri_kurma != "kapali"` iken etkili. Adım alanı `getattr` ile okur; bilinmeyen değer `birim.yaz`'dan ÖNCE `ValueError` (adım `hata`, yarım ağaç yok). `config.py` yaması `docs/arge/2026-11-23_dalga1/yamalar/GKV2__config.py.patch` (`git apply --check` geçiyor; worktree'ye uygulanmadı).
- Tek yol: `geri_kurma.agaci_yaz(proje, statik, ham, ayar, veri)` (adımın `run`'ı ve Ghidra'sız yeniden oynatma bunu çağırır). Bayrak `bolum`'da `veri_hazirla` (yazmadan içerik) → `birim.yaz(…, ek_kayitlar, ek_bolum)` → `veri_yaz` (yalnız `geri_kurma/veri/`).
- Çıktı: `geri_kurma/veri/veri.c` (`veri_birimi.kaynak`), `veri_haritasi.json` (`json.dumps(…, sort_keys=True, indent=1)`), `eksik_islev.c` (saplama); `compile_commands.json`'ın SONUNA iki kayıt `["clang", "--target=<üçlü>", "-std=c11", "-Iinclude", "-c", "geri_kurma/veri/<dosya>"]` (birimlerle aynı hedef ve bayraklar, önsöz `-include`'u yok); `geri_kurma.json`'da yeni üst düzey bölüm `"veri"`.
- Özgün ikili yalnız `raw/` içinden: `static/universal_slice.json`'un dilimi, sonra `raw/target_info.json`'daki ad (yalnız dosya adı; mutlak yol ve sembolik bağ kullanılmaz). Yoksa "atlandı: özgün ikili yok".
- Büyük ikili kapısı: taşınan, sıfır olmayan bölümlerin baytı > 64 MiB → "atlandı: veri büyük". Öz denetim temiz değilse "atlandı: öz denetim temiz değil" (hata sınıfları kayıtta). Biçim bilinmiyorsa iki birim de "atlandı: biçim bilinmiyor". Saplama birimi veri biriminden bağımsız yazılır (veri atlansa da).
- **Saplama kümesinin kuralı** (`gerikurma/saplama.py`, saf): `function_index.json`'daki her işlev, içe aktarım taslağı hariç (taslak = `grup == "import_thunks"` ya da `yol_kaynagi == "taslak"`); ad `ad`, yoksa `birim`; geçersiz C belirteci sayılır, saplama almaz; aynı ad tek saplama; ada göre sıralı. Biçim: `__attribute__((weak)) void kx_<n>(void) __asm__("<simge>"); void kx_<n>(void) { __builtin_trap(); }` (simge `veri_birimi.c_adi_simge`; Mach-O `_` öneki). Taslak birimleri **bağlama dışı işaretlenir** (`"veri"."saplama"."baglama_disi"`: yalnız taslak işlev taşıyan birim dosyaları), derleme kayıtları silinmez.
- Sayaçlar: `geri_kurma.json` → `"veri"`: `durum`, `ozgun_ikili` (ad + sha256), `bayt_siniri`, `oz_denetim`, `sayaclar` (bölüm, sıfır bölüm, bayt, yuva, hedef sınıfı, içe aktarılan simge, takma ad kod / döküm, taşınmayan neden başına, kapsam dışı, `veri_bayti`), `saplama` (saplama, taslak işlev, geçersiz ad, bağlama dışı liste ve sayısı, karışık birim), `not` (saplamalı), `modul_surumleri` (`veri_birimi.py`, `saplama.py`). `sure_sn` yazılmaz. Adım sayaçları: `geri_kurma_veri`, `geri_kurma_veri_{bolum,bayt,yuva,takma_ad,tasinmayan_ad}`, `geri_kurma_saplama` (ayrı satır), `geri_kurma_baglama_disi`.
- **Ön kayıttan iki sapma (ölçümden önce fark edilmedi, kodda böyle):** (1) `veri_birimi.py` / `saplama.py`'nin sha256'sı üst düzey `modul_surumleri`'ne değil `"veri"."modul_surumleri"`'ne yazıldı: bayrak açık ↔ kapalı farkı ön kayıttakinden DAR (üst düzey kayıt `"veri"` dışında bayt eşit). (2) Adım sayaçlarında `geri_kurma_veri_dokumu` GK-M1'in var olan sayacı; GK-V2'nin sayaçları onunla ad öneki paylaşıyor (çakışma yok).

## İlk satır (PLAN §0): ürünün kendi çıktısı ↔ ölçüm kolu

**Ürünün kendi çıktısı (S8; ürünün yazdığı `compile_commands.json` komutlarıyla `-c` derlenen nesneler + ürünün yazdığı `veri.c` / `eksik_islev.c` nesnesi; `nm` sayımı):**

| Basamak | derlenen birim | çözülmeyen adresli veri adı: kapalı → açık | toplam çözülmeyen ad: kapalı → yalnız veri → **saplamalı** | ürünün yazdığı saplama | saplamada KALAN işlev (başvurulan) | çift tanım (güçlü) |
|---|---|---|---|---|---|---|
| `onsoz` | 1 945 | **193 → 0** | **674** → 1 699 → **432** | 7 103 | **1 267** | 0 |
| `donusum` | 2 869 | **423 → 0** | **1 362** → 1 911 → **508** | 7 103 | **1 403** | 0 |

"Kapalı" = aynı birim nesneleri, veri ve saplama nesnesi yok (bayrak `geri_kurma_veri=kapali`'nin çıktısı; birimler iki kipte bayt eşit, W2). Saplamalı sonra kalan çözülmeyen adların sınıfı: `onsoz` içe aktarım 417, ELF'te `_` + içe aktarılan ad 13, diğer 2; `donusum` 484 / 22 / 2. mac/tmux'ta kalan 232'nin 232'si içe aktarım (GOT'un içe aktarılan simgeleri).

**Ölçüm kolu, bugünkü tabanda yeniden ölçüldü** (GK-H0'ın K4 kolu, main kodu `urun-46847c4f`'ten `baglama_yokla.py olc`, 13:29–13:33, 1 913 nesne; üstüne ürünün yazdığı `veri.o` ve `eksik_islev.o`; `ozet/kol_saplama_sayim.json`): adresli veri adı **192 → 0**; toplam **677** → 1 704 → **432**; saplamada kalan **1 272**. 3 Aralık'ın sayım senaryosu (GK-V0) 192 → 0; 677 → 1 711 → 439; saplama 1 272: önce sayıları ve saplamada kalan birebir; "veriyle" ve "saplamalı" 7 düşük, çünkü ürünün veri birimi dökümdeki 120 adlı kaydın takma adını da taşıyor (GK-V1 öntanımı `adli`; GK-V0'ın yoklamasında yoktu).

**Fark (ürün − kol), bugünkü taban, `onsoz`:** birim nesnesi +32 (1 945 − 1 913: ürünün önsözünde GK-G1'in P-code başlığı var, kolun K4'ünde yok), adresli veri adı önce +1, toplam önce −3, yalnız veri −5, **saplamalı 0 (432 = 432)**, saplamada kalan −5 (1 267 − 1 272: ürünün fazladan derlediği birimlerin işlevi saplamadan çıkıyor).

Veri birimi kaynağı ölçüm kolununkiyle (GK-V1'in `veri_birimi_olc.py` üretimi) **8 / 8 bayt eşit**, haritası da 8 / 8 (iki basamakta).

## Ön kaydın hükmü (W1–W13)

Ana yol Ghidra'sız yeniden oynatma: S8 tabanının APFS klonunda adımın kendi işlevi (`agaci_yaz`), ikili başına ayrı süreç (`veri_baglama_olc.py yeniden`; künye `commit e0b1fd78`, betik sha256 `52f031ae…`). Eski kod (`--veri yok`) = sabit ürün ağacı `urun-46847c4f`'in `birim.yaz`'ı. A-42: önce `cat` + `tree` (13:13–13:14; sayılar GK-V0'ınkiyle birebir: cat 44 → 20, saplama 3; tree 50 → 20, saplama 34), sonra S8 (13:15–13:29, `uptime` 11,6 → 18,1 / 14 çekirdek; yük altında).

| | Ölçüt | Beklenti | Ölçülen | Hüküm |
|---|---|---|---|---|
| W1 | bayrak kapalı bayt eşit | fark 0; 8 / 8 | `geri_kurma=kapali` (gerçek ürün koşusu, `cat`, `tree` ↔ S8 tabanı; `baglama_olc.py agac`): rapor dışı her dosya bayt eşit, `src/`, `include/`, ad hattı eşit; gürültü dışı tek fark tree'nin raporunda `bsim_shadow_total` 50 ↔ 31 (taze `KARADUL_CACHE_DIR`: tabanda tree'den önce 2 ikili BSim'e girmişti, bende 1; adım bu kipte hiç çalışmıyor). `onsoz` / `donusum` + `geri_kurma_veri=kapali` (yeniden oynatma, eski kod ↔ bu dal): **8 / 8 + 8 / 8**: `geri_kurma/**` bayt eşit; `compile_commands.json` `directory` dışında eşit; `geri_kurma.json`'da tek fark `modul_surumleri`'nin `birim.py` satırı (GK-M2'deki gibi, her `birim.py` değişikliğinde olur) | **tuttu** (iki belirtilen gürültüyle) |
| W2 | açık: okunan çıktı bayt eşit, fark yalnız veri | 8 / 8 her basamakta | **8 / 8 + 8 / 8**: fark yalnız `geri_kurma/veri/` (3 dosya), `compile_commands.json`'ın sonundaki iki kayıt (ortak önek eşit) ve `geri_kurma.json`'ın `"veri"` bölümü (öbür alanlar, `modul_surumleri` dahil, bayt eşit); `src/`, `include/`, ad haritaları eşit. Gerçek ürün koşusu (`onsoz`+`bolum`, `cat`, `tree` ↔ S8 tabanı): `src/`, `include/`, ad hattı eşit; README (dosya sayısı, `geri_kurma/` satırı) ve rapor sayaçları dışında fark yok | **tuttu** |
| W3 | ürünün komutlarıyla iki birim `-c` derlenir | 8 / 8 | `veri.c` 8 / 8, `eksik_islev.c` 8 / 8, iki basamakta (16 / 16 nesne; korumalı düzende, `-o` eklenerek) | **tuttu** |
| W4 | (a) bayt / işaretçi / takma ad | %100; koddaki ad TAHMİN 2 460–2 490 | bayt **724 879 / 724 879**, işaretçi **13 481 / 13 481**, koddaki ad **2 473 / 2 473**, döküm adı **120 / 120**; bölüm nesnesi 35 / 35 (iki basamakta aynı nesne) | **tuttu** |
| W5 | çözülmeyen adresli veri adı → 0 | `onsoz` TAHMİN 185–200 → 0; `donusum` TAHMİN 230–330 → 0 | `onsoz` **193 → 0**; `donusum` **423 → 0** | `onsoz` **tuttu**; `donusum` "→ 0" tuttu, "önce" aralığı **tutmadı** (423 > 330; dönüşümle derlenen birimler daha çok veri adına başvuruyor, en çok tree 26 → 106) |
| W6 | çift tanım (güçlü) | 0 | 0 / 0 (iki basamakta); saplama ile güçlü tanımın çakıştığı ad (= gerçek tanımı olan saplama) `onsoz` 1 944, `donusum` 2 868 | **tuttu** |
| W7 | toplam çözülmeyen ad | `onsoz` önce TAHMİN 660–720, sonra 400–480; `donusum` önce TAHMİN 750–1 000, sonra 420–540 | `onsoz` **674 → 432**; `donusum` **1 362 → 508** | `onsoz` **tuttu** (ikisi); `donusum` sonra **tuttu**, önce **tutmadı** (1 362 > 1 000) |
| W8 | saplamada kalan işlev | `onsoz` 1 250–1 300; `donusum` 1 100–1 400; ürünün yazdığı saplama TAHMİN 8 000–9 500 | `onsoz` **1 267**; `donusum` **1 403**; ürünün yazdığı **7 103** | `onsoz` **tuttu**; `donusum` **tutmadı** (3 fazla); saplama sayısı **tutmadı** (7 103 < 8 000: taslak dışı işlev sayısını önceden saymadım, aralık tahmindi) |
| W9 | bağlanabilir çekirdek (saplama SAYILMAZ) | önce TAHMİN 1 230–1 330; sonra ≥ önce, +100–200 | `onsoz` **1 380 → 1 554** (+174); `donusum` **1 511 → 1 770** (+259). Saplamalı (bilgi için, saplama çözülmüş sayılırsa) 1 868 / 2 720 | önce aralığı **tutmadı** (1 380 > 1 330); "düşmez" ve +100–200 (`onsoz`) **tuttu** |
| W10 | (a') Mach-O `ld -r` + (a) | çıkış 0; %100 | mac/tmux, birimler + veri + saplama (`onsoz` 624 nesne, `donusum` 1 106): **çıkış 0**, stderr boş; birleşik nesnede bayt 248 723 / 248 723, işaretçi 6 225 / 6 225, koddaki ad 709 / 709, döküm adı 13 / 13; tanımsız 232 (hepsi içe aktarım; adresli veri adı 0); zayıf kalan dış tanım 1 966 / 1 484 (= saplamada kalan, başvurulsun başvurulmasın) | **tuttu** |
| W11 | `-dead_strip`'li `ld -r` | TAHMİN çıkış 0, kayıp yok | **çıkış 1**: `ld: -r and -dead_strip cannot be used together` (Apple `ld`, iki basamakta). `-dead_strip` yalnız son bağlamada anlamlı; son bağlama (çalıştırılabilir dosya) bu paketin kuralı dışında (hüküm 9) → takma adların ölü kod ayıklamasında korunup korunmadığı **ölçülmedi** | **tutmadı** (beklenti yanlıştı; bulgu) |
| W12 | öz denetim; süre; belirlenimcilik; Ghidra'sız ↔ ürün | 8 / 8; ikili başına TAHMİN 0,1–3 sn, mac/tmux ≤ 6 sn; bellek eki ≤ 150 MB; bayt eşit | öz denetim **8 / 8 temiz** (iki basamakta). Adımın eklediği iş (`veri_hazirla` + `veri_yaz`, 3 tekrarın en kısası, `ozet/s8/sure.json`): cat 0,009 sn … zstd 0,215, mac/tmux 0,209 sn; S8 toplamı ≈ 0,76 sn (yük altında). Bellek: ikili başına süreç tepe belleği kapalı ↔ açık en çok +25 MB (`donusum` mac/tmux 240,2 → 264,8 MB). İki koşu (`onsoz`, ayrı süreç): `geri_kurma/` 8 / 8 bayt eşit (`compile_commands.json` yalnız `directory`). Gerçek ürün koşusu ↔ yeniden oynatma: `onsoz` cat, tree **bayt eşit** (`veri/` 3 dosya, `"veri"` bölümü, son iki kayıt, okunan çıktı); `donusum`: aşağıda | öz denetim, bellek, belirlenimcilik **tuttu**; süre üst sınırı tuttu, alt sınırı **tutmadı** (beklenenden hızlı: cat 0,009 < 0,1) |
| W13 | mutant ≥ 12, hepsi ölür; eski tanımlar | — | `gk_v2` **28 / 28** (ilk koşuda 27 / 28: `gkv2_saplama_taslak_grup_dislanmaz` yaşadı; sınama verisinde her `import_thunks` kaydı aynı zamanda `yol_kaynagi=taslak` idi; yalnız grup işaretli kayıt eklendi, yeniden 28 / 28). Dokunulan dosyalara bakan eski tanımlar: `gk_m1` **18 / 18**, `gk_g1` **26 / 26**, `gk_m2` **24 / 24**; bayatlayan `find` yok. Her koşudan sonra `git status` temiz | **tuttu** |

### Büyük ikili kapısı: ölçek kestirimi (TAHMİN; eşik değişmedi)

S8'de bayt başına üretim: mac/tmux 298 523 veri baytı → 0,209 sn ve 2,41 MB üretilen metin (≈ 0,7 µs ve ≈ 8 bayt / veri baytı). 64 MiB'a doğrusal kestirim: **TAHMİN 40–70 sn ve 0,5–0,6 GB kaynak**; Python'da metin kurulurken tepe bellek **TAHMİN 1,5–3 GB** (ölçülmedi: S8'in en büyüğü 0,3 MB). Bu kestirim tutarsa 64 MiB ürün adımı için yüksek: bulgu, eşik bu pakette değişmedi; `.incbin` (baytı dosyadan alma) yolu ya da daha düşük eşik ana oturumun kararı.

### Saplama birimi ayrıntısı

- Ürünün yazdığı saplama S8'de 7 103; nesnede `nm` ile zayıf dış tanım 7 103 / 7 103 (ELF `W`; Mach-O `nm -m` "weak external").
- Zayıf tanım gerçek tanıma yenik düşüyor (kendi iki satırlık C; `ozet/zayif_sinamasi.txt`): ELF nesnesinde saplama `W`, gerçek tanım `T` (ELF bağlayıcısı yok: bağlanarak **ölçülmedi**); Mach-O `ld -r` iki sırada da çıkış 0, birleşik nesnede `_f` "external" (zayıf değil) ve tuzak komutu (`brk`) 0.
- Bağlama dışı birim (yalnız taslak işlev taşıyan): S8'de ikili başına 1–5 dosya; karışık birim 0. Derlenen bağlama dışı birim 0 (taslak birimler bugün önsözle de derlenmiyor; GK-H0'ın bulgusu).
- Saplamalı sonra kalan "diğer" 2 ad (sqlite3 1, htop 1): içe aktarım tablosunda da adresli veri adı kalıbında da olmayan ad; adı ayrıntıda (koşu kökü), sınıflanmadı.

### Gerçek ürün koşuları (Ghidra kuyruğu `GKV2`; A-42 küçük sınama)

- Sabit ürün ağacı `~/karadul_olcum/urun-8b8e193c` (commit `8b8e193c` + `GKV2__config.py.patch`, `patch -p1`); `urun_kos.py --paralel 1`, cwd = koşu dizini, bayrak o dizindeki `karadul.yaml`'dan; betik `ozet/urun_kos.sh`. Üç kol: `kapali` (yaml yok), `onsoz`+`bolum`, `donusum`+`bolum`; ikililer `cat`, `tree`.
- Künye (üç kolda da): `commit 8b8e193c`, kirli yalnız `karadul/config.py` (yama), **`isci_koku.isci` = `/Users/apple/karadul_olcum/urun-8b8e193c/karadul/__init__.py`** (bu dalın ürün ağacı; worktree'nin kendisi değil, çünkü bayrak yamalı `config.py` ister), `silinen` None. Hepsi `cikis=0`.
- Adım süresi (`kosu.log`, `reconstruct.geri_kurma bitti`): `onsoz`+`bolum` cat 0,161 sn, tree 0,281 sn; `donusum`+`bolum` cat 2,067 sn (dönüşümün tanı derlemeleri dahil).
- Rapor sayaçları (cat, `onsoz`+`bolum`): `geri_kurma_veri: calisti`, bölüm 4, bayt 3 871, yuva 37, takma ad 70, taşınmayan ad 0, **`geri_kurma_saplama` 107**, bağlama dışı 2.

(Kalan bölümler aşağıda.)
