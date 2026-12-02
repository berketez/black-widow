# GKMO1 — GK-MÖ1: Mach-O çıktısında içe aktarılan adın C adıyla yazılması (`_free` → `free`) (A-41, A-42; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-34, A-35, A-41, A-42, A-45, A-46, A-47, A-48), **`docs/arge/2026-11-19_mythos/gerikurma/GK-H0.md` (tamamı; "Mach-O öneki" sınıfı ve sıra önerisi)**, `gerikurma/K1_INCELEME.md` (İ-3: içe aktarılan adda `_X` ↔ `X` aynı sayılmaz), `gerikurma/GK-D3.md` ve `GK-D4.md` (K1'in ürün yolu, saplama çözücüsü), `gerikurma/GK-E2.md` ("mac'te içe aktarılan ad yolu hiç kullanılmadı": `import_thunks` başlıkları), `gerikurma/GK-KT.md` (`imza_tablosu.c_adi`), `karadul/reconstruction/gerikurma/{imza_tablosu,bildirim,karsilastir_komut,yerlestir}.py`, `karadul/reconstruction/c_project_builder.py` (içe aktarım taslakları: `_load_thunk_addresses`, `src/import_thunks/`), `scripts/arge/gerikurma/{baglama_yokla,urun_onsoz_olc,k1_olc,k2_aday_olc}.py`.

## Neden

Mach-O'da C simgesi `free` ikilide `_free` diye durur. Ghidra işlevi `_free` diye adlandırıyor; ürün çıktısı da çağrıyı öyle yazıyor: mac/tmux çıktısında `_free(` 1 152, `_strcmp(` 225, `_strlen(` 147 kez geçiyor. C derleyicisi `_free`'yi `__free` simgesine çevirir: **bağlanmaz**, bağlansa da başka işleve gider. GK-H0'ın ölçümü (ajanın sayısı; ana oturum tabloyu yeniden üretti): mac/tmux'ta çözülmeyen adların 51'i bu sınıf (195 başvuru); kalkarsa bağlanabilir çekirdek 322 → 411 birim. K1 ve K2 de aynı yüzden bu çağrılarda özgün ikilinin içe aktarım yuvasına ulaşamıyor (adaylar saplama adresi üstünden çözülüyor; İ-3'ün ham ad kolu mac'te çalışmıyor).

ELF'te benzeri küçük bir sınıf var: `_` + içe aktarılan veri adı (7 ad; Ghidra'nın erişim genişliği öneki).

## Ana oturumun hükümleri

1. **Önce say (kod değiştirmeden; ön kayıtla):** mac/tmux ürün çıktısında (`ANA/s8_taban_82595172/mac/tmux`) `_` önekli çağrılan / başvurulan adlar: kaçı özgün ikilinin içe aktarım tablosunda `_X` simgesi olarak var (C adı `X`), kaçı programın kendi işlevi (Ghidra adı gerçekten `_x`), kaçı belirsiz. Çakışma: çıktıda hem `_free(` hem `free(` geçen birimler; `X` adının projede başka bir tanımı olan durumlar. Önekli adın nerelerde üretildiği (decompile metni, `import_thunks/` birimleri, başlıklar, ad haritası, `function_index.json`).
2. **Kural (dar):** yalnız **özgün ikilinin içe aktarım tablosunda bulunan** `_X` simgeleri `X` diye yazılır (kaynak: ürünün zaten döktüğü simge / içe aktarım dökümü; `imza_tablosu.c_adi` tek tanım, kopyalama). Programın kendi `_`'li işlevlerine dokunulmaz. `X` projede başka bir şeyin adıysa (çakışma) dönüşüm yapılmaz, sayılır. Biçim Mach-O değilse hiçbir şey değişmez (ELF çıktıları **bayt eşit**).
3. **Nerede:** dönüşümün ürünün hangi adımında yapılacağına sen karar ver ve gerekçesini yaz (aday: proje kurucusunun içe aktarım taslaklarını ve çağrı adlarını yazdığı yer). Bayrak arkasında değil: bu bir hata düzeltmesidir; ama **öntanımda değişen ürün davranışı** olduğu için etkisi tam ölçülür (aşağıda). Ad haritası ve `function_index.json` tutarlı kalmalı (özgün Ghidra adı kayıtta kalır; çıktıdaki C adı ayrı alan). `karadul/config.py`'ye dokunma.
4. **`import_thunks/` birimleri:** içe aktarılan işlevin projede gövdeli bir tanımı olması bağlamada kitaplık adını gölgeler (GK-H0 önerisi 3). Bu pakette yalnız **say ve öner** (taslakların bağlama kümesinden çıkarılması ayrı karar); taslak birimlerinin adlarını da kurala göre düzelt ya da neden düzeltmediğini yaz.
5. **Ölçüm (önce → sonra; mac/tmux; ELF'te bayt eşitlik denetimi 7 / 7):** "sonra" çıktısını en ucuz dürüst yolla üret (yeniden oynatma varsa onunla; yoksa mac/tmux'ı Ghidra kuyruğundan bir kez koş: ≈ 3 dk).
   - derlenebilirlik: K4'te geçen dosya (bugün mac/tmux 609); düşen (tek tek, nedeniyle) / yeni geçen;
   - bağlama: `baglama_yokla.py` ile çözülmeyen ad sınıfları (Mach-O öneki 51 → beklenti 0) ve bağlanabilir çekirdek (322 → ?); `ld -r` yine hatasız;
   - **davranış:** K1 (`bayt_eş`) mac/tmux A kümesinde önce → sonra (bugün `geçti` 253): geriye giden 0; içe aktarılan ad yolunun (İ-3 ham eşitlik) artık kullanılıp kullanılmadığı. K2 Ölçüm 2'nin mac grubunda (100 çift; bugünkü main'in motoru) hüküm dağılımı önce → sonra; yeni `fark_var` çıkarsa DUR ve incele.
   - ad hattı: `naming_map.json` ve çıktıdaki işlev adlarında değişen kayıt sayısı (yalnız içe aktarılanlar değişmeli).
6. **ELF'teki 7 ad** (`_` + içe aktarılan veri): yalnız say ve kuralını öner; bu pakette yazma (önsözün veri eşlemesiyle ilgili: GK-VT2'nin `_` öneki kuralına bak).
7. **A-46 aynen;** K2 damga yazmaz. Ghidra kuyruğu: `~/karadul_olcum/ghidra_kuyruk.sh GKMO1 <etiket> <komut>`; aynı anda en çok bir koşun.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `gerikurma/GK-MO1_on_kayit.md`)

Sayım tablosu ve kuralın tam metni. M1 Mach-O öneki sınıfı 51 → 0 (çakışma yüzünden kalan varsa sayısı). M2 bağlanabilir çekirdek mac/tmux 322 → beklentin (GK-H0'ın üst sınırı 411). M3 K4'te geçen dosya 609 → beklentin; düşen 0. M4 K1 `geçti` geriye giden 0. M5 K2'de yeni `fark_var` 0. M6 ELF çıktıları 7 / 7 bayt eşit. M7 ad haritasında içe aktarılan dışındaki kayıtlarda değişiklik 0. M8 mutant ≥ 8 (kuralın her dalı: içe aktarım tablosu koşulu, çakışma, biçim, tek tanım), hepsi ölür; dokunduğun dosyaya bakan eski mutasyon tanımları yine ölür.

## Yazabileceğin dosyalar

Dönüşümün yapıldığı ürün dosyası (sıra 1'de belirle ve ilerleme dosyana yaz; `karadul/reconstruction/c_project_builder.py` ise yalnız içe aktarım adlarının yazıldığı yer), yeni `tests/test_gk_mo1_macho_onek.py`, yeni `scripts/measurement/mutation_specs_gk_mo1.json`, yeni `scripts/arge/gerikurma/macho_onek_olc.py`, bayatlayan test / mutasyon tanımı (adını yaz), yeni `docs/arge/2026-11-19_mythos/gerikurma/GK-MO1.md` (ilerleme dosyası) ve `GK-MO1_on_kayit.md`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/GKMO1/`. Başka bir ürün dosyasına dokunman gerekiyorsa DUR, yama bırak (`yamalar/GKMO1__<dosya>.patch`) ve yaz.

## Dokunma

`karadul/reconstruction/gerikurma/` (içe aktarılır), `karadul/ghidra/`, `karadul/deobfuscators/`, `karadul/config.py`, `c_project_builder.py`'de `GHIDRA_TYPEDEF_LINES` ve çıktı ağacı düzeni, `scripts/arge/gerikurma/` altındaki var olan betikler, `ANA/`, `GKD/`, `GKH0/`.

## Sıra

1. Sayım + önekli adın üretildiği yerler + dönüşüm noktası kararı. 2. Ön kayıt → commit. 3. Kural + testleri → commit. 4. mac/tmux "sonra" çıktısı; ELF bayt eşitliği (M6). 5. Derlenebilirlik ve bağlama (M1–M3). 6. K1 / K2 (M4, M5), ad hattı (M7). 7. Mutasyon. 8. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: mac/tmux'ta Mach-O öneki sınıfı, bağlanabilir çekirdek ve K4'te geçen dosya önce → sonra; K1 `geçti` önce → sonra; K2 mac dağılımı önce → sonra. Sonra: sayım tablosu, dönüşüm noktası ve gerekçesi, çakışmalar, `import_thunks` sayımı ve önerin, ELF'teki 7 ad için önerin, M1–M8, öntanımda değişen ürün davranışının tam listesi, test / mutant sayıları, commit listesi, koşu kökünün yolu, silinen ara ürünün ve kalan `ozet/`'in boyutu, `## Ayak izi`.
