# PK6b — PK-6b: sürüm merdiveninde çapalı kanalın kesinliği (`derleyici_surumu` grubunun tamamlanması + sürüm uzaklığı) — PK-4 bayrağının asıl açılma önkoşulu (kimlik; Opus; yalnız ölçüm)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-2, A-14, A-17, A-42), `docs/arge/2026-11-19_mythos/kimlik/PLAN.md` (§3 PK-4'ün "Ürüne girişi" ve açılma koşulu, PK-6, PK-9; veri tablosu V1–V4, açık sorular A1–A6), **`kimlik/PK-6.md` (tamamı; özellikle "Kapanış" ve `derleyici_surumu` / `mimari` bölümleri) ve `PK-6_on_kayit.md` (hükümler (a)–(e))**, `kimlik/PK-4.md` ("Açılma kararı için öneri"), `kimlik/PK-9.md` ("PK-4 bayrağının açılması için kalan önkoşullar"), `kimlik/BULGULAR.md` §3.5 (coreutils 9.7 ↔ 9.12: 0,826), `scripts/arge/kimlik/{d0_kos,d0_veri,d0_olc,surum_olc}.py`, `scripts/measurement/kimlik_ciftler.py` (`derleyici_surumu`, `mimari` grupları). Dalga 0'ın kayıtları: `~/karadul_olcum/runs/dalga0-2026-11-20/KIMLIK/` (`isler.txt`, `kos.jsonl`, `kosu/`, `olcum/hukum_*`, `capa_kapali.yaml`, `agac_kunyesi.json`; SALT OKUNUR). Veri: `~/karadul_olcum/n2_tabaka/{a,b}/` (Debian 13, Debian 12, Ubuntu 24.04; dbgsym dahil), Debian 13 analizleri `~/karadul_olcum/runs/urun-onarim-a62f15e/debian`.

## Neden

PK-4'ün çapalı başvuru kanalı (`enable_anchored_reference_matching`, kapalı) başvurulu soyulmuş ikilide tam ad kapsamını %7'den %64 – 87'ye çıkarıyor; açılamıyor çünkü (1) kanalın kesinliği sürüm farkıyla düşüyor (coreutils 9.7 ↔ 9.12: 0,826 < 0,909) ve ürün bu uzaklığı ayırt edemiyor; (2) ürünün güven satırları tek programdan (tmux); (3) PLAN'ın açılma koşulu başka programlarda ölçüm istiyor. Dalga 0'da (20 Kasım) PK-6 bu ölçümü başlattı ama `derleyici_surumu` grubunun yalnız **5 / 38 çiftini** koşabildi (Debian 12: coreutils `[`, tree, sqlite3; Ubuntu 24.04: coreutils `[`, tree) ve `mimari` grubunda 2 çift kaldı (`tabA/openssl`, `tabA/zstd`). Kısmi sonuç: havuz `kural` 876 / 31 = 0,966, zayıf yön alt 0,944; Debian 12 alt satırı 0,956 (hat hedefi), Ubuntu 24.04 alt satırı 0,815 (n küçük). PK-9 (7 Aralık) sürüm okuyan modülü ekledi; n = 4'te küçük sürüm numarası farkı kesinliği sıralıyor (yön gösterici).

Bu paket ÜRÜN KODUNA DOKUNMAZ: eksik Ghidra koşularını tamamlar, grubun hükmünü verir ve kesinliği sürüm uzaklığına göre tablolar. Sonuç, PK-4 bayrağının açılma kararının ve güven satırlarının girdisidir (ürün tarafı ayrı paket).

## Ana oturumun hükümleri

1. **Önce küçük sınama (A-42):** bugünkü ürün ağacı (`~/karadul_olcum/urun-6e0d919d`) Dalga 0'ınkinden (`urun-b6aceb9`, artık diskte yok) farklı. Dalga 0'da koşulmuş bir çifti (`tabB12/tree/tree`) yeni ağaçla `capa_kapali.yaml` ayarıyla yeniden koş ve `d0_olc` ölçümünü Dalga 0'ınkiyle karşılaştır. Eşitse (ya da fark yalnız ölçümü etkilemeyen alanlardaysa: hangi alan, yaz) devam; ölçümü değiştiren bir fark varsa DUR, nedenini ayır, bildir.
2. **Eksik koşular:** `derleyici_surumu`'nun kalan 33 çifti (Debian 12 ve Ubuntu 24.04: htop, openssl, zstd, redis-cli, redis-benchmark, tmux, coreutils'in kalan 10 ikilisi; Ubuntu'da ayrıca sqlite3) ve `mimari`'nin 2'si. Sıra Dalga 0'ın `isler.txt`'si gibi genişlik önce (program başına ilk çift, sonra kalanlar), küçükten büyüğe. Her ikili ayrı kuyruk çağrısı (`ghidra_kuyruk.sh PK6b <etiket> …`); süre sınırı. Yeni çıktılar YALNIZ kendi koşu kökünde; Dalga 0'ın kökü salt okunur (sürücünün kökü sabit kodluysa parametreye çevir; gerekirse Dalga 0'ın 5 çiftini APFS klonuyla `cp -c -R` kendi köküne al, ≈ 65 MB).
3. **Grup hükümleri:** `PK-6_on_kayit.md`'nin `derleyici_surumu` ve `mimari` için tanımlı hükümleri, aynı betik ve aynı ölçütle, tam veriyle: havuz ve program düzeyinde `kural` ve `tutucu_v2` kesinliği, Wilson alt (zayıf yön), kapsam; (b) tek taraflı yanlış payı; (d) v2 kapsamı. Kısmi sonuçla (5 çift) karşılaştır: değişen hüküm var mı.
4. **Sürüm uzaklığı (bu paketin yeni sorusu; ön kayıtlı):** çift başına program sürümleri (Debian 12 / Ubuntu 24.04 / Debian 13; dbgsym paket adından ya da `tabaka_veri.json`'dan) ve derleyici sürümleri; sürüm uzaklığının bir ölçüsü (ör. küçük sürüm numarası farkı; tanımı ön kayıtta) ile kesinlik arasındaki ilişki (Spearman; n ve güven aralığıyla); eşik 0,909'un altına düşen çiftlerin ortak özelliği. PK-9'un `kimlik/surum.py`'si bu ikililerin kaçında sürümü okuyabiliyor (bayt girdisi; `surum_olc.py`): ürünün bu uzaklığı bugün ayırt edip edemeyeceğinin ölçüsü.
5. **Güven satırları önerisi:** PK-4'ün `basvuru:dizgi` / `basvuru:yayilim` (sürüm farklı) satırları tek programdan (tmux). Bu paketin verisinden aşama kırılımıyla (dizgi / yayılım) program başına ve havuzlanmış (doğru, ad verilen, Wilson alt) değerleri ver; A-14'ün üç bağımsız program şartını sağlayan satırlar hangileri. Yalnız öneri tablosu: `naming_labels.py`'ye ve kimlik ürün koduna DOKUNMA (istersen yama `yamalar/PK6b__naming_labels.py.patch`, uygulanmaz).
6. Açılma kararı ana oturumun ve Berke'nin: sen yalnız ölçülen hükmü ve "bayrağın açılması için kalanlar" önerini yaz.

## Ön kayıt (yeni koşulardan ÖNCE ayrı commit: `kimlik/PK-6b_on_kayit.md`)

Dalga 0'ın ön kaydı grup hükümleri için bağlayıcıdır (eşik değişmez). Bu pakete özgü: hüküm 1'in eşitlik ölçütü; hüküm 4'ün uzaklık tanımı, beklenen yön ve eşik altı çift sayısı (TAHMİN, aralıklı); hüküm 5'in A-14 satırları için beklenti. Kısmi 5 çiftin sonucu keşiftir; öyle etiketle.

## Yazabileceğin dosyalar

`scripts/arge/kimlik/d0_kos.py`, `d0_veri.py`, `d0_olc.py` (yalnız kök / ağaç / ayar parametresi ve hata onarımı; ölçüm davranışını değiştiren her düzeltme ayrı commit + gerekçe), yeni `scripts/arge/kimlik/merdiven_olc.py`, `scripts/measurement/kimlik_ciftler.py` (yalnız grup tanımında eksik varsa), yeni `tests/test_pk6b_merdiven.py` (yeni betiğin saf hesapları: uzaklık, Wilson, eşleme), yeni `scripts/measurement/mutation_specs_pk6b.json` (≥ 5 mutant), yeni `docs/arge/2026-11-19_mythos/kimlik/PK-6b_on_kayit.md` ve `PK-6b.md`, yama `docs/arge/2026-11-23_dalga1/yamalar/PK6b__naming_labels.py.patch` (isteğe bağlı). Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/PK6b/`.

## Dokunma

`karadul/` (ürün kodunun tamamı: `kimlik/kanal.py`, `kimlik/surum.py`, `naming_labels.py`, `config.py` dahil), öbür paketlerin dosyaları (T-2, T-3, GK-E5b, S-2c bugün çalışıyor), `~/karadul_olcum/runs/dalga0-2026-11-20/` (salt okunur), `n2_tabaka/` (salt okunur), `ANA/`, kilitli setler. Hiçbir hedef ikili çalıştırılmaz; indirme yok (veri diskte; eksik veri varsa "veri yok" yaz).

## Ghidra kuyruğu

Bugün beş paket + ana oturum kuyrukta. Koşuların süresi Dalga 0'da: cat 33 sn, tree 51, htop 81, sqlite3 102, tmux 285 (yük altında); 35 koşu ≈ 60 – 100 dakika saf Ghidra (TAHMİN). Kuyrukta bekleme süresini ilerleme dosyasına yaz. Bekleme sırasında ölçüm betiğini, sürüm envanterini ve hüküm 4'ün tablosunu hazırla (koşu bittikçe çift çift ölç).

## Sert son

**15:45.** Zaman yetmezse en sondaki büyük ikililer eksik kalır: hükümler `--kismi` ile verilir ve "KISMİ n / 38" etiketlenir. Bitirdiysen son satır `## PAKET BİTTİ`.

## Dönüş mesajı

İlk satır: `derleyici_surumu` grubunda koşulan çift n / 38, havuz `kural` kesinliği ve zayıf yön Wilson alt; program başına eşik (0,909) üstü / altı sayısı; sürüm uzaklığı ↔ kesinlik ilişkisinin tek cümlelik hükmü. Ürün sayısı yok (ölçüm araştırma betiğiyle; açıkça yaz). Sonra ORTAK §8'deki kalemler + hüküm 1'in eşitlik sonucu, grup hükümleri (kısmi sonuçla kıyas), sürüm uzaklığı tablosu, `surum.py`'nin okuma kapsamı, güven satırları önerisi, `mimari`'nin son hâli, PK-4 bayrağı için kalanlar.
