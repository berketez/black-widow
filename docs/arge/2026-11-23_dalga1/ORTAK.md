# Ortak brif (güncel; 2026-12-11, oturum 14 kapanışı)

Bu dosya ajanların okuduğu TEK ortak briftir. `ORTAK_D0.md` ve on dört ekli `ORTAK_D1.md`'nin bugün geçerli olan kuralları burada birleştirildi; eskileri `arsiv/` altında durur ve okunmaz. Kural değişirse bu dosya düzenlenir, ek yazılmaz.

Bağlayıcılık sırası (çelişkide üstteki geçerli): `docs/arge/2026-11-19_mythos/KARARLAR.md` → bu brif → gönderim metnin (`docs/arge/2026-11-23_dalga1/gonderim/<PAKET>.md`) → hat planı → ajan tanımın.

## 1. Bu oturum

- Taban: main'in bu dosyanın commit'lendiği andaki ucu. Ürün kodu ve testler `3ed445a5`'deki gibidir (11 Aralık oturum 14'te main'e giren PK6c, B2I2, BLR, F1 dahil; sonrası yalnız belge). **Tam takım:** 14 753 geçti / 78 atlandı / 0 kaldı (638 sn; 161 seçilmedi; başlangıçta yük 2,4).
- Aynı anda en çok **3** ajan (Berke, 11 Aralık oturum 14): bir büyük paket Mythos ajanında, orta paketler Opus'ta. Ana oturumun doğrulama koşuları da çalışır (paket adı `ANA`).
- İş listesi: `IS_LISTESI.md`. Durum ve bugünkü kayıt: `DURUM.md`. Karar A-51: ad / analiz doğruluğu, kimlik hattı ve geri kurma yuvaları paylaşır.

## 2. Ortam

- Kendi worktree'nde çalışırsın. Dalında commit yokken ilk iş `git merge --ff-only main` (sonra `git log --oneline -1` = `git rev-parse main`). Olmuyorsa DUR ve bildir; rebase / merge yapma.
- **Devam paketi** (önceki ajan yarıda kaldıysa; gönderim metni söyler): `git merge --ff-only main`'den sonra gönderim metnindeki aralıkla önceki ajanın commit'lerini kendi dalına al: `git cherry-pick <taban>..<eski dal>` (sıra korunur). Çakışma çıkarsa `git cherry-pick --abort`, DUR ve bildir. Eski worktree'ye ve eski dala YAZMA (salt okunur). Önceki ajanın ilerleme dosyasını aynı dosyada sürdür: başına "Devam (oturum 12)" bölümü ekle. Önceki ajanın bitmemiş iddiası hipotezdir: kodunu oku, ilgili testleri ve mutasyon takımını kendi dalında yeniden koş, sonra üstüne kur.
- Komutlar worktree kökünden `python -m …`; Python `/opt/anaconda3/bin/python`; `PYTHONDONTWRITEBYTECODE=1`. `python -c "import karadul; print(karadul.__file__)"` worktree yolunu göstermeli.
- Ana ağaca (`/Users/apple/Black_Widow`) YAZMA; belgeleri oradan okuyabilirsin.
- Paket kurma, ağa çıkma, `codex` / `gemini` / başka model CLI'ı çağırma, alt ajan açma YASAK.
- Hiçbir hedef ikili çalıştırılmaz. PATH'te conda araçları önde: her yerde `/usr/bin/{otool,nm,lipo,strip,strings}` tam yolu.
- Kabuk zsh: komutu ya da listeyi değişkende tutma (`${=VAR}` ya da fonksiyon).
- Makine: Apple M4 Max, 14 çekirdek, 36 GB bellek; yük yüksek olabilir. Eşzamanlı derleme / test işi ajan başına en çok 4; uzun ölçümün süresini `uptime` künyesiyle ve "yük altında" etiketiyle yaz. Gündüz süre kabulü yapılmaz.
- Scratchpad bütün ajanlar arasında ORTAKTIR: geçici dosyalarını (tam takım günlüğü dahil) yalnız kendi koşu kökünde tut (§7). Ortak bir dosya adından sonuç okuma.
- **Worktree veri bağları (9 Aralık, ALT):** bağ kurmak gerekmez: veri eksikse `tests/conftest.py` `KARADUL_SIG_DATA_DIR`'ı ana ağaca ayarlar (bağsız worktree'de tam takım 0 kalan). Yalnız node sınamalarını (48) koşmak istersen `scripts/node_modules` bağını ana ağaçtaki aynı ada kur. Bağ kurduysan **iş bitince SİLME** (`rm` / `unlink` / `git clean` yok): izlenmeyen dosya olarak bırak, `## Ayak izi`'ne tek satır yaz. Silme komutu izin onayında takılır.

## 3. Dosya sahipliği ve yamalar

- Yalnız gönderim metnindeki "Yazabileceğin dosyalar"a yazarsın. Listende olmayan bir dosyada değişiklik gerekiyorsa DEĞİŞTİRME: `docs/arge/2026-11-23_dalga1/yamalar/<PAKET>__<dosya_adı>.patch` olarak yama bırak (kendi dalında commit'li), gerekçesini ilerleme dosyana yaz. Ana oturum uygular.
- **`karadul/config.py`'ye kimse yazmaz (A-19).** Yeni alan için yama bırakırsın; yamayı kendi ağacına UYGULAMAZSIN (`git apply` ve Edit yok). Uygulanabilirliği `git apply --check <yama>` ile gösterirsin. Kodun alanı `getattr(…, öntanım)` ile okur; testlerin alan yokken de var iken de çalışır (yedek öntanım yolu ayrıca sınanır: S-1'in dersi). Tam takım yamasız koşulur.
- Eski mutasyon tanım dosyalarında yalnız kendi dokunduğun ürün dosyasına bakan mutantın `find` / `replace` metnini düzelt; başka paketin dosyasına bakan mutanta dokunma, bildir.
- Süreç havuzu açan yeni kod `**havuz_baslatici(...)` kullanır (`karadul/core/paket_koku.py`; işçi ana deponun kodunu yüklemesin).

## 4. Commit, ön kayıt, mutasyon, tam takım

- **Commit:** kendi dalında, iş kalemi başına bir tane. Dosyalar adıyla stage (`git add -A` / `git add .` yok), `git diff --cached --name-only` ile doğrula. Türkçe `Kategori: başlık`; gövdede sorun → onarım → doğrulama. `Co-Authored-By` satırı YOK. push / merge / rebase YOK.
- **Ön kayıt** ölçümden ÖNCE ayrı commit; hash'i ilerleme dosyasında ve dönüş mesajında. Tutmayan beklenti silinmez, eşik sonradan değişmez. Keşif sayımı ön kayıttan önce yapılabilir; öyle etiketlenir.
- **Mutasyon:** `PYTHONDONTWRITEBYTECODE=1 python scripts/mutation_probe.py --spec scripts/measurement/mutation_specs_<ad>.json`. `find` metni dosyada tekil, `replace` farklı uzunlukta; aynı worktree'de eşzamanlı mutasyon koşusu yok; bitince `git diff` temiz.
- **Tam takım** sonda bir kez: `PYTHONDONTWRITEBYTECODE=1 python -m pytest -q -p no:cacheprovider`. Kalan test varsa senin değişikliğinden mi değil mi ayır.

## 5. Ölçüm kuralları

- **Önce küçük sınama (A-42):** 15 dakikadan uzun sürecek her ölçümden önce aynı ölçümü en küçük gerçek girdide koş (`cat`, `tree`, tek ikili ya da 100 işlevlik tohumlu örneklem). Tutmuyorsa büyüğünü KOŞMA: bulguyu yaz, nedenini ayır, gerekiyorsa dön. Küçük sınama kabul hükmünün yerine geçmez.
- **Önce say:** kod değişmeden, bugünkü tabanda sorunun büyüklüğünü ve hangi adımın yaptığını ölç. Önceki ajandan devralınan teşhis hipotezdir.
- **Ürünün kendi çıktısında ölç (A-17, A-27):** dönüş mesajının ilk satırı İKİ sayı taşır: ürünün kendi çıktısıyla (bayrak kapalı → paketin bayrağı açık) ve ölçüm koluyla. Bir kural "main'de" sayılmak için saf modül + ürüne bağlanması ister. Ölçüm kolları `urun_onsoz_olc.py … --hedef urun` ile koşulur.
- **Ad hattı kapısı:** decompile metnini ya da ad kanallarının girdisini değiştiren paket, taban ↔ kol `scripts/arge/gerikurma/ad_bagi_olc.py` sayımını (değişen işlev adı, yeni kanal ateşlemesi, doğru → yanlış) dönüş mesajında verir.
- **Yeni davranış bayrak arkasında, öntanımda kapalı;** bayrak kapalıyken ürün çıktısı bayt eşit (S8'in sekiz ikilisi; araç `scripts/arge/hiz/s8_esitlik.py`).
- **İki ölçüt ayrı tutulur:** isabet (DWARF / kaynak) ve derlenebilirlik birbirinin yerine geçmez ("doğru ama kırıyor": T-1).
- **Sahte veri yok:** veri yoksa "veri yok / ölçülmedi" yazılır; 0 ya da boş yazılmaz; tahmin "TAHMİN" etiketli ve aralıklı. Ölçülen ↔ çıkarsanan ayrımını raporda koru.
- Çıktı kökünü silen / üstüne yazan her ölçüm betiği, çıktı kökünün girdi kökünden (S8 tabanı, `ANA/`) farklı ve onun dışında olduğunu denetler.
- Bunları kendi değişikliğine bağlama: taze `KARADUL_CACHE_DIR` ile koşulan ilk ikilide BSim sorgusu atlanır (`bsim_status: atlandi`); BSim önbelleği koşu sırasına bağlı küçük sayaç farkı verir (`bsim_shadow_total`).

## 6. Ghidra kuyruğu ve ürün koşusu

- İki yuva. Ghidra başlatan her komut (`python -m karadul analyze`, `scripts/measurement/urun_kos.py`, pyghidra kullanan her betik) sarmalayıcıyla çalışır:

  `~/karadul_olcum/ghidra_kuyruk.sh <PAKET> <etiket> <komut> [arg ...]`

  Sıra tutar (ilk gelen ilk girer); kayıt `~/karadul_olcum/ghidra_kuyruk.log`. Her ikiliyi ayrı çağrıyla sar; kilidi tek uzun komutla tutma. Koşun 10 dakikadan fazla başlayamazsa ilerleme dosyana yaz ve bekle.
- Kuyruğa kod, test ve mutasyon bittikten sonra gir; Ghidra'sız yeniden oynatmayla verilebilen her hüküm önce onunla verilir.
- Uzun koşu arka planda (Bash `run_in_background`), süre sınırıyla (`urun_kos.py --zaman-asimi` ya da `timeout`). `until grep … sleep` biçiminde süresiz bekleme döngüsü bırakma.
- `PYTHONHASHSEED=0`; koşuya özel `KARADUL_CACHE_DIR`; gerekirse `GHIDRA_INSTALL_DIR=$HOME/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC`.
- **Sabit ürün ağacı:** `~/karadul_olcum/urun-0b27481e` (9 Aralık öğleden sonra; EOE1, PK5, KE3, T2B, NANABS dahil; altı bağ kurulu). ALT ve B2I bundan sonra girdi (bayrak kapalıyken `.c` ve ad haritası aynı; B2I köken kaydına `cagri_yerleri` ekler): onların yolunu koşacak paket kendi ağacını kurar.
- **S8 koşusu** (ikili başına bir çağrı, bu sırayla):

  ```
  K=<kök>; mkdir -p $K/cache
  for a in debian/coreutils/cat debian/coreutils/sort debian/tree/tree debian/sqlite3/sqlite3 debian/htop/htop debian/tmux/tmux debian/zstd/zstd mac/tmux; do
    PYTHONHASHSEED=0 PYTHONDONTWRITEBYTECODE=1 KARADUL_CACHE_DIR=$K/cache \
    ~/karadul_olcum/ghidra_kuyruk.sh <PAKET> S8:$a python scripts/measurement/urun_kos.py \
      --agac <ürün ağacı> --kok $K --paralel 1 \
      --taban-debian ~/karadul_olcum/runs/urun-onarim-a62f15e/debian \
      --taban-mac ~/karadul_olcum/runs/urun-onarim-a62f15e/mac --yalniz $a >> $K/kos.log 2>&1
  done
  ```

  Hazır örnek: `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_21583a47/kos.sh`.
- **S8 tabanları (salt okunur):** bayrak kapalı `ANA/s8_taban_21583a47/` (7 Aralık sabahı) ve onunla bayt eşit ölçülen `ANA/s8_taban_46847c4f/` (ikisi de geçerli); imza işleme açık kol `ANA/s8_EV_46847c4f/`. 7 Aralık ürün koduyla taban **`ANA/s8_taban_6e0d919d/`** (7 Aralık 12:37; `s8_taban_21583a47` ile 8 / 8 ikilide bayt eşit: JSON, `.c`, ad haritası): K kolu bu taban. 9 Aralık'ta `ANA/s8_taban_e5205d18/` (öğlen) ve **`ANA/s8_taban_0b27481e/`** (öğleden sonra) koşuldu: 6e0d919d ile hepsi 8 / 8 bayt eşit. Yeni paketler `s8_taban_0b27481e`'i kullanır (B2I'den sonra köken kaydındaki `cagri_yerleri` alanı beklenen fark). Kök: `~/karadul_olcum/runs/dalga1-2026-11-23/`.
- **11 Aralık (BLR) sonrası:** algoritma bulguları dosya sırasıyla birleşiyor; zstd ve sqlite3'te `algorithms.json` / `algorithms.md` sırası ve aynı adlı işlevlerde yorum yeri `s8_taban_0b27481e`'den farklı (beklenen fark; ad haritası eşit). Yeni taban kurulana dek bayt eşitlik kıyasında bu dosyaları ayrı say. Ghidra'nın geçici değişken numarası koşudan koşuya değişebilir (ürün dışı): `scripts/arge/hiz/s8_esitlik.py --gecici-ad-ayri`. F1 / B2I2 / BLR'nin yollarını koşacak paket kendi ürün ağacını kurar.

## 7. Veri ve disk

- Koşu kökün: `~/karadul_olcum/runs/dalga1-2026-11-23/<PAKET>/`. `~/karadul_olcum` altında başka şeyi değiştirme / silme (`ANA/` ve öbür paket kökleri dahil).
- Kilitli setler (`targets/test_seti`, `targets/dogrulama_seti`) ve ÖK-V'nin kör tarafı açılmaz, listelenmez. Sınama ikilileri (docker-compose, iTerm2, llama-server) kural yazarken açılmaz.
- **Depo herkese açık:** üçüncü taraf ikili, çıkarılmış ad listesi, GT adı commit'lenmez (yalnız sayı ve sha256).
- **Disk:** 5 GB'ı aşacak veri üretmeden önce dur ve bildir. Kopya gerekiyorsa APFS klonu (`cp -c`). Ölçüm `du` ile değil, önce / sonra `diskutil info /System/Volumes/Data | grep "Volume Used"` ile.
- **Paket biterken kendi koşu kökünde `ozet/` dışındaki ara ürünleri sil** (yeniden oynatma ağaçları, Ghidra projeleri, nesne dosyaları, kopyalanmış girdiler). `ozet/`'te kalır: özet JSON / MD'ler, günlükler, yeniden üretme betikleri, künyeler. Silme bir kez denenir; komut 2 dakika içinde sonuç vermezse ya da reddedilirse yeniden deneme, başka yoldan silme: kalan yolları ve boyutu dönüş mesajına yaz ve dön.

## 8. İlerleme dosyası ve dönüş

- İlerleme dosyası gönderim metninde yazılıdır: işe başlar başlamaz oluştur, her kalem bitince büyüt ve commit'le. 20 dakikadan uzun sürecek bir adıma girmeden önce "şunu bekliyorum, tahmini bitiş" satırı yaz ve commit'le. Her şey bittiyse son satır tam olarak `## PAKET BİTTİ`.
- **Sert son** gönderim iletisinde saatle yazılıdır. O saatte dur: bitmeyeni "kalan" diye yaz, commit'le, dön.
- Takılma bekçisi çalışıyor: 20 dakika boyunca commit, dosya değişikliği ve transcript etkinliği yoksa takıldı sayılırsın.
- Dönmeden önce arka planda bıraktığın her süreç kapalı (`pgrep -P` ile kendi kabuğunun alt süreçlerini denetle).
- **Dönüş mesajı:** ilk satır iki sayı (§5); sonra kalem kalem durum, önce → sonra sayıları, ön kayıtta tutan / tutmayan, test ve mutant sayıları, commit listesi (kısa hash + başlık), yamalar, öntanım için önerin, riskler, koşu kökü, silinen ara ürün ve kalan `ozet/` boyutu. En sonda `## Ayak izi`: oluşturduğun dizinler ve yaklaşık boyutları (koşu kökü, ürün ağaçları, worktree'deki bağlar).
- Türkçe yaz, Türkçe karakterleri doğru kullan; kod simgeleri İngilizce ya da var olan biçemde.
