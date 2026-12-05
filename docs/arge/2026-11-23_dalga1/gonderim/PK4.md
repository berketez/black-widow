# PK4 — PK-4: ürün bağlantısı — çapalı başvuru eşleme kanalı (bayrak arkasında, kapalı) (kimlik hattı; A-13, A-14, A-51; Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§10–§13; §12'nin "09:1x güncellemesi" dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-2, A-3, A-13, **A-14**, A-17, **A-51**), **`docs/arge/2026-11-19_mythos/kimlik/PLAN.md` (§0–§2 ve §3'ün "PK-4" bölümü: BAĞLAYICI; adımlar, kabul, ön kayıt metni, sınama ve mutantlar orada yazılı)**, `kimlik/BULGULAR.md` (§3.5–§3.8), **`kimlik/PK-1.md` (yöntem kapısı; `reference_evidence` bölümü), `kimlik/PK-2.md` (ürün modülü; "bilinen ad" iki tanım; başvuru adları Ghidra adından), `kimlik/PK-3.md` (ortak ölçüm aracı; hüküm 6 tablosu: PK-4'ün beklentisi; "PK-4 için notlar"; kalıcı girdi kökü)**, `karadul/reconstruction/kimlik/{olgu,esleyici,ad_ailesi,yontem_kapisi}.py`, `karadul/pipeline/steps/_feedback_naming_bindiff.py`, `karadul/core/naming_labels.py` (`MEASURED_PRE_NAME_PRECISION`, `AD_ESIGI`), `tests/test_p12a_on_ad_guveni.py`, `scripts/measurement/{kimlik_olc,kimlik_veri,urun_olc}.py`.

## Neden

Soyulmuş C / C++'ta ürünün işlev adı kapsamı %5,7. Çapalı eşleyici, aynı programın sembollü bir derlemesi başvuru verildiğinde S8'in soyulmuş Debian ikililerinde işlevlerin %60–68'ini 0,94 kesinlikle adlandırıyor (PK-3 hüküm 6; Wilson alt 0,930–0,938; A-14 eşiği 0,909). Eşleyici bugün ürün modülü (PK-2) ama hiçbir akış onu çağırmıyor: analist başvuru verdiğinde adlar hâlâ eski `BinaryDiffer`'dan geliyor (tmux'ta 328 doğru / 174 yanlış). Bu paket kanalı bayrak arkasında ürüne bağlar ve ürünün kendi çıktısında ölçer.

## Ana oturumun hükümleri (PLAN §3 "PK-4"e ek; çelişkide bu bölüm geçerli)

1. **Yollar güncellendi (plan 19 Kasım'da yazıldı):** plandaki `K/…` kökleri silindi; girdinin kalıcı karşılığı **`~/karadul_olcum/kimlik_girdi_v2/`** (`KUNYE.json`; PK-3 üretti): sembollü Mac tmux 3.8 `ek/macsym/tmux`, GCC tmux 3.8 `gcc/kosu/tmux` (+ GT), Homebrew coreutils `onarim18/…/macgnu/*`. Debian hedefleri: S8 tabanı `ANA/s8_taban_716ae688/debian/*` (3 Aralık) ya da bugünkü `ANA/s8_taban_46847c4f/debian/*` (ORTAK_D1 §13; hangisini kullandığını yaz) (PK-3 gösterdi: eşleyici için `a62f15e` taban koşularıyla aynı). Köke YAZMA (salt okunur); eksik bir girdi varsa kendi koşu kökünde üret ve bildir.
2. **Bayrak:** `binary_reconstruction.enable_anchored_reference_matching`, öntanım **kapalı**; `config.py` için yama (`yamalar/PK4__config.py.patch`). Bayrak kapalı çıktı BAYT EŞİT (kabul (a): 119'luk yeniden oynatma yerine en az S8'in sekiz ikilisi + başvurulu bir koşu; tam 119 ana oturumun).
3. **"Bilinen ad" tanımı (PK-2 bulgusu):** sorgunun bilinen kümesi ölçüm tanımıyla (`olgu.jenerik_ad`); ürünün `_is_unnamed`'iyle farkı (`entry`, `_INIT_*`, `_FINI_*`, `_DT_*`) ürün yolunda da say ve yaz; kendiliğinden birleştirme YAPMA (öner).
4. **Başvuru adları Ghidra adından** (GT'siz ürün yolu): sembollü başvuruda Ghidra adları ↔ GT aynı kümeyi veriyor mu (PK-2 notu 6: `macsym/tmux` 2 579 işlevin 2 562'si adlı) ölç; fark ürün kesinliğine yansıyorsa sayısıyla yaz.
5. **Eski başvuru yolları tohuma bağlı (PK-3 bulgusu):** `BinaryDiffer` / `ReferenceDiffer`'ın bazı yöntemleri `PYTHONHASHSEED`'e bağlı. Ölçümde tohumu sabitle (`PYTHONHASHSEED=0`) ve bayrak açıkken eski yolların ad haritasına etkisini ayrı say; kusuru ONARMA (ayrı paket), yerini bulursan yaz.
6. **Güven satırları ölçümden:** `naming_labels.py`'ye eklenecek dört satırın (doğru, ad verilen, Wilson alt) değerleri `kimlik_olc.py yayilim` çıktısından okunur ve teste yazılır (plandaki sayılar beklenti; bugünkü araçla yeniden üret). Sürüm durumu doğrulanamıyorsa tutucu satırlar.
7. **Ürünün kendi çıktısında ölçüm (asıl kabul; PLAN §0 dersi):** en az üç hedef, bayrak kapalı ↔ açık, tam ürün koşusu (Ghidra kuyruğu; `scripts/measurement/urun_kos.py` başvuru vermeyi destekliyorsa onunla, desteklemiyorsa nasıl koştuğunu yaz; kendi worktree'nden; künyede `isci_koku`): (i) GCC tmux 3.8 → başvuru sembollü Mac tmux 3.8 (aynı sürüm); (ii) Debian tmux 3.5a → aynı başvuru (sürüm farklı); (iii) Debian htop → GCC ya da Mac htop (ikinci program: A-14'ün "≥ 3 program"ına doğru; coreutils `sort` → `gsort` dördüncü, eşiğin ALTINDA beklenen karşı örnek olarak). Her hedefte: kanalın kesinliği (Wilson alt), doğru ad sayısı (araştırma ölçümünün ±%5'i), **toplam işlev adı kapsamı önce → sonra** (bayrak kapalı ürün ↔ açık), öbür kanalların adlarında değişen anahtar sayısı, yeni yanlış adın kanalı.
8. **Ad hattı kapısı (I-2) ve geri kurma:** bayrak açıkken işlev adları değişir → decompile metni değişir. Başvurulu bir hedefte (Debian tmux) `geri_kurma` ölçüm kolu K4P / K5P'yi bayrak kapalı ↔ açık say (derlenen dosya düşmemeli; düşen incelenir). Yerel ad kanalları yeni işlev adından etkileniyor mu: `ad_bagi_olc.py` sayımı.
9. **Sürüm etiketi ve karşı örnek:** sürüm farklı / bilinmiyorsa ad kaydına `basvuru_surumu_farkli_olabilir`; coreutils 9.7 ↔ 9.12'de kanal eşiğin altında (PK-3: 0,66 / 0,81): bu koşulda kanalın ne yaptığını (ad mı, kanıt satırı mı) ön kayda yaz — H1 tutmayan koşulda kanal kanıt satırına iner (bayrak kapalı kalır); sürüm uzaklığı ölçüsü PK-9'un işi, burada yalnız etiket.
10. Depoya gerçek ad dökümü girmez: yalnız sayı.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `kimlik/PK-4_on_kayit.md`)

PLAN'daki ön kayıt metni (H1–H5), hedef (iii) ve coreutils karşı örneği için beklentiler (PK-3 hüküm 6 tablosundan), hüküm 7'nin "toplam kapsam önce → sonra" beklentisi, hüküm 8'in beklentisi.

## Yazabileceğin dosyalar

`karadul/pipeline/steps/_feedback_naming_bindiff.py`; `karadul/core/naming_labels.py` (yalnız ölçülmüş satırlar); yeni `karadul/reconstruction/kimlik/kanal.py`; `karadul/reconstruction/kimlik/__init__.py` (yalnız dışa aktarım); `tests/test_p12a_on_ad_guveni.py` (beklenen tablo), `tests/test_pk1_basvuru_yontem_kapisi.py` (bayatlayan), yeni `tests/test_pk4_basvuru_kanali.py`; yeni `scripts/measurement/mutation_specs_pk4.json`, bayatlayan eski tanımlar (adlarını yaz); yeni `docs/arge/2026-11-19_mythos/kimlik/PK-4.md` (ilerleme) ve `PK-4_on_kayit.md`; yama `yamalar/PK4__config.py.patch`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/PK4/`.

## Dokunma

`_feedback_naming_candidates.py`, `_feedback_naming_merger.py`, `c_namer.py`, `semantic_namer.py`, `c_comment_generator.py` (GK-AD4'ün dosyaları), `karadul/core/yerel_ad_olcumu.py`, `karadul/reconstruction/kimlik/{olgu,esleyici,ad_ailesi}.py` (kusur bulursan yama + bildir), `karadul/analyzers/bindiff.py`, `karadul/reconstruction/reference_differ.py`, `scripts/measurement/kimlik_*.py` (içe aktar; eksik alt komut gerekiyorsa yama), `~/karadul_olcum/kimlik_girdi_v2/`, `ANA/`.

## Sıra

1. Okuma; girdi yollarının yerinde olduğunu ve PK-3'ün `pk4_on_s8` sayılarını yeniden üret. 2. Ön kayıt → commit. 3. `kanal.py` + testler → commit. 4. `_feedback_naming_bindiff.py` bağlaması + `naming_labels` satırları + `test_p12a` → commit; yama. 5. Küçük sınama (A-42): hedef (iii) htop (en küçük) bayrak kapalı ↔ açık. 6. Hedef (i), (ii), coreutils. 7. Bayrak kapalı bayt eşitliği; ad hattı kapısı; K4P / K5P. 8. Mutasyon (plandaki m1–m5 + eklerin; ≥ 10). 9. Tam takım.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı (ürünün kendi çıktısı, bayrak kapalı → açık): hedef başına toplam işlev adı kapsamı ve kanalın kesinliği (Wilson alt); H1 tuttu mu. Sonra: H1–H5, hedef tablosu (doğru / yanlış, araştırma ölçümüyle fark ve nedeni), coreutils karşı örneği, "bilinen ad" ve başvuru adı farkları, eski yolların etkisi, ad hattı kapısı ve K4P / K5P, bayrak kapalı bayt eşitliği, kanıt satırları (aile, tek aday) sayısı, öntanımda değişen ürün davranışı (olmamalı), yama, test / mutant sayıları, açılma kararı için önerin, commit listesi, koşu kökü, silinen ara ürün ve kalan `ozet/` boyutu, `## Ayak izi`.
