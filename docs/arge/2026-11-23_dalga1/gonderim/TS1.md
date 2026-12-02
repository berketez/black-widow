# TS1 — TS-1: dış koşu köküne bağlı testlerin örneklerini kalıcı yere taşı (Opus)

Önce oku (sırayla, baştan sona): `docs/arge/2026-11-23_dalga1/ORTAK_D1.md` (§5–§11 dahil), `docs/arge/2026-11-20_dalga0/ORTAK_D0.md`, `docs/arge/2026-11-18_onarim/ONARIM_BRIF.md`, `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-17, A-19, A-23, A-34, A-35), `docs/arge/2026-11-23_dalga1/DURUM.md` "30 Kasım" bölümünün 13:0x ara kaydı ("Ana oturumun eksiği (sabahki silme)"), aşağıda adı geçen test dosyaları ve `scripts/measurement/p02_pozitif/uret.sh`.

## Neden

30 Kasım'daki disk temizliğinde eski koşu kökleri silindi; onlara bakan testler artık **atlanıyor** (kırılan yok, ama sınadıkları şey sınanmıyor). Tam takımda atlanan 55 testin 8'i bu sınıfta:

| Test | Aradığı | Durum |
|---|---|---|
| `tests/test_p02_anti_debug_mimari.py::test_gercek_pozitif_evrensel_macos` | `~/karadul_olcum/runs/onarim-2026-11-18/P02/pozitif/` | silindi; `uret.sh` yeniden üretir |
| `tests/test_p02_packer_giris.py` (pozitif `upx_w32.exe`) | aynı kök | silindi |
| `tests/test_p02b_cagri_yeri.py::TestGercekGhidraCiktisi` (2 test) | `runs/urun-yeni2-f30ac9a` altında hazır Ghidra çıktısı (coreutils `timeout`, tmux) | silindi |
| `tests/test_gk_derlenebilirlik.py::test_gercek_cat_gk0_ile_dosya_dosya_ayni` (2 kol) | `GK0/onsoz/debian__cat/dosyalar.jsonl`, `GK0/urun_s8/debian__cat/dosyalar.jsonl` | silindi (GK0'ın ara ürünü) |
| `tests/test_p20b_webpack_harita.py::test_real_fiddle_main_matches_independent_count` | `runs/onarim-2026-11-18/P20/ornek` (Fiddle) | silindi |
| `tests/test_saglamlik_denetle.py::test_gercek_kosu_tree` | `runs/genel-tarama-2026-11-18` | yok (ne zamandan beri atlandığını `git log` ve eski tam takım çıktılarından çıkar) |

Ayrıca `docs/arge/2026-11-23_dalga1/gonderim/OL2.md`'nin girdisi (`runs/gosteri-2026-11-19/ollama/girdi/Ollama`) silindi.

## Ana oturumun hükümleri

1. **Hedef: sekiz testin her biri ya yeniden koşar ya da neden koşamayacağı tek cümleyle yazılı kalır.** "Atlanıyor" sessiz bir durum olmamalı.
2. **Kalıcı örnek kökü:** `~/karadul_olcum/test_ornekleri/<paket>/` (yeni; koşu kökü değil, temizlikte silinmez). Testler yolu bu kökten okur; eski `runs/…` yolları testlerden kalkar. Kökün yolu tek yerde tanımlanır (var olan bir test yardımcı modülü varsa orada; yoksa `tests/_dis_ornek.py`): ortam değişkeniyle değiştirilebilir, sihirli yol tekrarı olmaz.
3. **Depoya ne girer:** depo herkese açık. Üçüncü taraf ikili, çıkarılmış ad listesi, Ghidra çıktısı (üçüncü taraf programın) **depoya girmez**. Kendi yazdığımız kaynaktan üretilen küçük örnekler (`scripts/measurement/p02_pozitif/` altındaki C kaynakları, sentetik PE) üretim betiğiyle kalır. Depo içi küçük sabit (yalnız sayı, sha256, kendi ürettiğimiz JSON) uygunsa tercih et ve gerekçesini yaz.
4. **Kalem kalem:**
   - **P02 pozitif:** `uret.sh`'nin çıktı yolunu kalıcı köke çevir; yeniden üret; üretilen dosyaların sha256'sını üretim günlüğüne yaz. UPX ile paketlenen kopyalar masum özgünlerin kopyasıdır: **hiçbiri çalıştırılmaz**. Eksik araç / özgün varsa (ör. `pnpm` altındaki `fastlist`) o dosya "üretilemedi" diye yazılır, uydurulmaz.
   - **P02b çağrı yeri:** testin istediği iki Ghidra çıktısı bugünkü ürünle yeniden üretilebilir mi (coreutils `timeout`, tmux; girdiler `~/karadul_olcum/n1_debian13/`)? Tek tek Ghidra kuyruğundan koş, yalnız testin okuduğu dosyaları kalıcı köke koy. Testin beklediği adres / güven değerleri tutmazsa (ürün değişti) testi DEĞİŞTİRME: farkı yaz, DUR.
   - **GK derlenebilirlik:** test GK-0'ın dosya dosya ölçümünü bugünkü araçla karşılaştırıyor. `dosyalar.jsonl` silindi; `GK0/ozet/` altında kopyası var mı bak. Yoksa aynı clang sürümüyle yeniden üretmek "kendisiyle karşılaştırma" olur ve testin anlamını bozar: bu durumda testi atlanır bırak, nedenini testin `skip` iletisine ve ilerleme dosyasına yaz.
   - **P20 Fiddle:** örnek üçüncü taraf uygulamanın paketi. Kaynağı (indirildiği yer, sürüm) P20'nin belgesinde yazılıysa yolu ve sha256'yı ilerleme dosyasına yaz; **ağa çıkma, indirme**: yeniden indirme kararı ana oturumun. Test atlanır kalır, iletisi kalıcı kökü gösterir.
   - **Sağlamlık denetimi:** kök hiç var mıydı, ne zamandan beri atlanıyor; testin istediği "HEAD koşusu" bugünkü S8 tabanından (`ANA/s8_taban_82595172/debian/tree/tree`) okunabilir mi (salt okunur; koşu kökü olduğu için kalıcı köke yalnız testin okuduğu dosyaları klonla: `cp -c`).
   - **OL2 girdisi:** yalnız kayıt: girdinin nereden geldiğini (Ollama ikilisinin kaynağı) bul, `OL2.md`'ye dokunma, ilerleme dosyana yaz.
5. **Kural:** testin doğruladığı şeyi zayıflatma (eşik gevşetme, `assert` silme yok). Yol ve örnek değişir, iddia değişmez.
6. **Ghidra kuyruğu:** yalnız P02b için; `~/karadul_olcum/ghidra_kuyruk.sh TS1 <etiket> <komut>`.

## Yazabileceğin dosyalar

Yukarıdaki altı test dosyası (yalnız örnek yolu ve atlama iletisi), yeni `tests/_dis_ornek.py` (gerekirse), `scripts/measurement/p02_pozitif/uret.sh` (yalnız çıktı yolu), yeni `scripts/measurement/test_ornekleri_kur.sh` (kalıcı kökü sıfırdan kuran tek betik: hangi örnek nereden, hangi komutla), yeni `docs/arge/2026-11-23_dalga1/TS-1.md` (ilerleme dosyası). Kalıcı kök `~/karadul_olcum/test_ornekleri/`; geçici işler `~/karadul_olcum/runs/dalga1-2026-11-23/TS1/`.

## Dokunma

`karadul/` (ürün kodu), `scripts/arge/`, öbür testler, `ANA/` ve öbür koşu kökleri (salt okunur), `gonderim/OL2.md`.

## Kabul

Sekiz testin önce → sonra durumu (geçti / atlandı + neden) tablo hâlinde; ilgili altı test dosyası tek başına koşulduğunda kırılan 0; tam takım sonda bir kez: geçen sayısı taban + yeniden koşan test sayısı, kırılan 0. Kalıcı kökün boyutu ve içindeki her dosyanın kaynağı yazılı.

## Sert son

Gönderim iletisinde yazılı.

## Dönüş mesajı

İlk satır gerçek sayı: sekiz testten kaçı yeniden koşuyor, kaçı atlanır kaldı (nedeniyle). Sonra: tablo, kalıcı kökün içeriği ve boyutu, üretilemeyen örnekler, OL2 girdisinin kaydı, tam takım sayısı, commit listesi, `## Ayak izi`.
