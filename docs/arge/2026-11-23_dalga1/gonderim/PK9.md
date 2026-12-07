# PK9 — PK-9: başvuru seçici — program ve sürüm tanıma (kimlik; PK-4 bayrağının açılma önkoşulu; Opus)

Önce oku (sırayla): `docs/arge/2026-11-23_dalga1/ORTAK.md` (tamamı), `docs/arge/2026-11-19_mythos/KARARLAR.md` (A-14, A-19, A-42, A-51), **`docs/arge/2026-11-19_mythos/kimlik/PLAN.md` ("### PK-9" bölümü: amaç, adımlar, kabul ölçütü ve ön kayıt metni, mutantlar; ayrıca olgu satırları O3, O9 ve PK-4 bölümünün "sürüm etiketi" adımı)**, `kimlik/PK-4.md` ("Karşı örnek (iv) ve sürüm etiketi", "Açılma kararı için öneri"), `kimlik/PK-3.md` (veri kümeleri ve künyeleri), `karadul/reconstruction/kimlik/{kanal,olgu,esleyici}.py` (oku; yazma), ürünün var olan `VersionDetector`'ı (`grep -rn "class VersionDetector" karadul`), `scripts/arge/kimlik/surum_tespit.py`.

## Neden

PK-4'ün çapalı başvuru kanalı aynı sürümün başvurusuyla eşiğin üstünde (Debian tmux kanal kesinliği 1 217 / 1 290, Wilson alt 0,929), **sürüm farklıyken altında** (coreutils `sort`: 0,826). Ürün bugün başvurunun hedefle aynı sürüm olup olmadığını ayırt edemiyor; bu yüzden bayrak (`enable_anchored_reference_matching`) açılamıyor. `VersionDetector` 118 ikilinin 4'ünde tespit veriyor; tmux / htop / coreutils / zstd / tree için kalıp yok, oysa sürüm dizgileri ikililerde var.

## Ana oturumun hükümleri

1. **Paketin tanımı `kimlik/PLAN.md` "PK-9"dur** (adım 1–5, kabul ölçütü, ön kayıt metni aynen). Aşağıdakiler ek.
2. **Önce veri envanteri (A-42; ağa çıkma YOK):** elde hangi programın kaç sürümü var (`~/karadul_olcum/{kimlik_girdi_v2,kimlik_v1,corpus,n1_debian13,n2_tabaka}`, PK-3 / PK-4 künyeleri; salt okunur)? Ölçüm B (seçici) "aynı programın ≥ 3 sürümü" ister. Yoksa Ölçüm B için **"veri yok"** yaz, hangi paket sürümlerinin gerektiğini listele (indirme ana oturumun / Berke'nin işi) ve eldeki en iyi alt sınamayı (iki sürüm + farklı programlar arasından seçim) AYRI etiketle koş.
3. **PK-4'ün dört hedefinde ayırt etme (asıl kullanım):** GCC tmux, Debian tmux, htop (başvuru aynı sürüm) ↔ `sort` (sürüm farklı): modül her çift için "aynı sürüm / farklı sürüm / bilinmiyor" hükmü verir. Dört çiftte doğru hüküm bekleniyor; `bilinmiyor` yanlış sayılmaz ama raporlanır. Girdi: var olan `--stage static` çıktıları (dizgiler); yeni Ghidra koşusu gerekiyorsa kuyruk ve yalnız `--stage static`.
4. **Sürüm uzaklığı:** yalnız dizgi eşitliğine değil, dizgi olmadığında kullanılacak ikinci kanıta da bak (PLAN adım 2: tekil dizgi çapası oranı). Bu oranın PK-4'ün ölçtüğü kanal kesinliğiyle ilişkisini eldeki çiftlerde tabloya dök (n küçük: "yön gösterici" etiketiyle; eşik ÖNERME, yalnız ölç).
5. **Ürüne bağlama bu pakette yama olarak:** `kimlik/kanal.py`'nin sürüm etiketi adımının bu modülü çağırması için `yamalar/PK9__kanal.py.patch` bırak (uygulama: ana oturum; kabul ölçütü tutarsa). Ad kararını etkilemez; yalnız köken kaydına etiket.
6. Sahte genelleme yok: kalıp listesi küçük ve yazılı; program adına özel kural (ör. yalnız tmux'u tanıyan kalıp) yazma. Kalıpları yazarken sınama ikililerini ve kilitli setleri açma.

## Ön kayıt (ölçümden ÖNCE ayrı commit: `kimlik/PK-9_on_kayit.md`)

PLAN'daki ön kayıt metni + hüküm 3'ün dört çifti için beklenti + veri envanterinin sonucu (Ölçüm B'nin n'si).

## Yazabileceğin dosyalar

Yeni `karadul/reconstruction/kimlik/surum.py`, `karadul/reconstruction/kimlik/__init__.py` (yalnız dışa aktarım), yeni `scripts/arge/kimlik/surum_olc.py`, yeni `tests/test_pk9_surum.py`, yeni `scripts/measurement/mutation_specs_pk9.json`, yeni `docs/arge/2026-11-19_mythos/kimlik/PK-9_on_kayit.md` ve `PK-9.md`, yama `docs/arge/2026-11-23_dalga1/yamalar/PK9__kanal.py.patch`. Koşu kökün `~/karadul_olcum/runs/dalga1-2026-11-23/PK9/`.

## Dokunma

`karadul/config.py`, `karadul/reconstruction/kimlik/`'in öbür dosyaları (`kanal.py` yama ile), `reference_differ.py`, `karadul/pipeline/steps/`, `karadul/reconstruction/gerikurma/`, `karadul/ghidra/`, `xtride_typer.py`, var olan ölçüm betikleri (içe aktar), `ANA/`, `~/karadul_olcum/kimlik_*` (salt okunur).

## Sıra

1. Okuma. 2. Veri envanteri. 3. Ön kayıt → commit. 4. `surum.py` + testler → commit. 5. Ölçüm A. 6. Ölçüm B (ya da "veri yok" + alt sınama). 7. Hüküm 3 ve 4. 8. Yama. 9. Mutasyon (PLAN'daki 2 + en az 4 ek: kalıp sınırları, eşit puanda `belirsiz`, bağlamsız yalın sayı, boş girdi). 10. Tam takım.

## Dönüş mesajı

İlk satır: Ölçüm A (sürüm dizgisi: doğru / yanlış / yok; yanlış oranı ≤ %5 tuttu mu) ve hüküm 3 (dört çiftte hüküm). Sonra ORTAK §8'deki kalemler + Ölçüm B (ya da gereken veri listesi), uzaklık ↔ kesinlik tablosu, PK-4 bayrağının açılması için kalan önkoşullar.
