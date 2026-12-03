# GK-V1 — ön kayıt (ölçümden ÖNCE; PLAN G-2; A-41, A-42)

Gönderim `docs/arge/2026-11-23_dalga1/gonderim/GKV1.md`; tasarım `GK-V0_VERI_TASARIM.md` (V-A katmanı). Taban main `bcd54d8d`. Girdi `~/karadul_olcum/runs/dalga1-2026-11-23/ANA/s8_taban_716ae688/` (salt okunur). Koşu kökü `~/karadul_olcum/runs/dalga1-2026-11-23/GKV1/`.

## 0. Sıra 1'in sonucu (okuma + yoklama `cat`'te)

Yoklama (`veri_tasima_yokla.py uret|dogrula --yuva basvurulan`, main'in betiği) `debian/coreutils/cat`'te baştan koşuldu: bayt 3 871 / 3 871, yuva 37 / 37, takma ad 65 / 65, bölüm nesnesi 4 / 4 (`nm` ile de 65 / 65). GK-V0'ın sayısıyla aynı.

## 1. Arayüz (modül `karadul/reconstruction/gerikurma/veri_birimi.py`; saf)

- `ikili_oku(veri: bytes, yol="") -> Ikili` — `karsilastir_komut.Nesne` + `goruntu.Goruntu` ile okur (bölümler, baytlar, `duzeltmeler`). `Nesne.Bolum` hizalama, ELF bölüm türü / bayrakları ve Mach-O bölüm türünü taşımadığı için bu üç alan aynı baytlardan, bölüm başlığından okunur (modülün içinde; `goruntu.py` / `karsilastir_komut.py` değişmez). İçe aktarılan simgenin zayıflığı da aynı yoldan: ELF `.dynsym` bağlama türü, Mach-O zincirli düzeltme içe aktarma kaydının `weak_import` biti. `lief` yok.
- `kod_adlari(metinler) -> {C adı: Ghidra adresi}` — decompile metninden (yorumlar atılarak) adresini adında taşıyan veri adları (yoklamadaki kalıplar).
- `islev_adlari(function_index) -> {adres: C adı}` — `function_index.json` (yoklamadaki kural: `ad`, yoksa `birim`).
- `plan_kur(ikili_yolu, adlar, islevler, dokum=None, secenekler=None) -> Plan` (= `ikili_oku` + `plan_kur_ikili`). `Secenekler(yuva_kipi="basvurulan", dokum_takma_ad="adli")`.
- `kaynak(plan) -> str` — veri biriminin C kaynağı (V-A: paketlenmiş yapı, bölüm hizası, `.set` takma adı, Mach-O'da `.alt_entry`, sıfır bölüm `= {0}`, GOT yuva bölümü yalnız başvuruluyorsa).
- `harita(plan) -> dict` — `veri_haritasi.json` içeriği, şema `karadul-veri-haritasi/1`; anahtarlar sıralı, iki üretim bayt eşit.
- `oz_denetim(plan) -> dict` — derleyicisiz: her bölümün her baytı tam bir kez (bayt koşusu ya da yuva), alan boyları toplamı = bölüm boyu, bayt koşusu özgün baytla aynı, her yuvanın hedefi çözüldü, her takma adın ofseti [0, bölüm boyu] içinde.
- Bölüm sınıflaması tek tabloda (`SINIF_TABLOSU`: ELF ve Mach-O), C adı ↔ simge adı dönüşümü tek işlevde (`c_adi_simge`).

## 2. Takma ad kümesi: ölçülen çelişki ve seçilen yorum

Hüküm 4 (tasarım §3.6): (koddaki adresli adlar) ∪ (dökümde koddan başvurulan, taşınan bölümdeki kayıtların adı; adlı genel veri dahil). Ölçüm (yoklamanın okuyucusuyla, S8, yuva kipi `basvurulan`; sayım, hüküm değil):

| | S8 | `cat` |
|---|---|---|
| dökümde koddan başvurulan, taşınan bölümdeki kayıt | 12 633 | 136 |
| bunların adı adresli Ghidra adı (`DAT_…`, `s_…` …) | 12 513 | 131 |
| … ve aynı ad kodun metninde de geçiyor | 2 110 | 52 |
| adı adresli OLMAYAN kayıt (adlı genel veri) | **120** (53'ü `switch…` tablo adı) | **5** |

Tasarımın tahmini (2 590 ± 20 takma ad) kümenin yalnız adlı 120 kayıtla büyüdüğünü varsayıyor. Ölçüm başka bir şey gösteriyor: dökümde başvurulan ama kodun metninde geçmeyen 10 403 adresli ad var. Bunlara takma ad yazmak hiçbir birimin kullanmadığı tanım üretir. **Seçilen öntanım `dokum_takma_ad="adli"`:** dökümden yalnız adı adresli OLMAYAN kayıtlar eklenir (V5'in tanımı ve tasarımın tahmini). Sözcüğü sözcüğüne okunan küme seçenekle duruyor (`"hepsi"`; `"yok"` = yoklamanın kümesi). Ana oturum öntanımı değiştirebilir; ölçümde üç kipin sayısı da yazılır.

Dökümden gelen ad şu durumlarda takma ad almaz, sayılır ve haritada `neden` ile listelenir: geçerli C belirteci değil; kodda aynı ad başka adreste; bir işlevin C adıyla aynı; içe aktarılan bir simgenin C adıyla aynı. Döküm ad kümesinin GOT yuva bölümünün taşınma kararına etkisi yok: karar yoklamadaki gibi yalnız koddaki adlardan ve yuva hedeflerinden verilir (§3.5: "kod ona adla başvuruyorsa").

## 3. Ölçütler ve beklentiler

Önce küçük sınama (A-42): `debian/coreutils/cat`, sonra S8 (ikililer sırayla; yük kısıtı 10:1x). Bağımsız okuyucu `lief` (yalnız ölçüm betiğinde). Derleme `clang -c --target=<üçlü>`; `ld -r` yalnız mac/tmux'ta bir kez (çıktısı çalıştırılmaz).

| | Ölçüt | Beklenti |
|---|---|---|
| V1 | Modülün ürettiği veri birimi derlenir | `cat` evet; S8 8 / 8 |
| V2 | Yuva dışı bayt eşitliği (nesne ↔ özgün; `lief`) | `cat` 3 871 / 3 871; S8 724 879 / 724 879 |
| V3 | İşaretçi sözcüğü eşitliği | `cat` 37 / 37; S8 13 481 / 13 481; taşınmayan hedef 0 |
| V4 | Koddaki adresli adların takma adı | `cat` 65 / 65; S8 2 473 / 2 473 (taşınan bölüm dışında 3 ad) |
| V5 | Dökümdeki adlı kayıtların takma adı | `cat` 5 / 5; S8 120 / 120; çakışma nedeniyle reddedilen TAHMİN 0. Toplam takma ad S8 2 593 (tasarım tahmini 2 590 ± 20 içinde) |
| V6 | Modül ↔ yoklama, aynı girdi: bölüm kümesi / sınıfı / boy / hiza / bayt, yuva hedefleri (içe aktarılan ad ham adla), koddaki adların ofsetleri; ayrıca kaynak metni (ilk yorum satırı ve döküm takma adları çıkarılınca) | fark 0 (takma ad kümesinin büyümesi dışında); kaynak metni 8 / 8 eşit |
| V7 | İki okuyucu: `goruntu.Goruntu` ↔ `lief` yuva kümesi ve hedefleri | 14 771 / 14 771 |
| V8 | Öz denetim S8'de temiz; bozulmuş planı yakalar (birim sınaması) | 8 / 8 temiz |
| V9 | Belirlenimcilik: iki üretim | kaynak ve harita sha256 eşit, 8 / 8 |
| V10 | Mutant ≥ 15 (sınıflama, parçalama sınırı, hedef sırası, takma ad ofseti, Mach-O öneki, sıfır bölüm ilk değeri, yuva kipi, öz denetim, döküm ad süzgeci, zayıflık) | hepsi ölür |

Çürütme: V2, V3 ya da V4 %100 değilse DUR; farkın sınıfı yazılır, kural uydurulmaz. V5 %100 değilse fark sınıflanır (V5 çürütme ölçütü değil).

Ek sayılar (hüküm değil, raporlanır): taşınmayan sınıfların sayımı (iş parçacığı yerel verisi, kurucu dizileri, dil üst verisi bölümleri, kod bölümündeki ad, kayıtsız ikili, bitişik taşınan bölüm çifti, dizgi iki kopya riski, çözülemeyen yeniden yerleştirme); `dokum_takma_ad="hepsi"` kipinde toplam takma ad ve derlenme; içe aktarılan simgelerde zayıf sayısı (yoklama Mach-O'da zayıflığı `lief`'ten okuyamıyor olabilir: fark varsa sınıfıyla yazılır, V6'ya girmez).

Ürünün kendi çıktısı: değişmez (modül ürüne bağlı değil; bağlama GK-V2'de).
