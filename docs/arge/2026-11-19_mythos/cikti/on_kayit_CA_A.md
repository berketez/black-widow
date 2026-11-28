# ÇA-A ön kaydı (2026-11-28)

Paket: ÇA-A, çıktı ağacının saf çekirdeği (`docs/arge/2026-11-23_dalga1/gonderim/CAA.md`; tasarım `cikti/CIKTI_AGACI_TASARIM.md` §9.1). Bu metin çekirdek yazılmadan ve hiçbir ölçüm koşulmadan önce commit'lendi. Tutmayan beklenti silinmez, eşik sonradan değişmez.

## 1. Tasarım belgesi §9.1'in kabul paragrafı (aynen)

"`agac_olc.py` Ollama kabul çıktısında (`ANA/ollama_kabul`) şu sayıları verir: fonksiyon 13 688; dizin 290; en kalabalık dizin 1 485; adı addan gelen dosya 11 469 / 13 157; çakışma 115 grup / 232 üye; çözümden sonra çakışan yol 0; kısaltma 68; en uzun yol 180. terminal-notifier (`PUV6b/acik/hedef`): yolu değişen 32, çakışma 0. tmux (`PUV5/urun/acik/mac`): yolu değişen 148. zstd (`ANA/s8_taban_534e252b`): yolu değişen 0. Sayılardan biri tutmazsa fark kuralda mı betikte mi ayrılır; beklenti silinmez."

Girdi kökleri 2026-11-28 18:5x'te yerinde (denetlendi: her birinde `out/naming_map.json` ve `out/src/src/`): `~/karadul_olcum/runs/dalga1-2026-11-23/{ANA/ollama_kabul, ANA/ollama_ba_kapali, PUV6b/acik/hedef/terminal-notifier, PUV6b/acik/hedef/Rectangle, PUV5/urun/acik/mac/tmux, PUV5/urun/acik/mac/terminal-notifier, ANA/s8_taban_534e252b/debian/zstd/zstd}`. A-35 notu gerekmedi (kökler silinmemiş).

## 2. Gönderim metninin ek hükümleri (aynen)

- **H-ek-1:** iki karma tohumunda (`PYTHONHASHSEED` 0 ve 12345) ve girdi sırası karıştırıldığında dizin dosyası bayt eşit.
- **H-ek-2:** mutant ≥ 10, hepsi ölür.

## 3. Ek beklentiler (Ek A'nın öbür satırları; aynı kuru sayımdan)

| Koşu | Fonksiyon | Dosya | Dizin bugün → yeni | En kalabalık bugün → yeni | Adı addan gelen dosya bugün → yeni | Yolu değişen | Çakışma grup / üye | En uzun yol bugün → yeni | Kısaltılan |
|---|---|---|---|---|---|---|---|---|---|
| Ollama (`ANA/ollama_ba_kapali`) | 13 554 | 13 159 | 97 → 305 | 9 448 → 1 485 | 670 → 11 124 | 10 602 | 115 / 232 | 102 → 180 | 68 |
| terminal-notifier (`PUV6b`, üst veri açık) | 394 | 266 | 10 → 12 | 125 → 104 | 204 → 205 | 32 | 0 / 0 | 98 → 98 | 0 |
| terminal-notifier (`PUV5`, üst veri kapalı) | 394 | 266 | 10 → 10 | 125 → 125 | 204 → 204 | 0 | 0 / 0 | 98 → 98 | 0 |
| Rectangle (`PUV6b`) | 3 091 | 2 301 | 35 → 39 | 1 041 → 1 014 | 613 → 793 | 306 | 0 / 0 | 94 → 114 | 0 |
| tmux (`PUV5`) | 2 821 | 2 590 | 32 → 32 | 1 698 → 1 698 | 1 → 149 | 148 | 0 / 0 | 39 → 66 | 0 |
| zstd (`ANA/s8_taban_534e252b`) | 1 444 | 1 089 | 19 → 19 | 395 → 395 | 10 → 10 | 0 | 0 / 0 | 40 → 40 | 0 |

- **Sınıf dizinsiz kol** (K-2 kapalı; tek parametre): Ollama kabulde dizin 290, en kalabalık 1 485, en uzun yol 174; öbür sayılar sınıflı kolla aynı. `ollama_ba_kapali`'de en uzun yol 174.
- **İki betik aynı sayıyı verir (gönderim hükmü 8):** `kuru_agac.py` değiştirilmeden aynı girdilerde ve bugünkü ağacın koduyla yeniden koşulur (çıktısı ÇA-A koşu kökünde); `agac_olc.py`'nin iki betikte ortak her sayı alanı onunla eşit. Eski çıktı (`CA0/ozet/kuru_agac.json`, 24 Kasım) ayrıca kıyaslanır; o günden beri ad etiketlerini ya da `paket_adi`'yı değiştiren ürün kodu olduysa fark oradan gelir ve ayrı yazılır.
- **Ad haritası yerine köken kaydı** (ÇA-B'nin girdi sözleşmesinin sınaması; zaman kalırsa): `reconstructed/src/naming_provenance.json`'ın `global` ve `name_merger.decisions` bölümlerinden kurulan girdiyle yol kararları ad haritasından kurulanla aynı. TAHMİN: yedi çıktının yedisinde aynı.

## 4. Kod okumasından bilinen kural farkları (ölçümden önce yazıldı)

`kuru_agac.py` tasarım belgesinin üç dalını uygulamıyor; çekirdek uygular (gönderim hükmü 1 ve 7):

1. **Kurucunun kendi adları** (§5.1: `main`, `thunks_and_stubs[_partN]`, harf duyarsız): addan türemiş gövde bunlardan biriyse adres eki alır. Sayımda ayrı dönüşüm adıyla (`kurucu_adi`) tutulur; `cakisma_eki`, çakışma grubu ve üye sayılarına girmez (karar ölçümden önce verildi). **TAHMİN:** Go'nun `main.main`'i Ollama'da uygun adlıysa gövdesi önek düşünce `main` olur ve bu dal bir kez tetiklenir (Ollama kabul ve `ollama_ba_kapali`'de `kurucu_adi` = 1; öbür beşinde 0). Tetiklenirse §1'deki sayıların hiçbiri değişmez: dosya, dizin, adı addan gelen dosya ve çakışma sayıları aynı kalır; en uzun yol bu dosya yüzünden değişmez.
2. **Dizin adı harf çakışması** (§5.2): Ek A'da yedi çıktının yedisinde 0 → bu dal gerçek girdide tetiklenmez; sayılara etkisi 0.
3. **Yol sınırı 200** (§5.3): Ek A'da en uzun yol 180 → tetiklenmez; etkisi 0.
4. **Çekirdeğin eklediği tek koşul:** koddaki ad C tanımlayıcısı değilse (`EXACT_NAME_PATTERN`) ad uygun sayılmaz (gövde böylece hep taşınabilir kümede kalır). TAHMİN: yedi çıktıda bu yüzden düşen kayıt 0.

Bu dört dal dışında `agac_olc.py` ile `kuru_agac.py`'nin ortak sayıları birebir aynı olmalı; değilse fark betikte (okuma) ya da çekirdekte (kural) diye ayrılır.

## 5. Küçük sınama (A-42)

- **Olasılık hükmü: yüksek.** Dayanak: çekirdek, sayıları üreten kuralın (`kuru_agac.py` `yol_turet` / `cakisma_coz`) aynı içe aktarılan işlevlerle yeniden yazımı; girdiler aynı ve yerinde.
- Önce zstd ve terminal-notifier (`PUV6b`) koşulur (saniyeler). Beklenti: zstd yolu değişen 0, dizin 19 → 19, dosya 1 089; terminal-notifier yolu değişen 32, çakışma 0, dizin 10 → 12. Tutmazsa Ollama'ya geçilmez; fark kural / betik / girdi diye ayrılır ve ilerleme dosyasına yazılır.
