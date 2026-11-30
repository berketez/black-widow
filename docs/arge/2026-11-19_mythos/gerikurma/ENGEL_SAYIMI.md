# Derlenmeyen dosyaları ne tutuyor? (engel sayımı)

**Tarih:** 2026-11-30 (ana oturum). **Girdi:** GK-C2'nin K2 kolu (ürün çıktısı + birim önsözü + tip kümesi; `GKC2/olcum/K2/*/dosyalar.jsonl`; S8 = 8 ikili, 7 127 dosya; Ollama 13 159 dosya). **Betik:** `scripts/arge/gerikurma/engel_sayimi.py` (salt okur). **Soru:** GK-C2 hataları sınıf payıyla vermişti (S8'de `cagri_tip` %41,6 …). Hata payı, "hangi sınıf kalkarsa kaç **dosya** geçer" sorusunu cevaplamaz; bir dosyayı tek bir hata da tutar. Bu belge dosya başına engel kümesini sayar.

## Sonuç

| | S8 (C ikilileri) | Ollama (çoğu Go) |
|---|---|---|
| Dosya / geçen (K2, katı kip) | 7 127 / 1 705 (%23,9) | 13 159 / 1 106 (%8,4) |
| Geçmeyen | 5 422 | 12 053 |
| Yalnız **dönüşüm** hatasına takılan (tamsayı ↔ işaretçi; `-Wint-conversion`) | 804 | 257 |
| Yalnız **eksik işlev bildirimine** takılan | 288 | 162 |
| Yalnız **argüman sayısına** takılan (çağrı noktası ↔ tanım) | 664 | 571 |
| Dönüşüm + bildirim (= "gevşek kip" farkı; GK-C2'de G − K = 1 290) | 1 290 | 513 |
| Dönüşüm + argüman sayısı | 1 943 | 981 |
| **Üçü birden kalkarsa geçecek (üst sınır)** | **2 685** → toplam 4 390 (%61,6) | 1 355 → toplam 2 461 (%18,7) |

Üst sınırdır: bir sınıf kalkınca arkasından başka hata çıkabilir (derleyici ilk hatalardan sonra bazı hataları bildirmez). Hata listesi kesik dosya S8'de 3, Ollama'da 19.

**Okuma:**

1. **C ikililerinde asıl engel Ghidra artıkları değil, imza ve dönüşüm tutarsızlığıdır.** S8'de geçmeyen dosyaların yarısı (2 685 / 5 422) yalnız üç şeye takılıyor: içe aktarılan işlevin bildirimi yok, 64 bitlik tamsayı ile işaretçi birbirinin yerine yazılmış, çağıran ile tanım argüman sayısında anlaşamıyor. Sahte değişkenler (`eksik_bildirim_tanimlayici`) S8'de yalnız 183 dosyada görülüyor. Tasarım §2'nin sırası (GK-B → GK-C → GK-G) Go için doğru, C için değil: C'de GK-G'den önce bu üç kalem gelir.
2. **Go'da (Ollama) tablo ters:** en sık engeller bildirilmemiş tanımlayıcı (9 379 dosya; Ghidra'nın yazmaç değişkenleri), `expected expression` (9 135) ve dizi döndüren işlev (5 874). Bunlar GK-G / GK-L'nin (dile özgü uyarlama) işi.
3. **Argüman sayısı uyuşmazlığı bir decompile tutarsızlığıdır:** Ghidra her işlevi ayrı çözüyor; çağıranın gördüğü argüman sayısı ile çağrılanın kendi gövdesinden çıkan parametre sayısı birbirini bağlamıyor. Kökten çözümün adayı Ghidra tarafındadır: önce bütün işlevlerin imzasını veritabanına işle, sonra yeniden decompile et (çağıran artık çağrılanın imzasını görür). **Ölçülmedi;** süre maliyeti de ölçülmedi.

## En sık engel kalıpları (S8; görüldüğü dosya | yalnız bu kalıp yüzünden geçmeyen dosya)

| Kalıp | Dosya | Yalnız bu |
|---|---|---|
| bildirilmemiş işleve çağrı | 2 405 | 288 |
| işaretçi → tamsayı atama | 1 462 + 738 | 61 + 55 |
| işaretçi → tamsayı argüman | 1 447 + 937 | 156 + 29 |
| tamsayı → işaretçi argüman | 1 318 + 1 172 | 143 + 132 |
| az argüman | 1 377 + 880 | 301 + 199 |
| çok argüman | 950 + 313 | 117 + 6 |
| ikili işleçte geçersiz işlenen | 1 116 | 0 |
| uyumsuz tipten atama | 706 + 492 | 112 + 20 |
| dizi tipine atama | 479 | 51 |
| yapı olmayan tabanda üye erişimi | 251 | 0 |

## Bundan çıkan iş sırası (ana oturumun kararı; C hattı)

| Sıra | Kalem | Durum |
|---|---|---|
| 1 | İçe aktarılan işlev imzaları (çalışma zamanı + libc ailesi) | **GK-KT** gönderildi (30 Kasım) |
| 2 | Aynı genişlikte tamsayı ↔ işaretçi dönüşümü: derleme biriminde açık dönüşüm (ya da yalnız bu uyarıyı hata saymayan ayrı sütun); doğruluğu B3 söyler | tasarım kararı bekliyor (Astra'ya sorulacak: "B1'in tanımını bozar mı") |
| 3 | Argüman sayısı tutarlılığı: iki geçişli decompile yoklaması (A-42: önce `cat` ve `tree`) | gönderim metni yazılacak (Ghidra kuyruğu) |
| 4 | Kalan tip uyuşmazlıkları (ikili işleç, dizi ataması, üye erişimi) | tip kurtarmanın kalitesi; GK-G / GK-J |

Go hattı ayrıdır (GK-G'nin sahte değişken kalemi + GK-L).
