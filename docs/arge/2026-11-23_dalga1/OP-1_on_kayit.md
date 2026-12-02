# OP-1 — ön kayıt (onarımdan ve "sonra" ölçümünden ÖNCE)

Tarih 2026-12-02. Taban `f435c234`. Sıra 1'in sayımı commit `92324169` (`OP-1.md` "Sıra 1").

## Onarımın kuralları (bağlayıcı)

1. Kural silinmez, kalıp eklenmez; 11 kalıbın adı ve yorum metni aynı kalır.
2. Bir kalıp yorum yazabilmek için **koşulun tamamını** kapsamalı: `if` / `while` koşulu (dış ayraçları soyulmuş, ayraçları dengeli) kalıba baştan sona uyar. `true_or` / `false_and` için: `true`, koşulun üst düzey `||` zincirinde (sonuncusu olmayan) bir işlenen; `false`, üst düzey `||` içermeyen koşulun `&&` zincirinde (sonuncusu olmayan) bir işlenen; üst düzeyde `?`, `,`, atama yok.
3. Her kalıpta belirteç bütünlüğü: `\w+` / geri başvuru solda sözcük karakteri, `.` ya da `->` sonrasında; sağda sözcük karakteri, `[`, `(`, `.`, `->` önünde başlayamaz / bitemez.
4. Tipe bağlı kalıplar yalnız tip metinden belliyse iddia eder; değilse yorum yazmayan **aday** sayacına iner:
   - `self_equality` / `self_inequality` (IEEE 754 NaN: `x != x` kayan noktalı sayıda doğru olabilir): yalnız tam sayı sabiti ya da Ghidra'nın tam sayı / işaretçi geçicisi (`[iulsbc]Var\d+`, `p[a-z]*Var\d+`, aynı öneklerle `…Stack_…`).
   - `int_division_property` (`2*(x/2) <= x` işaretli negatif `x`'te yanlış: `x = -3` → `-2 <= -3`): yalnız işaretsiz Ghidra geçicisi (`uVar\d+`, `uStack_…`) ya da negatif olmayan sabit.
   - `different_constants`: iki sabitin C değeri (sıfırla başlayan sekizlik) gerçekten farklıysa (`01 == 1` iddia etmez).
5. Alt ifade eşleşmesi yorum yazmaz ve aday da sayılmaz (yalnız koşulun tamamı tipi bilinmeyen bir eşleşmeyse aday).

## Beklentiler

- **O1 (önce, ölçüldü: sıra 1):** always-false 541 (`self_inequality` 517, `different_constants` 24), always-true 678 (`self_equality`). Gönderimin beklediği 535 tam tutmadı (fark 6; nedeni `OP-1.md`'de TAHMİN).
- **O2 (sonra):** S8 adım yeniden koşusunda kalan yorum **always-false 0, always-true 0** (sıra 1'de 1 219'un hiçbirinde kalıp koşulun tamamı değil). Aday sayacı (koşulun tamamı ama tip bilinmiyor) **0**. Kalan her yorum (beklenmeyen) elle incelenir ve gerçek opak yüklem olmalı; değilse O2 tutmadı.
- **O3 (bayt eşitliği):** (a) A/A: `f435c234`'teki dedektörle adımın yeniden koşusu S8'in `deobfuscated/decompiled` çıktısını **8 / 8 bayt bayt** üretir (yeniden oynatma geçerli). (b) Onarımlı dedektörle çıktı, iki taraftan `OPAQUE_PRED` yorumları soyulunca S8 ile **8 / 8 bayt eşit**. Yorumu okuyan sonraki adım yok (`grep`: `OPAQUE_PRED` yalnız `opaque_predicate.py`'de); son çıktıdaki (`out/src`) eşitlik bu yüzden adımdan çıkarılır, tam ürün koşusuyla ayrıca ölçülmezse "ölçülmedi" yazılır.
- **O4 (mutasyon):** `mutation_specs_op1.json`'da en az 8 mutant (sınır, tamamlık, tip kapısı, sabit değeri, `true_or` / `false_and` zinciri), hepsi ölür.
- **Testler:** 11 kalıbın her biri için olumlu (gerçek opak yüklem → yorum) ve olumsuz (sıra 1'in yanlış eşleşme sınıfları: tanımlayıcı ortası, alt ifade, dizin / deref, kaydırma / toplama sağ işleneni, NaN tipi, işaretli bölme) test; eski kodda olumsuzların en az biri her kalıp ailesinde kırmızı.
