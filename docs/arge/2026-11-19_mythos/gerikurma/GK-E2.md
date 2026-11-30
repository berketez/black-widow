# GK-E2 — öykünmenin ürün yolu ve gerçek adaylarda ilk ölçüm (ilerleme dosyası)

Görev metni: `docs/arge/2026-11-23_dalga1/gonderim/GKE2.md`; bağlayıcı tasarım `GK-E_ON_TASARIM.md` §9 (A-46, A-47). Sert son 2026-11-30 14:15. K2 damga yazmaz: `fark_yok` bir kanıt satırıdır, "eşdeğer" demek DEĞİLDİR.

## Künye

- Dal: `worktree-agent-a2a852106d18261f6`; taban: `98462fd7`'den `git merge --ff-only 848aefa4` (HEAD `848aefa4`).
- Koşu kökü: `~/karadul_olcum/runs/dalga1-2026-11-23/GKE2/` (+ aday derlemesi `GKD/gke2_aday/`).
- Python `/opt/anaconda3/bin/python`, pyghidra 3.0.0; Ghidra `~/Library/BlackWidowBuild/ghidra_12.1.2_PUBLIC`; `PYTHONDONTWRITEBYTECODE=1`. `karadul.__file__` worktree'nin kodu.
- Başlangıç 11:46. Ana ağaca yazılmadı; model CLI'ı ve alt ajan yok. **Hiçbir ikili ya da nesne işlemcide çalıştırılmadı:** özgün ikili yalnız okundu (`Nesne`), yüklenmedi, hata ayıklayıcıya bağlanmadı; işlevler yalnız `PcodeEmulator`'da yorumlandı. Öykünme koşuları Ghidra kuyruğundan (`GKE2 …`).

## Sıra 1 — özgün görüntünün yüklenmesi (commit `ef430ed6`)

`karadul/reconstruction/gerikurma/goruntu.py` (saf Python; ikili yalnız okunur).

- **Adres:** öykünücü adresi = Ghidra adresi (ELF PIE: sanal adres + 0x100000; Mach-O: sanal adres). Çıktının `// Address` başlıkları ve `FUN_…` adları doğrudan öykünücü adresidir.
- **Sınıflar:** kod (metin + saplama), salt okunur (Mach-O `__TEXT` verisi + `__DATA_CONST`; ELF salt okunur + RELRO `.got`, `.data.rel.ro`, `.dynamic`, `.init_array`, `.fini_array`), yazılabilir veri (`__DATA`, `.data`, `.bss`; sıfır dolu sıfır). Kod ve salt okunura yazma tuzak. Sayfa ilk erişimde yazılır (komut çekimi için de).
- **Yeniden yerleştirme — seçilen yol:** ELF'te `.rela.dyn` + `.rela.plt` uygulanır (RELATIVE → ek + fark; GLOB_DAT / JUMP_SLOT / ABS64 → tanımlı simgede adres + ek, tanımsızda içe aktarılan adın ortak yapay adresi + ek; başka tür → yuva çözülemeyen). **Mach-O'da zincirli düzeltmeler çözüldü** (`LC_DYLD_CHAINED_FIXUPS`; `DYLD_CHAINED_PTR_64` ve `_64_OFFSET`, içe aktarma biçimi 1–3; ≈ 15 dakika, 40 dakikalık sınırın içinde). arm64e biçimleri ve eski `LC_DYLD_INFO` bağlama kodları çözülmüyor: o sayfalardan okuma `hükümsüz` ("yeniden yerleştirme gerektiren veri").
- **Pay (ölçüm köklerindeki sekiz ikili):** çözülemeyen yuva **0**, sayfa **0**. mac/tmux 6 225 düzeltme (5 993 yeniden konumlama, 232 bağlama; yeniden konumlamaların hepsinin hedefi görüntünün içinde), debian/cat 118, debian/zstd 612.
- Saplama girişi: `adrp` ile ya da `bti c` + `adrp` ile başlayan sözcük (ELF PLT'de ara sözcükler giriş sayılmaz).

## Sıra 2 — ürün yolu çözücüsü (commit `46778198`) ve motor (commit `b1da4f2f`)

- `UrunCozucu` (`yerlestir.py`): program adı adres taşıyan addan (`kk.addan_adres`) ya da ad haritasından (çakışan ad düşer); içe aktarılan ad HAM simge eşitliğiyle (İ-3) özgünün saplamasına (çağrı), GOT yuvasına (GOT üstünden erişim; içeriği adın yapay adresi) ya da yapay adrese (veri); eşlenemeyen → `hükümsüz: yerleştirme: içe aktarılan ad eşlenemedi`. Değişmez veri özgünün salt okunur veri bölgelerinde tek yerdeyse oraya; değilse kopya (kopyanın adresi gözlenebilire ulaşırsa `hükümsüz`).
- Motor (`oykun.py`): özgün görüntü belleği; özgün tarafta gövde dışına doğrudan dal, adayın da başvurduğu çağrılan girişi değilse görüntüde sürer; yazılabilir görüntü verisi devir 0'da ilk değer, çağrıdan sonra tembel; kuyruk çağrısı kuralı (`KUYRUK_CAGRI_KURALI`; dar, ön kayıt §2); kapsam kaydı (`CiftHukmu.kapsam`).
- Test: `tests/test_gk_e2_urun_yolu.py` (commit `11d41d6a`). Ölçüm betiği `scripts/arge/gerikurma/k2_aday_olc.py` (commit `eba66376`; derleme `cift_kumesi.derle` üstünden, betik süreç başlatmaz).

## Sıra 3 — ön kayıt (commit `981ceda2`)

`GK-E2_on_kayit.md`: sabitler, K2 profili ve bayraklarının ölçümü, kurallar, E1–E7.

## Sıra 4 — Ölçüm 1: iç tutarlılık (12:06 – 12:09; `GKE2/ozet/olc1_{10,100,100_2}.json`)

Kod: ön kayıttaki commit'ler (değişmedi). K1'in `geçti` verdiği işlevler, K1'in geçtiği ilk profilin GK-D nesnesiyle.

| Grup | çift | `fark_var` | `fark_var_arayuz` | `fark_yok` | `hükümsüz` (neden) |
|---|---|---|---|---|---|
| ilk 10 — mac | 10 | 0 | 0 | 10 | 0 |
| ilk 10 — Debian | 10 | 0 | 0 | 10 | 0 |
| **100 — mac/tmux** | 100 | **0** | **0** | 94 | 6 (bütçe: adım 3, değişmez veri kopyası 2, SIMD 1) |
| **100 — Debian (7 ikili)** | 100 | **0** | **0** | 98 | 2 (SIMD 1, değişmez veri kopyası 1) |

- **E1 tuttu (`fark_var` 0 / 200), E2 tuttu (`fark_var_arayuz` 0), E3 tuttu** (mac %6, Debian %2; ama en büyük neden mac'te bütçe: adım 3, kopya 2 — "en büyük neden kopya" kısmı **tutmadı**), **E4 tuttu:** iki koşunun hüküm imzası birebir (`dd8077ad7bf0225d…`).
- Süre / çift: ortanca 0,17 sn, %95 0,34 sn, en çok 1,58 sn (yük altında: `getloadavg` 6,4 / 7,7 / 7,4; ikinci koşu 7,7 / 7,8 / 7,4). Toplam 51,5 sn ve 46,6 sn (JVM açılışı dahil).
- Çözüm yolları (başvuru sayısı): mac ad haritası 32, adres taşıyan ad 20, değişmez veri kopya 9 (hepsi "özgünde birden çok"), tek yer 3; Debian adres taşıyan ad 11, içe aktarılan ad 3, ad haritası 2, kopya 1. Debian'ın K1 kümesi çoğunlukla ≤ 8 komutluk, başvurusuz işlevler: Ölçüm 1 içe aktarılan ad yolunu Debian'da yalnız 3 başvuruyla sınadı.
- `fark_yok`'larda kapsam (iki taraf aynı; aday = özgün baytları): mac komut ortanca 1,0 (79 / 94 tam, en az 0,32); koşullu dal / seçim içeren 31 işlevde iki yön ortanca 0,5 (14 / 31 tam). Debian 98 / 98 komut tam; koşullu içeren 14 işlevin 14'ünde iki yön görüldü.
- Hüküm: Ölçüm 2'ye geçilir.
