# T-2b — T-2 kuralının `t2/2` genişlemesi (`tip_kapisi = "tutarli2"`) — ilerleme

**Gönderim:** `docs/arge/2026-11-23_dalga1/gonderim/T2B.md`. **Ajan:** Opus. **Worktree:** `agent-a6e6ca012499dbcc2`. **Taban:** main `0555341b` (`--ff-only`; ürün kodu `urun-e5205d18` ile aynı). **Koşu kökü:** `~/karadul_olcum/runs/dalga1-2026-11-23/T2B/`. **Sert son:** 14:00. Başlangıç 11:25; `uptime` 11:27 yük 6,13 / 3,55 / 4,30.

**Ön kayıt:** `e7da6d6d` (`T-2b_on_kayit.md`).

## Durum

| Sıra (T2B.md) | Kalem | Durum |
|---|---|---|
| 1 | Okuma | bitti 11:30 |
| 2 | Hüküm 1 (keşif) | bitti 11:42 (öntanım + `a14` yedi ikili); mac/tmux ve ayrıştırıcı düzeltmesinden sonraki yeniden sayım 11:47 (§1) |
| 3 | Ön kayıt | bitti (`e7da6d6d`) |
| 4 | Kural ve sınamalar | bitti (`cee258a1`; yama `ee23ba6c`) |
| 5 | Küçük sınama | cat bitti 11:50 (tuttu, §3); htop kuyrukta |
| 6 | S8 kolları | `a14` + `tutarli` (taban) bitti 11:42; `a14` + `tutarli2` ve öntanım + `tutarli2` kuyrukta (paketin sabit ürün ağacı `~/karadul_olcum/urun-t2b-cee258a1`) |
| 7 | Ölçüm ve K2 | `a14` + `tutarli` K4P / K5P sürüyor |
| 8 | Mutasyon | sürüyor (t2b 18 / 18 + 1 eşdeğer; t2, t1, eski tanımlar) |
| 9 | Tam takım | bekliyor |
| 10 | Kapanış ve temizlik | bekliyor |

**Sıra sapması (gerekçeli):** `a14` + `tutarli` taban kolu kod yazılmadan kuyruğa verildi (ORTAK §6 "kuyruğa kod bittikten sonra"). Neden: kol bu paketin kodunu kullanmıyor (sabit ürün ağacı `urun-e5205d18`), `a14`'ün gövdeleri diskte yok (T-2 ağaçlarını sildi) ve hüküm 1'in `a14` sayımı bu koşunun `typed` ağacı olmadan yapılamaz; sert son 14:00.

## 1. Hüküm 1 (keşif; Ghidra'sız; ölçüldü)

Yöntem: `scripts/arge/gerikurma/tip_tutarlilik_olc.py hakem` + `kural`. Yeni seçenek `--taban-kip`: kök `eski` dışında bir kipte koşulmuşsa aday = `typed`'a yazılanlar ∪ ilk yinelemenin öneri kaydı; hakemin `tek` biçimi tabandan (bütün adaylar eski tipte) yalnız o değişken yeni tipe çevrilerek kurulur (öneriye inen aday son çıktıda eski tipte olduğu için). Kayıtlar `T2B/ozet/kesif/`, ara JSON'lar `T2B/kesif_is/`.

**Hakem yeniden üretimi:** öntanım (`ANA/s8_taban_e5205d18`) 18 tutarlı / 232 tutarsız; `a14` + `tutarli` kökü (bu paketin koşusu) 152 / 3 942 / ölçülemeyen 11 (mac/tmux'ta birimi bulunamayan 9 dosya). İkisi de T-2'nin sayısının aynısı. Yeniden oynatma 268 + 780 + 234 + 995 dosyada `typed`'ı bayt bayt verdi.

**Kuralın genişlemesi (`tutarli` → `tutarli2`; yeniden oynatma; ürünün dosya işlevi):**

| | `tutarli` bildirime | `tutarli2` bildirime | kural tutarlı ∧ hakem tutarsız |
|---|---|---|---|
| Öntanım (250) | 17 | **17** | 0 / 0 |
| `a14` (4 105; S8) | 23 | **57** | 0 / 0 |

`a14`'te ikili başına `tutarli` → `tutarli2`: cat 0 → 1, tree 0 → 1, Debian tmux 3 → 12, zstd 16 → 16, mac/tmux 4 → 27; sort, sqlite3, htop 0 → 0. Yeni 34 değişikliğin kanıtı (değişiklik başına birden çok olabilir): boş karşılaştırma 33, çağrı dönüşü `tanim` 27, çağrı dönüşü `tablo` 2; `&v` ve `v` argümanı 0. Kural ↔ hakem uyuşması 0,9762 (`tutarli` 0,9676). Hakemin tutarlı bulup kuralın hâlâ indirdiği 95.

**Neden az (ilk beş ikili; `T2B/ozet/kesif/kullanim_dok.py`; ayrıştırıcı düzeltmesinden ÖNCE sayıldı, aşağıdaki not):** çağrı sonucu ataması içeren 401 kullanım önerisinin çağrılanı ürünün bildiği imzaya göre çoğunlukla işaretçi döndürmüyor (aday sayısıyla `tanim`'da işaretçi değil 93, tabloda işaretçi değil 7, imza yok 52, işaretçi ve uyumlu 8); hakemin tutarlı bulduğu 25 değişikliğin 25'i tabanı zaten derlenmeyen birimde (çağrı satırındaki argüman sayısı hatası atama hatasını örtüyor; T-2'nin uyarısı).

**Ayrıştırıcı hatası (ön kayıttan sonra bulundu, düzeltildi):** tanım başlığı ayrıştırıcısının ilk sürümü işaretçi parametreli başlığı (`void f(long a, void **b)`) okuyamıyor ve imzayı tümden bilinmez sayıyordu (T-2'nin `_PARAM_RE`'si yıldızsız tip bekliyor). Sınama yakaladı (`test_islev_tanimi`); düzeltmeden sonra `a14`'te `tutarli2` 24 → 57 (yedi ikili + mac/tmux). Ön kayıt §0'daki "yedi ikilide 20 → 24" ve "neden az" sayıları düzeltmeden önceki koddandır; beklentiler değiştirilmedi.

## 2. Kural ve kip (`cee258a1`)

- `xtride_typer.kullanim_tutarliligi(…, cagri_imzalari=None)`: verilmezse `t2/1` ile bayt eşit (sonuçta `kanit` alanı yok, sürüm `t2/1`); verilirse sürüm `t2/2`, dört ek biçim (ön kayıt §1): (a) `cagri_donusu_kaniti`, (b) `adres_argumani_kaniti`, (c) `deger_argumani_kaniti`, (d) `bos_karsilastirma`. Örtük atanabilirlik `isaretci_atanabilir` (aynı tip; `void *` ↔ nesne işaretçisi; hedefte `const` eklemek serbest; kaynakta `const` / `volatile` yok; işlev işaretçisi hayır).
- İmza haritası `cagri_imzalari_kur`: önce belgeli kitaplık tablosu (`gerikurma.imza_tablosu.TABLO`; `_feedback_typing_extras.xtride_tablo_imzalari`, Mach-O'da `_` önekli), sonra dizindeki tanım başlıkları (`islev_tanimi`); farklı imzalı iki tanım düşer.
- Ürün adımı (`run_xtride_typing`): `tutarli2`'de harita bir kez kurulur (biçim `static/ghidra_combined_results.json`'dan; okunamazsa ELF adları); öneri kaydına `kullanim_kurali: t2/2`, `bildirime_yazilan_kanitli`, `kanitli_dosyalar` (çağrılan, tip, kaynak), `cagri_imzasi_sayisi`. `tutarli` kaydı değişmez.
- Sınamalar: yeni `tests/test_t2b_genisleme.py` 95; bayatlayan `tests/test_t2_kullanim_tutarliligi.py::test_kip_listesi_ve_okuma` (kip listesi) güncellendi. XTRIDE / tip adımına değen 14 dosya 478 geçti.
- Yama: `docs/arge/2026-11-23_dalga1/yamalar/T2B__config.py.patch` (yalnız yorum; `git apply --check` geçti; uygulanmadı).

## 3. Küçük sınama (ürün koşusu)

Paketin sabit ürün ağacı `~/karadul_olcum/urun-t2b-cee258a1` (`git worktree add --detach`, `cee258a1`, altı veri bağı); künyede `agac` bu ağaç, `kirli` boş. `cat` (`a14` + `tutarli2`; 57 sn; yük 17): öneri kaydı `kip: tutarli2`, `kullanim_kurali: t2/2`, bildirime yazılan 1, kanıtlı 1 (`aligned_alloc`, tablo, + boş karşılaştırma), `cagri_imzasi_sayisi` 397. Yeniden oynatmanın öngördüğüyle aynı.
