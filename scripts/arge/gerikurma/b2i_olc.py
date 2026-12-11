#!/usr/bin/env python3
"""B2I: c_namer'da yanlış ad yazan üç durumun sayımı (B-2, I-1, I-3) — hazır koşu köklerini okur.

Gönderim: ``docs/arge/2026-11-23_dalga1/gonderim/B2I.md``; ön kayıt ``gerikurma/B2I_on_kayit.md``.
Ürün koşusu yapmaz, hiçbir hedef ikiliyi çalıştırmaz. Bağ ↔ DWARF eşlemesi ve ad ölçütleri
``ad_bagi_olc.py``'den, aday listesi ve çağrı yeri adları ``ad_uzlasma_olc.py``'den içe aktarılır
(tek tanım; yeni ölçüt yazılmaz).

Sayılanlar (kol başına; ``--kol ad=kök`` birden çok verilirse ilki taban, öbürleri ona göre geçiş):

* **B-2** (R2 bağı, köken kaydı ``per_function[f][g]``): ``celiski`` = strateji başına ilk adaylarda
  ``api_param`` ve ``body_param`` var ve adları farklı; ``k2t`` = kazanan ``api_param`` iken çağrı
  yerlerinin önerdiği adlar (``api_param_adlari``; Ghidra ham gövdesi) ``coklu_tutarsiz``. Eşlenen
  bağda yazılan adın gevşek doğruluğu.
* **I-1** (genel ad, köken kaydı ``global[k]``, ``string_context`` / alt kanal ``oz_ad``): kanıt dizgisi
  S'nin geçtiği işlevler R(S) = dizgi dökümündeki başvuranlar ∪ Ghidra ham gövdesinde ``"S"`` literali
  geçen işlevler. ``coklu`` = |R(S)| ≥ 2; ``cagiran`` = R(S)'de adlandırılan işlevin bir çağıranı var;
  ``oz`` = R(S) ⊆ {işlevin kendisi}. İsabet: DWARF işlev adı (Debian; ``match_lenient``).
* **I-3** (son çıktı ``out/src``): ürünün verdiği bir işlev adı N (``out/naming_map.json`` →
  ``mappings`` / ``candidates`` ve ``src/naming_map.json`` → ``global`` değerleri) girintili bir satırda
  çağrılıyor (``N(``) ama hiçbir ``.c`` / ``.h`` dosyasında 0. sütunda tanımı / bildirimi yok. Kanal:
  ``mappings`` / ``candidates`` kaydının ``channel`` / ``source``'u, yoksa c_namer köken kaydının
  stratejisi.

Çıktı ``<cikti>/b2i_<ad>.json`` (yalnız sayı); ad / dizgi dökümü yalnız ``--dokum`` ile (koşu kökü).

``govde`` (B2I2 hüküm 1; yeniden oynatma, Ghidra yok): c_namer'ın her geçişinin (``src``,
``src_iter<N>``) girdisi kök ağaçtan kurulur, gövde ayırıcısı (``c_namer.govde_olaylari``) kapalı ve
``govde`` kipinde koşulur; olaylar ``tanim`` / sahte (``cagri_noktali_virgul``, ``girintili``,
``diger``) diye sınıflanır; son gövdesi sahte kalan işlevin o geçişteki genel adı (strateji, DWARF
gevşek doğruluk) ve yerel kayıt sayısı sayılır. Çıktı ``<cikti>/govde_<ad>.json``.

Kullanım (worktree kökünden)::

    python scripts/arge/gerikurma/b2i_olc.py say --kol K=<kök> [--kol A=<kök>] --cikti <dizin> --ad <ad>
    python scripts/arge/gerikurma/b2i_olc.py govde --kol <kök> --cikti <dizin> --ad <ad> [--dokum <dizin>]
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import re
import sys
from pathlib import Path

DEPO = Path(__file__).resolve().parents[3]
if str(DEPO) not in sys.path:
    sys.path.insert(0, str(DEPO))


def _modul(ad: str, yol: Path):
    spec = importlib.util.spec_from_file_location(ad, yol)
    m = importlib.util.module_from_spec(spec)
    sys.modules[ad] = m
    spec.loader.exec_module(m)
    return m


AB = _modul("ad_bagi_olc_b2i", DEPO / "scripts" / "arge" / "gerikurma" / "ad_bagi_olc.py")
AU = _modul("ad_uzlasma_olc_b2i", DEPO / "scripts" / "arge" / "gerikurma" / "ad_uzlasma_olc.py")

#: B-2'nin çelişki çifti (GK-AD2 §9.1).
CELISKI_CIFTI = ("api_param", "body_param")
_FUN = re.compile(r"^FUN_([0-9a-fA-F]+)$")
#: 0. sütunda tanım / bildirim: ``tip [*]ad(`` (yorum, önişlemci ve girintili satır değil).
_TANIM = re.compile(r"^(?![#/ \t*])(?:[A-Za-z_][\w]*[ \t\*]+)+\**([A-Za-z_]\w*)\s*\(", re.M)
#: Girintili satırda çağrı (``ad(``); yorum satırları ayrıca atılır.
_CAGRI = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


# ---------------------------------------------------------------------------
# saf işlevler
# ---------------------------------------------------------------------------
def b2_sinifi(adaylar: list[tuple[str, str, float]]) -> str | None:
    """Strateji başına ilk adaylar → ``celiski`` (``api_param`` ≠ ``body_param``), ``ayni`` ya da None."""
    d = {s: a for s, a, _c in adaylar}
    if not all(k in d for k in CELISKI_CIFTI):
        return None
    return "ayni" if d[CELISKI_CIFTI[0]] == d[CELISKI_CIFTI[1]] else "celiski"


def dizgi_islevleri(strings_json: dict | None, govdeler: dict[str, str]) -> dict[str, set[str]]:
    """Dizgi değeri → onu başvuran / gövdesinde literal olarak taşıyan işlev adları (Ghidra adı)."""
    r: dict[str, set[str]] = collections.defaultdict(set)
    for s in (strings_json or {}).get("strings") or []:
        v = s.get("value")
        if not isinstance(v, str):
            continue
        for x in s.get("xrefs") or []:
            if x.get("from_function"):
                r[v].add(str(x["from_function"]))
    for f, g in govdeler.items():
        for lit in re.findall(r'"([^"]{3,80})"', g):
            r[lit].add(f)
    return r


def i1_sinifi(f: str, kanit: str, r: dict[str, set[str]], cagiranlar: dict[str, set[str]]) -> str:
    """Öz ad kanıtının sınıfı: ``coklu`` (≥ 2 işlevde), ``cagiran`` (tek işlev, çağıranı), ``baska``
    (tek başka işlev), ``oz`` (yalnız kendisi ya da hiçbiri)."""
    rs = r.get(kanit) or set()
    if len(rs) >= 2:
        return "coklu"
    diger = rs - {f}
    if not diger:
        return "oz"
    return "cagiran" if diger & (cagiranlar.get(f) or set()) else "baska"


def tanim_ve_cagrilar(metinler: list[str]) -> tuple[set[str], set[str]]:
    """Proje dosyaları → (0. sütunda tanımı / bildirimi olan adlar, girintili satırda çağrılan adlar)."""
    tanim: set[str] = set()
    cagri: set[str] = set()
    for m in metinler:
        tanim.update(_TANIM.findall(m))
        for satir in m.splitlines():
            if not satir[:1].isspace():
                continue
            s = satir.strip()
            if s.startswith(("//", "/*", "*")):
                continue
            cagri.update(_CAGRI.findall(s.split("//", 1)[0]))
    return tanim, cagri


def i3_adlari(urun_adlari: dict[str, str], tanim: set[str], cagri: set[str]) -> dict[str, str]:
    """Ürünün verdiği ad → kanal; çağrıda geçip tanımı / bildirimi olmayanlar."""
    return {a: k for a, k in sorted(urun_adlari.items()) if a in cagri and a not in tanim}


# ---------------------------------------------------------------------------
# G/Ç
# ---------------------------------------------------------------------------
def _json(p: Path):
    return json.loads(Path(p).read_text(encoding="utf-8")) if Path(p).is_file() else None


def _govdeler(ws: Path) -> dict[str, str]:
    d = Path(ws) / "static" / "ghidra_output" / "decompiled"
    return {p.stem: p.read_text(encoding="utf-8", errors="replace") for p in sorted(d.glob("*.c"))}


def _cagiranlar(cg: dict | None) -> dict[str, set[str]]:
    r: dict[str, set[str]] = {}
    for n in ((cg or {}).get("nodes") or {}).values():
        r[str(n.get("name"))] = {str(c.get("name")) for c in n.get("callers") or []}
    return r


def urun_islev_adlari(out: Path, src_map: dict | None, prov: dict | None) -> dict[str, str]:
    """Ürünün verdiği işlev adları → kanal (son harita, aday listesi, c_namer genel haritası)."""
    adlar: dict[str, str] = {}
    nm = _json(Path(out) / "naming_map.json") or {}
    for bolum in ("mappings", "candidates"):
        for _k, v in (nm.get(bolum) or {}).items():
            if isinstance(v, dict) and v.get("new_name"):
                adlar.setdefault(str(v["new_name"]), f"{bolum}:{v.get('channel') or v.get('source')}")
    g = (prov or {}).get("global") or {}
    for k, yeni in ((src_map or {}).get("global") or {}).items():
        adlar.setdefault(str(yeni), f"c_namer:{(g.get(k) or {}).get('strategy')}")
    return adlar


def proje_metinleri(out: Path) -> list[str]:
    kok = Path(out) / "src"
    return [p.read_text(encoding="utf-8", errors="replace")
            for p in sorted(list(kok.rglob("*.c")) + list(kok.rglob("*.h")))]


def kol_say(anahtar: str, kok: Path, dwarf: dict | None, ofset: int, uretim: set, gevsek, tam,
            api_db, dokum: list | None) -> dict:
    veri = AB.kol_oku(kok, anahtar)
    if veri is None:
        return {"durum": "kol_yok"}
    ws = Path(veri["ws"])
    prov = veri["prov"] or {}
    pp = prov.get("per_function") or {}
    c = collections.Counter()
    # --- B-2 (yalnız Debian'da eşleme; mac'te yalnız sayı) ---
    baglar = AB.baglari_kur(None, veri["r2"], veri["prov"], veri["pcode"])
    yargilar = (AB.kol_yargilari(baglar, dwarf, ofset, uretim, gevsek, tam) if dwarf is not None
                else [{"durum": "dwarf_yok"} for _ in baglar])
    govde_onbellek: dict = {}
    for b, y in zip(baglar, yargilar):
        rec = (pp.get(b["f"]) or {}).get(b["g"])
        if rec is None:
            continue
        adaylar = AU.aday_listesi(rec)
        es = y["durum"] == "eslendi"
        dogru = bool(es and y["hukum"]["gevsek"])
        sinif = b2_sinifi(adaylar)
        if sinif is not None:
            c[f"b2:{sinif}:{b['tur']}:n"] += 1
            c[f"b2:{sinif}:{b['tur']}:eslendi"] += int(es)
            c[f"b2:{sinif}:{b['tur']}:dogru"] += int(dogru)
            c[f"b2:{sinif}:kazanan:{adaylar[0][0]}"] += 1
        if adaylar and adaylar[0][0] == "api_param":
            govde = AU._govde_oku(ws, b["f"], govde_onbellek)
            t = AU.tutarlilik(AU.api_param_adlari(govde, b["g"], api_db)) if govde is not None else "govde_yok"
            c[f"k2t:{t}:{b['tur']}:n"] += 1
            c[f"k2t:{t}:{b['tur']}:eslendi"] += int(es)
            c[f"k2t:{t}:{b['tur']}:dogru"] += int(dogru)
            ck = rec.get("cagri_yerleri")
            if ck is not None:
                c["b2c:kayitli"] += 1
    # ürünün kendi B2I sayaçları (yineleme başına; kurallar kapalıyken bölüm yok)
    for p in sorted((ws / "reconstructed").glob("src*/naming_provenance.json")):
        for k, n in ((((_json(p) or {}).get("b2i")) or {}).get("sayim") or {}).items():
            c[f"urun:{p.parent.name}:{k}"] += int(n)
    # --- I-1 ---
    govdeler = _govdeler(ws)
    r = dizgi_islevleri(_json(ws / "static" / "ghidra_strings.json"), govdeler)
    cag = _cagiranlar(_json(ws / "static" / "ghidra_call_graph.json"))
    islev_durum: dict[str, dict] = {}
    # c_namer her yinelemede (``src``, ``src_iter<N>``) ayrı köken kaydı yazar; yinelemede yalnız
    # değişen dosyalar işlenir. Öz ad kaydı bütün yinelemelerden, (anahtar, ad) tekil.
    oz: dict[tuple[str, str], dict] = {}
    for p in sorted((ws / "reconstructed").glob("src*/naming_provenance.json")):
        for k, rec in ((_json(p) or {}).get("global") or {}).items():
            if rec.get("strategy") == "string_context" and rec.get("sub_channel") == "oz_ad":
                oz.setdefault((k, str(rec.get("new_name"))), rec)
    for (k, _ad), rec in sorted(oz.items()):
        s = i1_sinifi(k, str(rec.get("evidence") or ""), r, cag)
        c[f"i1:{s}:n"] += 1
        m = _FUN.match(k)
        if dwarf is not None and m:
            fn = dwarf.get(int(m.group(1), 16) - ofset)
            if fn and fn.get("ad"):
                d = bool(gevsek(str(rec.get("new_name")), [fn["ad"]]))
                c[f"i1:{s}:eslendi"] += 1
                c[f"i1:{s}:dogru"] += int(d)
        if dokum is not None:
            dokum.append({"ikili": anahtar, "islev": k, "ad": rec.get("new_name"),
                          "kanit": rec.get("evidence"), "sinif": s})
    # işlev adı doğruluğu (I-1 geçişi için): Debian, FUN_ anahtarlı son ad
    nm = _json(kok / anahtar / "out" / "naming_map.json") or {}
    for k, v in (nm.get("mappings") or {}).items():
        m = _FUN.match(k)
        if dwarf is None or not m or not isinstance(v, dict):
            continue
        fn = dwarf.get(int(m.group(1), 16) - ofset)
        if fn and fn.get("ad"):
            islev_durum[k] = {"durum": "dogru" if gevsek(str(v.get("new_name")), [fn["ad"]]) else "yanlis",
                              "kanal": str(v.get("channel") or v.get("source"))}
    # --- I-3 ---
    out = kok / anahtar / "out"
    tanim, cagri = tanim_ve_cagrilar(proje_metinleri(out))
    i3 = i3_adlari(urun_islev_adlari(out, veri["r2"], prov), tanim, cagri)
    c["i3:n"] = len(i3)
    for _a, kanal in i3.items():
        c[f"i3:kanal:{kanal}"] += 1
    if dokum is not None:
        dokum.extend({"ikili": anahtar, "i3_ad": a, "kanal": k} for a, k in i3.items())
    return {"durum": "tamam", "sayim": dict(sorted(c.items())), "islev": islev_durum}


def islev_gecisi(a: dict[str, dict], b: dict[str, dict]) -> dict:
    t = collections.Counter()
    for k in set(a) | set(b):
        sa, sb = a.get(k, {}).get("durum", "yok"), b.get(k, {}).get("durum", "yok")
        t[f"{sa}_kaldi" if sa == sb else f"{sa}_to_{sb}"] += 1
    return dict(sorted(t.items()))


def komut_say(args) -> int:
    gevsek, tam = AB.ad_olcutleri()
    from karadul.reconstruction.api_param_db import APIParamDB
    api_db = APIParamDB()._db
    kollar = {}
    for k in args.kol:
        ad, yol = k.split("=", 1)
        kollar[ad] = Path(yol).expanduser()
    esleme = _json(AB.DBGSYM_ESLEME) or {}
    dokum: list | None = [] if args.dokum else None
    sonuc: dict = {"ikili": {}, "toplam": {}}
    ilk = next(iter(kollar))
    for anahtar in args.yalniz or AB.S8:
        dwarf, ofset, uretim = None, 0, set()
        if anahtar in esleme:
            dsym = Path(esleme[anahtar]["debug"])
            dwarf = AB.dwarf_yukle(dsym)
            v0 = AB.kol_oku(kollar[ilk], anahtar)
            adresler = {int(s["a"], 16) for s in (v0 or {}).get("pcode", []) if s.get("a")}
            ofset = max((0, 0x100000), key=lambda o: sum(1 for a in dwarf if a + o in adresler))
            uretim = AB._imza_olc()._derleyici_simgeleri(dsym, ofset)
        s = {k: kol_say(anahtar, p, dwarf, ofset, uretim, gevsek, tam, api_db, dokum)
             for k, p in kollar.items()}
        gec = {f"{ilk}->{k}": islev_gecisi(s[ilk].get("islev") or {}, s[k].get("islev") or {})
               for k in kollar if k != ilk}
        sonuc["ikili"][anahtar] = {k: {"durum": v["durum"], "sayim": v.get("sayim")} for k, v in s.items()}
        sonuc["ikili"][anahtar]["islev_gecisi"] = gec
        for k, v in s.items():
            t = sonuc["toplam"].setdefault(k, collections.Counter())
            t.update(v.get("sayim") or {})
        for g, v in gec.items():
            sonuc["toplam"].setdefault(f"islev_gecisi:{g}", collections.Counter()).update(v)
        print(anahtar, json.dumps({k: {x: y for x, y in (v.get("sayim") or {}).items()
                                       if x.startswith(("b2:celiski", "k2t:coklu_tutarsiz", "i1:", "i3:n"))}
                                   for k, v in s.items()}, ensure_ascii=False))
    sonuc["toplam"] = {k: dict(sorted(v.items())) for k, v in sonuc["toplam"].items()}
    cikti = AB.cikti_koku(args.cikti)
    cikti.mkdir(parents=True, exist_ok=True)
    (cikti / f"b2i_{args.ad}.json").write_text(
        json.dumps(sonuc, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    if dokum is not None:
        d = AB.cikti_koku(args.dokum)
        d.mkdir(parents=True, exist_ok=True)
        (d / f"b2i_{args.ad}_dokum.json").write_text(json.dumps(dokum, ensure_ascii=False, indent=0) + "\n",
                                                     encoding="utf-8")
    print("TOPLAM", json.dumps(sonuc["toplam"], ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# B2I2: gövde ayırıcısı (``c_namer.govde_olaylari``) — sahte tanım sayımı (yeniden oynatma)
# ---------------------------------------------------------------------------
def govde_olay_sinifi(lines: list[str], bas: int, son: int) -> str:
    """Bir gövde olayının sınıfı: ``tanim`` ya da sahte alt türü (B2I2 hüküm 1).

    Tanım: imza satırı girintisiz ve kapanış satırında ``{`` var ya da sonraki boş olmayan satır
    ``{`` ile başlıyor. Sahte: ``cagri_noktali_virgul`` (sonraki satır ``;``: çok satırlı çağrı),
    ``girintili`` (imza satırı girintili, sonrası ``;`` değil), ``diger``.
    """
    sonraki = next((s.lstrip() for s in lines[son + 1:] if s.strip()), "")
    if not lines[bas][:1].isspace() and ("{" in lines[son] or sonraki.startswith("{")):
        return "tanim"
    if "{" not in lines[son] and sonraki.startswith(";"):
        return "cagri_noktali_virgul"
    return "girintili" if lines[bas][:1].isspace() else "diger"


def gecis_girdileri(ws: Path) -> list[tuple[str, list[Path]]]:
    """c_namer geçişleri: (çıktı dizini adı, girdi dosyaları sıralı).

    ``src``: ``deobfuscated/decompiled`` (yoksa Ghidra ham çıktısı); ``src_iter<N>``: önceki
    yinelemenin son dizininden (``typed`` / ``typed_iter<N-1>``) yalnız ``src_iter<N>``'de yazılan
    dosyalar (artımlı yineleme; ``_feedback_naming``'in seçimi).
    """
    rec = Path(ws) / "reconstructed"
    g0 = Path(ws) / "deobfuscated" / "decompiled"
    if not g0.is_dir():
        g0 = Path(ws) / "static" / "ghidra_output" / "decompiled"
    r = [("src", sorted(g0.glob("*.c")))]
    n = 1
    while (rec / f"src_iter{n}").is_dir():
        onceki = rec / ("typed" if n == 1 else f"typed_iter{n - 1}")
        adlar = {p.name for p in (rec / f"src_iter{n}").glob("*.c")}
        r.append((f"src_iter{n}", sorted(p for p in onceki.glob("*.c") if p.name in adlar)))
        n += 1
    return r


def gecis_govde_say(dosyalar: list[Path], adlar: list[str], govde: bool) -> dict:
    """Bir geçişin gövde olayları → sınıf sayıları, son gövdesi sahte olan adlar, üstüne yazılanlar."""
    from karadul.reconstruction.aho_replacer import AhoFinder
    from karadul.reconstruction.c_namer import govde_olaylari
    finder = AhoFinder(adlar) if adlar else None
    c = collections.Counter()
    son_sinif: dict[str, str] = {}
    ust_yazilan: set[str] = set()
    sahte_ornek: dict[str, dict] = {}
    for p in dosyalar:
        metin = p.read_text(encoding="utf-8", errors="replace")
        lines = metin.split("\n")
        olaylar = govde_olaylari(metin, finder, govde)
        if not any(govde_olay_sinifi(lines, b, s) == "tanim" for _a, _g, b, s in olaylar):
            c["dosya:tanimsiz"] += 1
        for ad, _g, b, s in olaylar:
            sinif = govde_olay_sinifi(lines, b, s)
            c[f"olay:{sinif}"] += 1
            if sinif != "tanim":
                if son_sinif.get(ad) == "tanim":
                    ust_yazilan.add(ad)
                sahte_ornek[ad] = {"dosya": p.name, "satir": b + 1, "sinif": sinif}
            son_sinif[ad] = sinif
    c["dosya"] = len(dosyalar)
    sahte = {a: sahte_ornek[a] for a, s in son_sinif.items() if s != "tanim"}
    return {"sayim": c, "sahte": sahte, "ust_yazilan": ust_yazilan}


def kol_govde(anahtar: str, kok: Path, dwarf: dict | None, ofset: int, gevsek, dokum: list | None) -> dict:
    ws = AB.calisma_alani(kok, anahtar)
    if ws is None:
        return {"durum": "kol_yok"}
    fj = _json(ws / "static" / "ghidra_functions.json") or _json(
        ws / "static" / "ghidra_output" / "functions.json") or {}
    adlar = [str(f.get("name")) for f in fj.get("functions") or [] if f.get("name")]
    c = collections.Counter()
    for gecis, dosyalar in gecis_girdileri(ws):
        for kip, govde in (("kapali", False), ("govde", True)):
            r = gecis_govde_say(dosyalar, adlar, govde)
            for k, n in r["sayim"].items():
                c[f"{kip}:{gecis}:{k}"] += n
            c[f"{kip}:{gecis}:sahte_kalan"] += len(r["sahte"])
            c[f"{kip}:{gecis}:sahte_ust_yazdi"] += len(r["ust_yazilan"] & set(r["sahte"]))
            if kip != "kapali":
                continue
            prov = _json(ws / "reconstructed" / gecis / "naming_provenance.json") or {}
            g = prov.get("global") or {}
            pf = prov.get("per_function") or {}
            islenen = {p.stem for p in dosyalar}
            for ad, ornek in sorted(r["sahte"].items()):
                c[f"{kip}:{gecis}:sahte:tanim_dosyasi_" + ("islendi" if ad in islenen else "islenmedi")] += 1
                rec = g.get(ad)
                if rec and rec.get("new_name"):
                    st = f"{rec.get('strategy')}/{rec.get('sub_channel') or '-'}"
                    c[f"{kip}:{gecis}:sahte_ad:{st}"] += 1
                    m = _FUN.match(ad)
                    fn = dwarf.get(int(m.group(1), 16) - ofset) if (dwarf is not None and m) else None
                    if fn and fn.get("ad"):
                        d = bool(gevsek(str(rec.get("new_name")), [fn["ad"]]))
                        c[f"{kip}:{gecis}:sahte_ad:eslendi"] += 1
                        c[f"{kip}:{gecis}:sahte_ad:dogru"] += int(d)
                yerel = pf.get(ad) or {}
                if yerel:
                    c[f"{kip}:{gecis}:sahte_yerel_kayit"] += len(yerel)
                if dokum is not None:
                    dokum.append({"ikili": anahtar, "gecis": gecis, "islev": ad, **ornek,
                                  "genel_ad": (rec or {}).get("new_name"),
                                  "strateji": (rec or {}).get("strategy"), "yerel_kayit": len(yerel)})
    return {"durum": "tamam", "sayim": dict(sorted(c.items()))}


def komut_govde(args) -> int:
    gevsek, _tam = AB.ad_olcutleri()
    kok = Path(args.kol).expanduser()
    esleme = _json(AB.DBGSYM_ESLEME) or {}
    dokum: list | None = [] if args.dokum else None
    sonuc: dict = {"ikili": {}, "toplam": collections.Counter()}
    for anahtar in args.yalniz or AB.S8:
        dwarf, ofset = None, 0
        if anahtar in esleme:
            dwarf = AB.dwarf_yukle(Path(esleme[anahtar]["debug"]))
            v0 = AB.kol_oku(kok, anahtar)
            adresler = {int(s["a"], 16) for s in (v0 or {}).get("pcode", []) if s.get("a")}
            ofset = max((0, 0x100000), key=lambda o: sum(1 for a in dwarf if a + o in adresler))
        s = kol_govde(anahtar, kok, dwarf, ofset, gevsek, dokum)
        sonuc["ikili"][anahtar] = s
        sonuc["toplam"].update(s.get("sayim") or {})
        print(anahtar, json.dumps({k: v for k, v in (s.get("sayim") or {}).items()
                                   if "sahte" in k or "olay:" in k}, ensure_ascii=False))
    sonuc["toplam"] = dict(sorted(sonuc["toplam"].items()))
    cikti = AB.cikti_koku(args.cikti)
    cikti.mkdir(parents=True, exist_ok=True)
    (cikti / f"govde_{args.ad}.json").write_text(
        json.dumps(sonuc, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    if dokum is not None:
        d = AB.cikti_koku(args.dokum)
        d.mkdir(parents=True, exist_ok=True)
        (d / f"govde_{args.ad}_dokum.json").write_text(json.dumps(dokum, ensure_ascii=False, indent=0) + "\n",
                                                       encoding="utf-8")
    print("TOPLAM", json.dumps(sonuc["toplam"], ensure_ascii=False))
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    alt = p.add_subparsers(dest="komut", required=True)
    g = alt.add_parser("govde", help="B2I2: gövde ayırıcısının sahte tanımları (yeniden oynatma)")
    g.add_argument("--kol", required=True, help="S8 kökü")
    g.add_argument("--cikti", type=Path, required=True)
    g.add_argument("--ad", required=True)
    g.add_argument("--yalniz", action="append")
    g.add_argument("--dokum", type=Path)
    g.set_defaults(fn=komut_govde)
    q = alt.add_parser("say")
    q.add_argument("--kol", action="append", required=True, help="ad=<kök>; ilki taban")
    q.add_argument("--cikti", type=Path, required=True)
    q.add_argument("--ad", required=True)
    q.add_argument("--yalniz", action="append")
    q.add_argument("--dokum", type=Path)
    q.set_defaults(fn=komut_say)
    return p


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
