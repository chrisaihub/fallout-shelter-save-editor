#!/usr/bin/env python3
"""Fallout Shelter save editor core library + CLI.

Zero dependencies (pure-Python AES-256-CBC). Works with the .sav format used by
https://github.com/rakion99/shelter-editor (AES-256-CBC + PKCS7 + base64).

Usage:
    python3 shelter_cli.py inspect  Vault1.sav
    python3 shelter_cli.py decrypt Vault1.sav -o plain.json
    python3 shelter_cli.py encrypt plain.json -o Vault1.sav
    python3 shelter_cli.py apply   Vault1.sav --spec spec.json
    python3 shelter_cli.py verify  Vault1.sav

The module can also be imported:

    from shelter_cli import ShelterSave, apply_spec
    save = ShelterSave.load("Vault1.sav")
    apply_spec(save, {"ops": [{"op": "set", "path": "gender", "value": 2}]})
    save.write("Vault1.sav")
"""

import argparse
import base64
import copy
import itertools
import json
import os
import random
import re
import sys

# --------------------------------------------------------------------------- #
# Save format constants (from shelter-editor js/shelter.js + js/DeEn.js)
# --------------------------------------------------------------------------- #
KEY_WORDS = [2815074099, 1725469378, 4039046167, 874293617,
             3063605751, 3133984764, 4097598161, 3620741625]
KEY = b"".join(w.to_bytes(4, "big") for w in KEY_WORDS)
IV = bytes.fromhex("7475383967656A693334307438397532")  # "tu89geji340t89u2"

# --------------------------------------------------------------------------- #
# Minimal AES-256 implementation (encryption + decryption, ECB blocks)
# --------------------------------------------------------------------------- #
def _xtime(a):
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a & 0xFF


def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p & 0xFF


def _ginv(a):
    if a == 0:
        return 0
    for b in range(1, 256):
        if _gmul(a, b) == 1:
            return b
    raise ValueError("no inverse")


def _sbox_byte(a):
    inv = _ginv(a)
    s = inv
    for i in (1, 2, 3, 4):
        s ^= ((inv << i) | (inv >> (8 - i))) & 0xFF
    return s ^ 0x63


SBOX = [_sbox_byte(a) for a in range(256)]
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
        0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]


def _expand_key(key):
    assert len(key) == 32
    w = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    for i in range(8, 60):
        t = w[i - 1][:]
        if i % 8 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // 8 - 1]
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(15)]


def _add_round_key(s, rk):
    return [s[i] ^ rk[i] for i in range(16)]


def _sub_bytes(s, inv=False):
    box = INV_SBOX if inv else SBOX
    return [box[b] for b in s]


def _shift_rows(s, inv=False):
    out = s[:]
    for r in range(1, 4):
        for c in range(4):
            src = (c - r) % 4 if inv else (c + r) % 4
            out[r + 4 * c] = s[r + 4 * src]
    return out


def _mix_columns(s, inv=False):
    m = (14, 11, 13, 9) if inv else (2, 3, 1, 1)
    out = [0] * 16
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        for i in range(4):
            v = 0
            for j in range(4):
                v ^= _gmul(m[(j - i) % 4], a[j])
            out[4 * c + i] = v
    return out


def _build_tables(m):
    """T-tables: T[j][a][i] = contribution of input byte a (position j) to output byte i."""
    t = [[None] * 256 for _ in range(4)]
    for a in range(256):
        for j in range(4):
            t[j][a] = [_gmul(m[(j - i) % 4], a) for i in range(4)]
    return t


# Round key schedule and T-tables are computed once at import time.
_RKS = _expand_key(KEY)
_T = _build_tables((2, 3, 1, 1))
_TI = _build_tables((14, 11, 13, 9))


def _encrypt_block(block, rks, T):
    """AES block encrypt: SubBytes + ShiftRows + MixColumns + AddRoundKey fused per column."""
    s = _add_round_key(block, rks[0])
    for r in range(1, 14):
        rk = rks[r]
        out = [0] * 16
        for c in range(4):
            a = [SBOX[s[i + 4 * ((c + i) % 4)]] for i in range(4)]
            t0, t1, t2, t3 = T[0][a[0]], T[1][a[1]], T[2][a[2]], T[3][a[3]]
            for i in range(4):
                out[4 * c + i] = t0[i] ^ t1[i] ^ t2[i] ^ t3[i] ^ rk[4 * c + i]
        s = out
    out = [0] * 16
    for c in range(4):
        for i in range(4):
            out[i + 4 * c] = SBOX[s[i + 4 * ((c + i) % 4)]]
    return _add_round_key(out, rks[14])


def _decrypt_block(block, rks, TI):
    """Equivalent inverse cipher: InvShiftRows + InvSubBytes + AddRoundKey + InvMixColumns."""
    s = _add_round_key(block, rks[14])
    for r in range(13, 0, -1):
        rk = rks[r]
        tmp = [0] * 16
        for c in range(4):
            for i in range(4):
                tmp[i + 4 * c] = INV_SBOX[s[i + 4 * ((c - i) % 4)]] ^ rk[i + 4 * c]
        out = [0] * 16
        for c in range(4):
            a = tmp[4 * c:4 * c + 4]
            t0, t1, t2, t3 = TI[0][a[0]], TI[1][a[1]], TI[2][a[2]], TI[3][a[3]]
            for i in range(4):
                out[4 * c + i] = t0[i] ^ t1[i] ^ t2[i] ^ t3[i]
        s = out
    out = [0] * 16
    for c in range(4):
        for i in range(4):
            out[i + 4 * c] = INV_SBOX[s[i + 4 * ((c - i) % 4)]] ^ rks[0][i + 4 * c]
    return out


def aes_cbc_encrypt(data, key=KEY, iv=IV):
    rks = _RKS if key == KEY else _expand_key(key)
    pad = 16 - (len(data) % 16)
    data = data + bytes([pad]) * pad
    prev, out = list(iv), bytearray()
    for off in range(0, len(data), 16):
        block = [a ^ b for a, b in zip(data[off:off + 16], prev)]
        prev = _encrypt_block(block, rks, _T)
        out += bytes(prev)
    return bytes(out)


def aes_cbc_decrypt(data, key=KEY, iv=IV):
    if len(data) % 16:
        raise ValueError("ciphertext length must be a multiple of 16")
    rks = _RKS if key == KEY else _expand_key(key)
    prev, out = list(iv), bytearray()
    for off in range(0, len(data), 16):
        block = list(data[off:off + 16])
        dec = [a ^ b for a, b in zip(_decrypt_block(block, rks, _TI), prev)]
        out += bytes(dec)
        prev = block
    pad = out[-1]
    if not 1 <= pad <= 16 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS7 padding - wrong key or corrupted save")
    return bytes(out[:-pad])


# --------------------------------------------------------------------------- #
# Save object
# --------------------------------------------------------------------------- #
class ShelterSave:
    def __init__(self, data, trailing_newline=False):
        self.data = data
        self.trailing_newline = trailing_newline

    @classmethod
    def load(cls, path):
        raw = open(path, "rb").read()
        ct = base64.b64decode(raw.strip())
        plain = aes_cbc_decrypt(ct).decode("utf-8")
        return cls(json.loads(plain), raw.endswith(b"\n"))

    @classmethod
    def from_plain(cls, path):
        return cls(json.load(open(path, encoding="utf-8")))

    def to_bytes(self):
        plain = json.dumps(self.data, ensure_ascii=False,
                           separators=(",", ":")).encode("utf-8")
        out = base64.b64encode(aes_cbc_encrypt(plain))
        return out + (b"\n" if self.trailing_newline else b"")

    def write(self, path):
        with open(path, "wb") as f:
            f.write(self.to_bytes())

    def write_plain(self, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False, separators=(",", ":"))

    def dwellers(self):
        return self.data.get("dwellers", {}).get("dwellers", [])

    def quest_dwellers(self):
        return self.data.get("questDwellers", {}).get("dwellers", [])

    def characters(self):
        """All dweller-like objects: main dwellers + quest mirror copies."""
        return self.dwellers() + self.quest_dwellers()

    def summary(self):
        chars = self.characters()
        def uniq(f):
            seen = {}
            for c in chars:
                v = f(c)
                seen[json.dumps(v, ensure_ascii=False, sort_keys=True)] = v
            return [seen[k] for k in sorted(seen)]
        return {
            "top_level_keys": len(self.data),
            "dwellers": len(self.dwellers()),
            "quest_mirrors": len(self.quest_dwellers()),
            "gender": uniq(lambda c: c.get("gender")),
            "pregnant": uniq(lambda c: c.get("pregnant")),
            "babyReady": uniq(lambda c: c.get("babyReady")),
            "level": uniq(lambda c: c.get("experience", {}).get("currentLevel")),
            "outfit": uniq(lambda c: c.get("equipedOutfit", {}).get("id")),
            "weapon": uniq(lambda c: c.get("equipedWeapon", {}).get("id")),
            "rarity": uniq(lambda c: c.get("rarity")),
            "starred_names": [c.get("name", "") + " " + c.get("lastName", "")
                              for c in chars if "*" in (c.get("name", "") + c.get("lastName", ""))],
            "children": sum(len(r.get("children", []))
                            for r in self.data.get("vault", {}).get("rooms", [])),
        }


# --------------------------------------------------------------------------- #
# Generic helpers
# --------------------------------------------------------------------------- #
_MISSING = object()


def get_path(obj, path):
    cur = obj
    for part in str(path).split("."):
        if isinstance(cur, dict):
            cur = cur.get(part, _MISSING)
        elif isinstance(cur, list) and part.isdigit():
            cur = cur[int(part)] if int(part) < len(cur) else _MISSING
        else:
            return _MISSING
        if cur is _MISSING:
            return _MISSING
    return cur


def set_path(obj, path, value):
    parts = str(path).split(".")
    cur = obj
    for part in parts[:-1]:
        if isinstance(cur, dict):
            if part not in cur:
                cur[part] = {}
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit():
            cur = cur[int(part)]
        else:
            raise KeyError("cannot descend into %r at %s" % (cur, part))
    last = parts[-1]
    if isinstance(cur, dict):
        cur[last] = value
    elif isinstance(cur, list) and last.isdigit():
        cur[int(last)] = value
    else:
        raise KeyError("cannot set %s" % path)


def matches(c, where, exclude=None):
    if exclude and any(get_path(c, k) == v for k, v in exclude.items()):
        return False
    if not where:
        return True
    return all(get_path(c, k) == v for k, v in where.items())


def find_reference(save, ref):
    """Locate one dweller by simple field equality (e.g. {"name": "111111"})."""
    chars = save.dwellers()
    hits = [c for c in chars if matches(c, ref)]
    if len(hits) != 1:
        raise ValueError("reference %r matched %d dwellers (need exactly 1)" % (ref, len(hits)))
    return hits[0]


# Built-in name pools taken from Fallout Shelter's dweller name list.
FIRST_NAMES = ["Andrea", "Angela", "Ann", "Axelle", "Barbara", "Benjamin", "Brittany",
               "Bruce", "Charles", "Daniel", "Denise", "Dennis", "Edward", "Elder",
               "Elizabeth", "Emma", "Eric", "Gary", "Gregory", "Harkness", "Helen",
               "Janet", "Jean", "Jeffrey", "Jesse", "Joan", "Jonathan", "Justin",
               "Kenneth", "Kimberly", "Kyle", "Linda", "Lisa", "Madison", "Michael",
               "Morgan", "Pamela", "Patrick", "Piper", "Rebecca", "Robert", "Rose",
               "Russell", "Samuel", "Sandra", "Sara", "Sarah", "Stephen", "Steven",
               "Tyler", "Vincent", "William", "Willie", "Wilzig", "Zachary"]
LAST_NAMES = ["Armstrong", "Bishop", "Bowman", "Brooks", "Bush", "Campbell",
              "Crawford", "Day", "Drake", "Duncan", "Hart", "Hicks", "King", "Lee",
              "Lord", "Lyons", "Miller", "Mills", "Mitchell", "Moore", "Morgan",
              "Murray", "Owens", "Perry", "Peters", "Phillips", "Robinson", "Simmons",
              "Snow", "Taylor", "Tenpenny", "Walker"]


def random_name_pairs(n, seed=None, firsts=None, lasts=None):
    firsts = firsts or FIRST_NAMES
    lasts = lasts or LAST_NAMES
    combos = list(itertools.product(firsts, lasts))
    random.Random(seed).shuffle(combos)
    if n > len(combos):
        raise ValueError("only %d unique name combinations available" % len(combos))
    return combos[:n]


def strip_hash(obj):
    """Remove Angular $$hashKey runtime fields for structural comparison."""
    if isinstance(obj, dict):
        return {k: strip_hash(v) for k, v in obj.items() if k != "$$hashKey"}
    if isinstance(obj, list):
        return [strip_hash(v) for v in obj]
    return obj


# --------------------------------------------------------------------------- #
# Spec operations
# --------------------------------------------------------------------------- #
def op_set(save, o):
    path, value = o["path"], o["value"]
    hits = [c for c in save.characters()
            if matches(c, o.get("where"), o.get("exclude"))]
    for c in hits:
        set_path(c, path, copy.deepcopy(value))
    return {"path": path, "changed": len(hits)}


def op_set_many(save, o):
    hits = [c for c in save.characters()
            if matches(c, o.get("where"), o.get("exclude"))]
    for c in hits:
        for path, value in o["values"].items():
            set_path(c, path, copy.deepcopy(value))
    return {"paths": list(o["values"]), "changed": len(hits)}


def op_starred_names(save, o):
    new = o.get("value", "Morgan")
    exclude = o.get("exclude")
    n = 0
    for c in save.characters():
        if exclude and matches(c, None, exclude):
            continue
        for key in ("name", "lastName"):
            if "*" in str(c.get(key, "")):
                c[key] = new
                n += 1
    return {"name": new, "changed_fields": n}


def op_random_names(save, o):
    chars = save.characters()
    exclude = o.get("exclude")
    targets = [c for c in chars if not (exclude and matches(c, None, exclude))]
    pairs = random_name_pairs(len(targets) + 8, o.get("seed"))
    it = iter(pairs)
    for c in targets:
        c["name"], c["lastName"] = next(it)
    return {"changed": len(targets)}


def op_equipment_from(save, o):
    ref = find_reference(save, o["reference"])
    exclude = o.get("exclude")
    targets = [c for c in save.characters()
               if not (exclude and matches(c, None, exclude))]
    for c in targets:
        target_outfit = c.get("equipedOutfit")
        target_weapon = c.get("equipedWeapon")
        if isinstance(target_outfit, dict):
            target_outfit["id"] = ref["equipedOutfit"]["id"]
        else:
            c["equipedOutfit"] = copy.deepcopy(ref["equipedOutfit"])
        if isinstance(target_weapon, dict):
            target_weapon["id"] = ref["equipedWeapon"]["id"]
        else:
            c["equipedWeapon"] = copy.deepcopy(ref["equipedWeapon"])
    return {"reference": o["reference"], "outfit": ref["equipedOutfit"]["id"],
            "weapon": ref["equipedWeapon"]["id"], "changed": len(targets)}


def op_copy_fields(save, o):
    """Copy arbitrary fields (deep) from a reference dweller to matching dwellers."""
    ref = find_reference(save, o["reference"])
    fields = o["fields"]
    if fields == "*":
        fields = [k for k in ref
                  if k not in ("serializeId", "name", "lastName", "$$hashKey")]
    targets = [c for c in save.characters()
               if matches(c, o.get("where"), o.get("exclude"))]
    for c in targets:
        for f in fields:
            if f in ("serializeId", "name", "lastName", "$$hashKey"):
                continue
            if f in ref:
                set_path(c, f, copy.deepcopy(ref[f]))
            else:
                # remove field if reference does not have it
                parts = f.split(".")
                parent = get_path(c, ".".join(parts[:-1]))
                if isinstance(parent, dict):
                    parent.pop(parts[-1], None)
    return {"reference": o["reference"], "fields": fields, "changed": len(targets)}


def op_grow_children(save, o):
    """Remove child grow-up tasks and room child lists, i.e. all children become adults."""
    rooms = save.data.get("vault", {}).get("rooms", [])
    grow_ids, notif_ids = set(), set()
    for r in rooms:
        for ch in r.get("children", []):
            if "taskID" in ch:
                grow_ids.add(ch["taskID"])
            if ch.get("notificationID", -1) != -1:
                notif_ids.add(ch["notificationID"])
    save._grow_notif_ids = notif_ids
    for r in rooms:
        if r.get("children"):
            r["children"] = []
    tasks = save.data.get("taskMgr", {}).get("tasks", [])
    save.data["taskMgr"]["tasks"] = [t for t in tasks if t.get("id") not in grow_ids]
    lm = save.data.get("localNotificationMgr")
    if lm and o.get("clean_notifications", True):
        lm["AndroidNotifications"] = [n for n in lm.get("AndroidNotifications", [])
                                      if n.get("ID") not in notif_ids]
        lm["UniqueIDS"] = [i for i in lm.get("UniqueIDS", []) if i not in notif_ids]
    return {"removed_tasks": len(grow_ids), "removed_notifications": len(notif_ids),
            "rooms_cleared": True}


def op_clone_to(save, o):
    """Clone a template dweller until there are `count` main dwellers."""
    count = int(o["count"])
    ref = find_reference(save, o.get("template") or {"name": "111111"})
    tpl = copy.deepcopy(ref)
    protected = set(o.get("keep_fields", ["serializeId", "$$hashKey"]))
    a = save.dwellers()
    if count < len(a):
        raise ValueError("count %d is smaller than current dweller count %d" % (count, len(a)))
    need = count - len(a)
    if need == 0:
        return {"added": 0, "total": len(a)}
    names = random_name_pairs(need + len(a) + 8, o.get("seed"))
    used = {(c.get("name"), c.get("lastName")) for c in a}
    name_iter = (p for p in names if p not in used)
    existing_hash = {c.get("$$hashKey") for c in save.characters()}
    max_id = max(c["serializeId"] for c in a)
    stat_hashes = set()
    for i in range(need):
        max_id += 1
        c = copy.deepcopy(tpl)
        c["serializeId"] = max_id
        c["name"], c["lastName"] = next(name_iter)
        c["$$hashKey"] = _next_hash(existing_hash, "object:gen%d" % i)
        for j, st in enumerate(c.get("stats", {}).get("stats", [])):
            hk = _next_hash(existing_hash, "object:gen%d_s%d" % (i, j))
            st["$$hashKey"] = hk
            stat_hashes.add(hk)
        for k in ("gender", "pregnant", "babyReady"):
            if k in o:
                c[k] = o[k]
        a.append(c)
    return {"added": need, "total": len(a), "template": o.get("template") or {"name": "111111"}}


def _next_hash(existing, base):
    hk = base
    i = 0
    while hk in existing:
        i += 1
        hk = "%s_%d" % (base, i)
    existing.add(hk)
    return hk


def op_raw(save, o):
    """Set an arbitrary path anywhere in the save JSON (outside dwellers)."""
    set_path(save.data, o["path"], copy.deepcopy(o["value"]))
    return {"path": o["path"]}



# Full recipe / room-unlock tables from rakion99/shelter-editor (js/shelter.js),
# merged with the complete list found in newer save files.
ALL_RECIPES = ["032Pistol", "032Pistol_ArmorPiercing", "032Pistol_Enhanced", "032Pistol_Hardened", "032Pistol_Rusty", "032Pistol_WildBillsSidearm", "AbrahamSpecial", "AlienBlaster", "AlienBlaster_Amplified", "AlienBlaster_Destabilizer", "AlienBlaster_Focused", "AlienBlaster_Rusty", "AlienBlaster_Tuned", "AlistairSpecial", "AllNightware", "AllNightware_Lucky", "AllNightware_Naughty", "AssaultRifle", "AssaultRifle_ArmorPiercing", "AssaultRifle_Enhanced", "AssaultRifle_Hardened", "AssaultRifle_Infiltrator", "AssaultRifle_Rusty", "BBGun", "BBGun_ArmorPiercing", "BBGun_Enhanced", "BBGun_Hardened", "BBGun_RedRocket", "BBGun_Rusty", "BOSAssaultRifle_Enhanced", "BOSUniform", "BOSUniform_Advanced", "BOSUniform_Expert", "BaseballUniform", "BattleArmor", "BattleArmor_Heavy", "BattleArmor_Sturdy", "BishopSpecial", "BittercupSpecial", "BowlingShirt", "ButchSpecial", "CheckeredShirt", "ColonelSpecial", "CombatArmor", "CombatArmor_Heavy", "CombatArmor_Sturdy", "CombatShotgun", "CombatShotgun_CharonsShotgun", "CombatShotgun_DoubleBarrelled", "CombatShotgun_Enhanced", "CombatShotgun_Hardened", "CombatShotgun_Rusty", "ComedianSpecial", "CromwellSpecial", "DooWopOutfit", "EmpressSpecial", "EngineerSpecial", "EulogyJonesSpecial", "Fatman", "Fatman_Enhanced", "Fatman_Guided", "Fatman_Hardened", "Fatman_Mirv", "Fatman_Rusty", "Flamer", "Flamer_Burnmaster", "Flamer_Enhanced", "Flamer_Hardened", "Flamer_Pressurized", "Flamer_Rusty", "FlightSuit", "FlightSuit_Advanced", "FlightSuit_Expert", "FormalWear", "FormalWear_Fancy", "FormalWear_Lucky", "GatlingLaser", "GatlingLaser_Amplified", "GatlingLaser_Focused", "GatlingLaser_Rusty", "GatlingLaser_Tuned", "GatlingLaser_Vengeance", "GaussRifle", "GaussRifle_Accelerated", "GaussRifle_Enhanced", "GaussRifle_Hardened", "GaussRifle_Magnetro4000", "GaussRifle_Rusty", "GreaserSpecial", "HandymanJumpsuit", "HandymanJumpsuit_Advanced", "HandymanJumpsuit_Expert", "HazmatSuit", "HazmatSuit_Heavy", "HazmatSuit_Sturdy", "HunterGear_Bounty", "HunterGear_Mutant", "HunterGear_Treasure", "HuntingRifle", "HuntingRifle_ArmorPiercing", "HuntingRifle_Enhanced", "HuntingRifle_Hardened", "HuntingRifle_OlPainless", "HuntingRifle_Rusty", "InstituteJumper_Advanced", "InstituteJumper_Expert", "InstitutePistol", "InstitutePistol_Apotheosis", "InstitutePistol_Improved", "InstitutePistol_Incendiary", "InstitutePistol_Scattered", "InstitutePistol_Scoped", "InstituteRifle", "InstituteRifle_Excited", "InstituteRifle_Long", "InstituteRifle_NightVision", "InstituteRifle_Targeting", "InstituteRifle_VirgilsRifle", "JunkJet", "JunkJet_Electrified", "JunkJet_Flaming", "JunkJet_RecoilCompensated", "JunkJet_Tactical", "JunkJet_TechniciansRevenge", "KingSpecial", "KnightSpecial", "LabCoat", "LabCoat_Advanced", "LabCoat_Expert", "LaserMusket", "LaserPistol", "LaserPistol_Amplified", "LaserPistol_Focused", "LaserPistol_Rusty", "LaserPistol_SmugglersEnd", "LaserPistol_Tuned", "LaserRifle", "LaserRifle_Amplified", "LaserRifle_Focused", "LaserRifle_Rusty", "LaserRifle_Tuned", "LaserRifle_WaserWifle", "LibrarianSpecial", "LifeguardOutfit", "LucasSpecial", "Magnum", "Magnum_ArmorPiercing", "Magnum_Blackhawk", "Magnum_Enhanced", "Magnum_Hardened", "Magnum_Rusty", "MayorSpecial", "MechanicJumpsuit", "Melee_BaseballBat", "Melee_ButcherKnife", "Melee_FireHydrantBat", "Melee_KitchenKnife", "Melee_Pickaxe", "Melee_PoolCue", "Melee_RaiderSword", "MetalArmor_Heavy", "MetalArmor_Sturdy", "MilitaryJumpsuit", "MilitaryJumpsuit_Commander", "MilitaryJumpsuit_Officer", "Minigun", "Minigun_ArmorPiercing", "Minigun_Enhanced", "Minigun_Hardened", "Minigun_LeadBelcher", "Minigun_Rusty", "MissilLauncher", "MissilLauncher_Enhanced", "MissilLauncher_Guided", "MissilLauncher_Hardened", "MissilLauncher_MissLauncher", "MissilLauncher_Rusty", "MoviefanSpecial", "NinjaSuit", "PipePistol", "PipePistol_Auto", "PipePistol_HairTrigger", "PipePistol_Heavy", "PipePistol_LittleBrother", "PipePistol_Scoped", "PipeRifle", "PipeRifle_Bayoneted", "PipeRifle_BigSister", "PipeRifle_Calibrated", "PipeRifle_Long", "PipeRifle_NightVision", "PiperSpecial", "Pistol", "Pistol_ArmorPiercing", "Pistol_Enhanced", "Pistol_Hardened", "Pistol_LoneWanderer", "Pistol_Rusty", "PlasmaPistol", "PlasmaPistol_Amplified", "PlasmaPistol_Focused", "PlasmaPistol_MPLXNovasurge", "PlasmaPistol_Rusty", "PlasmaPistol_Tuned", "PlasmaRifle", "PlasmaRifle_Amplified", "PlasmaRifle_Focused", "PlasmaRifle_MeanGreenMonster", "PlasmaRifle_Rusty", "PlasmaRifle_Tuned", "PlasmaThrower", "PlasmaThrower_Agitated", "PlasmaThrower_Boosted", "PlasmaThrower_DragonsMaw", "PlasmaThrower_Overcharged", "PlasmaThrower_Tactical", "PolkaDotDress", "PowerArmor", "PowerArmor_51a", "PowerArmor_51d", "PowerArmor_51f", "PowerArmor_MkI", "PowerArmor_MkIV", "PowerArmor_MkVI", "PowerArmor_T45d", "PowerArmor_T45f", "PowerArmor_T60a", "PowerArmor_T60d", "PowerArmor_T60f", "PrestonSpecial", "PrinceSpecial", "ProfessorSpecial", "RadiationSuit", "RadiationSuit_Advanced", "RadiationSuit_Expert", "RaiderArmor", "RaiderArmor_Heavy", "RaiderArmor_Sturdy", "Railgun", "Railgun_Accelerated", "Railgun_Enhanced", "Railgun_Hardened", "Railgun_Railmaster", "Railgun_Rusty", "Rifle", "Rifle_ArmorPiercing", "Rifle_Enhanced", "Rifle_Hardened", "Rifle_LincolnsRepeater", "Rifle_Rusty", "RiotGear", "RiotGear_Heavy", "RiotGear_Sturdy", "Ripper", "Ripper_Rusty", "RothchildSpecial", "SawedOffShotgun", "SawedOffShotgun_DoubleBarrelled", "SawedOffShotgun_Enhanced", "SawedOffShotgun_Hardened", "SawedOffShotgun_Kneecapper", "SawedOffShotgun_Rusty", "ScientistScrubs", "ScientistScrubs_Commander", "ScientistScrubs_Officer", "ScifiSpecial", "ScribeRobe", "ScribeRobe_Elder", "ScribeRobe_Initiate", "SequinDress", "Shotgun", "Shotgun_DoubleBarrelled", "Shotgun_Enhanced", "Shotgun_FarmersDaughter", "Shotgun_Hardened", "Shotgun_Rusty", "SlasherSpecial", "SniperRifle", "SniperRifle_ArmorPiercing", "SniperRifle_Enhanced", "SniperRifle_Hardened", "SniperRifle_Rusty", "SniperRifle_VictoryRifle", "SodaFountainDress", "SoldierSpecial", "SportsfanSpecial", "SurgeonSpecial", "SurvivorSpecial", "SweaterVest", "Swimsuit", "SynthArmor_Heavy", "ThreedogSpecial", "UltraciteGatling1", "UltraciteGatling2", "UltracitePlasma1", "UltracitePlasma2", "UltraciteSword1", "UltraciteSword2", "UtilityJumpsuit", "UtilityJumpsuit_Heavy", "UtilityJumpsuit_Sturdy", "VaultSecurityOutfit", "Vest", "WandererArmor", "WandererArmor_Heavy", "WandererArmor_Sturdy", "WastelandSurgeon", "WastelandSurgeon_Doctor", "WastelandSurgeon_Settler", "WorkDress", "WrestlerSpecial"]
ROOM_UNLOCKS = ["ArmoryUnlock", "BarUnlock", "BarberShopUnlock", "CardioUnlock", "ClassUnlock", "DesignFactoryUnlock", "DojoUnlock", "GameRoomUnlock", "GymUnlock", "HydroponicUnlock", "MedbayUnlock", "NukacolaUnlock", "OutfitFactoryUnlock", "OverseerUnlock", "PowerPlantUnlock", "RadioStationUnlock", "SciencelabUnlock", "StorageUnlock", "WaterroomUnlock", "WeaponFactoryUnlock"]

QUICK_ACTIONS = ("remove_rocks", "unlock_rooms", "unlock_recipes", "max_stats",
                 "max_happiness", "heal_all", "clear_emergency", "accept_waiting",
                 "unlock_themes")


def op_random_gender(save, o):
    """Randomly pick `male` dwellers to be male and `female` to be female."""
    nm, nf = int(o.get("male", 0)), int(o.get("female", 0))
    if nm < 0 or nf < 0:
        raise ValueError("male/female counts must be >= 0")
    cs = save.characters()
    if nm + nf > len(cs):
        raise ValueError("male+female (%d) exceeds character count (%d)" % (nm + nf, len(cs)))
    idx = list(range(len(cs)))
    random.Random(o.get("seed", 20261214)).shuffle(idx)
    for i in idx[:nm]:
        cs[i]["gender"] = 2
    for i in idx[nm:nm + nf]:
        cs[i]["gender"] = 1
    return {"male": nm, "female": nf, "untouched": len(cs) - nm - nf}


def op_pets_from(save, o):
    """Copy the reference dweller's equippedPet (id + extraData) to everyone."""
    ref = find_reference(save, o["reference"])
    src = ref.get("equippedPet")
    targets = [c for c in save.characters() if matches(c, o.get("where"), o.get("exclude"))]
    for c in targets:
        if src is None:
            c.pop("equippedPet", None)
        else:
            c["equippedPet"] = copy.deepcopy(src)
    return {"reference": o["reference"], "pet": (src or {}).get("id"), "changed": len(targets)}


def _quick_one(save, action):
    if action == "remove_rocks":
        v = save.data.setdefault("vault", {})
        n = len(v.get("rocks", []))
        v["rocks"] = []
        return {"removed_rocks": n}
    if action == "unlock_rooms":
        u = save.data.setdefault("unlockableMgr", {})
        u["objectivesInProgress"] = []
        u["completed"] = []
        u["claimed"] = list(ROOM_UNLOCKS)
        return {"claimed": len(u["claimed"])}
    if action == "unlock_recipes":
        sw = save.data.setdefault("survivalW", {})
        sw["recipes"] = list(ALL_RECIPES)
        return {"recipes": len(sw["recipes"])}
    if action == "max_stats":
        n = 0
        for c in save.characters():
            for st in (c.get("stats") or {}).get("stats", []):
                st["value"] = 10
                n += 1
        return {"stats_maxed": n}
    if action == "max_happiness":
        for c in save.characters():
            c.setdefault("happiness", {})["happinessValue"] = 100
        return {"dwellers": len(save.characters())}
    if action == "heal_all":
        for c in save.characters():
            h = c.get("health")
            if h:
                h["radiationValue"] = 0
                h["healthValue"] = h.get("maxHealth", h.get("healthValue", 0))
        return {"dwellers": len(save.characters())}
    if action == "clear_emergency":
        rooms = save.data.get("vault", {}).get("rooms", [])
        for r in rooms:
            r["currentStateName"] = "Idle"
        return {"rooms": len(rooms)}
    if action == "accept_waiting":
        s = save.data.setdefault("dwellerSpawner", {})
        n = len(s.get("dwellersWaiting", []))
        s["dwellersWaiting"] = []
        return {"waiting_cleared": n}
    if action == "unlock_themes":
        n = 0
        tl = (save.data.get("survivalW", {}).get("collectedThemes") or {}).get("themeList", [])
        for t in tl:
            ex = t.setdefault("extraData", {})
            ex["partsCollectedCount"] = 9
            ex["IsNew"] = True
            n += 1
        for t in (save.data.get("specialTheme", {}).get("eventsThemes") or {}).values():
            ex = t.setdefault("extraData", {})
            ex["partsCollectedCount"] = 9
            ex["IsCrafted"] = True
            ex["IsClaimed"] = True
            ex["IsNew"] = True
            n += 1
        return {"themes": n}
    raise ValueError("unknown quick action %r (available: %s)" % (action, ", ".join(QUICK_ACTIONS)))


def op_quick(save, o):
    """Run one or more vault-wide quick fixes ported from the original editor."""
    acts = o.get("actions")
    if o.get("all"):
        acts = list(QUICK_ACTIONS)
    if acts is None and o.get("action"):
        acts = [o["action"]]
    if acts is None:
        raise ValueError("quick needs actions / action / all")
    if isinstance(acts, str):
        acts = [acts]
    out = {}
    for a in acts:
        out[a] = _quick_one(save, a)
    return {"results": out}


OPS = {
    "set": op_set,
    "set_many": op_set_many,
    "starred_names": op_starred_names,
    "random_names": op_random_names,
    "equipment_from": op_equipment_from,
    "copy_fields": op_copy_fields,
    "grow_children": op_grow_children,
    "clone_to": op_clone_to,
    "raw": op_raw,
    "random_gender": op_random_gender,
    "pets_from": op_pets_from,
    "quick": op_quick,
}


def dedupe_hashkeys(save):
    """Angular $$hashKey fields must be unique; cloning/copying can duplicate them."""
    seen, changed = set(), 0

    def fix(o, prefix):
        nonlocal changed
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "$$hashKey":
                    if v in seen:
                        o[k] = _next_hash(seen, prefix + "_h")
                        changed += 1
                    else:
                        seen.add(v)
                else:
                    fix(v, prefix)
        elif isinstance(o, list):
            for i, v in enumerate(o):
                fix(v, "%s_%d" % (prefix, i))

    for c in save.characters():
        fix(c, "object:%s" % c.get("serializeId"))
    return changed


def apply_spec(save, spec):
    results = []
    for o in spec.get("ops", []):
        op = o.get("op")
        if op not in OPS:
            raise ValueError("unknown op %r (available: %s)" % (op, ", ".join(OPS)))
        results.append({"op": op, **OPS[op](save, o)})
    n = dedupe_hashkeys(save)
    if n:
        results.append({"op": "dedupe_hashkeys", "changed": n})
    return results


def verify_write(path, save):
    """Re-read the written file and compare plaintext."""
    reloaded = ShelterSave.load(path)
    return strip_hash(reloaded.data) == strip_hash(save.data)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def cmd_inspect(args):
    save = ShelterSave.load(args.file)
    s = save.summary()
    if args.json:
        print(json.dumps(s, ensure_ascii=False, indent=2))
    else:
        print("File: %s" % args.file)
        for k, v in s.items():
            if isinstance(v, list):
                v = ", ".join(str(x) for x in v[:12]) + (" ..." if len(v) > 12 else "")
            print("  %-16s %s" % (k + ":", v))
        print("\nFirst 10 dwellers:")
        for c in save.dwellers()[:10]:
            print("  #%-3s %-14s %-14s gender=%s level=%s outfit=%s weapon=%s" % (
                c.get("serializeId"), c.get("name"), c.get("lastName"), c.get("gender"),
                c.get("experience", {}).get("currentLevel"),
                c.get("equipedOutfit", {}).get("id"), c.get("equipedWeapon", {}).get("id")))
    return 0


def cmd_decrypt(args):
    save = ShelterSave.load(args.file)
    out = args.output or args.file + ".json"
    save.write_plain(out)
    print("Decrypted -> %s (%d bytes)" % (out, os.path.getsize(out)))
    return 0


def cmd_encrypt(args):
    save = ShelterSave.from_plain(args.file)
    out = args.output
    if not out:
        raise SystemExit("encrypt requires -o/--output")
    save.write(out)
    print("Encrypted -> %s" % out)
    assert verify_write(out, save), "verify failed"
    print("Verify: OK")
    return 0


def cmd_apply(args):
    spec = json.load(open(args.spec, encoding="utf-8")) if args.spec else json.loads(args.spec_json)
    save = ShelterSave.load(args.file)
    before = save.summary()
    results = apply_spec(save, spec)
    for r in results:
        print("  %-18s %s" % (r["op"], json.dumps({k: v for k, v in r.items() if k != "op"},
                                                   ensure_ascii=False)))
    if args.dry_run:
        print("Dry run - not written. Summary after changes:")
        print(json.dumps(save.summary(), ensure_ascii=False, indent=2))
        return 0
    if not args.no_backup:
        bak = args.file + ".bak"
        if not os.path.exists(bak):
            import shutil
            shutil.copy2(args.file, bak)
            print("Backup -> %s" % bak)
    save.write(args.file)
    ok = verify_write(args.file, save)
    print("Written -> %s | read-back verify: %s" % (args.file, "OK" if ok else "FAILED"))
    print("Summary: dwellers %d -> %d" % (before["dwellers"], save.summary()["dwellers"]))
    if not ok:
        return 1
    return 0


def cmd_verify(args):
    save = ShelterSave.load(args.file)
    print("Decrypt OK | %s" % json.dumps(save.summary(), ensure_ascii=False))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description="Fallout Shelter .sav editor (zero dependencies)")
    sub = p.add_subparsers(dest="cmd", required=True)

    q = sub.add_parser("inspect", help="show save summary")
    q.add_argument("file"); q.add_argument("--json", action="store_true"); q.set_defaults(fn=cmd_inspect)

    q = sub.add_parser("decrypt", help="decrypt .sav to JSON")
    q.add_argument("file"); q.add_argument("-o", "--output"); q.set_defaults(fn=cmd_decrypt)

    q = sub.add_parser("encrypt", help="encrypt JSON back to .sav")
    q.add_argument("file"); q.add_argument("-o", "--output"); q.set_defaults(fn=cmd_encrypt)

    q = sub.add_parser("apply", help="apply a JSON edit spec")
    q.add_argument("file")
    q.add_argument("--spec", help="path to spec JSON")
    q.add_argument("--spec-json", help="inline spec JSON")
    q.add_argument("--dry-run", action="store_true")
    q.add_argument("--no-backup", action="store_true")
    q.set_defaults(fn=cmd_apply)

    q = sub.add_parser("verify", help="decrypt and print summary")
    q.add_argument("file"); q.set_defaults(fn=cmd_verify)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
