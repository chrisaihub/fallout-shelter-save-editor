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


# --------------------------------------------------------------------------- #
# P3: optional OpenSSL fast path. The pure-Python implementation above is the
# default and has zero dependencies; when an `openssl` binary is available it is
# used for CBC only (PKCS7 padding stays in Python so bytes are identical).
# Set SHELTER_PURE_PYTHON=1 to force the reference implementation (used by tests
# to cross-check both paths byte-for-byte).
# --------------------------------------------------------------------------- #
_OPENSSL = None  # None = not probed yet, False = unavailable / disabled


def openssl_available():
    global _OPENSSL
    if _OPENSSL is None:
        import shutil, subprocess
        if os.environ.get("SHELTER_PURE_PYTHON"):
            _OPENSSL = False
        else:
            exe = shutil.which("openssl")
            _OPENSSL = False
            if exe:
                try:
                    p = subprocess.run([exe, "version"], stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=5)
                    # LibreSSL and OpenSSL 1.x/3.x all support `enc -nopad`.
                    _OPENSSL = p.returncode == 0
                except (OSError, subprocess.SubprocessError):
                    _OPENSSL = False
    return _OPENSSL


def _openssl_cbc(data, key, iv, decrypt=False):
    import subprocess, shutil
    cmd = [shutil.which("openssl"), "enc", "-aes-256-cbc", "-nopad",
           "-K", key.hex(), "-iv", iv.hex()]
    if decrypt:
        cmd.append("-d")
    p = subprocess.run(cmd, input=data, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=120)
    if p.returncode != 0:
        raise RuntimeError("openssl enc failed: %s" % p.stderr.decode("utf-8", "replace")[:200])
    return p.stdout


def aes_cbc_encrypt(data, key=KEY, iv=IV):
    pad = 16 - (len(data) % 16)
    data = data + bytes([pad]) * pad
    if openssl_available():
        try:
            return _openssl_cbc(data, key, iv)
        except (OSError, RuntimeError, ValueError):
            pass  # fall back to the reference implementation
    rks = _RKS if key == KEY else _expand_key(key)
    prev, out = list(iv), bytearray()
    for off in range(0, len(data), 16):
        block = [a ^ b for a, b in zip(data[off:off + 16], prev)]
        prev = _encrypt_block(block, rks, _T)
        out += bytes(prev)
    return bytes(out)


def aes_cbc_decrypt(data, key=KEY, iv=IV):
    if len(data) % 16:
        raise ValueError("ciphertext length must be a multiple of 16")
    if openssl_available():
        try:
            out = _openssl_cbc(data, key, iv, decrypt=True)
        except (OSError, RuntimeError, ValueError):
            out = None
        if out is not None:
            pad = out[-1]
            if not 1 <= pad <= 16 or out[-pad:] != bytes([pad]) * pad:
                raise ValueError("bad PKCS7 padding - wrong key or corrupted save")
            return out[:-pad]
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
        with open(path, "rb") as f:
            raw = f.read()
        ct = base64.b64decode(raw.strip())
        plain = aes_cbc_decrypt(ct).decode("utf-8")
        return cls(json.loads(plain), raw.endswith(b"\n"))

    @classmethod
    def from_plain(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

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
    # P0: new dwellers must also appear in a room roster; otherwise the vault
    # population and the room assignment disagree. Capacity is 2 per cell.
    rooms = save.data.get("vault", {}).get("rooms", [])
    by_id = {r.get("deserializeID"): r for r in rooms}
    cap = lambda r: 2 * room_width(r)
    assigned, unassigned = 0, 0
    for c in a[-need:]:
        r = by_id.get(c.get("savedRoom"))
        if r is None or r.get("type") == "Elevator" or len(r.get("dwellers", [])) >= cap(r):
            r = next((x for x in rooms if x.get("type") != "Elevator"
                      and len(x.get("dwellers", [])) < cap(x)), None)
        if r is None:
            c["savedRoom"] = -1
            unassigned += 1
        else:
            c["savedRoom"] = r["deserializeID"]
            r.setdefault("dwellers", []).append(c["serializeId"])
            assigned += 1
    return {"added": need, "total": len(a), "template": o.get("template") or {"name": "111111"},
            "rooms_assigned": assigned, "rooms_unassigned": unassigned}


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


# Full pet catalog / Survival-Guide codes (MIT, dneverson/fallout-shelter-save-editor)
PET_CATALOG = [{"id": "abyssinian_c", "name": "Abyssinian", "baseName": "Abyssinian", "breed": "Abyssinian", "breedCode": 10, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "Resistance", "bonusMin": 20, "bonusMax": 24, "codeId": 42}, {"id": "abyssinian_l", "name": "Abyssinian", "baseName": "Zula", "breed": "Abyssinian", "breedCode": 10, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "Resistance", "bonusMin": 46, "bonusMax": 50, "codeId": 44}, {"id": "abyssinian_r", "name": "Abyssinian", "baseName": "Abyssinian", "breed": "Abyssinian", "breedCode": 10, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "Resistance", "bonusMin": 36, "bonusMax": 40, "codeId": 43}, {"id": "akita_l", "name": "Akita", "baseName": "Kuma", "breed": "Akita", "breedCode": 38, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "MysteriousMagnet", "bonusMin": 7.5, "bonusMax": 7.5, "codeId": 116}, {"id": "akita_l2", "name": "Akita", "baseName": "Kabosu", "breed": "Akita", "breedCode": 38, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "MysteriousMagnet", "bonusMin": 5, "bonusMax": 5, "codeId": 114}, {"id": "akita_r", "name": "Akita", "baseName": "Akita", "breed": "Akita", "breedCode": 38, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "MysteriousMagnet", "bonusMin": 2.5, "bonusMax": 2.5, "codeId": 115}, {"id": "Alien_Drone", "name": "Alien Drone", "baseName": "Alien Drone", "breed": "DefaultFloatingDrone", "breedCode": 42, "type": "FloatingDrone", "rarity": "Rare", "rarityCode": 3, "bonus": "DamageBoost", "bonusMin": 4, "bonusMax": 4, "codeId": 127}, {"id": "american_c", "name": "American Shorthair", "baseName": "American Shorthair", "breed": "AmericanShorthair", "breedCode": 11, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "WastelandCapsBoost", "bonusMin": 6, "bonusMax": 15, "codeId": 36}, {"id": "american_l", "name": "American Shorthair", "baseName": "Sterling", "breed": "AmericanShorthair", "breedCode": 11, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandCapsBoost", "bonusMin": 36, "bonusMax": 45, "codeId": 38}, {"id": "american_r", "name": "American Shorthair", "baseName": "American Shorthair", "breed": "AmericanShorthair", "breedCode": 11, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "WastelandCapsBoost", "bonusMin": 21, "bonusMax": 30, "codeId": 37}, {"id": "australianshepherd_l", "name": "Australian Shepherd", "baseName": "Bandit", "breed": "AustralianShepherd", "breedCode": 35, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "ChildSpecialBoost", "bonusMin": 3, "bonusMax": 3, "codeId": 107}, {"id": "australianshepherd_r", "name": "Australian Shepherd", "baseName": "Australian Shepherd", "breed": "AustralianShepherd", "breedCode": 35, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "ChildSpecialBoost", "bonusMin": 2, "bonusMax": 2, "codeId": 106}, {"id": "australianshepherd_r2", "name": "Australian Shepherd", "baseName": "Australian Shepherd", "breed": "AustralianShepherd", "breedCode": 35, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "ChildSpecialBoost", "bonusMin": 1, "bonusMax": 1, "codeId": 105}, {"id": "blacklab_c", "name": "Black Lab", "baseName": "Black Lab", "breed": "BlackLab", "breedCode": 0, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "TrainingBoost", "bonusMin": 6, "bonusMax": 10, "codeId": 0}, {"id": "blacklab_l", "name": "Black Lab", "baseName": "Muttface", "breed": "BlackLab", "breedCode": 0, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "TrainingNonStopBoost", "bonusMin": 26, "bonusMax": 30, "codeId": 2}, {"id": "blacklab_r", "name": "Black Lab", "baseName": "Black Lab", "breed": "BlackLab", "breedCode": 0, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "TrainingBoost", "bonusMin": 16, "bonusMax": 20, "codeId": 1}, {"id": "bloodhound_l", "name": "Bloodhound", "baseName": "Duke", "breed": "Bloodhound", "breedCode": 40, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandJunkBoost", "bonusMin": 91, "bonusMax": 100, "codeId": 122}, {"id": "bloodhound_l2", "name": "Bloodhound", "baseName": "Valentine", "breed": "Bloodhound", "breedCode": 40, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandJunkBoost", "bonusMin": 25, "bonusMax": 33, "codeId": 120}, {"id": "bloodhound_l3", "name": "Bloodhound", "baseName": "Moose", "breed": "Bloodhound", "breedCode": 40, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandJunkBoost", "bonusMin": 58, "bonusMax": 66, "codeId": 121}, {"id": "blueyellowmacaw_l", "name": "Vault-Tec Parrot", "baseName": "Pip", "breed": "BlueYellowMacaw", "breedCode": 20, "type": "Macaw", "rarity": "Legendary", "rarityCode": 4, "bonus": "ObjectiveMultiplier", "bonusMin": 3, "bonusMax": 3, "codeId": 63}, {"id": "blueyellowmacaw_l2", "name": "Vault-Tec Parrot", "baseName": "Vinnie", "breed": "BlueYellowMacaw", "breedCode": 20, "type": "Macaw", "rarity": "Legendary", "rarityCode": 4, "bonus": "ObjectiveMultiplier", "bonusMin": 2, "bonusMax": 2, "codeId": 62}, {"id": "bombay_c", "name": "Bombay", "baseName": "Bombay", "breed": "Bombay", "breedCode": 12, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "AddMaxHP", "bonusMin": 25, "bonusMax": 33, "codeId": 57}, {"id": "bombay_l", "name": "Bombay", "baseName": "Shadow", "breed": "Bombay", "breedCode": 12, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "AddMaxHP", "bonusMin": 91, "bonusMax": 100, "codeId": 60}, {"id": "bombay_r", "name": "Bombay", "baseName": "Bombay", "breed": "Bombay", "breedCode": 12, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "AddMaxHP", "bonusMin": 58, "bonusMax": 66, "codeId": 58}, {"id": "boxer_c", "name": "Boxer", "baseName": "Boxer", "breed": "Boxer", "breedCode": 1, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "XPBoost", "bonusMin": 6, "bonusMax": 15, "codeId": 12}, {"id": "boxer_l", "name": "Boxer", "baseName": "Scavver", "breed": "Boxer", "breedCode": 1, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "XPBoost", "bonusMin": 36, "bonusMax": 45, "codeId": 14}, {"id": "boxer_r", "name": "Boxer", "baseName": "Boxer", "breed": "Boxer", "breedCode": 1, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "XPBoost", "bonusMin": 21, "bonusMax": 30, "codeId": 13}, {"id": "british_c", "name": "British Shorthair", "baseName": "British Shorthair", "breed": "BritishShorthair", "breedCode": 13, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "HealingBoost", "bonusMin": 2, "bonusMax": 2, "codeId": 39}, {"id": "british_l", "name": "British Shorthair", "baseName": "Ashes", "breed": "BritishShorthair", "breedCode": 13, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "HealingBoost", "bonusMin": 4, "bonusMax": 4, "codeId": 41}, {"id": "british_r", "name": "British Shorthair", "baseName": "British Shorthair", "breed": "BritishShorthair", "breedCode": 13, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "HealingBoost", "bonusMin": 3, "bonusMax": 3, "codeId": 40}, {"id": "brittany_c", "name": "Brittany", "baseName": "Brittany", "breed": "Brittany", "breedCode": 41, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "FasterAndCheaperCrafting", "bonusMin": 6, "bonusMax": 10, "codeId": 123}, {"id": "brittany_l", "name": "Brittany", "baseName": "Gaston", "breed": "Brittany", "breedCode": 41, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "FasterAndCheaperCrafting", "bonusMin": 26, "bonusMax": 30, "codeId": 125}, {"id": "brittany_r", "name": "Brittany", "baseName": "Brittany", "breed": "Brittany", "breedCode": 41, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "FasterAndCheaperCrafting", "bonusMin": 16, "bonusMax": 20, "codeId": 124}, {"id": "burmilla_l", "name": "Burmilla", "baseName": "Diamond", "breed": "Burmilla", "breedCode": 29, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "CheaperCrafting", "bonusMin": 26, "bonusMax": 30, "codeId": 89}, {"id": "burmilla_l2", "name": "Burmilla", "baseName": "Cloudy", "breed": "Burmilla", "breedCode": 29, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "CheaperCrafting", "bonusMin": 16, "bonusMax": 20, "codeId": 87}, {"id": "burmilla_r", "name": "Burmilla", "baseName": "Burmilla", "breed": "Burmilla", "breedCode": 29, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "CheaperCrafting", "bonusMin": 6, "bonusMax": 10, "codeId": 88}, {"id": "cattledog_c", "name": "Cattle Dog", "baseName": "Cattle Dog", "breed": "CattleDog", "breedCode": 2, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "WastelandCapsBoost", "bonusMin": 6, "bonusMax": 15, "codeId": 3}, {"id": "cattledog_l", "name": "Cattle Dog", "baseName": "Four Score", "breed": "CattleDog", "breedCode": 2, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandCapsBoost", "bonusMin": 36, "bonusMax": 45, "codeId": 5}, {"id": "cattledog_r", "name": "Cattle Dog", "baseName": "Cattle Dog", "breed": "CattleDog", "breedCode": 2, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "WastelandCapsBoost", "bonusMin": 21, "bonusMax": 30, "codeId": 4}, {"id": "collie_c", "name": "Collie", "baseName": "Collie", "breed": "Collie", "breedCode": 33, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "CheaperCrafting", "bonusMin": 6, "bonusMax": 10, "codeId": 99}, {"id": "collie_l", "name": "Collie", "baseName": "Pal", "breed": "Collie", "breedCode": 33, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "CheaperCrafting", "bonusMin": 26, "bonusMax": 30, "codeId": 101}, {"id": "collie_r", "name": "Collie", "baseName": "Collie", "breed": "Collie", "breedCode": 33, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "CheaperCrafting", "bonusMin": 16, "bonusMax": 20, "codeId": 100}, {"id": "cx404_l", "name": "German Shepherd", "baseName": "CX404", "breed": "GermanShepherd", "breedCode": 5, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "XPBoost", "bonusMin": 36, "bonusMax": 45, "codeId": 29}, {"id": "cyberdog_l", "name": "German Shepherd", "baseName": "Cyberdog", "breed": "GermanShepherd", "breedCode": 5, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "Resistance", "bonusMin": 46, "bonusMax": 50, "codeId": 129}, {"id": "dalmatian_l", "name": "Dalmatian", "baseName": "Pongo", "breed": "Dalmatian", "breedCode": 37, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "ChildMultiplier", "bonusMin": 75, "bonusMax": 75, "codeId": 113}, {"id": "dalmatian_l2", "name": "Dalmatian", "baseName": "Lucky", "breed": "Dalmatian", "breedCode": 37, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "ChildMultiplier", "bonusMin": 50, "bonusMax": 50, "codeId": 112}, {"id": "dalmatian_r", "name": "Dalmatian", "baseName": "Dalmatian", "breed": "Dalmatian", "breedCode": 37, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "ChildMultiplier", "bonusMin": 25, "bonusMax": 25, "codeId": 111}, {"id": "doberman_c", "name": "Doberman", "baseName": "Doberman", "breed": "Doberman", "breedCode": 3, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "HealingBoost", "bonusMin": 2, "bonusMax": 2, "codeId": 24}, {"id": "doberman_l", "name": "Doberman", "baseName": "Apolda", "breed": "Doberman", "breedCode": 3, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "HealingBoost", "bonusMin": 4, "bonusMax": 4, "codeId": 26}, {"id": "doberman_r", "name": "Doberman", "baseName": "Doberman", "breed": "Doberman", "breedCode": 3, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "HealingBoost", "bonusMin": 3, "bonusMax": 3, "codeId": 25}, {"id": "englishmastiff_l", "name": "English Mastiff", "baseName": "Goliath", "breed": "EnglishMastiff", "breedCode": 36, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "CheaperCrafting", "bonusMin": 26, "bonusMax": 30, "codeId": 110}, {"id": "englishmastiff_r", "name": "English Mastiff", "baseName": "English Mastiff", "breed": "EnglishMastiff", "breedCode": 36, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "CheaperCrafting", "bonusMin": 16, "bonusMax": 20, "codeId": 109}, {"id": "englishmastiff_r2", "name": "English Mastiff", "baseName": "English Mastiff", "breed": "EnglishMastiff", "breedCode": 36, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "CheaperCrafting", "bonusMin": 6, "bonusMax": 10, "codeId": 108}, {"id": "germanpointer_c", "name": "German Pointer", "baseName": "German Pointer", "breed": "GermanPointer", "breedCode": 4, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "RadHealingBoost", "bonusMin": 2, "bonusMax": 2, "codeId": 21}, {"id": "germanpointer_l", "name": "German Pointer", "baseName": "Mr. Peepers", "breed": "GermanPointer", "breedCode": 4, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "RadHealingBoost", "bonusMin": 4, "bonusMax": 4, "codeId": 23}, {"id": "germanpointer_l2", "name": "German Pointer", "baseName": "Cocoa Bean", "breed": "GermanPointer", "breedCode": 4, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "FasterWastelandReturnSpeed", "bonusMin": 4, "bonusMax": 4, "codeId": 126}, {"id": "germanpointer_r", "name": "German Pointer", "baseName": "German Pointer", "breed": "GermanPointer", "breedCode": 4, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "RadHealingBoost", "bonusMin": 3, "bonusMax": 3, "codeId": 22}, {"id": "germanshepherd_l", "name": "German Shepherd", "baseName": "Dogmeat", "breed": "GermanShepherd", "breedCode": 5, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "ObjectiveMultiplier", "bonusMin": 3, "bonusMax": 3, "codeId": 28}, {"id": "germanshepherd_r", "name": "German Shepherd", "baseName": "German Shepherd", "breed": "GermanShepherd", "breedCode": 5, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "ObjectiveMultiplier", "bonusMin": 2, "bonusMax": 2, "codeId": 27}, {"id": "goldenret_c", "name": "Golden Retriever", "baseName": "Golden Retriever", "breed": "GoldenRetriever", "breedCode": 6, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "WastelandItemBoost", "bonusMin": 6, "bonusMax": 10, "codeId": 6}, {"id": "goldenret_l", "name": "Golden Retriever", "baseName": "Cindy", "breed": "GoldenRetriever", "breedCode": 6, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandItemBoost", "bonusMin": 26, "bonusMax": 30, "codeId": 8}, {"id": "goldenret_r", "name": "Golden Retriever", "baseName": "Golden Retriever", "breed": "GoldenRetriever", "breedCode": 6, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "WastelandItemBoost", "bonusMin": 16, "bonusMax": 20, "codeId": 7}, {"id": "greyhound_c", "name": "Greyhound", "baseName": "Greyhound", "breed": "Greyhound", "breedCode": 34, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "FasterCrafting", "bonusMin": 6, "bonusMax": 15, "codeId": 102}, {"id": "greyhound_l", "name": "Greyhound", "baseName": "Little Helper", "breed": "Greyhound", "breedCode": 34, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "FasterCrafting", "bonusMin": 36, "bonusMax": 45, "codeId": 104}, {"id": "greyhound_r", "name": "Greyhound", "baseName": "Greyhound", "breed": "Greyhound", "breedCode": 34, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "FasterCrafting", "bonusMin": 21, "bonusMax": 30, "codeId": 103}, {"id": "havanabrown_l", "name": "Havana Brown", "baseName": "Merlin", "breed": "HavanaBrown", "breedCode": 27, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "FasterCrafting", "bonusMin": 36, "bonusMax": 45, "codeId": 83}, {"id": "havanabrown_r", "name": "Havana Brown", "baseName": "Havana Brown", "breed": "HavanaBrown", "breedCode": 27, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "FasterCrafting", "bonusMin": 21, "bonusMax": 30, "codeId": 82}, {"id": "havanabrown_r2", "name": "Havana Brown", "baseName": "Havana Brown", "breed": "HavanaBrown", "breedCode": 27, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "FasterCrafting", "bonusMin": 6, "bonusMax": 15, "codeId": 81}, {"id": "husky_c", "name": "Husky", "baseName": "Husky", "breed": "Husky", "breedCode": 7, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "FasterWastelandReturnSpeed", "bonusMin": 1.25, "bonusMax": 1.25, "codeId": 18}, {"id": "husky_l", "name": "Husky", "baseName": "Trench", "breed": "Husky", "breedCode": 7, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "FasterWastelandReturnSpeed", "bonusMin": 4, "bonusMax": 4, "codeId": 20}, {"id": "husky_r", "name": "Husky", "baseName": "Husky", "breed": "Husky", "breedCode": 7, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "FasterWastelandReturnSpeed", "bonusMin": 2, "bonusMax": 2, "codeId": 19}, {"id": "laperm_l", "name": "LaPerm", "baseName": "Pouncer", "breed": "LaPerm", "breedCode": 30, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandJunkBoost", "bonusMin": 91, "bonusMax": 100, "codeId": 92}, {"id": "laperm_l2", "name": "LaPerm", "baseName": "Static", "breed": "LaPerm", "breedCode": 30, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandJunkBoost", "bonusMin": 25, "bonusMax": 33, "codeId": 90}, {"id": "laperm_l3", "name": "LaPerm", "baseName": "Luna", "breed": "LaPerm", "breedCode": 30, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandJunkBoost", "bonusMin": 58, "bonusMax": 66, "codeId": 91}, {"id": "lykoi_c", "name": "Lykoi", "baseName": "Lykoi", "breed": "Lykoi", "breedCode": 25, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "DamageBoost", "bonusMin": 2, "bonusMax": 2, "codeId": 75}, {"id": "lykoi_l", "name": "Lykoi", "baseName": "Calypso", "breed": "Lykoi", "breedCode": 25, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "DamageBoost", "bonusMin": 6, "bonusMax": 6, "codeId": 77}, {"id": "lykoi_r", "name": "Lykoi", "baseName": "Lykoi", "breed": "Lykoi", "breedCode": 25, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "DamageBoost", "bonusMin": 4, "bonusMax": 4, "codeId": 76}, {"id": "mainecoon_c", "name": "Maine Coon", "baseName": "Maine Coon", "breed": "MaineCoon", "breedCode": 14, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "TrainingBoost", "bonusMin": 6, "bonusMax": 10, "codeId": 33}, {"id": "mainecoon_l", "name": "Maine Coon", "baseName": "Bangor", "breed": "MaineCoon", "breedCode": 14, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "TrainingNonStopBoost", "bonusMin": 26, "bonusMax": 30, "codeId": 35}, {"id": "mainecoon_r", "name": "Maine Coon", "baseName": "Maine Coon", "breed": "MaineCoon", "breedCode": 14, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "TrainingBoost", "bonusMin": 16, "bonusMax": 20, "codeId": 34}, {"id": "manx_l", "name": "Manx", "baseName": "Shakespeare", "breed": "Manx", "breedCode": 31, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "ChildMultiplier", "bonusMin": 75, "bonusMax": 75, "codeId": 95}, {"id": "manx_l2", "name": "Manx", "baseName": "Genius", "breed": "Manx", "breedCode": 31, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "ChildMultiplier", "bonusMin": 25, "bonusMax": 25, "codeId": 93}, {"id": "manx_l3", "name": "Manx", "baseName": "Stubbs", "breed": "Manx", "breedCode": 31, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "ChildMultiplier", "bonusMin": 50, "bonusMax": 50, "codeId": 94}, {"id": "militarymacaw_l", "name": "Trained Parrot", "baseName": "Polly", "breed": "MilitaryMacaw", "breedCode": 21, "type": "Macaw", "rarity": "Legendary", "rarityCode": 4, "bonus": "DamageBoost", "bonusMin": 6, "bonusMax": 6, "codeId": 59}, {"id": "militarymacaw_l2", "name": "Trained Parrot", "baseName": "Butch", "breed": "MilitaryMacaw", "breedCode": 21, "type": "Macaw", "rarity": "Legendary", "rarityCode": 4, "bonus": "DamageBoost", "bonusMin": 4, "bonusMax": 4, "codeId": 67}, {"id": "militarymacaw_r", "name": "Trained Parrot", "baseName": "Military Macaw", "breed": "MilitaryMacaw", "breedCode": 21, "type": "Macaw", "rarity": "Rare", "rarityCode": 3, "bonus": "DamageBoost", "bonusMin": 2, "bonusMax": 2, "codeId": 68}, {"id": "ocicat_c", "name": "Ocicat", "baseName": "Ocicat", "breed": "Ocicat", "breedCode": 15, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "WastelandItemBoost", "bonusMin": 6, "bonusMax": 10, "codeId": 54}, {"id": "ocicat_l", "name": "Ocicat", "baseName": "Speckle", "breed": "Ocicat", "breedCode": 15, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandItemBoost", "bonusMin": 26, "bonusMax": 30, "codeId": 56}, {"id": "ocicat_r", "name": "Ocicat", "baseName": "Ocicat", "breed": "Ocicat", "breedCode": 15, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "WastelandItemBoost", "bonusMin": 16, "bonusMax": 20, "codeId": 55}, {"id": "pallascat_c", "name": "Pallas's Cat", "baseName": "Pallass Cat", "breed": "PallasCat", "breedCode": 23, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "WastelandJunkBoost", "bonusMin": 25, "bonusMax": 33, "codeId": 69}, {"id": "pallascat_l", "name": "Pallas's Cat", "baseName": "Cinder", "breed": "PallasCat", "breedCode": 23, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandJunkBoost", "bonusMin": 91, "bonusMax": 100, "codeId": 71}, {"id": "pallascat_r", "name": "Pallas's Cat", "baseName": "Pallass Cat", "breed": "PallasCat", "breedCode": 23, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "WastelandJunkBoost", "bonusMin": 58, "bonusMax": 66, "codeId": 70}, {"id": "persian_c", "name": "Persian", "baseName": "Persian", "breed": "Persian", "breedCode": 16, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "HappinessBoost", "bonusMin": 25, "bonusMax": 33, "codeId": 30}, {"id": "persian_l", "name": "Persian", "baseName": "Mr. Pebbles", "breed": "Persian", "breedCode": 16, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "HappinessBoost", "bonusMin": 91, "bonusMax": 100, "codeId": 32}, {"id": "persian_l_2", "name": "Persian", "baseName": "Pugsley", "breed": "Persian", "breedCode": 16, "type": "Cat", "rarity": "None", "rarityCode": 0, "bonus": "TrainingNonStopBoost", "bonusMin": 26, "bonusMax": 30, "codeId": 61}, {"id": "persian_r", "name": "Persian", "baseName": "Persian", "breed": "Persian", "breedCode": 16, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "HappinessBoost", "bonusMin": 58, "bonusMax": 66, "codeId": 31}, {"id": "pitbullterrier_l", "name": "Pit Bull Terrier", "baseName": "Hulk", "breed": "PitBullTerrier", "breedCode": 39, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "DamageBoost", "bonusMin": 6, "bonusMax": 6, "codeId": 119}, {"id": "pitbullterrier_l2", "name": "Pit Bull Terrier", "baseName": "Ranger", "breed": "PitBullTerrier", "breedCode": 39, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "DamageBoost", "bonusMin": 2, "bonusMax": 2, "codeId": 117}, {"id": "pitbullterrier_l3", "name": "Pit Bull Terrier", "baseName": "Titan", "breed": "PitBullTerrier", "breedCode": 39, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "DamageBoost", "bonusMin": 4, "bonusMax": 4, "codeId": 118}, {"id": "poodle_c", "name": "Poodle", "baseName": "Poodle", "breed": "Poodle", "breedCode": 8, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "HappinessBoost", "bonusMin": 25, "bonusMax": 33, "codeId": 9}, {"id": "poodle_l", "name": "Poodle", "baseName": "Lord Puffington", "breed": "Poodle", "breedCode": 8, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "HappinessBoost", "bonusMin": 91, "bonusMax": 100, "codeId": 11}, {"id": "poodle_r", "name": "Poodle", "baseName": "Poodle", "breed": "Poodle", "breedCode": 8, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "HappinessBoost", "bonusMin": 58, "bonusMax": 66, "codeId": 10}, {"id": "Rollerbrain", "name": "Rollerbrain", "baseName": "Rollerbrain", "breed": "DefaultRollerbrain", "breedCode": 43, "type": "Rollerbrain", "rarity": "Legendary", "rarityCode": 4, "bonus": "HappinessBoost", "bonusMin": 90, "bonusMax": 100, "codeId": 128}, {"id": "rottweiler_c", "name": "Rottweiler", "baseName": "Rottweiler", "breed": "Rottweiler", "breedCode": 9, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "AddMaxHP", "bonusMin": 25, "bonusMax": 33, "codeId": 15}, {"id": "rottweiler_l", "name": "Rottweiler", "baseName": "Maizie Rai", "breed": "Rottweiler", "breedCode": 9, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "AddMaxHP", "bonusMin": 91, "bonusMax": 100, "codeId": 17}, {"id": "rottweiler_r", "name": "Rottweiler", "baseName": "Rottweiler", "breed": "Rottweiler", "breedCode": 9, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "AddMaxHP", "bonusMin": 58, "bonusMax": 66, "codeId": 16}, {"id": "scarletmacaw_c", "name": "Pirate Parrot", "baseName": "Pirate Parrot", "breed": "ScarletMacaw", "breedCode": 22, "type": "Macaw", "rarity": "Normal", "rarityCode": 2, "bonus": "Resistance", "bonusMin": 20, "bonusMax": 24, "codeId": 64}, {"id": "scarletmacaw_l", "name": "Pirate Parrot", "baseName": "Wanderer", "breed": "ScarletMacaw", "breedCode": 22, "type": "Macaw", "rarity": "Legendary", "rarityCode": 4, "bonus": "Resistance", "bonusMin": 46, "bonusMax": 50, "codeId": 66}, {"id": "scarletmacaw_r", "name": "Pirate Parrot", "baseName": "Pirate Parrot", "breed": "ScarletMacaw", "breedCode": 22, "type": "Macaw", "rarity": "Rare", "rarityCode": 3, "bonus": "Resistance", "bonusMin": 36, "bonusMax": 40, "codeId": 65}, {"id": "scottishfold_c", "name": "Scottish Fold", "baseName": "Scottish Fold", "breed": "ScottishFold", "breedCode": 17, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "XPBoost", "bonusMin": 6, "bonusMax": 15, "codeId": 51}, {"id": "scottishfold_l", "name": "Scottish Fold", "baseName": "Ginger", "breed": "ScottishFold", "breedCode": 17, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "XPBoost", "bonusMin": 36, "bonusMax": 45, "codeId": 53}, {"id": "scottishfold_r", "name": "Scottish Fold", "baseName": "Scottish Fold", "breed": "ScottishFold", "breedCode": 17, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "XPBoost", "bonusMin": 21, "bonusMax": 30, "codeId": 52}, {"id": "siamese_c", "name": "Siamese", "baseName": "Siamese", "breed": "Siamese", "breedCode": 18, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "RadHealingBoost", "bonusMin": 2, "bonusMax": 2, "codeId": 48}, {"id": "siamese_l", "name": "Siamese", "baseName": "Goblet", "breed": "Siamese", "breedCode": 18, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "RadHealingBoost", "bonusMin": 4, "bonusMax": 4, "codeId": 50}, {"id": "siamese_r", "name": "Siamese", "baseName": "Siamese", "breed": "Siamese", "breedCode": 18, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "RadHealingBoost", "bonusMin": 3, "bonusMax": 3, "codeId": 49}, {"id": "somali_l", "name": "Somali", "baseName": "Saffron", "breed": "Somali", "breedCode": 26, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "FasterCrafting", "bonusMin": 36, "bonusMax": 45, "codeId": 80}, {"id": "somali_r", "name": "Somali", "baseName": "Somali", "breed": "Somali", "breedCode": 26, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "FasterCrafting", "bonusMin": 21, "bonusMax": 30, "codeId": 79}, {"id": "somali_r2", "name": "Somali", "baseName": "Somali", "breed": "Somali", "breedCode": 26, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "FasterCrafting", "bonusMin": 6, "bonusMax": 15, "codeId": 78}, {"id": "sphynx_c", "name": "Sphynx", "baseName": "Sphynx", "breed": "Sphynx", "breedCode": 19, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "FasterWastelandReturnSpeed", "bonusMin": 1.25, "bonusMax": 1.25, "codeId": 45}, {"id": "sphynx_l", "name": "Sphynx", "baseName": "Bastet", "breed": "Sphynx", "breedCode": 19, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "FasterWastelandReturnSpeed", "bonusMin": 4, "bonusMax": 4, "codeId": 47}, {"id": "sphynx_r", "name": "Sphynx", "baseName": "Sphynx", "breed": "Sphynx", "breedCode": 19, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "FasterWastelandReturnSpeed", "bonusMin": 2, "bonusMax": 2, "codeId": 46}, {"id": "stbernard_c", "name": "St. Bernard", "baseName": "St. Bernard", "breed": "StBernard", "breedCode": 32, "type": "Dog", "rarity": "Normal", "rarityCode": 2, "bonus": "WastelandJunkBoost", "bonusMin": 25, "bonusMax": 33, "codeId": 96}, {"id": "stbernard_l", "name": "St. Bernard", "baseName": "Barry", "breed": "StBernard", "breedCode": 32, "type": "Dog", "rarity": "Legendary", "rarityCode": 4, "bonus": "WastelandJunkBoost", "bonusMin": 91, "bonusMax": 100, "codeId": 98}, {"id": "stbernard_r", "name": "St. Bernard", "baseName": "St. Bernard", "breed": "StBernard", "breedCode": 32, "type": "Dog", "rarity": "Rare", "rarityCode": 3, "bonus": "WastelandJunkBoost", "bonusMin": 58, "bonusMax": 66, "codeId": 97}, {"id": "toyger_c", "name": "Toyger", "baseName": "Toyger", "breed": "Toyger", "breedCode": 24, "type": "Cat", "rarity": "Normal", "rarityCode": 2, "bonus": "MysteriousMagnet", "bonusMin": 2.5, "bonusMax": 2.5, "codeId": 72}, {"id": "toyger_l", "name": "Toyger", "baseName": "Kato", "breed": "Toyger", "breedCode": 24, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "MysteriousMagnet", "bonusMin": 7.5, "bonusMax": 7.5, "codeId": 74}, {"id": "toyger_r", "name": "Toyger", "baseName": "Toyger", "breed": "Toyger", "breedCode": 24, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "MysteriousMagnet", "bonusMin": 5, "bonusMax": 5, "codeId": 73}, {"id": "turkishvan_l", "name": "Turkish Van", "baseName": "Duchess", "breed": "TurkishVan", "breedCode": 28, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "ChildSpecialBoost", "bonusMin": 3, "bonusMax": 3, "codeId": 86}, {"id": "turkishvan_l2", "name": "Turkish Van", "baseName": "Pumpkin", "breed": "TurkishVan", "breedCode": 28, "type": "Cat", "rarity": "Legendary", "rarityCode": 4, "bonus": "ChildSpecialBoost", "bonusMin": 2, "bonusMax": 2, "codeId": 84}, {"id": "turkishvan_r", "name": "Turkish Van", "baseName": "Turkish Van", "breed": "TurkishVan", "breedCode": 28, "type": "Cat", "rarity": "Rare", "rarityCode": 3, "bonus": "ChildSpecialBoost", "bonusMin": 1, "bonusMax": 1, "codeId": 85}]
COLLECTION_CODES = {"weapons": ["0", "1", "10", "100", "101", "102", "103", "104", "105", "106", "107", "108", "109", "11", "110", "111", "113", "114", "115", "116", "117", "118", "119", "120", "121", "122", "123", "124", "125", "126", "127", "128", "129", "13", "130", "131", "132", "133", "134", "135", "136", "137", "138", "139", "14", "140", "141", "142", "143", "144", "145", "146", "147", "148", "149", "15", "150", "151", "152", "153", "154", "155", "156", "157", "158", "159", "16", "160", "161", "162", "163", "164", "165", "166", "167", "168", "169", "17", "170", "171", "172", "173", "174", "175", "176", "177", "178", "179", "18", "180", "181", "182", "183", "184", "185", "186", "187", "188", "189", "19", "190", "191", "192", "193", "194", "195", "196", "197", "198", "199", "2", "20", "200", "201", "202", "203", "204", "205", "206", "207", "208", "209", "21", "210", "211", "212", "213", "214", "215", "216", "217", "218", "219", "22", "220", "221", "222", "223", "224", "225", "226", "227", "228", "229", "23", "230", "231", "232", "233", "234", "235", "236", "237", "238", "239", "24", "240", "241", "242", "243", "244", "245", "246", "247", "248", "249", "25", "250", "251", "252", "253", "26", "27", "28", "29", "3", "30", "31", "32", "33", "34", "35", "36", "37", "39", "4", "40", "41", "42", "43", "44", "45", "46", "47", "48", "49", "5", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "6", "60", "61", "62", "63", "64", "65", "66", "67", "68", "69", "7", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "8", "80", "81", "82", "83", "84", "85", "86", "87", "88", "89", "9", "90", "91", "92", "93", "94", "95", "96", "97", "98", "99"], "outfits": ["0", "1", "10", "100", "101", "102", "103", "104", "105", "106", "107", "108", "109", "11", "110", "111", "112", "113", "114", "115", "116", "117", "118", "119", "12", "120", "121", "122", "123", "124", "125", "126", "127", "128", "129", "13", "130", "131", "132", "133", "134", "135", "136", "137", "138", "139", "14", "140", "141", "142", "144", "145", "146", "147", "148", "149", "15", "150", "151", "152", "153", "154", "155", "156", "157", "158", "159", "16", "160", "161", "162", "163", "164", "165", "166", "167", "168", "170", "171", "172", "173", "174", "175", "176", "177", "178", "179", "180", "181", "182", "183", "184", "185", "188", "189", "190", "191", "192", "193", "194", "195", "196", "197", "198", "199", "2", "200", "201", "202", "203", "204", "205", "206", "207", "208", "211", "212", "213", "214", "27", "3", "30", "31", "32", "33", "34", "35", "36", "37", "38", "39", "4", "41", "42", "43", "47", "48", "49", "50", "51", "52", "53", "54", "55", "56", "57", "59", "6", "61", "63", "64", "65", "66", "67", "68", "69", "7", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "8", "80", "81", "82", "83", "84", "85", "86", "87", "89", "9", "90", "91", "92", "93", "94", "95", "96", "97", "98"], "dwellers": ["L_Abraham Washington", "L_AlistairTenpenny", "L_Amata", "L_Betty", "L_Bittercup", "L_Butch", "L_Cait", "L_Chet", "L_ColonelAutumn", "L_ConfessorCromwell", "L_ConradKellogg", "L_Cooper", "L_CooperHoward", "L_Desdemona", "L_Doug", "L_Dr. Henry", "L_Dr. Li", "L_Ed", "L_ElderLyons", "L_Eulogy Jones", "L_FarHarbor", "L_GhoulKing", "L_Hank", "L_HankNewVegas", "L_Harkness", "L_James", "L_Jericho", "L_Legate", "L_LiamBinet", "L_Lucas Simms", "L_Lucy", "L_LucyNewVegas", "L_Ma June", "L_Max", "L_Moira Brown", "L_Moldaver", "L_Mr. Burque", "L_MrHouse", "L_NickValentine", "L_Norm", "L_OrionMoreno", "L_OverseerClaff", "L_Paladin", "L_PaladinDanse", "L_Piper", "L_Preston", "L_Regs", "L_Sarah Lyons", "L_Scribe Rothchild", "L_ScribeValdez", "L_Snake Oil Salesman", "L_Star Paladin Cross", "L_Stephanie", "L_TheGhoulNewVegas", "L_ThreeDog", "L_Vault76Overseer", "L_Wilzig", "L_Zeke"], "pets": ["101", "104", "107", "11", "110", "112", "113", "114", "116", "117", "118", "119", "120", "121", "122", "125", "126", "128", "129", "14", "17", "2", "20", "23", "26", "28", "29", "32", "35", "38", "41", "44", "47", "5", "50", "53", "56", "59", "60", "62", "63", "66", "67", "71", "74", "77", "8", "80", "83", "84", "86", "87", "89", "90", "91", "92", "93", "94", "95", "98"], "breeds": ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32", "33", "34", "35", "36", "37", "38", "39", "40", "41", "42"], "junk": ["AlarmClock", "BaseballGlove", "BrahminHide", "Camera", "ChemistrySet", "DeskFan", "DuctTape", "GiddyupButtercup", "Globe", "GoldWatch", "MagnifyingGlass", "Microscope", "MilitaryCircuitBoard", "MilitaryDuctTape", "Shovel", "TeddyBear", "ToyCar", "TriFoldFlag", "Ultracite", "Wonderglue", "YaoGuaiHide", "Yarn"]}

QUICK_ACTIONS = ("remove_rocks", "unlock_rooms", "unlock_recipes", "max_stats",
                 "max_happiness", "heal_all", "heal_mr_handy", "clear_emergency",
                 "accept_waiting", "unlock_themes", "unlock_collection", "max_rooms")

# Mr. Handy / Snip-Snip (咔嚓) full health in the game.
MR_HANDY_MAX_HEALTH = 5000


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


def _pet_source(save, pet_id=None, pet_name=None):
    """Find a full pet object by id / display name from the save inventory or catalog."""
    items = (save.data.get("vault", {}).get("inventory", {}) or {}).get("items", [])
    for it in items:
        if not isinstance(it, dict) or it.get("type") != "Pet":
            continue
        ex = it.get("extraData") or {}
        if pet_id and it.get("id") == pet_id:
            return copy.deepcopy(it)
        if pet_name and (ex.get("uniqueName") == pet_name or it.get("id") == pet_name):
            return copy.deepcopy(it)
    for c in save.characters():
        p = c.get("equippedPet")
        if p and ((pet_id and p.get("id") == pet_id) or
                  (pet_name and ((p.get("extraData") or {}).get("uniqueName") == pet_name))):
            return copy.deepcopy(p)
    for p in PET_CATALOG:
        if pet_id and p["id"] == pet_id or pet_name and (p.get("baseName") == pet_name or p["id"] == pet_name):
            val = p.get("bonusMin") if p.get("bonusMin") is not None else 1
            return {"id": p["id"], "type": "Pet", "hasBeenAssigned": False,
                    "hasRandonWeaponBeenAssigned": False,
                    "extraData": {"uniqueName": p.get("baseName") or p["name"],
                                  "bonus": p.get("bonus") or "", "bonusValue": val}}
    raise ValueError("pet not found: %r / %r" % (pet_id, pet_name))


def op_pets_from(save, o):
    """Set everyone's equippedPet: from a reference dweller, or by pet id / name."""
    if o.get("pet_id") or o.get("pet_name"):
        src = _pet_source(save, o.get("pet_id"), o.get("pet_name"))
    else:
        ref = find_reference(save, o["reference"])
        src = ref.get("equippedPet")
    targets = [c for c in save.characters() if matches(c, o.get("where"), o.get("exclude"))]
    for c in targets:
        if src is None:
            c.pop("equippedPet", None)
        else:
            c["equippedPet"] = copy.deepcopy(src)
    return {"pet": (src or {}).get("id"), "changed": len(targets)}


def _new_wasteland_team(dweller, index, res_keys):
    res = {k: 0 for k in res_keys}
    res["StimPack"] = 25
    res["RadAway"] = 25
    equip = {
        "storage": {"resources": res, "bonus": {k: 0 for k in res_keys}},
        "inventory": {"items": []}, "dwellers": [], "questClues": [],
        "collectedThemes": {"themeList": []},
    }
    perf = {k: 0 for k in ("numberCombatsWon", "numberCriticalHitsPerformed",
                           "numberPerfectCriticalHitsPerformed", "numberContainersCollected",
                           "numberCapsCollected", "numberLevelsGained", "numberLevelsGainedWithBonus")}
    return {
        "dwellers": [dweller["serializeId"]], "actors": [],
        "returnTripDuration": 0.00, "elapsedTimeAliveExploring": 0,
        "elapsedReturningTime": 0, "teamIndex": index, "teamType": "Explore",
        "status": "Exploring", "logs": [], "missedEncounters": 0, "introMessages": 0,
        "notificationID": -1, "notificationQuestArrivalID": -1,
        "isForceReturningToVault": False, "isSkippingTime": False,
        "isDoingQuest": False, "questSucceeded": False, "questDone": False,
        "teamEquipment": equip, "questteamQuestSeed": -1, "retryCount": 0,
        "questOverallPerformance": perf,
        "initialItems": [{"initWeapon": (dweller.get("equipedWeapon") or {}).get("id", ""),
                          "initOutfit": (dweller.get("equipedOutfit") or {}).get("id", ""),
                          "initPet": (dweller.get("equippedPet") or {}).get("id", "")}],
        "postQuestStimpakDifference": 0, "postQuestRadawayDifference": 0,
        "initialRadDamage": [],
    }


def op_send_to_wasteland(save, o):
    """Send `count` dwellers to explore the wasteland (creates exploration teams)."""
    count = int(o.get("count", 1))
    if count < 1:
        raise ValueError("count must be >= 1")
    w = save.data.setdefault("vault", {}).setdefault("wasteland", {})
    teams = w.setdefault("teams", [])
    busy = {sid for t in teams for sid in (t.get("dwellers") or [])}
    pool = [c for c in save.dwellers() if c.get("serializeId") not in busy
            and matches(c, o.get("where"), o.get("exclude"))]
    if count > len(pool):
        raise ValueError("count (%d) exceeds available dwellers (%d)" % (count, len(pool)))
    idx = list(range(len(pool)))
    if o.get("order", "random") == "random":
        random.Random(o.get("seed", 20261214)).shuffle(idx)
    chosen = [pool[i] for i in idx[:count]]
    res_keys = list((save.data.get("vault", {}).get("storage", {}) or {}).get("resources", {}).keys())
    for c in chosen:
        teams.append(_new_wasteland_team(c, len(teams), res_keys))
        c["WillGoToWasteland"] = True
        c["savedRoom"] = -1
    sent = {c["serializeId"] for c in chosen}
    rooms = save.data.get("vault", {}).get("rooms", [])
    freed = 0
    for r in rooms:
        before = len(r.get("dwellers", []))
        r["dwellers"] = [x for x in r.get("dwellers", []) if x not in sent]
        freed += before - len(r["dwellers"])
    w["allTimeTeamsCounter"] = w.get("allTimeTeamsCounter", 0) + len(chosen)
    # P0: StatsWindow keeps the lifetime "dwellers sent to wasteland" counter.
    sw = save.data.get("StatsWindow", {}).get("vaultData")
    if isinstance(sw, dict) and "dwellersSentWasteland" in sw:
        sw["dwellersSentWasteland"] = sw.get("dwellersSentWasteland", 0) + len(chosen)
    return {"sent": len(chosen), "teams": len(teams), "rooms_freed": freed,
            "ids": sorted(sent), "state": w.get("state"),
            "stats_synced": isinstance(sw, dict) and "dwellersSentWasteland" in sw}


def _quick_one(save, action, opts=None):
    opts = opts or {}
    if action == "remove_rocks":
        v = save.data.setdefault("vault", {})
        n = len(v.get("rocks", []))
        v["rocks"] = []
        return {"removed_rocks": n}
    if action == "unlock_rooms":
        # P0: union instead of overwrite; never discard in-progress objective progress.
        u = save.data.setdefault("unlockableMgr", {})
        cur = list(u.get("claimed") or [])
        u["claimed"] = cur + [x for x in ROOM_UNLOCKS if x not in cur]
        return {"claimed": len(u["claimed"]), "added": len(u["claimed"]) - len(cur),
                "objectives_preserved": len(u.get("objectivesInProgress") or [])}
    if action == "unlock_recipes":
        # P0: keep save-specific recipe IDs, only add missing ones.
        sw = save.data.setdefault("survivalW", {})
        cur = list(sw.get("recipes") or [])
        have = set(cur)
        sw["recipes"] = cur + [x for x in ALL_RECIPES if x not in have]
        return {"recipes": len(sw["recipes"]), "added": len(sw["recipes"]) - len(cur)}
    if action == "max_stats":
        # P0: clear training exp when the base value is maxed, but keep `mod`
        # (equipment / pet bonus) intact so the displayed total stays correct.
        n, exp_cleared = 0, 0
        for c in save.characters():
            for st in (c.get("stats") or {}).get("stats", []):
                st["value"] = 10
                if st.get("exp"):
                    st["exp"] = 0
                    exp_cleared += 1
                n += 1
        return {"stats_maxed": n, "training_exp_cleared": exp_cleared, "mod_preserved": True}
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
    if action == "heal_mr_handy":
        """Restore all Mr. Handy / Snip-Snip (咔嚓) robots to full health."""
        val = opts.get("value", MR_HANDY_MAX_HEALTH)
        n, revived = 0, 0
        for key in ("dwellers", "questDwellers"):
            for a in ((save.data.get(key) or {}).get("actors") or []):
                if a.get("characterType") != 2 and "MrHandyVariantID" not in a:
                    continue  # skip pet actors (characterType 3)
                a["health"] = val
                if a.get("death"):
                    a["death"] = False
                    revived += 1
                n += 1
        return {"actors": n, "health": val, "revived": revived}
    if action == "max_rooms":
        # Elevators / Entrance / FakeWasteland cannot be upgraded in game.
        return op_room_layout(save, {"upgrade": True, "level": opts.get("level", ROOM_MAX_LEVEL),
                                     "merge": opts.get("merge", False)})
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
    if action == "unlock_collection":
        sw = save.data.setdefault("survivalW", {})
        added, totals = 0, {}
        for key, codes in COLLECTION_CODES.items():
            cur = sw.get(key, [])
            have = {e[1:] for e in cur if isinstance(e, str) and len(e) > 1}
            miss = [c for c in codes if c not in have]
            sw[key] = cur + ["N" + c for c in miss]
            added += len(miss)
            totals[key] = len(sw[key])
        return {"added": added, "categories": totals}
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
        out[a] = _quick_one(save, a, o)
    return {"results": out}


# --------------------------------------------------------------------------- #
# Room layout: levels, grid coordinates and validation
# --------------------------------------------------------------------------- #
# Vault map is a 25-floor grid. The game shows 12 slots (格子) per floor; the
# save stores fine-grained `col` coordinates: column 9 / 19 are the elevator
# shafts and the three buildable zones are 0-8, 10-18, 20-28 (3 columns per
# slot). A room occupies `mergeLevel` consecutive columns starting at `col`.
# `savedRoom` on dwellers references `deserializeID`, NOT the coordinates, so
# moving rooms never breaks a link.
ROOM_MAX_ROW = 24
ROOM_ELEVATOR_COLS = (9, 19)
ROOM_ZONES = ((0, 8), (10, 18), (20, 28))
ROOM_MAX_LEVEL = 3
ROOM_MAX_MERGE = 3
GRID_SLOTS = 12
SLOT_COLS = (0, 3, 6, 9, 10, 13, 16, 19, 20, 23, 26, -1)
ELEVATOR_SLOTS = (3, 7)
ROOM_NO_UPGRADE = ("Elevator", "Entrance", "FakeWasteland")
ROOM_CN = {
    "Entrance": "避难所大门", "FakeWasteland": "废土入口", "Elevator": "电梯",
    "Storage": "仓库", "Energy2": "核能发电站", "NukaCola": "核子可乐装瓶厂",
    "LivingQuarters": "起居室", "MedBay": "医疗室", "ScienceLab": "科学实验室",
    "WeaponFactory": "武器工坊", "OutfitFactory": "服装工坊", "Overseer": "监督者办公室",
}


def room_width(r):
    """Number of grid columns a room occupies."""
    return 1 if r.get("type") == "Elevator" else max(1, int(r.get("mergeLevel", 1)))


def room_cells(r):
    return [(r.get("row"), c) for c in range(r.get("col", 0), r.get("col", 0) + room_width(r))]


def slot_of_col(col):
    """Map a fine-grained save column to one of the 12 visible floor slots."""
    if col <= 8:
        return col // 3
    if col == 9:
        return 3
    if col <= 18:
        return 4 + (col - 10) // 3
    if col == 19:
        return 7
    if col <= 28:
        return 8 + (col - 20) // 3
    return 11


def col_of_slot(slot):
    """First save column for a floor slot; None for the reserved edge slot."""
    c = SLOT_COLS[slot] if 0 <= slot < len(SLOT_COLS) else -1
    return c if c >= 0 else None


def room_can_upgrade(r):
    # Only `type` decides upgradeability: some saves mark production rooms
    # with class "Utility" too, which would otherwise hide upgradeable rooms.
    return r.get("type") not in ROOM_NO_UPGRADE


def room_grid_errors(rooms):
    """Return a list of layout violations (empty means the grid is legal)."""
    errs, seen = [], {}
    for r in rooms:
        rid, row, col = r.get("deserializeID"), r.get("row"), r.get("col")
        w, is_elev = room_width(r), r.get("type") == "Elevator"
        tag = "#%s %s" % (rid, ROOM_CN.get(r.get("type"), r.get("type")))
        if not (0 <= row <= ROOM_MAX_ROW):
            errs.append("%s 行 %s 超出 0-%d" % (tag, row, ROOM_MAX_ROW))
        if is_elev:
            if col not in ROOM_ELEVATOR_COLS:
                errs.append("%s 电梯不在固定电梯列 %s" % (tag, ROOM_ELEVATOR_COLS))
        else:
            zone = next((z for z in ROOM_ZONES if z[0] <= col <= z[1]), None)
            if zone is None or col + w - 1 > zone[1]:
                errs.append("%s 占据 (%s,%s)-(%s) 越过可建区域或电梯井" %
                            (tag, row, col, col + w - 1))
        for cell in room_cells(r):
            if cell in seen:
                errs.append("%s 与 #%s 在 (行%s,列%s) 重叠" % (tag, seen[cell], cell[0], cell[1]))
            seen[cell] = rid
    return errs


def op_room_layout(save, o):
    """Inspect / upgrade / move / swap rooms in ``vault.rooms``.

    Options (all optional, may be combined):
      upgrade: true            set every upgradeable room's ``level`` to 3
      merge:   true            also set ``mergeLevel`` to 3 (skipped if it would
                               break the grid)
      level / merge_level: int custom target instead of 3
      swap:    [id1, id2]      exchange two rooms' row/col (by deserializeID)
      move:    {id,row,col}    move one room to an explicit coordinate
      inspect: true            report only, never modify
    """
    rooms = save.data.get("vault", {}).get("rooms", [])
    by_id = {r.get("deserializeID"): r for r in rooms}
    before = room_grid_errors(rooms)
    out = {"rooms": len(rooms), "grid_valid_before": not before, "grid_errors_before": before[:10]}
    if o.get("inspect"):
        levels = {}
        for r in rooms:
            levels[r.get("level")] = levels.get(r.get("level"), 0) + 1
        out.update({"levels": levels, "slots_per_floor": GRID_SLOTS,
                    "elevator_slots": list(ELEVATOR_SLOTS),
                    "upgradeable": sum(1 for r in rooms if room_can_upgrade(r)),
                    "maxed": sum(1 for r in rooms if room_can_upgrade(r)
                                 and r.get("level") == ROOM_MAX_LEVEL)})
        return out
    if o.get("upgrade"):
        target = int(o.get("level", ROOM_MAX_LEVEL))
        n = 0
        for r in rooms:
            if room_can_upgrade(r) and r.get("level") != target:
                r["level"] = target
                n += 1
        out["upgraded"] = n
        out["level"] = target
    if o.get("merge"):
        target = int(o.get("merge_level", ROOM_MAX_MERGE))
        n, skipped = 0, 0
        for r in rooms:
            if not room_can_upgrade(r) or r.get("mergeLevel") == target:
                continue
            old = r.get("mergeLevel")
            r["mergeLevel"] = target
            errs = room_grid_errors(rooms)
            if any(("#%s " % r.get("deserializeID")) in e for e in errs):
                r["mergeLevel"] = old  # would overlap a neighbour / elevator
                skipped += 1
            else:
                n += 1
        out["merged"] = n
        out["merge_skipped"] = skipped
        out["merge_level"] = target
    if o.get("swap"):
        ids = o["swap"]
        if len(ids) != 2:
            raise ValueError("swap needs exactly two room deserializeIDs")
        a, b = (by_id.get(i) for i in ids)
        if a is None or b is None:
            raise ValueError("swap: room id not found: %s" % [i for i in ids if i not in by_id])
        a["row"], a["col"], b["row"], b["col"] = b["row"], b["col"], a["row"], a["col"]
        errs = room_grid_errors(rooms)
        if errs:
            a["row"], a["col"], b["row"], b["col"] = b["row"], b["col"], a["row"], a["col"]
            raise ValueError("swap would break the room grid: %s" % "; ".join(errs[:5]))
        out["swapped"] = [a["row"], a["col"]], [b["row"], b["col"]]
    if o.get("move"):
        m = o["move"]
        r = by_id.get(m.get("id"))
        if r is None:
            raise ValueError("move: room id not found: %s" % m.get("id"))
        old = (r["row"], r["col"])
        r["row"], r["col"] = int(m["row"]), int(m["col"])
        errs = room_grid_errors(rooms)
        if errs:
            r["row"], r["col"] = old
            raise ValueError("move would break the room grid: %s" % "; ".join(errs[:5]))
        out["moved"] = {"id": r["deserializeID"], "from": old, "to": [r["row"], r["col"]]}
    after = room_grid_errors(rooms)
    out["grid_valid_after"] = not after
    out["grid_errors_after"] = after[:10]
    if after:
        raise ValueError("room layout invalid after operation: %s" % "; ".join(after[:5]))
    return out


# --------------------------------------------------------------------------- #
# P1 ops: resources, inventory, room state, wasteland, objectives, stats,
#         time and extended dweller fields.
# --------------------------------------------------------------------------- #
RESOURCE_MAX = 999999


def _assign_dweller_to_room(save, c):
    """P1 helper: give a dweller a legal room assignment (2 dwellers per cell)."""
    rooms = save.data.get("vault", {}).get("rooms", [])
    by_id = {r.get("deserializeID"): r for r in rooms}
    cap = lambda r: 2 * room_width(r)
    r = by_id.get(c.get("savedRoom"))
    if r is None or r.get("type") == "Elevator" or len(r.get("dwellers", [])) >= cap(r):
        r = next((x for x in rooms if x.get("type") != "Elevator"
                  and len(x.get("dwellers", [])) < cap(x)), None)
    if r is None:
        c["savedRoom"] = -1
        return None
    c["savedRoom"] = r["deserializeID"]
    r.setdefault("dwellers", []).append(c["serializeId"])
    return r["deserializeID"]


def op_resources(save, o):
    """Edit ``vault.storage.resources`` and optional vault counters.

    {"op":"resources","max":true}                       all resources -> 999999
    {"op":"resources","set":{"Nuka":12345}}            set specific values
    {"op":"resources","extras":{"LunchBoxesCount":99}} top-level vault counters
    """
    st = save.data.setdefault("vault", {}).setdefault("storage", {})
    res = st.setdefault("resources", {})
    changed = {}
    if o.get("max"):
        val = o.get("max_value", RESOURCE_MAX)
        for k in list(res):
            if res[k] != val:
                res[k] = val
                changed[k] = val
    for k, v in (o.get("set") or {}).items():
        if res.get(k) != v:
            res[k] = v
            changed[k] = v
    extras = {}
    vault = save.data.setdefault("vault", {})
    for k, v in (o.get("extras") or {}).items():
        if vault.get(k) != v:
            vault[k] = v
            extras[k] = v
    return {"changed": len(changed), "values": changed, "extras": extras}


def op_inventory(save, o):
    """Add / remove / tweak items in ``vault.inventory.items``.

    add:   [{"id":"...","type":"Weapon"}, ...] or plain id strings (+ top-level type)
    add_pet_catalog: true   add every one of the 130 known pets with legal extraData
    remove: ["id", ...] or {"ids":[...], "type":"Junk"}
    clear:  true            empty the inventory
    bonus_value: number     set extraData.bonusValue on all Pet items
    """
    items = _items(save)
    key = lambda i: (i.get("id"), i.get("type"))
    have = {key(i) for i in items}
    added, removed, tweaked = 0, 0, 0
    if o.get("clear"):
        removed = len(items)
        items[:] = []
        have.clear()
    specs = []
    for x in (o.get("add") or []):
        specs.append({"id": x, "type": o.get("type", "Weapon")} if isinstance(x, str) else x)
    ids = o.get("ids")
    if ids:
        specs += [{"id": x, "type": o.get("type", "Weapon")} for x in ids]
    if o.get("add_pet_catalog"):
        for p in PET_CATALOG:
            specs.append({"id": p["id"], "type": "Pet", "extraData": {
                "uniqueName": p["baseName"], "bonus": p["bonus"],
                "bonusValue": p["bonusMin"]}})
    for sp in specs:
        iid, itype = sp.get("id"), sp.get("type", "Weapon")
        if not iid or (iid, itype) in have:
            continue
        item = {"id": iid, "type": itype, "hasBeenAssigned": False,
                "hasRandonWeaponBeenAssigned": False}
        if sp.get("extraData"):
            item["extraData"] = copy.deepcopy(sp["extraData"])
        items.append(item)
        have.add((iid, itype))
        added += 1
    rm = o.get("remove")
    if rm:
        if isinstance(rm, dict):
            rids, rtype = set(rm.get("ids") or []), rm.get("type")
            before = len(items)
            items[:] = [i for i in items if (i.get("id") not in rids
                        and (rtype is None or i.get("type") != rtype))]
            removed += before - len(items)
        else:
            rids = set(rm)
            before = len(items)
            items[:] = [i for i in items if i.get("id") not in rids]
            removed += before - len(items)
    if "bonus_value" in o:
        for i in items:
            if i.get("type") == "Pet":
                i.setdefault("extraData", {})["bonusValue"] = o["bonus_value"]
                tweaked += 1
    return {"added": added, "removed_items": removed, "bonus_tweaked": tweaked,
            "total": len(items)}


def _items(save):
    return save.data.setdefault("vault", {}).setdefault("inventory", {}).setdefault("items", [])


def op_rooms(save, o):
    """Room state (not layout): power, damage, rush, emergency flags.

    {"op":"rooms","power":true,"repair":true,"clear_rush":true,"idle":true}
    """
    rooms = save.data.get("vault", {}).get("rooms", [])
    c = {"power": 0, "repair": 0, "clear_rush": 0, "idle": 0, "emergency_done": 0}
    for r in rooms:
        if o.get("power") and r.get("power") is not True:
            r["power"] = True; c["power"] += 1
        if o.get("repair"):
            rh = r.get("roomHealth")
            if isinstance(rh, dict) and rh.get("damageValue"):
                rh["damageValue"] = 0; c["repair"] += 1
            if r.get("broken"):
                r["broken"] = False; c["repair"] += 1
        if o.get("clear_rush") and r.get("rushTask") not in (None, -1):
            r["rushTask"] = -1; c["clear_rush"] += 1
        if o.get("idle") and r.get("currentStateName") != "Idle":
            r["currentStateName"] = "Idle"; r["currentState"] = {}; c["idle"] += 1
        if o.get("emergency_done") and r.get("emergencyDone") is not True:
            r["emergencyDone"] = True; c["emergency_done"] += 1
    return {"rooms": len(rooms), **c}


def op_wasteland(save, o):
    """Recall exploration teams or edit team fields.

    {"op":"wasteland","recall":true}               recall every exploration team
    {"op":"wasteland","recall_ids":[1,2]}          recall by dweller serializeId
    {"op":"wasteland","set_field":{"elapsedTimeAliveExploring":9999}}
    """
    w = save.data.setdefault("vault", {}).setdefault("wasteland", {})
    teams = w.setdefault("teams", [])
    rids = set(o.get("recall_ids") or [])
    recall_all = bool(o.get("recall") or o.get("recall_all"))
    keep, recalled_ids = [], []
    for t in teams:
        ids = t.get("dwellers") or []
        if recall_all or any(i in rids for i in ids):
            recalled_ids += ids
        else:
            keep.append(t)
    w["teams"] = keep
    by_id = {c.get("serializeId"): c for c in save.dwellers()}
    assigned, unassigned = 0, 0
    for sid in recalled_ids:
        c = by_id.get(sid)
        if not c:
            continue
        c["WillGoToWasteland"] = False
        c["savedRoom"] = -1
        if _assign_dweller_to_room(save, c) is None:
            unassigned += 1
        else:
            assigned += 1
    edited = 0
    for k, v in (o.get("set_field") or {}).items():
        for t in keep:
            t[k] = copy.deepcopy(v)
            edited += 1
    sw = save.data.get("StatsWindow", {}).get("vaultData")
    return {"recalled": len(recalled_ids), "teams_left": len(keep),
            "rooms_assigned": assigned, "rooms_unassigned": unassigned,
            "field_edits": edited,
            "stats_dwellersSentWasteland": sw.get("dwellersSentWasteland") if isinstance(sw, dict) else None}


def op_objectives(save, o):
    """Complete daily objectives and vault achievements without losing progress.

    {"op":"objectives","complete":true}
    {"op":"objectives","nuka_quantum":99}
    """
    n = {"slots": 0, "requirements": 0, "achievements": 0}
    om = save.data.get("objectiveMgr") or {}
    if o.get("complete"):
        for slot in om.get("slotArray") or []:
            obj = slot.get("objective") or {}
            if obj.get("completed") is not True:
                obj["completed"] = True
                n["slots"] += 1
            for req in obj.get("requirements") or []:
                if req.get("satisfied") is not True:
                    req["satisfied"] = True
                    n["requirements"] += 1
        ach = (save.data.get("vault") or {}).get("Achievements") or {}
        for obj in ach.get("objectivesInProgress") or []:
            if obj.get("completed") is not True:
                obj["completed"] = True
                n["achievements"] += 1
            for req in obj.get("requirements") or []:
                if req.get("satisfied") is not True:
                    req["satisfied"] = True
                    n["requirements"] += 1
    if "nuka_quantum" in o:
        om["nukaQuantumIncrement"] = o["nuka_quantum"]
        n["nuka_quantum"] = o["nuka_quantum"]
    return n


def op_stats_window(save, o):
    """Edit ``StatsWindow.vaultData`` (lifetime stats) or sync derivable fields.

    {"op":"stats_window","set":{"lunchBoxesOpened":999}}
    {"op":"stats_window","sync":true}
    """
    sw = save.data.setdefault("StatsWindow", {}).setdefault("vaultData", {})
    changed = {}
    if o.get("sync"):
        derived = {
            "totalLifetimeDwellers": max(sw.get("totalLifetimeDwellers", 0), len(save.dwellers())),
            "highestDwellerCount": max(sw.get("highestDwellerCount", 0), len(save.dwellers())),
            "dwellersSentWasteland": max(sw.get("dwellersSentWasteland", 0),
                                         len((save.data.get("vault", {}).get("wasteland") or {}).get("teams") or [])),
        }
        for k, v in derived.items():
            if sw.get(k) != v:
                sw[k] = v
                changed[k] = v
    for k, v in (o.get("set") or {}).items():
        if sw.get(k) != v:
            sw[k] = v
            changed[k] = v
    return {"changed": len(changed), "values": changed}


def op_time(save, o):
    """High-risk time helpers: expire scheduled tasks / advance game clock.

    {"op":"time","complete_tasks":true}   make every task due immediately
    {"op":"time","advance":3600}          push gameTime / time forward
    """
    n = {"tasks_completed": 0, "advanced": 0}
    tm = save.data.setdefault("taskMgr", {})
    tasks = tm.setdefault("tasks", [])
    if o.get("complete_tasks"):
        for t in tasks:
            if t.get("endTime") != t.get("startTime"):
                t["endTime"] = t.get("startTime", 0)
                n["tasks_completed"] += 1
    sec = o.get("advance")
    if sec:
        t = save.data.setdefault("timeMgr", {})
        for k in ("gameTime", "time"):
            if k in t:
                t[k] += sec
        n["advanced"] = sec
    n["risk"] = "high"
    return n


def op_dweller_extra(save, o):
    """Extended dweller fields: appearance, rarity, relations, status bits.

    {"op":"dweller_extra","rarity":"Legendary"}
    {"op":"dweller_extra","clear_relations":true}
    {"op":"dweller_extra","fields":{"health.maxHealth":999}}
    {"op":"dweller_extra","random_appearance":true,"seed":42}
    """
    rng = random.Random(o.get("seed"))
    chars = [c for c in save.characters() if matches(c, o.get("where"), o.get("exclude"))]
    n = {"dwellers": len(chars), "fields": 0, "relations_cleared": 0, "appearance": 0}
    for c in chars:
        if "rarity" in o and c.get("rarity") != o["rarity"]:
            c["rarity"] = o["rarity"]
            n["fields"] += 1
        for path, val in (o.get("fields") or {}).items():
            old = get_path(c, path)
            if old != val:
                set_path(c, path, copy.deepcopy(val))
                n["fields"] += 1
        if o.get("clear_relations"):
            c["relations"] = {"relations": [], "partner": -1, "lastPartner": -1,
                              "ascendants": [-1] * 6}
            n["relations_cleared"] += 1
        if o.get("random_appearance"):
            c["skinColor"] = rng.randrange(4278190080, 4294967295)
            c["hairColor"] = rng.randrange(4278190080, 4294967295)
            c["hair"] = str(rng.randrange(1, 30))
            n["appearance"] += 1
    return n


def diff_paths(a, b, limit=3000):
    """Return changed JSON paths between two save trees (for dry-run reports)."""
    out = []
    def walk(x, y, p):
        if len(out) >= limit:
            return
        if type(x) is not type(y):
            out.append(p); return
        if isinstance(x, dict):
            for k in set(x) | set(y):
                q = p + "/" + str(k)
                if k not in x or k not in y:
                    out.append(q)
                else:
                    walk(x[k], y[k], q)
        elif isinstance(x, list):
            if len(x) != len(y):
                out.append("%s[length %d->%d]" % (p, len(x), len(y)))
            for i in range(min(len(x), len(y))):
                walk(x[i], y[i], p + "/%d" % i)
        elif x != y:
            out.append(p)
    walk(a, b, "")
    return out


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
    "send_to_wasteland": op_send_to_wasteland,
    "room_layout": op_room_layout,
    "resources": op_resources,
    "inventory": op_inventory,
    "rooms": op_rooms,
    "wasteland": op_wasteland,
    "objectives": op_objectives,
    "stats_window": op_stats_window,
    "time": op_time,
    "dweller_extra": op_dweller_extra,
    "quick": op_quick,
}


def dedupe_hashkeys(save):
    """Angular $$hashKey fields must be unique; cloning/copying can duplicate them.

    P0: walk the ENTIRE save tree (inventory, rooms, tasks, ...) rather than
    only the dweller objects, so duplicated ids anywhere get fixed.
    """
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
                    fix(v, prefix + "_" + str(k))
        elif isinstance(o, list):
            for i, v in enumerate(o):
                fix(v, "%s_%d" % (prefix, i))

    fix(save.data, "root")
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


def backup_save(path, keep=5):
    """P0: `.bak` always holds the state immediately before this write (so it
    can be used to roll back one step), plus timestamped snapshots for history.
    """
    import shutil, glob, datetime
    bak = path + ".bak"
    shutil.copy2(path, bak)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    snap = "%s.%s.bak" % (path, stamp)
    shutil.copy2(path, snap)
    old = sorted(glob.glob(path + ".*.bak"))
    for p in old[:-keep]:
        os.remove(p)
    return bak, snap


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


def load_opspec():
    """P2: single source of truth shared with the web UI (assets/opdata.json)."""
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "..", "assets", "opdata.json"),
                 os.path.join(here, "..", "..", "..", "assets", "opdata.json"),
                 os.path.join(here, "opdata.json")):
        # `here/../assets/opdata.json` covers both the repo layout
        # (scripts/../assets) and the standalone skill bundle
        # (skill/scripts/../assets).
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                return json.load(f)
    return None


def check_spec(spec, opspec):
    """Validate op names / params against the shared dictionary.

    Returns ``(errors, warnings)``. ``errors`` are structural mistakes (unknown
    op, unknown parameter) and are what ``--strict`` rejects; ``warnings`` are
    advisory (e.g. a high-risk op) and never block execution.
    """
    errors, warn, ops = [], [], opspec.get("ops", {})
    for o in spec.get("ops", []):
        name = o.get("op")
        if name not in ops:
            errors.append("未知 op: %r" % name)
            continue
        info = ops[name]
        allowed = set(info.get("params", [])) | {"op"}
        unknown = [k for k in o if k not in allowed]
        if unknown:
            errors.append("%s 未识别参数 %s（可用 %s）" % (name, unknown, sorted(allowed)))
        if info.get("risk") == "high":
            warn.append("高风险 op: %s（%s）" % (name, info.get("label", name)))
    return errors, warn


def cmd_apply(args):
    if args.spec:
        with open(args.spec, encoding="utf-8") as f:
            spec = json.load(f)
    else:
        spec = json.loads(args.spec_json)
    opspec = load_opspec()
    if opspec:
        errors, warns = check_spec(spec, opspec)
        for w in errors:
            print("  x " + w)
        for w in warns:
            print("  ! " + w)
        if errors and args.strict:
            print("Strict mode: spec validation failed (%d errors)" % len(errors))
            return 2
    save = ShelterSave.load(args.file)
    before = save.summary()
    before_data = copy.deepcopy(save.data) if args.dry_run else None
    results = apply_spec(save, spec)
    for r in results:
        print("  %-18s %s" % (r["op"], json.dumps({k: v for k, v in r.items() if k != "op"},
                                                   ensure_ascii=False)))
    if args.dry_run:
        print("Dry run - not written. Summary after changes:")
        print(json.dumps(save.summary(), ensure_ascii=False, indent=2))
        paths = diff_paths(before_data, save.data)
        print("Changed JSON paths: %d (showing up to 25)" % len(paths))
        for p in paths[:25]:
            print("  " + p)
        return 0
    if not args.no_backup:
        print("Backup -> %s | snapshot: %s" % backup_save(args.file))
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
    q.add_argument("--strict", action="store_true", help="fail on spec validation warnings")
    q.set_defaults(fn=cmd_apply)

    q = sub.add_parser("verify", help="decrypt and print summary")
    q.add_argument("file"); q.set_defaults(fn=cmd_verify)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
