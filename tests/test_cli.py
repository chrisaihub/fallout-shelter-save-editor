"""Zero-dependency test suite for fallout-shelter-save-editor.

Run:  python3 -m unittest discover -s tests -v
   or python3 tests/test_cli.py

The suite builds a synthetic (but structurally complete) save file itself, so
it never needs a real .sav and can run in CI without private data.
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import shelter_cli as sc  # noqa: E402


def make_save():
    """Minimal save tree covering every path the ops touch."""
    d = {
        "dwellers": {"dwellers": [
            {"serializeId": 1, "name": "111111", "lastName": "Test", "gender": 2,
             "pregnant": False, "babyReady": False, "$$hashKey": "object:1",
             "experience": {"currentLevel": 1, "experienceValue": 0},
             "stats": {"stats": [{"value": 1, "mod": 2, "exp": 5} for _ in range(7)]},
             "happiness": {"happinessValue": 50},
             "health": {"healthValue": 100, "maxHealth": 100},
             "equipedOutfit": {"id": "VaultSuit", "type": "Outfit"},
             "equipedWeapon": {"id": "BBGun", "type": "Weapon"},
             "savedRoom": 10},
            {"serializeId": 2, "name": "*Star", "lastName": "Kid", "gender": 1,
             "pregnant": True, "babyReady": True, "$$hashKey": "object:2",
             "experience": {"currentLevel": 5, "experienceValue": 0},
             "stats": {"stats": [{"value": 3, "mod": 0, "exp": 0} for _ in range(7)]},
             "happiness": {"happinessValue": 60},
             "health": {"healthValue": 80, "maxHealth": 100},
             "equipedOutfit": {"id": "Jumpsuit", "type": "Outfit"},
             "equipedWeapon": {"id": "Pistol", "type": "Weapon"},
             "savedRoom": 10},
        ]},
        "questDwellers": {"dwellers": []},
        "dwellersActors": {"actors": []},
        "vault": {
            "rooms": [
                {"deserializeID": 10, "type": "LivingRoom", "row": 2, "col": 0,
                 "mergeLevel": 2, "level": 1, "dwellers": [1, 2], "power": True,
                 "roomHealth": {"damageValue": 0.3}, "rushTask": 7,
                 "currentStateName": "Idle", "children": []},
                {"deserializeID": 11, "type": "Elevator", "row": 2, "col": 9,
                 "mergeLevel": 1, "level": 1, "dwellers": [], "power": True},
            ],
            "storage": {"resources": {"Nuka": 100, "Food": 50, "Energy": 50,
                                       "Water": 50, "StimPack": 1, "RadAway": 1}},
            "inventory": {"items": [
                {"id": "BBGun", "type": "Weapon", "hasBeenAssigned": False,
                 "hasRandonWeaponBeenAssigned": False, "$$hashKey": "object:100"}]},
            "wasteland": {"teams": [], "allTimeTeamsCounter": 0},
            "rocks": [[2, 4], [3, 6]],
            "Achievements": {"objectivesInProgress": [
                {"completed": False, "requirements": [{"satisfied": False}]}]},
            "LunchBoxesCount": 0,
        },
        "StatsWindow": {"vaultData": {"totalLifetimeDwellers": 2,
                                       "highestDwellerCount": 2,
                                       "dwellersSentWasteland": 0}},
        "objectiveMgr": {"slotArray": [
            {"objective": {"completed": False, "requirements": [{"satisfied": False}]}}],
            "nukaQuantumIncrement": 0},
        "taskMgr": {"tasks": [{"id": 1, "startTime": 100, "endTime": 500}]},
        "timeMgr": {"gameTime": 1000, "time": 1000},
        "unlockableMgr": {"claimed": [], "completed": [], "objectivesInProgress": []},
        "survivalW": {"recipes": []},
        "localNotificationMgr": {"AndroidNotifications": [{"ID": 3}], "UniqueIDS": [3]},
    }
    return d


def write_sav(path, data):
    plain = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with open(path, "wb") as f:
        f.write(base64.b64encode(sc.aes_cbc_encrypt(plain)))


class CipherTests(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(len(sc.KEY), 32)
        self.assertEqual(len(sc.IV), 16)
        self.assertEqual(sc.IV, bytes.fromhex("7475383967656A693334307438397532"))

    def test_roundtrip_various_lengths(self):
        for n in (0, 1, 15, 16, 17, 31, 32, 257, 4096):
            raw = bytes((i * 7 + 3) & 0xFF for i in range(n))
            self.assertEqual(sc.aes_cbc_decrypt(sc.aes_cbc_encrypt(raw)), raw)

    def test_bad_padding_rejected(self):
        ct = sc.aes_cbc_encrypt(b"x" * 16)
        broken = ct[:-16] + bytes(a ^ 1 for a in ct[-16:])
        with self.assertRaises(ValueError):
            sc.aes_cbc_decrypt(broken)

    def test_openssl_matches_pure_python(self):
        if not sc.openssl_available():
            self.skipTest("openssl not available")
        raw = b"Fallout Shelter save " * 37
        fast = sc.aes_cbc_encrypt(raw)
        old = sc._OPENSSL
        try:
            sc._OPENSSL = False
            pure = sc.aes_cbc_encrypt(raw)
            self.assertEqual(fast, pure)
            self.assertEqual(sc.aes_cbc_decrypt(fast), raw)
            sc._OPENSSL = False
            self.assertEqual(sc.aes_cbc_decrypt(pure), raw)
        finally:
            sc._OPENSSL = old

    def test_nist_aes256_cbc_vector(self):
        # FIPS-197 / NIST SP 800-38A AES-256-CBC example, blocks 1-4.
        key = bytes.fromhex("603deb1015ca71be2b73aef0857d7781"
                            "1f352c073b6108d72d9810a30914dff4")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"
                           "ae2d8a571e03ac9c9eb76fac45af8e51"
                           "30c81c46a35ce411e5fbc1191a0a52ef"
                           "f69f2445df4f9b17ad2b417be66c3710")
        ct = bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"
                           "9cfc4e967edb808d679f777bc6702c7d"
                           "39f23369a9d9bacfa530e26304231461"
                           "b2eb05e2c39be9fcda6c19078c6a9d1b")
        # The CLI keeps PKCS7 in Python; use -nopad path with pre-padded data.
        self.assertEqual(sc.aes_cbc_encrypt(pt, key, iv)[:64], ct)
        self.assertEqual(sc.aes_cbc_decrypt(sc.aes_cbc_encrypt(pt, key, iv), key, iv), pt)


class SaveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="shelter-test-")
        self.path = os.path.join(self.tmp, "Vault1.sav")
        self.data = make_save()
        write_sav(self.path, self.data)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_load_write_verify(self):
        save = sc.ShelterSave.load(self.path)
        self.assertEqual(len(save.dwellers()), 2)
        self.assertEqual(save.summary()["dwellers"], 2)
        save.write(self.path)
        self.assertTrue(sc.verify_write(self.path, save))

    def test_backup_creates_bak_and_snapshot(self):
        bak, snap = sc.backup_save(self.path, keep=3)
        self.assertTrue(os.path.exists(bak))
        self.assertTrue(os.path.exists(snap))
        with open(bak, "rb") as f1, open(self.path, "rb") as f2:
            self.assertEqual(f1.read(), f2.read())

    def test_strip_hash_and_dedupe(self):
        save = sc.ShelterSave.load(self.path)
        save.data["vault"]["inventory"]["items"].append(
            {"id": "X", "type": "Junk", "$$hashKey": "object:100"})
        self.assertEqual(sc.dedupe_hashkeys(save), 1)
        keys = [i["$$hashKey"] for i in save.data["vault"]["inventory"]["items"]]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertNotIn("$$hashKey", sc.strip_hash(save.data)["vault"]["inventory"]["items"][0])

    def test_diff_paths(self):
        a = {"x": 1, "l": [1, 2]}
        b = {"x": 2, "l": [1, 2, 3], "y": 9}
        p = sc.diff_paths(a, b)
        self.assertIn("/x", p)
        self.assertIn("/y", p)
        self.assertTrue(any("length" in q for q in p))

    def test_12_slot_grid_mapping(self):
        self.assertEqual(sc.GRID_SLOTS, 12)
        self.assertEqual(sc.ELEVATOR_SLOTS, (3, 7))
        cols = [0, 3, 6, 9, 10, 13, 16, 19, 20, 23, 26]
        self.assertEqual([sc.slot_of_col(c) for c in cols], list(range(11)))
        self.assertEqual([sc.col_of_slot(i) for i in range(11)], cols)
        self.assertIsNone(sc.col_of_slot(11))  # reserved edge slot

    def test_room_grid_validation(self):
        rooms = make_save()["vault"]["rooms"]
        self.assertEqual(sc.room_grid_errors(rooms), [])
        self.assertEqual(sc.room_grid_errors(rooms), [])
        rooms[1]["col"] = 0
        self.assertTrue(sc.room_grid_errors(rooms))

    def test_all_examples_pass_strict_dry_run(self):
        # Some specs assume a populated vault (e.g. random_gender 20M/30F), so
        # build a 60-dweller fixture specifically for this test.
        import copy
        big = make_save()
        tpl = big["dwellers"]["dwellers"][0]
        for i in range(3, 61):
            c = copy.deepcopy(tpl)
            c.update({"serializeId": i, "name": "Dweller%d" % i,
                      "$$hashKey": "object:%d" % i, "savedRoom": 10})
            big["dwellers"]["dwellers"].append(c)
        big["vault"]["rooms"][0]["dwellers"] = list(range(1, 61))
        path = os.path.join(self.tmp, "big.sav")
        write_sav(path, big)
        # This example hard-codes deserializeIDs from one particular vault; it
        # is still spec-validated but cannot be replayed on a synthetic save.
        save_specific = {"rooms_max_and_swap.json"}
        for name in sorted(os.listdir(os.path.join(ROOT, "examples"))):
            if not name.endswith(".json"):
                continue
            spec = os.path.join(ROOT, "examples", name)
            if name in save_specific:
                with open(spec, encoding="utf-8") as f:
                    errors, _ = sc.check_spec(json.load(f), sc.load_opspec())
                self.assertEqual(errors, [], name)
                continue
            r = subprocess.run(
                [sys.executable, os.path.join(ROOT, "scripts", "shelter_cli.py"),
                 "apply", path, "--spec", spec, "--dry-run", "--strict"],
                capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, "%s: %s %s" % (name, r.stdout, r.stderr))
            self.assertIn("Changed JSON paths", r.stdout)

    def test_inspect_and_verify_commands(self):
        cli = os.path.join(ROOT, "scripts", "shelter_cli.py")
        for cmd in (["inspect", self.path], ["verify", self.path]):
            r = subprocess.run([sys.executable, cli] + cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)


class SpecTests(unittest.TestCase):
    def setUp(self):
        self.opspec = sc.load_opspec()
        self.assertIsNotNone(self.opspec)

    def test_every_op_documented(self):
        self.assertEqual(set(self.opspec["ops"]), set(sc.OPS))

    def test_check_spec_errors_vs_warnings(self):
        errors, warns = sc.check_spec({"ops": [{"op": "nope"},
                                              {"op": "resources", "bogus": 1},
                                              {"op": "time", "advance": 10}]}, self.opspec)
        self.assertEqual(len(errors), 2)
        self.assertEqual(len(warns), 1)
        self.assertIn("高风险", warns[0])

    def test_strict_rejects_unknown_param(self):
        tmp = tempfile.mkdtemp(prefix="shelter-spec-")
        try:
            p = os.path.join(tmp, "Vault1.sav")
            write_sav(p, make_save())
            spec = os.path.join(tmp, "spec.json")
            with open(spec, "w", encoding="utf-8") as f:
                json.dump({"ops": [{"op": "resources", "oops": True}]}, f)
            r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "shelter_cli.py"),
                                "apply", p, "--spec", spec, "--dry-run", "--strict"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("Strict mode", r.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_shared_dictionary_matches_generated_js(self):
        with open(os.path.join(ROOT, "assets", "opdata.js"), encoding="utf-8") as f:
            js = f.read()
        self.assertIn("window.OP_DATA", js)
        start = js.index("{", js.index("window.OP_DATA"))
        generated = json.loads(js[start:js.rindex("}") + 1])
        self.assertEqual(generated["ops"], self.opspec["ops"])
        self.assertEqual(generated["presets"], self.opspec["presets"])

    def test_web_implements_every_op(self):
        import re
        with open(os.path.join(ROOT, "assets", "app.js"), encoding="utf-8") as f:
            app = f.read()
        block = app[app.index("const OP_IMPL = {"):app.index("function validateSpec")]
        impl = set(re.findall(r"^\s{4}(\w+)\(o\)", block, re.M))
        self.assertEqual(set(self.opspec["ops"]), impl)


class OpTests(unittest.TestCase):
    def setUp(self):
        self.save = sc.ShelterSave.__new__(sc.ShelterSave)
        self.save.data = make_save()

    def apply(self, spec):
        return sc.apply_spec(self.save, spec)

    def test_resources(self):
        r = self.apply({"ops": [{"op": "resources", "max": True,
                                 "extras": {"LunchBoxesCount": 99}}]})[0]
        self.assertEqual(r["changed"], 6)
        self.assertEqual(self.save.data["vault"]["storage"]["resources"]["Nuka"], 999999)
        self.assertEqual(self.save.data["vault"]["LunchBoxesCount"], 99)

    def test_inventory_add_remove(self):
        self.apply({"ops": [{"op": "inventory", "add": ["RailwayRifle"],
                             "ids": ["GatlingLaser"], "type": "Weapon"}]})
        ids = [i["id"] for i in self.save.data["vault"]["inventory"]["items"]]
        self.assertIn("RailwayRifle", ids)
        self.assertIn("GatlingLaser", ids)
        r = self.apply({"ops": [{"op": "inventory", "remove": ["RailwayRifle"]}]})[0]
        self.assertEqual(r["removed_items"], 1)

    def test_rooms_state(self):
        r = self.apply({"ops": [{"op": "rooms", "repair": True, "clear_rush": True}]})[0]
        self.assertEqual(r["repair"], 1)
        self.assertEqual(r["clear_rush"], 1)

    def test_objectives_and_stats(self):
        r = self.apply({"ops": [{"op": "objectives", "complete": True}]})[0]
        self.assertEqual(r["slots"], 1)
        self.assertEqual(r["achievements"], 1)
        self.apply({"ops": [{"op": "stats_window", "set": {"lunchBoxesOpened": 999}}]})
        self.assertEqual(self.save.data["StatsWindow"]["vaultData"]["lunchBoxesOpened"], 999)

    def test_send_and_recall_wasteland(self):
        r = self.apply({"ops": [{"op": "send_to_wasteland", "count": 1}]})[0]
        self.assertEqual(r["sent"], 1)
        self.assertEqual(r["stats_synced"], True)
        r = self.apply({"ops": [{"op": "wasteland", "recall": True}]})[0]
        self.assertEqual(r["recalled"], 1)
        self.assertEqual(r["teams_left"], 0)

    def test_clone_assigns_rooms(self):
        r = self.apply({"ops": [{"op": "clone_to", "count": 4,
                                 "template": {"name": "111111"}}]})[0]
        self.assertEqual(r["added"], 2)
        self.assertEqual(r["total"], 4)
        self.assertEqual(r["rooms_assigned"], 2)

    def test_quick_union_does_not_wipe_progress(self):
        self.save.data["survivalW"]["recipes"] = ["CUSTOM"]
        r = self.apply({"ops": [{"op": "quick", "action": "unlock_recipes"}]})[0]
        self.assertIn("CUSTOM", self.save.data["survivalW"]["recipes"])
        self.assertGreater(r["results"]["unlock_recipes"]["recipes"], 1)

    def test_max_stats_preserves_mod(self):
        r = self.apply({"ops": [{"op": "quick", "action": "max_stats"}]})[0]
        self.assertTrue(r["results"]["max_stats"]["mod_preserved"])
        self.assertEqual(self.save.data["dwellers"]["dwellers"][0]["stats"]["stats"][0]["mod"], 2)
        self.assertEqual(self.save.data["dwellers"]["dwellers"][0]["stats"]["stats"][0]["exp"], 0)

    def test_room_can_upgrade_ignores_class(self):
        # Some saves tag production rooms with class "Utility"; that must not
        # hide upgradeable rooms (otherwise the max-level button looks broken).
        self.assertTrue(sc.room_can_upgrade({"type": "NukaCola", "class": "Utility", "level": 1}))
        self.assertFalse(sc.room_can_upgrade({"type": "Elevator", "class": "Facility", "level": 1}))
        self.assertFalse(sc.room_can_upgrade({"type": "Entrance", "class": "Facility", "level": 1}))

    def test_max_rooms_noop_when_all_maxed(self):
        for r in self.save.data["vault"]["rooms"]:
            if sc.room_can_upgrade(r):
                r["level"] = 3
        r = self.apply({"ops": [{"op": "quick", "action": "max_rooms"}]})[0]
        self.assertEqual(r["results"]["max_rooms"]["upgraded"], 0)

    def test_room_layout_upgrade_and_inspect(self):
        r = self.apply({"ops": [{"op": "room_layout", "inspect": True}]})[0]
        self.assertTrue(r["grid_valid_before"])
        r = self.apply({"ops": [{"op": "room_layout", "upgrade": True}]})[0]
        self.assertGreaterEqual(r.get("upgraded", 0), 1)

    def test_dweller_extra_fields(self):
        r = self.apply({"ops": [{"op": "dweller_extra", "rarity": "Legendary",
                                 "fields": {"health.maxHealth": 999}}]})[0]
        self.assertEqual(r["dwellers"], 2)
        self.assertEqual(self.save.data["dwellers"]["dwellers"][0]["rarity"], "Legendary")
        self.assertEqual(self.save.data["dwellers"]["dwellers"][0]["health"]["maxHealth"], 999)

    def test_time_is_flagged_high_risk(self):
        r = self.apply({"ops": [{"op": "time", "complete_tasks": True, "advance": 60}]})[0]
        self.assertEqual(r["risk"], "high")
        self.assertEqual(self.save.data["timeMgr"]["gameTime"], 1060)


if __name__ == "__main__":
    unittest.main(verbosity=2)
