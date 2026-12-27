"""Check the from-scratch labs against NIST's own ACVP vectors. Downloads them once (about 45 MB).
      python -m unittest tests.test_acvp
"""
import json
import os
import sys
import unittest
import urllib.request

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir)
sys.path.insert(0, os.path.join(ROOT, "labs"))
import lab05_mlkem_from_scratch as kem  # noqa: E402
import lab09_mldsa_from_scratch as dsa  # noqa: E402
import lab10_slhdsa_from_scratch as slh  # noqa: E402

CACHE = os.environ.get("ACVP_DIR", os.path.join(ROOT, "tests", "acvp"))
URL = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/%s/internalProjection.json"
hx = bytes.fromhex


def groups(name):
    path = os.path.join(CACHE, name + ".json")
    if not os.path.exists(path):
        os.makedirs(CACHE, exist_ok=True); urllib.request.urlretrieve(URL % name, path)
    with open(path) as fh: return json.load(fh)["testGroups"]


class ACVP(unittest.TestCase):
    def test_mlkem_keygen(self):
        n = 0
        for g in groups("ML-KEM-keyGen-FIPS203"):
            if g["parameterSet"] != "ML-KEM-768": continue
            for t in g["tests"]:
                ek, dk = kem.keygen(hx(t["d"]), hx(t["z"])); n += 1
                self.assertEqual((ek, dk), (hx(t["ek"]), hx(t["dk"])))
        print("ML-KEM-768 key generation:", n, "vectors")

    def test_mlkem_encaps_decaps(self):
        n = m = 0
        for g in groups("ML-KEM-encapDecap-FIPS203"):
            if g["parameterSet"] != "ML-KEM-768": continue
            for t in g["tests"]:
                if g["function"] == "encapsulation":
                    self.assertEqual(kem.encaps(hx(t["ek"]), hx(t["m"])), (hx(t["k"]), hx(t["c"]))); n += 1
                elif g["function"] == "decapsulation":
                    self.assertEqual(kem.decaps(hx(t.get("dk") or g["dk"]), hx(t["c"])), hx(t["k"])); m += 1
        print("ML-KEM-768 encapsulation: %d, decapsulation (some tampered): %d" % (n, m))

    def test_mldsa(self):
        n = 0
        for g in groups("ML-DSA-keyGen-FIPS204"):
            for t in g["tests"]:
                self.assertEqual(dsa.keygen(int(g["parameterSet"][-2:]), hx(t["seed"]))[0], hx(t["pk"])); n += 1
        good = bad = 0
        for g in groups("ML-DSA-sigVer-FIPS204"):
            if g.get("signatureInterface") != "external" or g.get("preHash") != "pure": continue
            for t in g["tests"]:
                got = dsa.verify(int(g["parameterSet"][-2:]), hx(t.get("pk") or g["pk"]), hx(t["message"]),
                                 hx(t["signature"]), hx(t.get("context", "")))
                self.assertEqual(got, t["testPassed"], t.get("reason"))
                good += got; bad += not got
        print("ML-DSA key generation: %d; verification: %d accepted, %d correctly refused" % (n, good, bad))

    def test_slhdsa(self):
        good = bad = 0
        for g in groups("SLH-DSA-sigVer-FIPS205"):
            if "SHAKE" not in g["parameterSet"] or g.get("signatureInterface") != "external" or g.get("preHash") != "pure": continue
            for t in g["tests"]:
                s = slh.SLH(g["parameterSet"][-4:]); pk = hx(t["pk"]); s.seed, s.root = pk[:s.n], pk[s.n:]
                got = s.verify(hx(t["message"]), hx(t["signature"]), hx(t.get("context", "")))
                self.assertEqual(got, t["testPassed"], t.get("reason")); good += got; bad += not got
        print("SLH-DSA-SHAKE verification: %d accepted, %d correctly refused" % (good, bad))


if __name__ == "__main__":
    unittest.main()
