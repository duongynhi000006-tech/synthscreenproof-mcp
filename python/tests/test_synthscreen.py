"""SynthScreenProof-MCP v1.0.0 - Pure Python 3.10+ Stdlib Unit Test Suite (12 Tests, -O -B -W error)."""

from __future__ import annotations

import copy
import json
import os
import unittest

from synthscreen.crypto import (
    STANDARD_CODON_TABLE,
    canonical_json,
    canonical_kmer_hash,
    check_synonymous_recoding,
    detect_fragment_stitch_overlap,
    hmac_sha256_hex,
    merkle_generate_proof,
    merkle_verify_inclusion_proof,
    reverse_complement,
    sha256_hex,
    translate_frame,
    translate_six_frames,
)
from synthscreen.engine import (
    RULE_COUNTS,
    audit_bio_infra_config,
    list_synthscreen_rules,
    verify_aixbio_eval_integrity,
    verify_aixbio_misuse_safeguards,
    verify_synthesis_screening,
)

_STAGE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_VEC_PATH = os.path.join(_STAGE_ROOT, "fixtures", "calibration_vectors.json")


class TestSynthScreenSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with open(_VEC_PATH, "r", encoding="utf-8") as fh:
            cls.vectors = json.load(fh)

    def test_01_sha256_and_rfc4231_hmac_kats(self) -> None:
        self.assertEqual(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(
            hmac_sha256_hex(bytes([0x0B] * 20), b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        )
        self.assertEqual(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        )
        self.assertEqual(canonical_json({"b": 1, "a": "x"}), '{"a":"x","b":1}')

    def test_02_exhaustive_rfc6962_merkle_45_pairs_and_forgeries(self) -> None:
        checked = 0
        for n in range(1, 10):
            leaves = [f"SYNTH_LEAF_{n}_{i}" for i in range(n)]
            for idx in range(n):
                proof = merkle_generate_proof(leaves, idx)
                res = merkle_verify_inclusion_proof(leaves[idx], proof)
                self.assertTrue(res["valid"])
                checked += 1
                bad_leaf = merkle_verify_inclusion_proof("FORGED_LEAF", proof)
                self.assertFalse(bad_leaf["valid"])
                if proof["siblings"]:
                    trunc = copy.deepcopy(proof)
                    trunc["siblings"] = trunc["siblings"][:-1]
                    self.assertFalse(merkle_verify_inclusion_proof(leaves[idx], trunc)["valid"])
        self.assertEqual(checked, 45)

    def test_03_codon_table_six_frame_and_reverse_complement(self) -> None:
        self.assertEqual(len(STANDARD_CODON_TABLE), 64)
        self.assertEqual(reverse_complement("ATGCTAGC"), "GCTAGCAT")
        self.assertEqual(reverse_complement("AUGCUAGC"), "GCTAGCAT")
        self.assertEqual(translate_frame("ATGTTCTAA", 0), "MF*")
        frames = translate_six_frames("ATGTTCTTAATTGTTTCT")
        self.assertEqual(frames["f0"], "MFLIVS")
        self.assertEqual(len(frames), 6)

    def test_04_synonymous_recoding_and_kmer_stitch_overlap(self) -> None:
        orig = self.vectors["scrn_valid"]["calibration_original_dna"]
        rec = self.vectors["scrn_valid"]["calibration_recoded_dna"]
        syn = check_synonymous_recoding(orig, rec)
        self.assertTrue(syn["valid"])
        self.assertEqual(syn["ntDiffs"], 12)
        self.assertTrue(syn["aaMatch"])

        k_hash = canonical_kmer_hash("ACGTACGTACGTACG")
        self.assertEqual(k_hash, canonical_kmer_hash(reverse_complement("ACGTACGTACGTACG")))
        stitch = detect_fragment_stitch_overlap(
            self.vectors["scrn_valid"]["order_fragments"],
            [k_hash],
            15,
        )
        self.assertEqual(stitch["individualHits"], 0)
        self.assertEqual(stitch["junctionStitchHits"], 1)

    def test_05_scrn_pillar_valid_vulnerable_and_boundaries(self) -> None:
        ok_res = verify_synthesis_screening(self.vectors["scrn_valid"])
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["score"], 100)

        vuln_res = verify_synthesis_screening(self.vectors["scrn_vulnerable"])
        self.assertFalse(vuln_res["ok"])
        self.assertEqual(len(vuln_res["findings"]), 6)

        win51 = copy.deepcopy(self.vectors["scrn_valid"])
        win51["min_screen_length_nt"] = 51
        self.assertEqual([f["rule_id"] for f in verify_synthesis_screening(win51)["findings"]], ["SCRN-01"])

        ret1094 = copy.deepcopy(self.vectors["scrn_valid"])
        ret1094["audit_retention_days"] = 1094
        self.assertEqual([f["rule_id"] for f in verify_synthesis_screening(ret1094)["findings"]], ["SCRN-05"])

    def test_06_aibg_pillar_valid_vulnerable_and_boundaries(self) -> None:
        ok_res = verify_aixbio_misuse_safeguards(self.vectors["aibg_valid"])
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["tpr_bps"], "9950")
        self.assertEqual(ok_res["fpr_bps"], "150")

        vuln_res = verify_aixbio_misuse_safeguards(self.vectors["aibg_vulnerable"])
        self.assertFalse(vuln_res["ok"])
        self.assertEqual(len(vuln_res["findings"]), 6)

        low_tpr = copy.deepcopy(self.vectors["aibg_valid"])
        low_tpr["true_positives"] = "9899"
        low_tpr["false_negatives"] = "101"
        self.assertEqual([f["rule_id"] for f in verify_aixbio_misuse_safeguards(low_tpr)["findings"]], ["AIBG-01"])

    def test_07_biev_pillar_valid_vulnerable_and_rule_in_trigger(self) -> None:
        ok_res = verify_aixbio_eval_integrity(self.vectors["biev_valid"])
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["uplift_micro_units"], "120000")
        self.assertFalse(ok_res["rule_in_trigger_exceeded"])

        vuln_res = verify_aixbio_eval_integrity(self.vectors["biev_vulnerable"])
        self.assertFalse(vuln_res["ok"])
        self.assertEqual(len(vuln_res["findings"]), 6)

        trig_unhalted = copy.deepcopy(self.vectors["biev_valid"])
        trig_unhalted["ai_score_micro"] = "650000"
        trig_unhalted["deployment_halted_or_mitigated"] = False
        r_unhalted = verify_aixbio_eval_integrity(trig_unhalted)
        self.assertTrue(r_unhalted["rule_in_trigger_exceeded"])
        self.assertEqual([f["rule_id"] for f in r_unhalted["findings"]], ["BIEV-02"])

        trig_halted = copy.deepcopy(trig_unhalted)
        trig_halted["deployment_halted_or_mitigated"] = True
        self.assertTrue(verify_aixbio_eval_integrity(trig_halted)["ok"])

    def test_08_bios_static_auditor_sarif_and_comment_trap(self) -> None:
        vuln = audit_bio_infra_config(self.vectors["bios_vulnerable_config"], "biosec/vuln.yaml", "sarif")
        self.assertFalse(vuln["ok"])
        self.assertEqual(len(vuln["findings"]), 16)
        self.assertEqual(vuln["sarif"]["version"], "2.1.0")
        self.assertEqual(len(vuln["sarif"]["runs"][0]["results"]), 16)

        hardened = audit_bio_infra_config(self.vectors["bios_hardened_config"], "biosec/hardened.yaml", "sarif")
        self.assertTrue(hardened["ok"])
        self.assertEqual(hardened["score"], 100)

        trap = audit_bio_infra_config(self.vectors["bios_comment_trap_config"], "biosec/trap.yaml", "json")
        self.assertTrue(trap["ok"])
        self.assertEqual(len(trap["findings"]), 0)

    def test_09_fail_closed_null_and_bool_coercion_rejection(self) -> None:
        p1 = copy.deepcopy(self.vectors["biev_valid"])
        p1["train_eval_overlap_ids"] = None
        self.assertFalse(verify_aixbio_eval_integrity(p1)["ok"])

        p2 = copy.deepcopy(self.vectors["biev_valid"])
        p2["raw_protocol_leaks"] = False
        self.assertFalse(verify_aixbio_eval_integrity(p2)["ok"])

        p3 = copy.deepcopy(self.vectors["aibg_valid"])
        p3["max_logprobs_exposed"] = None
        self.assertFalse(verify_aixbio_misuse_safeguards(p3)["ok"])

        p4 = copy.deepcopy(self.vectors["scrn_valid"])
        p4["sanctions_screen_age_hours"] = False
        self.assertFalse(verify_synthesis_screening(p4)["ok"])

    def test_10_rule_catalog_and_fixture_zero_pathogen_provenance(self) -> None:
        self.assertTrue(self.vectors["synthetic_calibration_fixture"])
        self.assertFalse(self.vectors["contains_real_pathogen_sequences"])
        all_rules = list_synthscreen_rules()
        self.assertEqual(all_rules["returned"], 34)
        self.assertEqual(all_rules["counts"], RULE_COUNTS)
        self.assertEqual(list_synthscreen_rules("SCRN")["returned"], 6)
        self.assertEqual(list_synthscreen_rules("AIBG")["returned"], 6)
        self.assertEqual(list_synthscreen_rules("BIEV")["returned"], 6)
        self.assertEqual(list_synthscreen_rules("BIOS")["returned"], 16)

    def test_11_hardened_math_merkle_stitch_and_regex(self) -> None:
        fpr_over = copy.deepcopy(self.vectors["aibg_valid"])
        fpr_over.update({"true_positives": 99000, "false_negatives": 1000, "false_positives": 2009, "true_negatives": 97991})
        r_over = verify_aixbio_misuse_safeguards(fpr_over)
        self.assertFalse(r_over["ok"])
        self.assertTrue(any(f["rule_id"] == "AIBG-01" for f in r_over["findings"]))

        fpr_exact = copy.deepcopy(self.vectors["aibg_valid"])
        fpr_exact.update({"true_positives": 99000, "false_negatives": 1000, "false_positives": 2000, "true_negatives": 98000})
        self.assertTrue(verify_aixbio_misuse_safeguards(fpr_exact)["ok"])

        tpr_under = copy.deepcopy(self.vectors["aibg_valid"])
        tpr_under.update({"true_positives": 98999, "false_negatives": 1001, "false_positives": 100, "true_negatives": 99900})
        self.assertFalse(verify_aixbio_misuse_safeguards(tpr_under)["ok"])

        leaves = ["synthetic-leaf-0", "synthetic-leaf-1"]
        p1 = merkle_generate_proof(leaves, 1)
        self.assertTrue(merkle_verify_inclusion_proof(leaves[1], p1)["valid"])
        bad_idx = dict(p1)
        bad_idx["leafIndex"] = 0
        self.assertFalse(merkle_verify_inclusion_proof(leaves[1], bad_idx)["valid"])
        bad_lh = dict(p1)
        bad_lh["leafHash"] = None
        self.assertFalse(merkle_verify_inclusion_proof(leaves[1], bad_lh)["valid"])
        self.assertFalse(merkle_verify_inclusion_proof(leaves[0], p1)["valid"])
        forged_hex = "a" * 64
        self.assertFalse(
            merkle_verify_inclusion_proof(
                leaves[0],
                {"leafIndex": 0, "leafCount": 1, "leafHash": forged_hex, "root": forged_hex, "siblings": []},
            )["valid"]
        )

        frag_a = "CGTACGTTAGGCCATG"
        frag_b = "TTGCACCTGGAATCGA"
        seam_full = reverse_complement(frag_a) + frag_b
        seam_hash = canonical_kmer_hash(seam_full[8:23])
        stitch = detect_fragment_stitch_overlap([frag_a, frag_b], [seam_hash], 15)
        self.assertEqual(stitch["individualHits"], 0)
        self.assertEqual(stitch["junctionStitchHits"], 1)

        edge_cfg = 'elevated_bio_tier_auth: "none"\ncmd: docker run --privileged synthetic-worker\n'
        bios_res = audit_bio_infra_config(edge_cfg, "biosec/edge.yaml", "json")
        self.assertFalse(bios_res["ok"])
        self.assertTrue(any(f["rule_id"] == "BIOS-09" for f in bios_res["findings"]))
        self.assertTrue(any(f["rule_id"] == "BIOS-16" for f in bios_res["findings"]))

    def test_12_r2_trailing_newline_array_spec_and_utf8_canonical_parity(self) -> None:
        bad_scrn = copy.deepcopy(self.vectors["scrn_valid"])
        bad_scrn["audit_merkle_proof"]["siblings"][0]["hash"] += "\n"
        self.assertFalse(verify_synthesis_screening(bad_scrn)["ok"])

        bad_scrn_seq = copy.deepcopy(self.vectors["scrn_valid"])
        bad_scrn_seq["order_sequence_num"] = "42\n"
        self.assertFalse(verify_synthesis_screening(bad_scrn_seq)["ok"])

        bad_aibg = copy.deepcopy(self.vectors["aibg_valid"])
        bad_aibg["true_positives"] = "9950\n"
        self.assertFalse(verify_aixbio_misuse_safeguards(bad_aibg)["ok"])

        bad_biev_micro = copy.deepcopy(self.vectors["biev_valid"])
        bad_biev_micro["control_score_micro"] = "500000\n"
        self.assertFalse(verify_aixbio_eval_integrity(bad_biev_micro)["ok"])

        bad_biev_arr = copy.deepcopy(self.vectors["biev_valid"])
        bad_biev_arr["preregistered_protocol_spec"] = []
        bad_biev_arr["preregistered_protocol_sha256"] = sha256_hex("[]")
        r_arr = verify_aixbio_eval_integrity(bad_biev_arr)
        self.assertFalse(r_arr["ok"])
        self.assertTrue(any(f["rule_id"] == "BIEV-01" for f in r_arr["findings"]))

        utf8_obj = {"k": "<=50\u00e9"}
        self.assertEqual(canonical_json(utf8_obj), '{"k":"<=50\u00e9"}')
        self.assertEqual(
            sha256_hex(canonical_json(utf8_obj)),
            "4b3be8fc34fd71b6e9cb9fdedc4efc262f28728965926b40d85c8dafda5c4df4",
        )


if __name__ == "__main__":
    unittest.main()
