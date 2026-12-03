import copy
import json
from pathlib import Path
import unittest
from ivr_flow import build, evaluate, mismatching_digits


class IvrFlowTests(unittest.TestCase):
    def setUp(self):
        self.settings = json.loads(
            Path(__file__).with_name("ivr-settings.example.json").read_text()
        )

    def test_only_system_stored_input_populates_digit_evidence(self):
        flow = build(self.settings)
        writes = [
            a["Parameters"]["Attributes"][self.settings["digits_attribute"]]
            for a in flow["Actions"]
            if self.settings["digits_attribute"]
            in a["Parameters"].get("Attributes", {})
        ]
        self.assertEqual(writes, ["$.StoredCustomerInput"])
        collect = next(a for a in flow["Actions"] if a["Identifier"] == "collect")
        self.assertEqual(collect["Parameters"]["StoreInput"], "True")
        self.assertGreater(
            int(
                collect["Parameters"]["InputValidation"]["CustomValidation"][
                    "MaximumLength"
                ]
            ),
            len(self.settings["digits"]),
        )

    def test_exact_sequence_not_counts_or_audio_is_required(self):
        s = self.settings
        a = {
            s["stage_attribute"]: "finished",
            s["digits_attribute"]: s["digits"],
            s["result_attribute"]: "match",
        }
        self.assertTrue(evaluate(s, a)["passed"])
        for value in [
            s["digits"][1:],
            s["digits"][::-1],
            s["digits"] + "5",
            "Timeout",
            "",
            None,
        ]:
            changed = dict(a, **{s["digits_attribute"]: value})
            self.assertFalse(evaluate(s, changed)["passed"])
        self.assertFalse(evaluate(s, {"dtmfFrames": 500})["passed"])
        self.assertFalse(evaluate(s, a, negative=True)["passed"])
        a[s["digits_attribute"]] = mismatching_digits(s)
        a[s["result_attribute"]] = "mismatch"
        self.assertTrue(evaluate(s, a, negative=True)["passed"])
        a[s["digits_attribute"]] = "Timeout"
        self.assertFalse(evaluate(s, a, negative=True)["passed"])
        self.assertTrue(evaluate(s, a, no_input=True)["passed"])
        self.assertFalse(evaluate(s, {}, negative=True)["passed"])

    def test_customer_attribute_names_are_configurable(self):
        s = copy.deepcopy(self.settings)
        s.update(
            stage_attribute="qa_phase",
            digits_attribute="qa_input",
            result_attribute="qa_result",
            digits="00990011",
            terminator="*",
        )
        f = build(s)
        self.assertNotIn("test_dtmf_", json.dumps(f))
        self.assertTrue(
            evaluate(
                s,
                {"qa_phase": "finished", "qa_input": "00990011", "qa_result": "match"},
            )["passed"]
        )

    def test_invalid_settings_are_rejected(self):
        for change in (
            {"digits": "123#"},
            {"digits": "1"},
            {"digits": "1" * 19},
            {"stage_attribute": "$.bad"},
            {"digits_attribute": self.settings["result_attribute"]},
        ):
            with self.assertRaises(ValueError):
                build(dict(self.settings, **change))


if __name__ == "__main__":
    unittest.main()
