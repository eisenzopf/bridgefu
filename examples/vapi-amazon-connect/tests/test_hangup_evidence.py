import json
import unittest
from hangup_evidence import bye_evidence, call_evidence


class HangupEvidence(unittest.TestCase):
    def test_export_contains_only_assertions_not_raw_signaling(self):
        secret = "synthetic-credential-must-never-leave-host"
        journal = "\n".join(
            [
                self.event(status="200 OK", credential=secret),
                json.dumps(
                    {"fields": {"local_candidate_type": "relay"}}, separators=(",", ":")
                ),
                "peer connection state changed: closed",
                "Authorization: " + secret,
            ]
        )
        evidence = call_evidence(journal)
        self.assertTrue(evidence["gateway_bye"]["success_response_received"])
        self.assertTrue(evidence["relay_selected"])
        self.assertTrue(evidence["gateway_logged_closed_peer"])
        self.assertNotIn(secret, json.dumps(evidence))
        self.assertEqual(
            set(evidence),
            {"gateway_bye", "relay_selected", "gateway_logged_closed_peer", "redacted"},
        )

    def event(self, method="BYE", side="client", **fields):
        return json.dumps(
            {
                "target": "rvoip_sip_dialog::transaction::client::non_invite",
                "fields": {
                    "id": f"transaction(method={method}, side={side}, branch_len=40)",
                    **fields,
                },
            }
        )

    def test_attempt_alone_and_error_response_do_not_prove_delivery(self):
        events = [
            self.event(
                message="ClientNonInviteLogic: Sending initial request in Trying state"
            ),
            self.event(status="403 Forbidden"),
        ]
        result = bye_evidence("\n".join(events))
        self.assertTrue(result["initial_send_attempted"])
        self.assertFalse(result["success_response_received"])
        events.append(
            self.event(message="Failed to send initial request from Trying state")
        )
        self.assertTrue(bye_evidence("\n".join(events))["initial_send_failed"])

    def test_only_a_client_bye_success_response_counts(self):
        unrelated = "\n".join(
            [
                self.event(method="OPTIONS", status="200 OK"),
                self.event(side="server", status="200 OK"),
                "not json",
            ]
        )
        self.assertFalse(bye_evidence(unrelated)["success_response_received"])
        self.assertTrue(
            bye_evidence(unrelated + "\n" + self.event(status="200 OK"))[
                "success_response_received"
            ]
        )
