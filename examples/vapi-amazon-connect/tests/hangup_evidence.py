"""Metadata-only assertions from a single disposable gateway call journal."""

import json


def bye_evidence(journal):
    attempted, accepted, failed = False, False, False
    for line in journal.splitlines():
        try:
            event = json.loads(line)
        except (ValueError, TypeError):
            continue
        fields = event.get("fields", {})
        if event.get(
            "target"
        ) != "rvoip_sip_dialog::transaction::client::non_invite" or not str(
            fields.get("id", "")
        ).startswith(
            "transaction(method=BYE, side=client,"
        ):
            continue
        message = fields.get("message", "")
        attempted |= (
            message == "ClientNonInviteLogic: Sending initial request in Trying state"
        )
        failed |= message == "Failed to send initial request from Trying state"
        status = str(fields.get("status", "")).split(" ", 1)[0]
        accepted |= len(status) == 3 and status.isdigit() and 200 <= int(status) < 300
    return {
        "initial_send_attempted": attempted,
        "success_response_received": accepted,
        "initial_send_failed": failed,
    }
