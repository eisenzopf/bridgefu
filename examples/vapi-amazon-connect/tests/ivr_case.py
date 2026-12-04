#!/usr/bin/env python3
"""Live IVR recognition and hangup checks on a journaled disposable gateway."""
import argparse
from datetime import datetime, timezone
import json
import inspect
from pathlib import Path
import shlex
import time
import yaml
from live import (
    command,
    download_command,
    install,
    save,
    session,
    upload,
    vapi,
    store_test_secret,
    secret_to_file_command,
)
from ivr_flow import build, evaluate, mismatching_digits, validate
from hangup_evidence import bye_evidence, call_evidence
from restricted_egress import (
    apply_config,
    firewall_script,
    counters,
    validate as validate_network,
)


def remote_python(state, code):
    return command(state, "python3 -c " + shlex.quote(code))


def gateway_evidence(state, started, case):
    """Analyze the complete journal on the host; export no raw signaling."""
    code = (
        "import json,subprocess\n"
        + inspect.getsource(bye_evidence)
        + "\n"
        + inspect.getsource(call_evidence)
        + "\njournal=subprocess.check_output("
        + repr(
            [
                "journalctl",
                "-u",
                "bridgefu",
                "--since",
                "@" + str(started),
                "--no-pager",
                "-o",
                "cat",
            ]
        )
        + ",text=True)\nprint(json.dumps(call_evidence(journal)))"
    )
    evidence = json.loads(remote_python(state, code))
    save(case / "gateway-evidence.json", evidence)
    return evidence


def socket_count(state, network):
    code = f"""import subprocess,json
rows=subprocess.check_output(['ss','-H','-u','-a','-n','-p'],text=True).splitlines()
ports=range({network['udp_port_start']},{network['udp_port_end']}+1)
print(json.dumps(sum('bridgefu' in r and int(r.split()[3].rsplit(':',1)[-1]) in ports for r in rows)))"""
    return json.loads(remote_python(state, code))


def cleanup_counts(state):
    return json.loads(
        remote_python(
            state,
            """import sqlite3,json
c=sqlite3.connect('/var/lib/bridgefu/bridgefu.db')
print(json.dumps({'active_calls':c.execute("select count(*) from calls where call_state not in ('ended','failed')").fetchone()[0], 'reserved_calls':c.execute('select coalesce(sum(reserved_calls),0) from workers').fetchone()[0], 'unreleased_assignments':c.execute('select count(*) from worker_assignments where released_at is null').fetchone()[0]}))""",
        )
    )


def run(a):
    if not 1 <= a.hangup_timeout_seconds <= 300:
        raise ValueError("hangup timeout must be between 1 and 300 seconds")
    state = json.loads(a.state.read_text())
    parent = a.state.parent
    if state.get("cleaned_up"):
        raise ValueError("Sandbox already removed")
    b = session(state)
    if b.client("sts").get_caller_identity()["Account"] != state["account_id"]:
        raise ValueError("Account mismatch")
    connect, ssm = b.client("connect"), b.client("ssm")
    # StopContact requires the instance ID; accepting an ARN in the read APIs
    # does not establish that it is accepted by this mutation API.
    instance = state["sandbox_outputs"]["ConnectInstanceArn"].rsplit("/", 1)[-1]
    flow = state["sandbox_outputs"]["TargetContactFlowArn"]
    mode = json.loads((parent / "sip-headers-state.json").read_text())
    settings = validate(json.loads(a.settings.read_text()))
    network = validate_network(json.loads(a.network_settings.read_text()))
    case = parent / ("ivr-" + a.mode + "-" + a.hangup + "-" + str(time.time_ns()))
    case.mkdir(mode=0o700)
    original_flow = connect.describe_contact_flow(
        InstanceId=instance, ContactFlowId=flow
    )["ContactFlow"]["Content"]
    save(case / "original-flow.json", json.loads(original_flow))
    rendered = Path(mode["rendered"]) / "bridgefu.example.yaml"
    original_config = rendered.read_text()
    configured = apply_config(yaml.safe_load(original_config), network, "auto")
    # Bridgefu reads its YAML filter, not RUST_LOG. Keep noisy media disabled.
    configured.setdefault("observability", {})["log_level"] = (
        "info,rvoip_media_core=warn,rvoip_rtp_core=warn,rvoip_core=debug,"
        "rvoip_sip=debug,rvoip_sip_dialog=debug,rvoip_sip_transport=debug"
    )
    if a.dtmf_transport:
        configured.setdefault("aws", {}).setdefault("dtmf", {})[
            "transport"
        ] = a.dtmf_transport
    rendered.write_text(yaml.safe_dump(configured))
    remote = "/opt/bridgefu-test/" + case.name
    expected = settings["digits"]
    sent_digits = mismatching_digits(settings) if a.negative else expected
    source_settings = dict(
        digits=sent_digits + settings.get("terminator", "#"),
        mode=a.mode,
        trigger=remote + ".trigger",
        sent=remote + ".sent",
        finish=remote + ".finish",
        hangup=a.hangup,
        tone_ms=a.tone_ms,
        gap_ms=a.gap_ms,
    )
    save(case / "source-settings.json", source_settings)
    save(case / "sip-auth.json", mode["test"]["auth"])
    report = {
        "schema": "bridgefu.connect-ivr.v1",
        "tested_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": a.mode,
        "hangup_origin": a.hangup,
        "hangup_timeout_seconds": a.hangup_timeout_seconds,
        "expected_digit_count": len(expected),
        "passed": False,
        "ivr_recognition_passed": False,
        "hangup_passed": False,
        "ice_servers_empty": True,
        "relay_only": True,
        "runtime_source_revision": state.get("runtime_source_revision"),
        "runtime_rvoip_version": state.get("runtime_rvoip_version"),
        "sip_allow_tls_contact_on_sips": configured.get("generic_bridge", {})
        .get("sip", {})
        .get("allow_tls_contact_on_sips", False),
        "sip_tls_proxy_policy_count": len(
            configured.get("generic_bridge", {})
            .get("sip", {})
            .get("tls_proxy_flow_policies", [])
        ),
        "runtime_build_kind": state.get("runtime_build_kind", "released_tag"),
        "runtime_base_revision": state.get("runtime_base_revision"),
        "runtime_patch_archive_sha256": state.get("runtime_patch_archive_sha256"),
        "dtmf_transport_configured": a.dtmf_transport or "runtime_default",
        "firewall_scope": "Connect UDP media sockets; SIP and HTTPS/WSS control remain available",
    }
    contact_id = None
    command_id = None
    started = int(time.time())
    captured = {}
    try:
        connect.update_contact_flow_content(
            InstanceId=instance, ContactFlowId=flow, Content=json.dumps(build(settings))
        )
        install(state, mode, parent)
        command(state, firewall_script(network, "install"))
        version = command(state, "/usr/local/bin/bridgefu --version").strip()
        report["runtime_version"] = version
        report["runtime_binary_sha256"] = command(
            state, "sha256sum /usr/local/bin/bridgefu | cut -d' ' -f1"
        ).strip()
        if version != a.expected_version:
            raise RuntimeError("unexpected_runtime_version")
        report["sockets_before_call"] = socket_count(state, network)
        if report["sockets_before_call"] != 0:
            raise RuntimeError("existing_Connect_media_socket")
        upload(
            state, case / "source-settings.json", case.name + "/source-settings.json"
        )
        auth_arn = store_test_secret(
            state, "CallerCredentialSecretArn", json.dumps(mode["test"]["auth"])
        )
        script = (
            "set -eu\n"
            + download_command(
                state, case.name + "/source-settings.json", remote + ".settings"
            )
            + "\n"
            + secret_to_file_command(auth_arn, remote + ".auth")
            + "\n"
        )
        args = [
            "/usr/local/bin/bridgefu-vapi-sip-smoke",
            "--sip-port",
            str(state.get("caller_sip_port", 5076)),
            "--sip-uri",
            mode["test"]["sip_uri"],
            "--prompt-pcm",
            "/opt/bridgefu-test/prompt.pcm",
            "--public-ip",
            state["gateway_outputs"]["PublicIp"],
            "--execution-id",
            "bfq-ivr-" + str(started),
            "--output",
            remote + ".json",
            "--timeout-seconds",
            "240",
            "--hangup-timeout-seconds",
            str(a.hangup_timeout_seconds),
            "--auth-stdin",
            "--ivr-settings",
            remote + ".settings",
        ]
        script += (
            "chmod 600 "
            + remote
            + ".settings "
            + remote
            + ".auth\n"
            + " ".join(map(shlex.quote, args))
            + " < "
            + remote
            + ".auth > "
            + remote
            + ".log 2>&1"
        )
        command_id = command(
            state, script, timeout=260 + a.hangup_timeout_seconds, wait=False
        )
        save(
            case / "ownership.json", {"source_command": command_id, "contact_id": None}
        )
        deadline = time.monotonic() + 130
        while time.monotonic() < deadline and not contact_id:
            refs = json.loads(
                remote_python(
                    state,
                    "import sqlite3,json;c=sqlite3.connect('/var/lib/bridgefu/bridgefu.db');print(json.dumps(c.execute('select reference_kind,reference_value from external_references order by bound_at desc limit 5').fetchall()))",
                )
            )
            for kind, value in refs:
                # Bridgefu's durable generic model stores this adapter's
                # contact ID as a signaling reference. Validate ownership and
                # freshness through Connect before accepting either form.
                if kind not in ("signaling", "amazon-connect.contact-id"):
                    continue
                try:
                    contact = connect.describe_contact(
                        InstanceId=instance, ContactId=value
                    )["Contact"]
                except connect.exceptions.ClientError as error:
                    if error.response["Error"]["Code"] in (
                        "ResourceNotFoundException",
                        "ContactNotFoundException",
                        "InvalidParameterException",
                    ):
                        continue
                    raise
                if contact["InitiationTimestamp"].timestamp() >= started:
                    contact_id = value
                    break
            if not contact_id:
                time.sleep(1)
        if not contact_id:
            raise RuntimeError("no_current_Connect_contact")
        save(
            case / "ownership.json",
            {"source_command": command_id, "contact_id": contact_id},
        )
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            captured = connect.get_contact_attributes(
                InstanceId=instance, InitialContactId=contact_id
            )["Attributes"]
            if captured.get(settings["stage_attribute"]) == "collecting":
                break
            time.sleep(1)
        else:
            raise RuntimeError("IVR_collection_not_ready")
        # Allow the next flow action and its prompt to start. No digits are sent
        # before the isolated contact has reached its collection action.
        time.sleep(2)
        report["sockets_during_call"] = socket_count(state, network)
        command(state, "touch " + remote + ".trigger")
        deadline = time.monotonic() + 65
        while time.monotonic() < deadline:
            captured = connect.get_contact_attributes(
                InstanceId=instance, InitialContactId=contact_id
            )["Attributes"]
            if captured.get(settings["stage_attribute"]) == "finished":
                break
            time.sleep(1)
        save(case / "attributes.json", captured)
        report["ivr"] = evaluate(
            settings, captured, negative=a.negative, no_input=a.mode == "none"
        )
        report["ivr_recognition_passed"] = report["ivr"]["passed"]
        # Terminate independently of the digit assertion so a failed baseline
        # still yields useful, separate hangup evidence.
        command(state, "touch " + remote + ".finish")
        if a.hangup == "connect":
            connect.stop_contact(InstanceId=instance, ContactId=contact_id)
        deadline = time.monotonic() + a.hangup_timeout_seconds + 15
        while time.monotonic() < deadline:
            invocation = ssm.get_command_invocation(
                CommandId=command_id, InstanceId=state["gateway_outputs"]["InstanceId"]
            )
            if invocation["Status"] not in ("Pending", "InProgress", "Delayed"):
                break
            time.sleep(1)
        save(case / "ssm.json", invocation)
        raw = command(state, "cat " + remote + ".json 2>/dev/null || true")
        peer = json.loads(raw) if raw.strip() else {}
        save(case / "peer.json", peer)
        report["source_peer"] = peer
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            report["gateway_cleanup"] = cleanup_counts(state)
            report["sockets_after_call"] = socket_count(state, network)
            if (
                not any(report["gateway_cleanup"].values())
                and report["sockets_after_call"] == 0
            ):
                break
            time.sleep(1)
        report["service_still_running_during_cleanup_assertion"] = (
            command(state, "systemctl is-active bridgefu").strip() == "active"
        )
        for _ in range(15):
            contact = connect.describe_contact(
                InstanceId=instance, ContactId=contact_id
            )["Contact"]
            if contact.get("DisconnectTimestamp"):
                break
            time.sleep(2)
        save(case / "contact.json", json.loads(json.dumps(contact, default=str)))
        report["contact_disconnected"] = bool(contact.get("DisconnectTimestamp"))
        report["firewall"] = counters(state)
        evidence = gateway_evidence(state, started, case)
        report["relay_selected"] = evidence["relay_selected"]
        bye = evidence["gateway_bye"]
        report["gateway_bye"] = bye
        report["gateway_logged_outbound_bye"] = bye["initial_send_attempted"]
        report["gateway_bye_initial_send_failed"] = bye["initial_send_failed"]
        report["gateway_logged_closed_peer"] = evidence["gateway_logged_closed_peer"]
        report["gateway_hangup_passed"] = bool(
            report["contact_disconnected"]
            and report["sockets_during_call"] > 0
            and report["sockets_after_call"] == 0
            and report["gateway_logged_closed_peer"]
            and not any(report["gateway_cleanup"].values())
            and report["service_still_running_during_cleanup_assertion"]
            and not bye["initial_send_failed"]
            and (
                bye["success_response_received"]
                if a.hangup == "connect"
                else peer.get("source_sent_bye_to_vapi")
            )
        )
        report["hangup_passed"] = bool(
            peer.get("sip_call_ended")
            and report["contact_disconnected"]
            and report["sockets_during_call"] > 0
            and report["sockets_after_call"] == 0
            and report["gateway_logged_closed_peer"]
            and not any(report["gateway_cleanup"].values())
            and report["service_still_running_during_cleanup_assertion"]
            and not report["gateway_bye_initial_send_failed"]
            and (
                peer.get("source_received_bye_from_vapi")
                and report["gateway_logged_outbound_bye"]
                and bye["success_response_received"]
                if a.hangup == "connect"
                else peer.get("source_sent_bye_to_vapi")
            )
        )
        report["passed"] = (
            report["ivr_recognition_passed"]
            and report["hangup_passed"]
            and report["relay_selected"]
            and report["firewall"]["accepted"] > 0
        )
    except Exception as error:
        report["error_class"] = type(error).__name__
        (case / "error-private.txt").write_text(str(error))
    finally:
        # Restore only the exact flow owned by this disposable sandbox.
        failures = []
        try:
            gateway_evidence(state, started, case)
        except Exception as error:
            failures.append("journal_gateway:" + type(error).__name__)
        # Retain only calls belonging to the assistant created by this run.
        # This also gives final cleanup an exact list of test call records.
        try:
            calls = vapi(
                "GET",
                "/call?assistantId=" + mode["resources"]["assistant_id"] + "&limit=100",
            )
            if isinstance(calls, dict):
                calls = calls.get("results", calls.get("data", []))
            owned = [
                c
                for c in calls
                if c.get("assistantId") == mode["resources"]["assistant_id"]
            ]
            save(case / "vapi-calls-private.json", owned)
            for call in owned:
                save(
                    case / ("vapi-call-" + call["id"] + ".json"),
                    vapi("GET", "/call/" + call["id"]),
                )
        except Exception as error:
            failures.append("journal_calls:" + type(error).__name__)
        if contact_id:
            try:
                current = connect.describe_contact(
                    InstanceId=instance, ContactId=contact_id
                )["Contact"]
                if not current.get("DisconnectTimestamp"):
                    connect.stop_contact(InstanceId=instance, ContactId=contact_id)
            except connect.exceptions.ContactNotFoundException:
                pass
            except Exception as error:
                failures.append("stop_contact:" + type(error).__name__)
        try:
            command(
                state,
                "pkill -f '^/usr/local/bin/bridgefu-vapi-sip-smoke ' || true\nsystemctl stop bridgefu\n"
                + firewall_script(network, "remove"),
            )
        except Exception as error:
            failures.append("stop_fixture:" + type(error).__name__)
        try:
            connect.update_contact_flow_content(
                InstanceId=instance, ContactFlowId=flow, Content=original_flow
            )
        except Exception as error:
            failures.append("restore_flow:" + type(error).__name__)
        rendered.write_text(original_config)
        report["case_cleanup_errors"] = failures
        report["passed"] = report["passed"] and not failures
        save(case / "report.json", report)
        save(
            parent
            / (
                "ivr-"
                + a.mode
                + "-"
                + a.hangup
                + ("-negative" if a.negative else "")
                + "-report.json"
            ),
            report,
        )
    print(json.dumps(report, indent=2), flush=True)
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    import os

    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state", type=Path, required=True)
    p.add_argument("--settings", type=Path, required=True)
    p.add_argument("--network-settings", type=Path, required=True)
    p.add_argument("--mode", choices=["inband", "rfc4733", "none"], required=True)
    p.add_argument("--hangup", choices=["source", "connect"], default="source")
    p.add_argument("--hangup-timeout-seconds", type=int, default=20)
    p.add_argument("--tone-ms", type=int, default=180)
    p.add_argument("--gap-ms", type=int, default=200)
    p.add_argument("--negative", action="store_true")
    p.add_argument(
        "--dtmf-transport",
        choices=["participant", "rfc4733"],
        help="Only for builds with aws.dtmf configuration support",
    )
    p.add_argument("--expected-version", default="bridgefu 0.9.4")
    run(p.parse_args())
