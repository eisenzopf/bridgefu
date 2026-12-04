# Test IVR digits and call hangup

This test calls a Vapi assistant from a synthetic SIP caller, transfers through
the [SIP-header recipe](../sip-headers/README.md), and enters a full digit sequence
into an Amazon Connect IVR. No agent login or real phone number is needed.

The IVR copies **Connect's `$.StoredCustomerInput`** into a contact attribute and
compares it with the expected string. Hearing tones, counting packets, or
successfully sending digits does not pass this test.

Read the [December 3 results](DTMF-RESULTS.md) before choosing a build: published
0.9.3 fails the IVR check. The participant-API fix ships in 0.9.4, and
the [hangup follow-up](HANGUP-RESULTS.md) distinguishes successful gateway BYE
from the failing caller-chain teardown.

## 1. Create the disposable environment

Follow [the live setup](E2E.md#1-install-local-dependencies) and its provisioning
command. Add `--source-ref v0.9.4` to test the released runtime exactly. This uses
`git archive` of the tag for Bridgefu; the test tools come from your current
checkout. Wait for **“Synthetic speech, SIP peer, and inbound selectors ready.”**

For a historical baseline, provision with `--source-ref v0.9.3` and pass
`--expected-version 'bridgefu 0.9.3'` to `ivr_case.py`. Its default expects
`bridgefu 0.9.4`. For development builds, use an exact committed revision and
set `--expected-version` to that build's version. Commit runtime edits before
provisioning so `git archive` includes them; uncommitted files are not built.

For the direct-contact gateway hangup fix, also enable
`generic_bridge.sip.allow_tls_contact_on_sips: true` in the generated
`bridgefu.example.yaml`. The `rendered` field in `sip-headers-state.json` tells
you which directory contains it. Keep `tls_proxy_flow_policies` empty for the
direct-contact case. The runner preserves these settings. See the
[TLS routing guide](../../../docs/sip-proxy-hangup.md) for other provider shapes.

Keep the state file. It identifies the resources that the runner may change and
that cleanup must remove. Use only this disposable environment: the runner
temporarily replaces its target flow and restores it after each case.

## 2. Choose the digits and network settings

Copy these files into your private `.local/live` directory:

```sh
cp examples/vapi-amazon-connect/tests/ivr-settings.example.json \
  examples/vapi-amazon-connect/.local/live/ivr-settings.json
cp examples/vapi-amazon-connect/tests/restricted-egress.example.json \
  examples/vapi-amazon-connect/.local/live/network-settings.json
```

The sample sequence covers digits 0–9, leading zeros, and repeated digits, with
`#` as the terminator. You can change the sequence, terminator, and all three
test attribute names. Use synthetic values. The sequence supports 2–18 numeric
digits, followed by `#` or `*`.

Review the network settings for your region using the [TURN test guide](TURN.md).
Every case uses `ice_servers: []`, relay-only Connect media, and a host firewall
that rejects Connect UDP outside your allowed relay CIDRs and port. SIP and
HTTPS/WSS control remain available; this is not a whole-host egress allowlist.

## 3. Run each case separately

From the repository root, with the Python environment active and your AWS and
Vapi authentication available:

```sh
python3 examples/vapi-amazon-connect/tests/ivr_case.py \
  --state examples/vapi-amazon-connect/.local/live/state.json \
  --settings examples/vapi-amazon-connect/.local/live/ivr-settings.json \
  --network-settings examples/vapi-amazon-connect/.local/live/network-settings.json \
  --mode rfc4733 --hangup source
```

Repeat that command with each option pair:

| Options | What it checks |
| --- | --- |
| `--mode rfc4733 --hangup source` | SIP telephone events; caller hangs up. |
| `--mode rfc4733 --hangup connect` | SIP telephone events; Connect ends the contact. |
| `--mode inband --hangup source` | Audible dual-frequency tones instead of telephone events. |
| `--mode rfc4733 --hangup source --negative` | A deliberately wrong final digit must take the mismatch branch. |

On the fixed build, add `--dtmf-transport participant` to select the new path
explicitly. The default on that build is also `participant`. Do not pass this
option to published 0.9.3: its configuration does not have `aws.dtmf`.
An explicit `--dtmf-transport rfc4733` on the fixed build selects the legacy
Connect media path. `--mode` describes what the caller sends; `--dtmf-transport`
describes how Bridgefu forwards received events to Connect.

The inband case is a diagnostic, not a passing requirement for the event-based
fix: audible tones are not automatically converted into keypad events. The
December 3 qualification used RFC 4733 input, not the optional inband case.

`--tone-ms` and `--gap-ms` configure audible tone duration and spacing. For
RFC 4733, the SIP adapter sets the event duration; `--gap-ms` spaces sends.
The sender waits until the isolated contact enters the IVR collection step.
It sends the sequence once. There is no retry that could conceal lost digits.

For a Connect-hangup investigation, add `--hangup-timeout-seconds 60` to observe
the caller for longer than the default 20 seconds. The caller report records
the configured deadline and elapsed observation time. This does not relax the
pass criteria: the caller must still receive BYE and its SIP session must end.
If remote hangup times out, the fixture records that failure first, then sends
its own BYE to clean up the disposable caller leg. The separate
`timeout_cleanup_bye_completed` field records that cleanup. It cannot satisfy
the remote-hangup assertion or turn the failed case into a pass.

## 4. Read the independent results

The command prints a redacted JSON report and exits zero only when all required
assertions pass. Failed cases retain evidence and still attempt hangup and
restore the test environment.

- **IVR recognition:** the stored input matches exactly, and the IVR takes the
  match branch. The negative case must capture the deliberately changed sequence
  exactly and take the mismatch branch; a timeout does not pass it.
- **WebRTC cleanup:** the gateway logs the peer's closed state, Connect disconnects,
  its gateway UDP sockets fall from a
  nonzero count to zero, and call/capacity records are released while Bridgefu
  is still running. Stopping the service cannot satisfy these assertions.
- **Gateway hangup:** `gateway_hangup_passed` checks WebRTC/resource cleanup and,
  for a Connect hangup, a successful BYE response from the SIP peer. This proves
  the gateway's requested teardown boundary, without claiming caller delivery.
- **Caller-chain SIP hangup:** a source hangup observes its outbound BYE. A Connect hangup
  requires the gateway's BYE client transaction to receive a successful SIP
  response and an inbound BYE at the source through Vapi. An initial send attempt
  alone does not prove delivery. The runner enables the YAML logging filter
  that Bridgefu actually uses. It analyzes the complete gateway journal on the
  test host and exports only the resulting assertions.

For a provider that requires reuse of its incoming TLS connection, see
[direct-contact and proxy hangup configuration](../../../docs/sip-proxy-hangup.md).
The IVR runner preserves those policies from your rendered recipe config.
To isolate the setting from a dependency upgrade, keep the same runtime binary
and run the Connect-hangup case with the policy enabled, then with
`generic_bridge.sip.allow_tls_contact_on_sips: false` in that private rendered
configuration, then restore `true` and repeat. For a Record-Route deployment,
toggle `tls_proxy_flow_policies` between the configured list and `[]` instead. Save each report
before the next call. Only use this disposable environment for the disabled
control: it may leave the caller waiting until the test cleanup runs.
The report records the binary hash, rvoip version when supplied by the test
state, the direct-contact flag, and proxy-policy count without exposing the configured
identities or IPs.

`hangup_passed` and the overall `passed` field still require the caller-side
check. A successful gateway BYE response with no observed caller BYE therefore
remains a full-case failure; do not reinterpret it as complete caller teardown.

The report also identifies the runtime revision and binary hash and records
relay selection and firewall counters. Read each assertion independently; an
IVR failure does not automatically mean hangup failed.

Temporary caller credentials and the gateway environment are delivered through
Secrets Manager, scoped to the disposable host. They are not placed in S3
artifacts. Raw SIP logs stay on that host and disappear when it is deleted.
Create a fresh sandbox if an older state file lacks the two secret outputs.

Private per-case directories hold captured attributes, call records, contact
details, and local SIP credentials. Share only reviewed redacted reports, never
the complete directory. Preserve each report before repeating a case, because
its convenience filename is reused.

## 5. Remove everything

Run [the complete cleanup steps](E2E.md#5-remove-the-disposable-environment),
including deletion of test-call recordings and transcripts and the resource
audit. Per-case restoration only stops the test service and restores the flow
and firewall; it does **not** delete the sandbox.
