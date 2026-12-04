# Connect IVR and hangup results — December 3, 2026

> Historical pre-release evidence: Bridgefu 0.9.4 ships the implementation changes
> described here. These call results retain their original source revisions and
> binary versions; they are not new live calls on the 0.9.4 tag. The separate Vapi
> caller-BYE issue remains open. See the [0.9.4 release notes](../../../docs/release-0.9.4.md).

**Published Bridgefu 0.9.3 did not deliver the digit sequence to Connect's IVR.**
The unreleased participant-API fix delivered all 16 digits exactly, including
leading zeros and repeats. A deliberate one-digit mismatch also reached the IVR
exactly and took its mismatch branch.

| Build and case | Connect IVR | WebRTC closure | SIP hangup |
| --- | --- | --- | --- |
| Published 0.9.3, caller hangs up | Failed: input timeout | Passed | Caller BYE observed; call drained |
| Published 0.9.3, Connect hangs up | Failed: input timeout | Passed | Failed: initial BYE send error |
| Unreleased fix, caller hangs up | Exact sequence; match branch | Passed | Caller BYE observed; call drained |
| Unreleased fix, wrong final digit | Exact changed sequence; mismatch branch | Passed | Caller BYE observed; call drained |
| Unreleased fix, Connect hangs up | Exact sequence; match branch | Passed | Failed: initial BYE send error |

The Connect-hangup cases **failed overall**, even though WebRTC closed and the
fixed build passed IVR recognition. These are independent assertions.

## What we ran

We provisioned the disposable [SIP-header recipe](../sip-headers/README.md), then
ran the [documented IVR cases](DTMF.md) in this order: baseline caller hangup,
baseline Connect hangup, fixed caller hangup, fixed negative control, fixed
Connect hangup. The synthetic SIP caller called the Vapi assistant, which
transferred to Bridgefu and then Connect. No agent login was needed.

The synthetic sequence covered 0–9, leading zeros, and repeated digits: 16
numeric keys followed by a terminator. The sender waited for the IVR collection
step and sent once. Connect copied `$.StoredCustomerInput` into a configurable
test attribute and compared it with the expected value. Both the stored string
and the selected branch were checked. An audible tone or a sender-side success
message was never counted as recognition.

All cases used `ice_servers: []`, relay-only Connect media, and a firewall that
rejected Connect UDP outside the configured relay ranges. SIP and HTTPS/WSS
control remained available. This qualifies restricted **Connect UDP** egress,
not a whole-host allowlist. Blocked packets are recorded in the JSON report;
their presence is not an egress escape. Every completed case selected a relay.

We did not run the optional inband-tone diagnostic in this qualification. The
fix forwards received DTMF events; it does not add an audio tone detector.

## Why the IVR failed, and what changed

The baseline received all 17 SIP telephone events but failed all 17 attempts to
forward them through the Connect RTP telephone-event path. The IVR timed out.
Connect's WebRTC keypad mechanism uses the participant service instead.

The fix obtains per-contact connection credentials and calls `SendMessage`
with `ContentType: audio/dtmf` for each key. Repeated keys are preserved, each
logical key gets a unique idempotency token, and sends are serialized with
configurable pacing and timeouts. Transport choice and service endpoint remain
customer configurable. See [configuration and API references](../../../docs/connect-dtmf.md).

## WebRTC closure and the separate SIP BYE failure

For both hangup origins, the gateway logged the WebRTC peer as closed, its
Connect UDP socket count fell from one to zero, the contact disconnected, and
active calls, reservations, and unreleased assignments reached zero. These
checks ran **while Bridgefu was still running**, before test service shutdown.

When Connect ended the contact, Bridgefu entered its terminating state and
rvoip's BYE client transaction reported **“Failed to send initial request from
Trying state”** with a transport failure. The caller received no BYE through
Vapi during the 20-second observation window. This reproduced on both builds.
Releasing internal capacity does not prove that SIP teardown reached the peer.

The confirmed failure boundary in these initial tests was the in-dialog BYE
route/send operation. The logs exposed only `operation_error`, so they did not
establish a library defect or the precise route/TLS error.

Follow-up code review ruled out the initial missing-authority hypothesis for
the retained-dialog path. The fresh rvoip 0.5.2 baseline also failed BYE delivery.
The actual transfer used a direct SIPS Contact without Record-Route, and
Bridgefu did not expose rvoip's existing direct-contact flow option. Enabling
that explicit option produced a successful BYE response from Vapi and WebRTC
closure. The synthetic caller still did not observe BYE, so full caller-chain
teardown remains unqualified. See the [follow-up builds, controls, and limits](HANGUP-RESULTS.md).
These historical failures remain recorded as failures.

## Provenance and local checks

Baseline source: released `v0.9.3`, commit
`9468bcca81ad857f78b01c3a3ab14840f1d5a290`, using crates.io rvoip 0.5.1.
Its tested binary SHA-256 was
`06bfd14d06a48955b61468cd6ac398af8e8cd3b02e88818b05cd0510771f3e41`.

The candidate was a source patch applied to that exact base, not a published
release. Its binary SHA-256 was
`11ec5dd582d7a315190d441d1550b263bce37a5f332f0ee286a8d754b1320258`;
its patch archive SHA-256 was
`971daaf34b3d8fa04c6e6264b87ac19144b574ff8f38ad0d88229f790fb7f070`.
It still reported version 0.9.3; that string does not make it the released binary.
The implementation was subsequently committed as `3beb754`, with formatting,
configuration tests, schema, and documentation finalized after the candidate
build. These live results identify the tested binary, not an exact build of
that later commit. Dependencies remain the published crates.io versions.

Local checks passed: five participant-API regressions; 67 configuration tests;
two stable-recipe integration tests; the real-SIP supervisor teardown test;
six SIP fixture tests; 15 Python tests; configuration schema validation;
`cargo check --locked`; formatting; and Clippy with warnings denied for the
library and binary. These checks complement the live results; they do not
override the observed BYE failure.

The [redacted JSON report](dtmf-results.json) records the individual cases and
cleanup audit. Raw logs, account/resource identifiers, tokens, call records,
and actual contact attributes remain private.

## Cleanup verified

All six disposable stacks were deleted. The independent audit confirmed the
Connect instance, artifact bucket, Lambda functions, API gateways, DynamoDB
table, IAM roles and instance profile, managed log groups, and test secrets were
removed or marked deleted. The gateway was terminated, its disk deleted, its
public address released, and its DNS records removed. Both Vapi assistants and
both temporary SIP entries were deleted; all seven test calls had recording,
transcript, message, and analysis content cleared. Historical operational call
metadata may remain in Vapi. No local test servers or build jobs remain running.
Raw evidence and the ownership journal remain in private local storage.
