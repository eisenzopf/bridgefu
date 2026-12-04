# Bridgefu 0.9.4: fixed and still open

**Still open: Vapi does not send BYE to the original caller in the tested
native-SIP `dial` transfer path. Bridgefu 0.9.4 does not resolve
[SIP-289](https://linear.app/vapi/issue/SIP-289/native-sip-dial-transfer-acknowledges-destination-bye-but-does-not).**
The gateway BYE fix below is separate from that Vapi issue.

Bridgefu 0.9.4 ships the Connect IVR DTMF fix, the crates.io rvoip 0.5.2 upgrade,
and configurable gateway TLS-flow reuse for BYE. The published 0.9.3 tag remains
unchanged on rvoip 0.5.1. This is a source release; it does not publish an OCI
image or a new rvoip release.

## Fixed in Bridgefu

### Connect IVR keypad input

[PR #13](https://github.com/eisenzopf/bridgefu/pull/13) forwards received SIP
DTMF events using the Amazon Connect participant API (`audio/dtmf`). The
released 0.9.3 RTP telephone-event path did not drive the tested Connect IVR.
The new path verified the exact 16-digit stored input, including leading zeros
and repeated digits, and a deliberately wrong sequence took the mismatch branch.

The default `aws.dtmf.transport` is now `participant`. Allow HTTPS access to the
regional Connect participant endpoint. Transport, custom endpoint, timeouts,
and inter-digit pacing remain customer configurable. Explicit `rfc4733` retains
the legacy behavior; there is no automatic fallback or replay of ambiguous sends.
This forwards DTMF events and does not detect keys from arbitrary audible tones.
See [configuration and migration details](connect-dtmf.md).

### Gateway-originated SIP BYE over the accepted TLS connection

[PR #15](https://github.com/eisenzopf/bridgefu/pull/15) exposes rvoip's existing
TLS-flow controls in Bridgefu. In the tested direct SIPS Contact/no Record-Route
case, ordinary routing opened a new connection to a Contact IP whose certificate
did not cover that IP. Enabling `generic_bridge.sip.allow_tls_contact_on_sips`
retains the accepted dialog connection and resolves the gateway's BYE send failure.
The recipe setting is `sip_allow_tls_contact_on_sips: true`; the default is false.

Record-routing proxies use the separate `tls_proxy_flow_policies` setting
(`sip_tls_proxy_endpoints` in the recipes), empty by default. Proxy policies alone
do not apply to the direct-contact case. Both options retain admission and TLS
verification, and inbound policies are removed from isolated outbound profiles.
All identities and endpoints remain customer configurable.

**This production fix is in Bridgefu.** rvoip 0.5.1 and 0.5.2 already support
the underlying options. [Upstream rvoip PR #517](https://github.com/eisenzopf/rvoip/pull/517)
adds regression tests without changing the BYE implementation. Upgrading the
library alone did not fix the observed gateway failure. See the
[TLS routing guide](sip-proxy-hangup.md) before enabling the appropriate policy.

## Dependency upgrade

[PR #14](https://github.com/eisenzopf/bridgefu/pull/14) separately upgrades the
runtime to exact crates.io `=0.5.2` rvoip packages with registry checksums.
The standalone Vapi SIP caller intentionally remains on `=0.5.1`, providing an
independent peer for the gateway tests. No Git pin, local library patch, or
sibling checkout is required. Customer routes, header mappings, attribute names,
TURN/ICE settings, and context fields remain configurable.

## Still open: Vapi does not propagate BYE to the original caller

**These changes do not fix complete Connect-originated caller teardown.**
With the gateway fix enabled, Connect hangup closes WebRTC and releases gateway
resources, and Vapi acknowledges Bridgefu's BYE with 200 OK. The original caller
still receives no BYE, including during a 60-second observation.

Independent Python SIP caller and destination endpoints reproduce this through
Vapi's native-SIP live-call-control `blind-transfer` / `dial` path, without
Bridgefu, rvoip, or Connect at either endpoint. The failure also reproduces with
the caller on a separate host. An ordinary Vapi `endCall` without transfer passes.
This isolates the remaining failure to the tested transfer path; the exact
internal Vapi/Jambonz/SBC cause requires provider-side investigation.

Track that work separately in
[SIP-289](https://linear.app/vapi/issue/SIP-289/native-sip-dial-transfer-acknowledges-destination-bye-but-does-not)
(Vapi workspace access required). It is not closed by the Bridgefu changes.
A BYE acknowledgment at the gateway or an ended Vapi application call record
must not be presented as proof of original-caller SIP teardown.

## Release verification and evidence

The [0.9.4 release page](https://github.com/eisenzopf/bridgefu/releases/tag/v0.9.4)
links the passing CI run for the exact release commit. Attached
`release-results.json` records that commit, dependency/version checks, and test
provenance; `bridgefu-native-results.json` records all eight native SIP/WebRTC
call scenarios from that CI run. The attached Connect reports preserve the
separate pre-release live-call evidence and its failing caller-BYE assertion.

The application resolves 27 rvoip components at exactly 0.5.2, and the independent
SIP caller resolves 16 at exactly 0.5.1. Both lockfiles use checksummed crates.io
packages. The 0.9.4 preparation changes version metadata, documentation, and the
IVR test runner's expected version; it does not change the live-tested runtime
implementation. Release CI validates the versioned build separately. This is
not a new live AWS/Vapi run of the 0.9.4 tag.

## Validation and limits

| Scenario | Observed result |
| --- | --- |
| Full 16-digit Connect IVR input | Passed exact stored-input and match-branch checks. |
| Deliberately wrong IVR sequence | Correctly took the mismatch branch. |
| Caller-originated hangup | Full Connect/WebRTC/resource teardown passed. |
| Connect-originated gateway hangup, direct TLS option enabled | WebRTC closed, Connect disconnected, UDP sockets returned to zero, call capacity released while the gateway stayed running, and gateway BYE received 200. |
| Same binary with direct TLS option disabled | Gateway BYE send failed; restoring the option restored gateway success. |
| Connect-originated original-caller teardown | **Failed:** no caller BYE. Successful fixture cleanup does not change that result. |
| Independent Python transfer endpoints | Same missing caller BYE; untransferred `endCall` control passed. |

Live tests used relay-only Connect media, `ice_servers: []`, and a firewall
restricting Connect UDP sockets to configured relay ranges. SIP and HTTPS/WSS
control remained available. This is not a whole-host egress qualification.
The exact runtime revision and binary hashes are recorded in the linked reports;
the live calls used the pre-merge candidate, not a newly published release.

The fixture now records the remote-hangup failure before sending its own cleanup
BYE. Temporary credentials use scoped Secrets Manager entries; gateway journals
are analyzed on the test host and only redacted assertions are exported.
Independent audits confirmed cleanup of both disposable test environments.

- [DTMF results and negative control](../examples/vapi-amazon-connect/tests/DTMF-RESULTS.md)
- [Gateway BYE controls and caller isolation](../examples/vapi-amazon-connect/tests/HANGUP-RESULTS.md)
- [Redacted caller-isolation results and cleanup audit](../examples/vapi-amazon-connect/tests/caller-hangup-results.json)
- [Repeat the IVR and hangup tests](../examples/vapi-amazon-connect/tests/DTMF.md)
- [Recipe setup](../examples/vapi-amazon-connect/sip-headers/README.md)

CI covers configuration/schema validation, Rust tests and Clippy, PostgreSQL and
Redis integration checks, runtime smoke, native SIP/WebRTC examples, and both
container architectures with security scans. Passing those checks does not
override the failing live Vapi caller-teardown assertion. The native examples
use automated local peers and do not qualify every browser, carrier, NAT, or
AWS region. No benchmark or long-running release qualification is claimed.
