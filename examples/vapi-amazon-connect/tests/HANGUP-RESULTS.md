# Connect hangup investigation — December 3, 2026

> Historical pre-release evidence: Bridgefu 0.9.4 ships the implementation changes
> described here. These call results retain their original source revisions and
> binary versions; they are not new live calls on the 0.9.4 tag. The separate Vapi
> caller-BYE issue remains open. See the [0.9.4 release notes](../../../docs/release-0.9.4.md).

## Current outcome

**The gateway defect is fixed in the unreleased candidate; complete
Connect-originated caller teardown still fails.** Bridgefu closes WebRTC and
receives 200 OK for its BYE from Vapi, but the original caller receives no BYE.
The follow-up below isolates that remaining failure to the tested Vapi
native-SIP `dial` transfer path. It does not identify the internal provider
implementation defect, and it does not demonstrate a new rvoip BYE defect.

## What the version comparison established

Upgrading Bridgefu to rvoip 0.5.2 alone did **not** fix the observed BYE failure.
The live baseline delivered the complete 16-digit sequence to Connect's IVR
and closed WebRTC, but its BYE send failed and the caller received no BYE
through Vapi. Published Bridgefu 0.9.3 still uses rvoip 0.5.1; every candidate
in this follow-up uses the checksummed crates.io 0.5.2 packages.

This investigation does not establish a general rvoip BYE defect. Both library
versions already support an explicit trusted TLS proxy-flow policy, and the
relevant retained-flow routing implementation is unchanged between them.
Bridgefu did not expose the flow controls. All seven existing upstream TLS proxy-flow
integration tests passed on the inspected rvoip main revision, including
server-originated BYE, dialog isolation, policy rejection, closed-flow handling,
and certificate-verified renewal.

## Why the new connection failed

The baseline's private gateway journal shows a new TLS dial to the peer's IP,
with no DNS server name, followed by the BYE transaction's initial send failure.
The original incoming TLS connection came from that same IP. An independent
certificate-verification probe to the endpoint failed with an IP identity
mismatch. That probe supports the routing diagnosis; it does not prove SIP
delivery.

An isolated diagnostic transfer established the actual SIP shape: a **direct
SIPS Contact and no Record-Route**, with the Contact IP matching the connected
peer. Consequently the proxy-policy-only candidate also failed BYE delivery:
that policy correctly requires a Record-Route and cannot bind this call.
The diagnostic listener used the sandbox certificate, collected only private
routing evidence, returned 503, and exited; it was not a passing call test.

The Bridgefu change exposes two existing rvoip options. This direct-contact
shape uses `generic_bridge.sip.allow_tls_contact_on_sips: true`; record-routing
proxies use `tls_proxy_flow_policies` instead. Both default off and remain
customer configurable. The direct option retains only the same TLS dialog,
with an unchanged Contact matching the peer and no intervening route. It also
permits an explicit SIP/TLS Contact on a SIPS dialog, as documented in the
existing rvoip compatibility setting. Caller admission and certificate checks
remain enforced, and inbound settings are removed from outbound profiles.

There is no provider IP list built into the release or change to rvoip's BYE
implementation. See [the configuration guide](../../../docs/sip-proxy-hangup.md).
[Upstream PR #517](https://github.com/eisenzopf/rvoip/pull/517) adds regression
coverage for this exact direct-SIPS shape. Its real-TLS test verifies the BYE
request target, TLS Via, and 200 response on the original connection, and passes
without changing library behavior.

## Live qualification

**The requested gateway checks pass; full caller-chain teardown is not qualified.**
With the direct-contact setting enabled, Connect hangup closed WebRTC and Vapi
acknowledged Bridgefu's BYE with 200 OK. Turning the setting off on the same
binary reproduced the initial-send failure; restoring it restored the gateway
success. Every completed call delivered the exact 16-digit sequence to the IVR.

| Case | WebRTC and capacity released | Gateway BYE acknowledged | Synthetic caller BYE |
| --- | --- | --- | --- |
| rvoip 0.5.2 upgrade only | Yes | No: initial send failed | Not observed |
| Proxy policy only | Yes | No: no matching Record-Route | Not observed |
| Direct-contact option, initial fixture | Yes | Yes | Not observed |
| Direct-contact option, explicit caller ingress | Yes | Yes | Not observed |
| Caller-originated hangup | Yes | Not required: inbound hangup | Caller sent BYE; full case passed |
| Same binary, direct option disabled | Yes | No: initial send failed | Not observed |
| Same binary, direct option restored | Yes | Yes | Not observed |

The test fixture originally relied on outbound UDP connection tracking for
caller signaling. We added explicit inbound SIP access only from the configured
signaling CIDRs, with a customer-configurable caller port. That correction did
**not** resolve the missing caller BYE. The final private host capture contained
SIP setup traffic but no BYE. This first investigation established that the
synthetic caller did not observe delivery. The independent controls below
narrow the remaining failure further.

The original full-case assertions remain strict: the Connect-originated cases
still report `hangup_passed: false` and `passed: false` when caller BYE is absent.
The separate `gateway_hangup_passed` field records the requested gateway
boundary. Do not interpret a successful gateway response as full caller teardown.
The [redacted JSON](hangup-results.json) preserves both outcomes and the controls.

## Caller-path isolation follow-up

The new sandbox built the committed runtime
`e64dd4f06654a4be4a0a1c7671a0c542b1312460`, using crates.io rvoip 0.5.2.
Its binary SHA-256 was
`85f172a0346951ac6e44ca465ee3d573b2a48f1e99ef2e45ffb246bc578c5b1d`.
The runtime remained unchanged throughout these tests. These are candidate
results, not results for the published 0.9.3 binary.

| Follow-up case | Result |
| --- | --- |
| Full Connect-originated hangup, 60-second caller observation | Exact 16-digit IVR recognition, WebRTC closure, released capacity, and gateway BYE/200 passed. No caller BYE; full case failed. |
| Independent Python UDP caller and minimal Python TLS transfer target | Target sent BYE to the supplied Contact on the original TLS connection; Vapi replied 200. Caller received no BYE. Neither endpoint used Bridgefu or rvoip. |
| Independent target with a larger BYE CSeq | Same failure; changing the sequence number did not fix it. |
| Diagnostic SIP Request-URI over the same TLS connection | Same failure. This was an isolation experiment, not a proposed configuration change. |
| Same caller with ordinary Vapi `endCall`, without transfer | Passed: caller received valid BYE and returned 200; call record reported `assistant-ended-call`. |
| Independent caller on a separate host and public address | Same transferred-call failure; sharing a host with the target did not explain it. |
| Independent target with a normal-clearing `Reason` header | Same failure despite target BYE/200. |
| Final full caller-originated IVR/hangup case | Passed: exact IVR recognition and complete Connect/WebRTC/resource teardown. |
| Final full Connect-originated case with fixture cleanup correction | Remote caller-hangup assertion still failed; the fixture then sent its own BYE and received 200, cleaning up the caller leg. |

Host captures showed no inbound caller BYE in the failing transfer controls.
Collected VPC flow logs showed no rejected packets from configured signaling
sources or on the caller SIP port. Flow-log coverage is bounded: logging on the
separate caller interface began during that control. The successful
untransferred call independently demonstrates that this caller can receive and
acknowledge a remote BYE.

Vapi's [blind-transfer documentation](https://docs.vapi.ai/tools/transfer-call/blind-transfer)
describes the `dial` connection as lasting until either side hangs up. The
remaining observation differs from that expected lifecycle. Provider-side
transfer/SBC logs are needed to determine why an acknowledged target BYE does
not end the original caller dialog in this tested path. A successful target
response or Vapi call-record status alone cannot prove caller SIP teardown.
The evidence does not justify changing rvoip's BYE implementation or adding
provider-specific header workarounds to Bridgefu.

The [follow-up JSON](caller-hangup-results.json) records the full reports and
redacted control assertions. The three full IVR cases use the runbook below.
The independent Python endpoint controls were diagnostic probes, not a new
supported recipe; their raw signaling remained on the disposable hosts.

The fixture now allows `--hangup-timeout-seconds 60` and explicitly sends a
cleanup BYE after a failed remote-hangup observation. Cleanup is reported
separately and cannot convert a failed assertion into a pass. Temporary
credentials use scoped Secrets Manager entries; complete gateway journals are
analyzed on the test host, and only redacted assertions leave it.

## Repeat the full test

Repeat the [IVR and hangup runbook](DTMF.md), using the
[SIP-header recipe](../sip-headers/README.md). All comparison cases use
`ice_servers: []`, relay-only Connect media, and the same firewall restricting
Connect UDP to the configured relay ranges. SIP and HTTPS/WSS remain available;
this does not qualify a whole-host egress allowlist.

The Connect-hangup pass criteria are independent: exact IVR recognition,
successful BYE response at Bridgefu, inbound BYE at the caller through Vapi,
WebRTC closed, Connect contact disconnected, UDP sockets returned to zero, and
zero active calls/reservations/assignments while Bridgefu is still running.

Historical [0.9.3 DTMF and hangup failures](DTMF-RESULTS.md) remain recorded as
failures. The candidate is unreleased even though its version string is still
`bridgefu 0.9.3`; source revision and binary hash distinguish it from the release.

## Exact builds and checks

The upgrade-only runtime was built from `1bd98206fea098b9c5e1840a945ce353e78b80e2`.
The proxy-only runtime used `1bec6092b28119436335b9af25a81aa07a3e06e2`.
The direct-contact runtime used `7f53a46bd7d2ab89f5c335f855db172219ab51ef`;
its binary SHA-256 was
`b28477e1675c18cf851c61def3ca96ae1df3906127ce6c3adb10ec9467e08ad9`.
The enabled, disabled, and restored direct-contact cases used that same binary.
The JSON records complete hashes and individual assertions. Later changes to
the test infrastructure, report fields, version guards, and documentation do
not change the tested runtime implementation.

Local checks passed: 69 configuration tests, 19 Python tests, configuration
schema checks, Clippy with warnings denied, and six qualification/source checks
(the long-running qualification remained ignored). Upstream real-TLS coverage
passed all seven proxy-flow tests and all three direct-contact tests, including
the expanded SIPS Contact matrix. These are distinct from the live caller limit.

The caller-isolation follow-up passed 20 Python tests, CloudFormation lint,
Python/Rust formatting, and the live caller-fixture rebuild. It reran all ten
upstream real-TLS tests successfully. The additional Python test checks that
credential-bearing journal input exports only fixed, redacted assertion fields.

## Cleanup

The initial investigation's independent audit passed after all six disposable stacks were deleted.
It confirmed removal of the Connect instance, gateway and disk, public address,
DNS records, artifact bucket, functions, APIs, table, roles, instance profile,
managed log groups, and test secrets. Both Vapi assistants and temporary SIP
entries were deleted; all eight test calls had their content cleared. Historical
operational call metadata may remain in Vapi. No local test servers or build
jobs remain; terminating the owned gateway also removed its capture process.
Raw packet data and identifiers remain only in private local evidence, not in
this repository. The JSON includes the complete redacted audit.

The caller-isolation follow-up also passed its independent audit: all eight
stacks were removed, both test hosts terminated, both disks deleted, and the
Connect instance, artifact bucket, DNS/public address, roles/profiles,
functions/APIs/table, log groups, flow logs, and test secrets were removed or
scheduled for secret deletion. Both Vapi assistants and SIP entries were
deleted, and all nine test calls had their content cleared. Historical call
metadata may remain in Vapi. No local Bridgefu or SIP fixture process remains.
The timed-out caller legs were explicitly ended, including the earlier case
that preceded the fixture cleanup correction. Host-local raw captures were
removed with their hosts; only redacted signaling summaries were exported in
this follow-up. See the audit in [the follow-up JSON](caller-hangup-results.json).
