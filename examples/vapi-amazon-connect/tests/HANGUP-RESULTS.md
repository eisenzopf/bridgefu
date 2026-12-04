# Connect hangup investigation — December 3, 2026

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
SIP setup traffic but no BYE. This establishes that the synthetic caller did not
observe delivery during the test; it does not locate the failure inside the
provider or network, and does not demonstrate an rvoip receive defect.

The original full-case assertions remain strict: the Connect-originated cases
still report `hangup_passed: false` and `passed: false` when caller BYE is absent.
The separate `gateway_hangup_passed` field records the requested gateway
boundary. Do not interpret a successful gateway response as full caller teardown.
The [redacted JSON](hangup-results.json) preserves both outcomes and the controls.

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

## Cleanup

The independent audit passed after all six disposable stacks were deleted.
It confirmed removal of the Connect instance, gateway and disk, public address,
DNS records, artifact bucket, functions, APIs, table, roles, instance profile,
managed log groups, and test secrets. Both Vapi assistants and temporary SIP
entries were deleted; all eight test calls had their content cleared. Historical
operational call metadata may remain in Vapi. No local test servers or build
jobs remain; terminating the owned gateway also removed its capture process.
Raw packet data and identifiers remain only in private local evidence, not in
this repository. The JSON includes the complete redacted audit.
