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
Bridgefu did not expose that policy. All seven existing upstream TLS proxy-flow
integration tests passed on the inspected rvoip main revision, including
server-originated BYE, dialog isolation, policy rejection, closed-flow handling,
and certificate-verified renewal.

## Why the new connection failed

The baseline's private gateway journal shows a new TLS dial to the signaling
proxy's IP, with no DNS server name, followed by the BYE transaction's initial
send failure. The original incoming TLS connection came from that same IP.
An independent certificate-verification probe to the observed endpoint failed
with an IP identity mismatch. The probe supports the TLS routing diagnosis; it
is not itself proof of SIP delivery.

The Bridgefu change exposes rvoip's existing policy so a matching authenticated
principal and exact logical proxy endpoint can retain the dialog's incoming
TLS connection. The option defaults to empty. Customers configure the trusted
endpoints; recipe rendering checks them against the customer's signaling CIDRs
and supplies the recipe identity. There is no disabled certificate verification,
provider IP list built into the release, or change to rvoip's BYE implementation.
See [the configuration guide](../../../docs/sip-proxy-hangup.md).

## Live qualification

The policy-enabled comparison and cleanup audit are still in progress. This
file must not be read as a passing qualification until those results are added.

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
