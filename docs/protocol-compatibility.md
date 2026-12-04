# Protocol compatibility

| Surface | Release contract |
|---|---|
| rvoip packages | Exact `=0.5.1` crates.io components; `config/rvoip-source.txt` records the registry and `Cargo.lock` records versions and checksums |
| SIP/RTP | Audio, G.711 µ-law/A-law, RFC 4733 DTMF |
| WebRTC | Opus, WHIP/WHEP, WS/WSS signaling, arbitrary labeled DataChannels |
| WebRTC engine | `rvoip-webrtc = 0.5.1`, backed by `rvoip-webrtc-stack = 0.5.1` and `rvoip-rtc = 0.5.1`; exact crates.io versions, with no Git or local path overrides |
| Context | `bridgefu.context.v1`, JSON, allowlisted `X-Bridgefu-*`/configured `X-*` only |
| UCTP | `uctp/0.2`; 8-byte UCTP header followed by a complete RTP packet; exact mono Opus/PCMU/PCMA route negotiation with canonical PT 111/0/8 |
| MOQT wire library | `rvoip-moq = 0.5.1` with exact `rvoip-moq-transport`, `rvoip-moq-native`, and `rvoip-moq-relay` 0.5.1 packages recorded in `Cargo.lock` |
| Bridgefu MOQT target | MOQT draft-19, MSF-01, LOC-03 |

MOQT draft churn is isolated in the published `rvoip-moq` package family. The
implementation qualified before the coordinated 0.3.1 publication provides
draft-19 request-stream placement, control/data/PUBLISH/FETCH codecs, canonical
raw-QUIC/WebTransport session targets, explicit session and namespace
acceptance, bounded retention, warm Joining FETCH, cold live fallback, and
subgroup `END_OF_GROUP` handling. Namespace discovery has a bounded initial
snapshot plus live Added/Removed updates and fails closed on overflow or prefix
overlap.

The relay path verifies mTLS identities, enforces exact scopes, uses stateless
retry, redacts secrets, and defaults to a production-safe posture. Publisher
certificates are publish-only. External relay certificates are subscribe-only
and cannot announce or publish a namespace.

Pre-publication qualification recorded 429 transport tests. The relay package
recorded 111 library, 25 binary, one admission-contract, and five
feature-policy tests with all features, plus strict Clippy and warning-free
rustdoc. Golden vectors cover draft-19 setup, request/response, subgroup,
datagram, FETCH, object, status, padding, and authorization encodings.

The matching pre-publication rvoip revision was
`7d83b66545789d55471c13a7c68eb54a9493cc0a`. It exposes only rvoip-owned
authorization, catalog, LOC, events, compatibility, health, topology, and
lifecycle types. Bridgefu now selects the crates.io 0.5.1 package family;
that historical source revision is not a build input. The historical Gate 5 matrix recorded 134
unit, three managed relay E2E, two public API, and seven admission tests. The
E2E matrix includes warm Relative Joining FETCH, cold live fallback, raw QUIC,
WebTransport, a real two-topology external mTLS relay chain, route
replacement/reconnect, publish denial for relay credentials, and drain
cleanup.

The real-browser run negotiates draft 19, authenticates through a structured
receive-only SETUP token, traverses WebTransport, and parses the MSF-01 catalog.
The packet-capture suite records both `moqt-19` and `h3` ALPN handshakes without
enabling a TLS key log. Unmodified `moq-dev/moq` independently passes draft-19
WebTransport namespace discovery, subscription, and live Objects. Its current
native client omits mandatory PATH/AUTHORITY and its high-level subscriber does
not expose retained FETCH; rvoip rejects those unsupported paths explicitly
rather than downgrading.

Gate 5 is complete. Dynamic route registrations for standalone relays are
runtime-safe, bounded, exact-namespace, generation-safe, and drain-owned. They
remain local to one process until Gate 10's PostgreSQL/Redis control plane
distributes route changes across relay replicas.

No upstream issue, pull request, or maintainer contact has been made. The
historical fork review packet is in `moq-fork-review.md`; any upstream
submission remains subject to project-owner review.

The tested inputs are recorded in `moq-compatibility.json`. A scheduled,
report-only CI workflow compares those pins with IETF Datatracker and moq-rs
upstream. It never updates a dependency or contacts an upstream maintainer.

Bridgefu's production MSF-01 profile maps each audio Object to a new MOQT
stream, as required by MSF-01 section 6. LOC datagrams remain an explicit
experimental non-MSF profile and are not enabled by Bridgefu 1.0.

RoQ remains an adapter seam. It is point-to-point RTP/RTCP carriage and is not
used as a broadcast fanout protocol.

## WebRTC alpha and TURN

The published 0.5.1 packages implement UDP TURN: real relay allocation,
relay-only ICE, and per-contact Connect credential provisioning.
It does not implement TURN over TCP/TLS. See [Connect TURN](connect-turn.md)
for configuration and the restricted-egress live results.
[The 0.9.3 release report](release-0.9.3.md) distinguishes registry-build
checks from the earlier live run and records their exact source provenance.
The [0.9.4 release report](release-0.9.4.md) covers the current rvoip 0.5.2
dependency graph, Connect IVR and gateway BYE fixes, and the still-open Vapi
original-caller BYE issue (SIP-289).

Before publication, an owner-controlled local WebRTC/RTC candidate passed a
real 4/4 UDP TURN suite, but that run used a dirty RTC submodule containing a
separate uncommitted NACK/statistics delta. It was not itself a release input.
That earlier dirty-worktree run is not used as release evidence. The current
registry graph is checksummed through `Cargo.lock`; current qualification is
recorded in the release report linked above. Exact historical provenance is in
[the WebRTC fork review packet](webrtc-fork-review.md).
