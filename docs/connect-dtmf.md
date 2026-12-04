# Send keypad digits to a Connect IVR

This fix is available in **Bridgefu 0.9.4 and later**, not the 0.9.3 binary.
The live 0.9.3 test received the full SIP DTMF sequence at Bridgefu, but its
attempts to forward RTP telephone events to Connect failed and the IVR timed out.

Connect WebRTC keypad input uses the
[participant API](https://docs.aws.amazon.com/connect/latest/adminguide/config-com-widget2.html).
Bridgefu now exchanges the contact's participant token for connection credentials
and sends each received key with `SendMessage`, using `ContentType: audio/dtmf`.
Audio and TURN continue on the existing media path. No Lambda is required.

## Configure Bridgefu

Merge this optional section into your existing `aws` settings:

```yaml
aws:
  region: YOUR_AWS_REGION
  dtmf:
    transport: participant
    request_timeout_secs: 5
    send_timeout_secs: 30
    inter_digit_ms: 250
```

These are the defaults for the fixed build. `send_timeout_secs` includes waiting
for earlier keys on the same contact. Keys are serialized, including repeated
keys; the default pacing also limits participant-service request frequency.
Each logical key has its own idempotency token. Bridgefu does not automatically
replay a failed or ambiguous send, which could duplicate input.

The endpoint defaults to `https://participant.connect.REGION.amazonaws.com`
(or the China partition's suffix). Allow HTTPS access to your region's
participant service as well as the existing Connect/Chime control endpoints.
The API authenticates using the contact's bearer tokens; it does not require
an additional IAM action. Tokens stay inside the gateway and are excluded from
its error messages.

For a custom service endpoint, set `participant_endpoint` to an HTTPS origin
without credentials, query parameters, or a path, for example:

```yaml
aws:
  dtmf:
    participant_endpoint: https://participant.example.com
```

An explicit `transport: rfc4733` retains the earlier RTP telephone-event behavior.
That path did not drive the Connect IVR in the 0.9.3 baseline test. Choose the
transport deliberately; there is no silent fallback that could send a key twice.

This change forwards received DTMF **events**. It does not turn arbitrary audible
tones into detected keys. Configure your SIP sender to send negotiated telephone
events and verify the complete path using your own IVR. Customer session data,
SIP-header mappings, and contact-attribute names remain independently configurable.

## Verify the result

Follow the [full-sequence IVR and hangup test](../examples/vapi-amazon-connect/tests/DTMF.md).
It checks the exact value stored by Connect's IVR, including leading zeros and
repeated digits, and separately checks WebRTC closure and SIP BYE signaling.
It uses restricted Connect UDP egress and `ice_servers: []` throughout.

Local participant-API regressions need no AWS or Vapi credentials:

```sh
cargo test --locked --lib amazon_dtmf
cargo test --locked --bin bridgefu config::tests::connect_dtmf
```

They exercise full sequences, credential reuse and expiry, unique idempotency
tokens for repeated keys, rejected requests, redirect refusal, cancellation,
bounded queue waits, and configurable transport/endpoints.
