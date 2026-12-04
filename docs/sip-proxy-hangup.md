# Return SIP hangup over a trusted proxy connection

This configuration is available in **Bridgefu 0.9.4 and later**, using crates.io
rvoip 0.5.2. Bridgefu 0.9.3 uses rvoip 0.5.1 and does not expose these settings.
The [release notes](release-0.9.4.md) distinguish the gateway fix from the still-open
Vapi original-caller BYE issue, SIP-289.

Both rvoip 0.5.1 and 0.5.2 already support reuse of an accepted TLS connection.
Bridgefu must expose the appropriate explicit option for the provider's SIP
routing shape. The live diagnostic transfer used a direct SIPS Contact with no
Record-Route; the proxy policy does not apply to that call shape. Upgrading to
0.5.2 or configuring only the proxy policy did not fix its BYE delivery.

Without retained-flow configuration, ordinary SIP routing can open a new
connection to the Contact or Record-Route address. That may fail when the
provider expects the existing connection or advertises an IP its certificate
does not cover. Neither option disables TLS certificate verification.

## Direct SIPS contact, without Record-Route

In your private Vapi–Connect recipe settings, explicitly enable:

```json
"sip_allow_tls_contact_on_sips": true
```

Render and install the recipe again. The generated configuration contains:

```yaml
generic_bridge:
  sip:
    allow_tls_contact_on_sips: true
```

The default is `false`. This existing rvoip compatibility option accepts an
explicit `sip:...;transport=tls` Contact on a SIPS dialog over observed TLS. It
also retains the direct peer's TLS flow for an ordinary SIPS Contact. Reuse
requires a Contact IP matching the connected peer, no Record-Route or Route,
and an unchanged remote target. A closed flow fails instead of silently
reconnecting. The gateway's normal caller admission still applies.

This option is separate from the per-principal proxy policy below. Neither is
copied into isolated outbound SIP profiles. Run the
[Connect-originated hangup case](../examples/vapi-amazon-connect/tests/DTMF.md)
and check [the live findings](../examples/vapi-amazon-connect/tests/HANGUP-RESULTS.md)
before treating a configuration as qualified.

## Record-routing proxy, using the Vapi–Connect recipes

1. Obtain your provider's logical TLS proxy IP and port from its SIP
   **Record-Route**, and verify that its IP is within your trusted
   `signaling_cidrs`. Use the advertised listener port, not the ephemeral source
   port of the incoming TCP connection. Do not guess these values from a media
   candidate or an RTP address.
2. In your private recipe settings file, configure each approved endpoint:

   ```json
   "sip_tls_proxy_endpoints": ["192.0.2.12:5061", "192.0.2.13:5061"]
   ```

   These are documentation addresses. Replace them with your own provider's
   endpoints. `[]` is the default and keeps ordinary routing.
3. Render your [SIP-header](../examples/vapi-amazon-connect/sip-headers/README.md)
   or [correlation-ID](../examples/vapi-amazon-connect/correlation-id/README.md)
   recipe again and install its generated Bridgefu configuration. The renderer
   supplies the matching recipe identity automatically. Review the generated
   `generic_bridge.sip.tls_proxy_flow_policies` section before restarting.
4. Run the [Connect-originated hangup case](../examples/vapi-amazon-connect/tests/DTMF.md).
   Require a successful BYE response at Bridgefu, an inbound BYE at the caller
   through Vapi, WebRTC peer closure, and released call capacity. A closed
   Connect contact alone does not prove SIP hangup reached the caller.

## Configuring a custom SIP integration

You can configure the underlying policy directly. Every identity and endpoint
is customer configurable:

```yaml
generic_bridge:
  sip:
    tls_proxy_flow_policies:
      - issuer: YOUR_AUTHENTICATION_ISSUER
        tenant: YOUR_TENANT
        subject: YOUR_PROXY_PRINCIPAL
        proxy_endpoint: 192.0.2.12:5061
```

The identity must match the authenticated principal of the initial INVITE.
The proxy IP must match its incoming TLS connection, and the first Record-Route
must be a loose TLS route to the exact configured IP and port. Reuse is bound
to that dialog and its original next hop. An untrusted peer, a changed route,
or another dialog cannot borrow the connection. Bridgefu does not copy inbound
proxy policies into its isolated outbound SIP profiles.

If the original connection closes, the default is to fail. An optional
`renewal_authority` can name the provider's certificate-verified DNS authority
for a replacement connection to the same configured endpoint. Configure it
only when the provider supports that behavior; the recipe renderer leaves it
unset. Never substitute disabled TLS verification.

This setting concerns SIP signaling only. TURN, `ice_servers`, DTMF transport,
header mappings, and media-security settings are independent.

## Existing upstream coverage

rvoip's [TLS proxy-flow tests](https://github.com/eisenzopf/rvoip/blob/v0.5.2/crates/sip/rvoip-sip/tests/tls_proxy_flow_reuse.rs)
cover BYE on each dialog's original connection, re-INVITE, identity mismatch,
closed-flow rejection, explicit certificate-verified renewal, and outbound
connection retention. The live Bridgefu result must still be checked separately;
those local tests do not qualify a particular provider deployment.
