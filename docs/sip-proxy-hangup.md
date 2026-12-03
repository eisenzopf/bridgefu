# Return SIP hangup over a trusted proxy connection

This configuration is an **unreleased Bridgefu change**. Published Bridgefu
0.9.3 uses crates.io rvoip 0.5.1 and does not expose this setting. The separate
dependency-upgrade commit uses the published 0.5.2 crates.

rvoip already supports sending an in-dialog BYE over the TLS connection on
which a trusted proxy delivered the call. The option is deliberately off by
default. Without it, ordinary SIP routing can open a new connection to the
proxy's Record-Route address. That may fail when the provider expects the
existing connection or advertises an IP address that its certificate does not
cover. Enabling this option does not disable certificate or admission checks.

## Using the Vapi–Connect recipes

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
