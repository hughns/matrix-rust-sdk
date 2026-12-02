The QR code login messages sent over the MSC4388 variant of the secure channel
now follow the latest revision of MSC4108: the login protocol and failure reason
identifiers have the `m.` prefix, e.g. `m.device_authorization_grant` and
`m.user_cancelled`, and the `m.login.secrets` message keys the secrets by their
secret storage identifiers, with the details of the key backup in a separate
`backup` object. The messages sent over the MSC4108 variant are unchanged.
`LoginProtocolType` and `LoginFailureReason` now use the identifiers with the
`m.` prefix as their string representation.

`QrAuthMessage` no longer depends on the variant of the secure channel, which
converts it to and from the wire format of its variant, so it no longer
implements `Serialize` and `Deserialize`:

- `QrAuthMessage::LoginProtocols` has the `protocols` and `base_url` fields
  directly, and `LoginProtocolsMessage` was removed.
- `LoginProtocolData::Msc4108DeviceAuthorizationGrant` and
  `LoginProtocolData::Msc4388DeviceAuthorizationGrant` were merged into
  `LoginProtocolData::DeviceAuthorizationGrant`, `LoginProtocolData` no longer
  implements `Serialize` and `Deserialize`, and `LoginProtocolData::new()`
  expects the data of the device authorization grant next to the protocol, like
  in the MSC4388 variant.
