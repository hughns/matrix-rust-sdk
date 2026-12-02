The QR code login messages sent over the MSC4388 variant of the secure channel
now follow the latest revision of MSC4108: the login protocol and failure reason
identifiers have the `m.` prefix, e.g. `m.device_authorization_grant` and
`m.user_cancelled`, and the `m.login.secrets` message keys the secrets by their
secret storage identifiers, with the details of the key backup in a separate
`backup` object. The messages sent over the MSC4108 variant are unchanged.
`LoginProtocolType` and `LoginFailureReason` now use the identifiers with the
`m.` prefix as their string representation.
