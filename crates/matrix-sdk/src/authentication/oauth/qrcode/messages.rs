// Copyright 2024 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use matrix_sdk_base::crypto::types::SecretsBundle;
use matrix_sdk_common::deserialized_responses::PrivOwnedStr;
use oauth2::{
    EndUserVerificationUrl, StandardDeviceAuthorizationResponse, VerificationUriComplete,
};
use ruma::serde::{JsonObject, StringEnum};
use serde::{Deserialize, Serialize};
use url::Url;
use vodozemac::Curve25519PublicKey;

#[cfg(doc)]
use super::QRCodeLoginError::SecureChannel;
use super::secure_channel::ChannelVariant;

/// Messages that will be exchanged over the [`SecureChannel`] to log in a new
/// device using a QR code.
///
/// This type doesn't depend on the variant of the secure channel. Each variant
/// has its own wire format, and the secure channel converts the messages to and
/// from the wire format of its variant:
///
/// - The MSC4108 variant uses identifiers without the `m.` prefix for the login
///   protocols and the failure reasons, sends the homeserver URL in the
///   `homeserver` field of the `m.login.protocols` message, nests the data of
///   the device authorization grant in the `m.login.protocol` message, and uses
///   its own layout for the `m.login.secrets` message.
/// - The MSC4388 variant uses namespaced identifiers, sends the homeserver URL
///   in the `base_url` field of the `m.login.protocols` message, puts the data
///   of the device authorization grant next to the `protocol` field of the
///   `m.login.protocol` message, and uses the secret storage identifiers for
///   the secrets of the `m.login.secrets` message.
#[derive(Debug)]
pub enum QrAuthMessage {
    /// Message declaring the available protocols for sign in. Sent by the
    /// existing device.
    LoginProtocols {
        /// The login protocols the existing device supports.
        protocols: Vec<LoginProtocolType>,
        /// The base URL of the homeserver we're going to log in to.
        base_url: Url,
    },

    /// Message declaring which protocols from the previous `m.login.protocols`
    /// message the new device has picked. Sent by the new device.
    LoginProtocol {
        /// The protocol the new device has picked, along with the data specific
        /// to that protocol.
        protocol: LoginProtocolData,
        /// The device ID the new device will be using.
        device_id: String,
    },

    /// Message declaring that the protocol in the previous `m.login.protocol`
    /// message was accepted. Sent by the existing device.
    LoginProtocolAccepted,

    /// Message that informs the existing device that it successfully obtained
    /// an access token from the OAuth 2.0 server. Sent by the new device.
    LoginSuccess,

    /// Message that informs the existing device that the OAuth 2.0 server has
    /// declined to give us an access token, i.e. because the user declined the
    /// log in. Sent by the new device.
    LoginDeclined,

    /// Message signaling that a failure happened during the login. Can be sent
    /// by either device.
    LoginFailure {
        /// The claimed reason for the login failure.
        reason: LoginFailureReason,
        /// The homeserver the new device should use, optionally sent by the
        /// existing device so the user doesn't have to type it in.
        ///
        /// The MSC defines this as a server name, but older implementations
        /// send a homeserver URL, so both are accepted as is. Either form can
        /// be passed to [`ClientBuilder::server_name_or_homeserver_url()`].
        ///
        /// [`ClientBuilder::server_name_or_homeserver_url()`]: crate::ClientBuilder::server_name_or_homeserver_url
        homeserver: Option<String>,
    },

    /// Message containing end-to-end encryption related secrets, the new device
    /// can use these secrets to mark itself as verified, connect to a room key
    /// backup, and login other devices via a QR login. Sent by the existing
    /// device.
    LoginSecrets(SecretsBundle),
}

impl QrAuthMessage {
    /// Create a new [`QrAuthMessage::LoginProtocol`] message with the
    /// [`LoginProtocolType::DeviceAuthorizationGrant`] protocol type.
    pub(super) fn authorization_grant_login_protocol(
        device_authorization_grant: AuthorizationGrant,
        device_id: Curve25519PublicKey,
    ) -> QrAuthMessage {
        QrAuthMessage::LoginProtocol {
            device_id: device_id.to_base64(),
            protocol: LoginProtocolData::DeviceAuthorizationGrant(device_authorization_grant),
        }
    }

    /// Serialize this message using the wire format of the given channel
    /// variant.
    pub(super) fn into_json(self, channel_variant: ChannelVariant) -> serde_json::Result<String> {
        match channel_variant {
            ChannelVariant::Msc4108 => serde_json::to_string(&msc4108::QrAuthMessage::from(self)),
            #[cfg(feature = "unstable-msc4388")]
            ChannelVariant::Msc4388 => serde_json::to_string(&msc4388::QrAuthMessage::from(self)),
        }
    }

    /// Deserialize a message using the wire format of the given channel
    /// variant.
    pub(super) fn from_json(
        json: &str,
        channel_variant: ChannelVariant,
    ) -> serde_json::Result<Self> {
        match channel_variant {
            ChannelVariant::Msc4108 => {
                serde_json::from_str::<msc4108::QrAuthMessage>(json).map(Into::into)
            }
            #[cfg(feature = "unstable-msc4388")]
            ChannelVariant::Msc4388 => {
                serde_json::from_str::<msc4388::QrAuthMessage>(json).map(Into::into)
            }
        }
    }
}

/// The login protocol the new device has picked in a
/// [`QrAuthMessage::LoginProtocol`] message, along with the data specific to
/// that protocol.
///
/// Like other known message types, a known protocol only keeps the fields it
/// knows about, while an [`UnknownLoginProtocol`] keeps all the fields, as we
/// don't know which ones are relevant.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum LoginProtocolData {
    /// The device authorization grant login protocol.
    ///
    /// Contains the device authorization grant the OAuth 2.0 server has given
    /// to the new device, with the URL the existing device should use to
    /// confirm the log in.
    DeviceAuthorizationGrant(AuthorizationGrant),
    /// An unknown and unsupported login protocol.
    Unknown(UnknownLoginProtocol),
}

impl LoginProtocolData {
    /// Create a new [`LoginProtocolData`] from the given login protocol and its
    /// data.
    ///
    /// The `data` contains the fields of the [`QrAuthMessage::LoginProtocol`]
    /// message other than `type`, `protocol` and `device_id`, as sent over the
    /// MSC4388 variant of the secure channel. If the protocol is a known one,
    /// the data is deserialized into the corresponding variant and only the
    /// fields that protocol knows about are kept. Otherwise a
    /// [`LoginProtocolData::Unknown`] is created, which keeps all the fields
    /// verbatim.
    ///
    /// Returns an error if the protocol is a known one and the data is not
    /// valid for it, or if the protocol is unknown and the data contains one
    /// of the `type`, `protocol` or `device_id` fields, as they would clash
    /// with the fields of the message when serialized.
    pub fn new(protocol: LoginProtocolType, data: JsonObject) -> Result<Self, serde_json::Error> {
        match protocol {
            LoginProtocolType::DeviceAuthorizationGrant => Ok(Self::DeviceAuthorizationGrant(
                serde_json::from_value(data.into()).map_err(invalid_device_authorization_grant)?,
            )),
            protocol => Self::unknown(protocol, data),
        }
    }

    /// Create a new [`LoginProtocolData::Unknown`] from the given protocol and
    /// data.
    fn unknown(protocol: LoginProtocolType, data: JsonObject) -> Result<Self, serde_json::Error> {
        // The fields of an unknown protocol are serialized next to the
        // fields of the message, so they must not clash with them.
        const RESERVED_FIELDS: &[&str] = &["type", "protocol", "device_id"];

        if let Some(field) = RESERVED_FIELDS.iter().find(|field| data.contains_key(**field)) {
            return Err(serde::de::Error::custom(format_args!(
                "the `{field}` field is reserved and can't be part of the login protocol data"
            )));
        }

        Ok(Self::Unknown(UnknownLoginProtocol { protocol, other: data }))
    }

    /// Get the login protocol.
    pub fn protocol(&self) -> LoginProtocolType {
        match self {
            Self::DeviceAuthorizationGrant(_) => LoginProtocolType::DeviceAuthorizationGrant,
            Self::Unknown(c) => c.protocol.clone(),
        }
    }
}

/// An unknown and unsupported login protocol of a
/// [`QrAuthMessage::LoginProtocol`] message.
#[derive(Debug, Clone)]
pub struct UnknownLoginProtocol {
    /// The name of the unknown login protocol.
    protocol: LoginProtocolType,

    /// The other data of the unknown login protocol.
    other: JsonObject,
}

impl UnknownLoginProtocol {
    /// Get the name of the unknown login protocol.
    pub fn protocol(&self) -> &LoginProtocolType {
        &self.protocol
    }

    /// Get the data of the unknown login protocol, i.e. the fields of the
    /// [`QrAuthMessage::LoginProtocol`] message other than `type`, `protocol`
    /// and `device_id`.
    pub fn data(&self) -> &JsonObject {
        &self.other
    }
}

fn invalid_device_authorization_grant(error: serde_json::Error) -> serde_json::Error {
    serde::de::Error::custom(format_args!("invalid device_authorization_grant: {error}"))
}

/// Helper to deserialize the protocol and the other fields of a login
/// protocol.
#[derive(Deserialize)]
struct LoginProtocolDataHelper {
    protocol: String,
    #[serde(flatten)]
    other: JsonObject,
}

/// Helper to serialize the protocol and the other fields of a login protocol.
#[derive(Serialize)]
struct LoginProtocolDataSerHelper<'a, T: Serialize> {
    protocol: &'a str,
    #[serde(flatten)]
    data: &'a T,
}

impl From<&StandardDeviceAuthorizationResponse> for AuthorizationGrant {
    fn from(value: &StandardDeviceAuthorizationResponse) -> Self {
        Self {
            verification_uri: value.verification_uri().clone(),
            verification_uri_complete: value.verification_uri_complete().cloned(),
        }
    }
}

/// Data for the device authorization grant login protocol.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationGrant {
    /// The verification URL the user should open to log the new device in.
    pub verification_uri: EndUserVerificationUrl,

    /// The verification URL, with the user code pre-filled, which the user
    /// should open to log the new device in. If this URL is available, the user
    /// should be presented with it instead of the one in the
    /// [`AuthorizationGrant::verification_uri`] field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_uri_complete: Option<VerificationUriComplete>,
}

/// Reasons why the login might have failed.
///
/// The MSC4108 variant of the secure channel uses these identifiers without the
/// `m.` prefix.
#[derive(Clone, StringEnum)]
#[ruma_enum(rename_all(prefix = "m.", rule = "snake_case"))]
pub enum LoginFailureReason {
    /// The Device Authorization Grant expired.
    AuthorizationExpired,
    /// The device ID specified by the new device already exists in the
    /// homeserver provided device list.
    DeviceAlreadyExists,
    /// The new device is not present in the device list as returned by the
    /// homeserver.
    DeviceNotFound,
    /// Sent by either device to indicate that they received a message of a type
    /// that they weren't expecting.
    UnexpectedMessageReceived,
    /// Sent by a device where no suitable protocol is available or the
    /// requested protocol requested is not supported.
    UnsupportedProtocol,
    /// Sent by either new or existing device to indicate that the user has
    /// cancelled the login.
    UserCancelled,
    #[doc(hidden)]
    _Custom(PrivOwnedStr),
}

/// Enum containing known login protocol types.
///
/// The MSC4108 variant of the secure channel uses these identifiers without the
/// `m.` prefix.
#[derive(Clone, StringEnum)]
#[ruma_enum(rename_all(prefix = "m.", rule = "snake_case"))]
pub enum LoginProtocolType {
    /// The `m.device_authorization_grant` login protocol type.
    DeviceAuthorizationGrant,
    #[doc(hidden)]
    _Custom(PrivOwnedStr),
}

/// The wire format of the messages exchanged over the MSC4108 variant of the
/// secure channel.
mod msc4108 {
    use matrix_sdk_base::crypto::types::SecretsBundle;
    use matrix_sdk_common::deserialized_responses::PrivOwnedStr;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use url::Url;

    use super::{
        AuthorizationGrant, LoginFailureReason, LoginProtocolDataHelper,
        LoginProtocolDataSerHelper, LoginProtocolType, invalid_device_authorization_grant,
    };

    /// The identifier of the device authorization grant login protocol, which
    /// is also the name of the field containing its data.
    const DEVICE_AUTHORIZATION_GRANT: &str = "device_authorization_grant";

    // The variants mirror the ones of `super::QrAuthMessage`.
    #[allow(clippy::enum_variant_names)]
    #[derive(Serialize, Deserialize)]
    #[serde(tag = "type")]
    pub(super) enum QrAuthMessage {
        #[serde(rename = "m.login.protocols")]
        LoginProtocols {
            #[serde(with = "login_protocol_types")]
            protocols: Vec<LoginProtocolType>,
            /// The homeserver we're going to log in to.
            ///
            /// Note: this doesn't match the MSC which says that it is a server
            /// name not a full URL. This is an implementation mistake in the
            /// first version of the QR code login support.
            homeserver: Url,
        },

        #[serde(rename = "m.login.protocol")]
        LoginProtocol {
            #[serde(flatten)]
            protocol: LoginProtocolData,
            device_id: String,
        },

        #[serde(rename = "m.login.protocol_accepted")]
        LoginProtocolAccepted,

        #[serde(rename = "m.login.success")]
        LoginSuccess,

        #[serde(rename = "m.login.declined")]
        LoginDeclined,

        #[serde(rename = "m.login.failure")]
        LoginFailure {
            #[serde(with = "login_failure_reason")]
            reason: LoginFailureReason,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            homeserver: Option<String>,
        },

        #[serde(rename = "m.login.secrets")]
        LoginSecrets(SecretsBundle),
    }

    impl From<super::QrAuthMessage> for QrAuthMessage {
        fn from(message: super::QrAuthMessage) -> Self {
            match message {
                super::QrAuthMessage::LoginProtocols { protocols, base_url } => {
                    Self::LoginProtocols { protocols, homeserver: base_url }
                }
                super::QrAuthMessage::LoginProtocol { protocol, device_id } => {
                    Self::LoginProtocol { protocol: LoginProtocolData(protocol), device_id }
                }
                super::QrAuthMessage::LoginProtocolAccepted => Self::LoginProtocolAccepted,
                super::QrAuthMessage::LoginSuccess => Self::LoginSuccess,
                super::QrAuthMessage::LoginDeclined => Self::LoginDeclined,
                super::QrAuthMessage::LoginFailure { reason, homeserver } => {
                    Self::LoginFailure { reason, homeserver }
                }
                super::QrAuthMessage::LoginSecrets(bundle) => Self::LoginSecrets(bundle),
            }
        }
    }

    impl From<QrAuthMessage> for super::QrAuthMessage {
        fn from(message: QrAuthMessage) -> Self {
            match message {
                QrAuthMessage::LoginProtocols { protocols, homeserver } => {
                    Self::LoginProtocols { protocols, base_url: homeserver }
                }
                QrAuthMessage::LoginProtocol { protocol, device_id } => {
                    Self::LoginProtocol { protocol: protocol.0, device_id }
                }
                QrAuthMessage::LoginProtocolAccepted => Self::LoginProtocolAccepted,
                QrAuthMessage::LoginSuccess => Self::LoginSuccess,
                QrAuthMessage::LoginDeclined => Self::LoginDeclined,
                QrAuthMessage::LoginFailure { reason, homeserver } => {
                    Self::LoginFailure { reason, homeserver }
                }
                QrAuthMessage::LoginSecrets(bundle) => Self::LoginSecrets(bundle),
            }
        }
    }

    /// The login protocol of a `m.login.protocol` message.
    ///
    /// The data of the device authorization grant is nested in a field named
    /// after the protocol, while the data of an unknown protocol is next to
    /// the `protocol` field.
    pub(super) struct LoginProtocolData(super::LoginProtocolData);

    /// Helper to serialize the nested data of the device authorization grant.
    #[derive(Serialize)]
    struct DeviceAuthorizationGrantSerHelper<'a> {
        device_authorization_grant: &'a AuthorizationGrant,
    }

    impl Serialize for LoginProtocolData {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            match &self.0 {
                super::LoginProtocolData::DeviceAuthorizationGrant(device_authorization_grant) => {
                    LoginProtocolDataSerHelper {
                        protocol: DEVICE_AUTHORIZATION_GRANT,
                        data: &DeviceAuthorizationGrantSerHelper { device_authorization_grant },
                    }
                    .serialize(serializer)
                }
                super::LoginProtocolData::Unknown(c) => LoginProtocolDataSerHelper {
                    protocol: login_protocol_type_as_str(&c.protocol),
                    data: &c.other,
                }
                .serialize(serializer),
            }
        }
    }

    impl<'de> Deserialize<'de> for LoginProtocolData {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let LoginProtocolDataHelper { protocol, mut other } =
                LoginProtocolDataHelper::deserialize(deserializer)?;

            let protocol = match login_protocol_type_from_str(&protocol) {
                LoginProtocolType::DeviceAuthorizationGrant => {
                    let device_authorization_grant =
                        other.remove(DEVICE_AUTHORIZATION_GRANT).ok_or_else(|| {
                            serde::de::Error::missing_field(DEVICE_AUTHORIZATION_GRANT)
                        })?;

                    super::LoginProtocolData::DeviceAuthorizationGrant(
                        serde_json::from_value(device_authorization_grant)
                            .map_err(invalid_device_authorization_grant)
                            .map_err(serde::de::Error::custom)?,
                    )
                }
                protocol => super::LoginProtocolData::unknown(protocol, other)
                    .map_err(serde::de::Error::custom)?,
            };

            Ok(Self(protocol))
        }
    }

    /// Get the identifier used for the given login protocol.
    fn login_protocol_type_as_str(protocol: &LoginProtocolType) -> &str {
        match protocol {
            LoginProtocolType::DeviceAuthorizationGrant => DEVICE_AUTHORIZATION_GRANT,
            LoginProtocolType::_Custom(_) => protocol.as_str(),
        }
    }

    /// Get the login protocol for the given identifier.
    ///
    /// The namespaced identifiers are unknown to this variant.
    fn login_protocol_type_from_str(protocol: &str) -> LoginProtocolType {
        match protocol {
            DEVICE_AUTHORIZATION_GRANT => LoginProtocolType::DeviceAuthorizationGrant,
            _ => LoginProtocolType::_Custom(PrivOwnedStr(protocol.into())),
        }
    }

    /// (De)serialize a list of login protocols.
    mod login_protocol_types {
        use super::*;

        pub(in super::super) fn serialize<S: Serializer>(
            protocols: &[LoginProtocolType],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.collect_seq(protocols.iter().map(login_protocol_type_as_str))
        }

        pub(in super::super) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<LoginProtocolType>, D::Error> {
            let protocols = Vec::<String>::deserialize(deserializer)?;
            Ok(protocols.iter().map(|protocol| login_protocol_type_from_str(protocol)).collect())
        }
    }

    /// (De)serialize a failure reason.
    ///
    /// The namespaced identifiers are unknown to this variant.
    mod login_failure_reason {
        use super::*;

        pub(in super::super) fn serialize<S: Serializer>(
            reason: &LoginFailureReason,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(match reason {
                LoginFailureReason::AuthorizationExpired => "authorization_expired",
                LoginFailureReason::DeviceAlreadyExists => "device_already_exists",
                LoginFailureReason::DeviceNotFound => "device_not_found",
                LoginFailureReason::UnexpectedMessageReceived => "unexpected_message_received",
                LoginFailureReason::UnsupportedProtocol => "unsupported_protocol",
                LoginFailureReason::UserCancelled => "user_cancelled",
                LoginFailureReason::_Custom(_) => reason.as_str(),
            })
        }

        pub(in super::super) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<LoginFailureReason, D::Error> {
            let reason = String::deserialize(deserializer)?;

            Ok(match reason.as_str() {
                "authorization_expired" => LoginFailureReason::AuthorizationExpired,
                "device_already_exists" => LoginFailureReason::DeviceAlreadyExists,
                "device_not_found" => LoginFailureReason::DeviceNotFound,
                "unexpected_message_received" => LoginFailureReason::UnexpectedMessageReceived,
                "unsupported_protocol" => LoginFailureReason::UnsupportedProtocol,
                "user_cancelled" => LoginFailureReason::UserCancelled,
                _ => LoginFailureReason::_Custom(PrivOwnedStr(reason.into())),
            })
        }
    }
}

/// The wire format of the messages exchanged over the MSC4388 variant of the
/// secure channel.
#[cfg(feature = "unstable-msc4388")]
mod msc4388 {
    use matrix_sdk_base::crypto::types::SecretsBundle;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use url::Url;

    use super::{
        LoginFailureReason, LoginProtocolDataHelper, LoginProtocolDataSerHelper, LoginProtocolType,
        login_secrets,
    };

    // The variants mirror the ones of `super::QrAuthMessage`.
    #[allow(clippy::enum_variant_names)]
    #[derive(Serialize, Deserialize)]
    #[serde(tag = "type")]
    pub(super) enum QrAuthMessage {
        #[serde(rename = "m.login.protocols")]
        LoginProtocols { protocols: Vec<LoginProtocolType>, base_url: Url },

        #[serde(rename = "m.login.protocol")]
        LoginProtocol {
            #[serde(flatten)]
            protocol: LoginProtocolData,
            device_id: String,
        },

        #[serde(rename = "m.login.protocol_accepted")]
        LoginProtocolAccepted,

        #[serde(rename = "m.login.success")]
        LoginSuccess,

        #[serde(rename = "m.login.declined")]
        LoginDeclined,

        #[serde(rename = "m.login.failure")]
        LoginFailure {
            reason: LoginFailureReason,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            homeserver: Option<String>,
        },

        #[serde(rename = "m.login.secrets")]
        LoginSecrets(#[serde(with = "login_secrets")] SecretsBundle),
    }

    impl From<super::QrAuthMessage> for QrAuthMessage {
        fn from(message: super::QrAuthMessage) -> Self {
            match message {
                super::QrAuthMessage::LoginProtocols { protocols, base_url } => {
                    Self::LoginProtocols { protocols, base_url }
                }
                super::QrAuthMessage::LoginProtocol { protocol, device_id } => {
                    Self::LoginProtocol { protocol: LoginProtocolData(protocol), device_id }
                }
                super::QrAuthMessage::LoginProtocolAccepted => Self::LoginProtocolAccepted,
                super::QrAuthMessage::LoginSuccess => Self::LoginSuccess,
                super::QrAuthMessage::LoginDeclined => Self::LoginDeclined,
                super::QrAuthMessage::LoginFailure { reason, homeserver } => {
                    Self::LoginFailure { reason, homeserver }
                }
                super::QrAuthMessage::LoginSecrets(bundle) => Self::LoginSecrets(bundle),
            }
        }
    }

    impl From<QrAuthMessage> for super::QrAuthMessage {
        fn from(message: QrAuthMessage) -> Self {
            match message {
                QrAuthMessage::LoginProtocols { protocols, base_url } => {
                    Self::LoginProtocols { protocols, base_url }
                }
                QrAuthMessage::LoginProtocol { protocol, device_id } => {
                    Self::LoginProtocol { protocol: protocol.0, device_id }
                }
                QrAuthMessage::LoginProtocolAccepted => Self::LoginProtocolAccepted,
                QrAuthMessage::LoginSuccess => Self::LoginSuccess,
                QrAuthMessage::LoginDeclined => Self::LoginDeclined,
                QrAuthMessage::LoginFailure { reason, homeserver } => {
                    Self::LoginFailure { reason, homeserver }
                }
                QrAuthMessage::LoginSecrets(bundle) => Self::LoginSecrets(bundle),
            }
        }
    }

    /// The login protocol of a `m.login.protocol` message.
    ///
    /// The data of the protocol is next to the `protocol` field.
    pub(super) struct LoginProtocolData(super::LoginProtocolData);

    impl Serialize for LoginProtocolData {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            match &self.0 {
                super::LoginProtocolData::DeviceAuthorizationGrant(device_authorization_grant) => {
                    LoginProtocolDataSerHelper {
                        protocol: LoginProtocolType::DeviceAuthorizationGrant.as_str(),
                        data: device_authorization_grant,
                    }
                    .serialize(serializer)
                }
                super::LoginProtocolData::Unknown(c) => {
                    LoginProtocolDataSerHelper { protocol: c.protocol.as_str(), data: &c.other }
                        .serialize(serializer)
                }
            }
        }
    }

    impl<'de> Deserialize<'de> for LoginProtocolData {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let LoginProtocolDataHelper { protocol, other } =
                LoginProtocolDataHelper::deserialize(deserializer)?;

            super::LoginProtocolData::new(protocol.into(), other)
                .map(Self)
                .map_err(serde::de::Error::custom)
        }
    }
}

/// (De)serialize the secrets of the `m.login.secrets` message, as sent over
/// the MSC4388 variant of the secure channel.
///
/// The secrets are keyed by the identifiers used for them in secret storage,
/// and the details of the server-side key backup are in a separate `backup`
/// object.
#[cfg(feature = "unstable-msc4388")]
mod login_secrets {
    use matrix_sdk_base::crypto::{
        store::types::BackupDecryptionKey,
        types::{
            BackupSecrets, CrossSigningSecrets, MegolmBackupV1Curve25519AesSha2Secrets,
            SecretsBundle,
        },
    };
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
    use zeroize::Zeroizing;

    const MEGOLM_BACKUP_V1_CURVE25519_AES_SHA2: &str = "m.megolm_backup.v1.curve25519-aes-sha2";

    #[derive(Serialize)]
    struct LoginSecretsRef<'a> {
        secrets: SecretsRef<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        backup: Option<BackupRef<'a>>,
    }

    #[derive(Serialize)]
    struct SecretsRef<'a> {
        #[serde(rename = "m.cross_signing.master")]
        master: &'a str,
        #[serde(rename = "m.cross_signing.self_signing")]
        self_signing: &'a str,
        #[serde(rename = "m.cross_signing.user_signing")]
        user_signing: &'a str,
        #[serde(rename = "m.megolm_backup.v1", skip_serializing_if = "Option::is_none")]
        megolm_backup_v1: Option<&'a str>,
    }

    #[derive(Serialize)]
    struct BackupRef<'a> {
        algorithm: &'a str,
        version: &'a str,
    }

    #[derive(Deserialize)]
    struct LoginSecrets {
        secrets: Secrets,
        #[serde(default)]
        backup: Option<Backup>,
    }

    #[derive(Deserialize)]
    struct Secrets {
        #[serde(rename = "m.cross_signing.master")]
        master: String,
        #[serde(rename = "m.cross_signing.self_signing")]
        self_signing: String,
        #[serde(rename = "m.cross_signing.user_signing")]
        user_signing: String,
        #[serde(rename = "m.megolm_backup.v1", default)]
        megolm_backup_v1: Option<String>,
    }

    #[derive(Deserialize)]
    struct Backup {
        algorithm: String,
        version: String,
    }

    pub(super) fn serialize<S: Serializer>(
        bundle: &SecretsBundle,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let (megolm_backup_v1, backup) = match &bundle.backup {
            Some(BackupSecrets::MegolmBackupV1Curve25519AesSha2(backup)) => (
                Some(Zeroizing::new(backup.key.to_base64())),
                Some(BackupRef {
                    algorithm: MEGOLM_BACKUP_V1_CURVE25519_AES_SHA2,
                    version: &backup.backup_version,
                }),
            ),
            None => (None, None),
        };

        LoginSecretsRef {
            secrets: SecretsRef {
                master: &bundle.cross_signing.master_key,
                self_signing: &bundle.cross_signing.self_signing_key,
                user_signing: &bundle.cross_signing.user_signing_key,
                megolm_backup_v1: megolm_backup_v1.as_deref().map(String::as_str),
            },
            backup,
        }
        .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<SecretsBundle, D::Error> {
        let LoginSecrets { secrets, backup } = LoginSecrets::deserialize(deserializer)?;
        let Secrets { master, self_signing, user_signing, megolm_backup_v1 } = secrets;

        // Move the secrets into types that zeroize them on drop straight away,
        // in case we bail out below.
        let cross_signing = CrossSigningSecrets {
            master_key: master,
            self_signing_key: self_signing,
            user_signing_key: user_signing,
        };
        let megolm_backup_v1 = megolm_backup_v1.map(Zeroizing::new);

        // The backup key and the details of the backup must be present
        // together.
        let backup = match (megolm_backup_v1, backup) {
            (Some(key), Some(Backup { algorithm, version })) => {
                if algorithm != MEGOLM_BACKUP_V1_CURVE25519_AES_SHA2 {
                    return Err(de::Error::unknown_variant(
                        &algorithm,
                        &[MEGOLM_BACKUP_V1_CURVE25519_AES_SHA2],
                    ));
                }

                let key = BackupDecryptionKey::from_base64(&key).map_err(de::Error::custom)?;

                Some(BackupSecrets::MegolmBackupV1Curve25519AesSha2(
                    MegolmBackupV1Curve25519AesSha2Secrets { key, backup_version: version },
                ))
            }
            (None, None) => None,
            (Some(_), None) => return Err(de::Error::missing_field("backup")),
            (None, Some(_)) => return Err(de::Error::missing_field("m.megolm_backup.v1")),
        };

        Ok(SecretsBundle { cross_signing, backup })
    }
}

#[cfg(test)]
mod test {
    use matrix_sdk_base::crypto::types::BackupSecrets;
    use serde_json::{Value, json};
    use similar_asserts::assert_eq;
    use strass::assert_let;

    use super::*;

    /// The channel variants, to run a test for each of them.
    const CHANNEL_VARIANTS: &[ChannelVariant] = &[
        ChannelVariant::Msc4108,
        #[cfg(feature = "unstable-msc4388")]
        ChannelVariant::Msc4388,
    ];

    /// Deserialize the given JSON using the wire format of the given channel
    /// variant.
    fn from_value(
        json: &Value,
        channel_variant: ChannelVariant,
    ) -> serde_json::Result<QrAuthMessage> {
        QrAuthMessage::from_json(&json.to_string(), channel_variant)
    }

    /// Serialize the given message using the wire format of the given channel
    /// variant.
    fn to_value(message: QrAuthMessage, channel_variant: ChannelVariant) -> Value {
        serde_json::from_str(&message.into_json(channel_variant).unwrap()).unwrap()
    }

    /// Deserialize the given JSON using the wire format of the given channel
    /// variant, and check that serializing it again gives the same JSON.
    fn assert_round_trip(json: &Value, channel_variant: ChannelVariant) -> QrAuthMessage {
        let serialized = to_value(from_value(json, channel_variant).unwrap(), channel_variant);
        assert_eq!(json, &serialized);

        from_value(json, channel_variant).unwrap()
    }

    fn assert_secrets_bundle(bundle: &SecretsBundle) {
        let SecretsBundle { cross_signing, backup } = bundle;
        assert_eq!(cross_signing.master_key, "rTtSv67XGS6k/rg6/yTG/m573cyFTPFRqluFhQY+hSw");
        assert_eq!(cross_signing.self_signing_key, "4jbPt7jh5D2iyM4U+3IDa+WthgJB87IQN1ATdkau+xk");
        assert_eq!(cross_signing.user_signing_key, "YkFKtkjcsTxF6UAzIIG/l6Nog/G2RigCRfWj3cjNWeM");

        assert_let!(Some(BackupSecrets::MegolmBackupV1Curve25519AesSha2(backup)) = backup);
        assert_eq!(backup.backup_version, "2");
        assert_eq!(&backup.key.to_base64(), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    }

    #[test]
    fn test_protocol_serialization_unknown_protocol() {
        // A future protocol carries its own fields, and no
        // `verification_uri` or `device_authorization_grant` field.
        let json = json!({
            "type": "m.login.protocol",
            "protocol": "org.example.future_protocol",
            "org.example.field": {
                "some": "data"
            },
            "device_id": "ABCDEFGH"
        });

        for &channel_variant in CHANNEL_VARIANTS {
            // The data of the unknown protocol is kept, and no device
            // authorization grant fields are added.
            let message = assert_round_trip(&json, channel_variant);
            assert_let!(
                QrAuthMessage::LoginProtocol {
                    protocol: LoginProtocolData::Unknown(protocol),
                    device_id
                } = &message
            );
            assert_eq!(protocol.protocol().as_str(), "org.example.future_protocol");
            assert_eq!(
                protocol.data(),
                &JsonObject::from_iter([(
                    "org.example.field".to_owned(),
                    json!({ "some": "data" })
                )])
            );
            assert_eq!(device_id, "ABCDEFGH");
        }
    }

    #[test]
    fn test_messages_without_fields() {
        for &channel_variant in CHANNEL_VARIANTS {
            let message =
                assert_round_trip(&json!({ "type": "m.login.protocol_accepted" }), channel_variant);
            assert_let!(QrAuthMessage::LoginProtocolAccepted = message);

            let message = assert_round_trip(&json!({ "type": "m.login.success" }), channel_variant);
            assert_let!(QrAuthMessage::LoginSuccess = message);

            let message =
                assert_round_trip(&json!({ "type": "m.login.declined" }), channel_variant);
            assert_let!(QrAuthMessage::LoginDeclined = message);

            from_value(&json!({ "type": "m.login.bogus" }), channel_variant)
                .expect_err("Unknown messages should be rejected");
        }
    }

    #[test]
    fn test_login_protocol_data_new() {
        let grant = json!({
            "verification_uri": "https://id.matrix.org/device/abcde",
        });

        // A known protocol with valid data gets the corresponding variant.
        let data = LoginProtocolData::new(
            LoginProtocolType::DeviceAuthorizationGrant,
            serde_json::from_value(grant.clone()).unwrap(),
        )
        .unwrap();
        assert_let!(LoginProtocolData::DeviceAuthorizationGrant(device_authorization_grant) = data);
        assert_eq!(
            device_authorization_grant.verification_uri.as_str(),
            "https://id.matrix.org/device/abcde"
        );

        // A known protocol with missing data is an error.
        LoginProtocolData::new(LoginProtocolType::DeviceAuthorizationGrant, JsonObject::new())
            .expect_err("The device authorization grant protocol requires its data");

        // An unknown protocol keeps its data, even if it looks like the data of
        // a known protocol.
        let other = JsonObject::from_iter([("device_authorization_grant".to_owned(), grant)]);
        let data =
            LoginProtocolData::new("org.example.future_protocol".into(), other.clone()).unwrap();
        assert_let!(LoginProtocolData::Unknown(protocol) = data);
        assert_eq!(protocol.protocol().as_str(), "org.example.future_protocol");
        assert_eq!(protocol.data(), &other);

        // The data of an unknown protocol can't contain the fields of the
        // message, as they would be duplicated when serialized.
        for field in ["type", "protocol", "device_id"] {
            let other = JsonObject::from_iter([(field.to_owned(), json!("foo"))]);
            let error = LoginProtocolData::new("org.example.future_protocol".into(), other)
                .expect_err("The reserved fields should be rejected");
            assert!(error.to_string().contains(field), "{error}");
        }

        // A known protocol only keeps the fields it knows about, so the
        // reserved fields can't clash and are dropped like any other field.
        let data = LoginProtocolData::new(
            LoginProtocolType::DeviceAuthorizationGrant,
            JsonObject::from_iter([
                ("verification_uri".to_owned(), json!("https://id.matrix.org/device/abcde")),
                ("type".to_owned(), json!("foo")),
                ("org.example.hint".to_owned(), json!(1)),
            ]),
        )
        .unwrap();
        assert_let!(LoginProtocolData::DeviceAuthorizationGrant(_) = data);
    }

    mod msc_4108 {
        use similar_asserts::assert_eq;

        use super::*;

        const CHANNEL_VARIANT: ChannelVariant = ChannelVariant::Msc4108;

        #[test]
        fn test_protocols_serialization() {
            const HOMESERVER: &str = "https://matrix-client.matrix.org/";

            let json = json!({
                "type": "m.login.protocols",
                "protocols": ["device_authorization_grant"],
                "homeserver": HOMESERVER,
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(QrAuthMessage::LoginProtocols { protocols, base_url } = &message);
            assert_eq!(protocols, &[LoginProtocolType::DeviceAuthorizationGrant]);
            assert_eq!(base_url.as_str(), HOMESERVER);
        }

        #[test]
        fn test_protocols_deserialization_wrong_layout() {
            // The MSC4388 layout is rejected.
            from_value(
                &json!({
                    "type": "m.login.protocols",
                    "protocols": ["device_authorization_grant"],
                    "base_url": "https://matrix-client.matrix.org/",
                }),
                CHANNEL_VARIANT,
            )
            .expect_err("The homeserver field is required");
        }

        #[test]
        fn test_protocols_serialization_namespaced_protocol() {
            // The namespaced identifier of the MSC4388 variant is an unknown
            // protocol.
            let json = json!({
                "type": "m.login.protocols",
                "protocols": ["m.device_authorization_grant"],
                "homeserver": "https://matrix-client.matrix.org/",
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(QrAuthMessage::LoginProtocols { protocols, .. } = &message);
            assert_eq!(protocols.len(), 1);
            assert_let!(LoginProtocolType::_Custom(_) = &protocols[0]);
            assert_eq!(protocols[0].as_str(), "m.device_authorization_grant");
        }

        #[test]
        fn test_protocol_serialization() {
            let json = json!({
                "type": "m.login.protocol",
                "protocol": "device_authorization_grant",
                "device_authorization_grant": {
                    "verification_uri_complete": "https://id.matrix.org/device/abcde",
                    "verification_uri": "https://id.matrix.org/device/abcde?code=ABCDE"
                },
                "device_id": "wjLpTLRqbqBzLs63aYaEv2Boi6cFEbbM/sSRQ2oAKk4"
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(
                QrAuthMessage::LoginProtocol {
                    protocol: LoginProtocolData::DeviceAuthorizationGrant(
                        device_authorization_grant
                    ),
                    device_id,
                } = &message
            );
            assert_eq!(
                device_authorization_grant.verification_uri.as_str(),
                "https://id.matrix.org/device/abcde?code=ABCDE"
            );
            assert_eq!(device_id, "wjLpTLRqbqBzLs63aYaEv2Boi6cFEbbM/sSRQ2oAKk4");
        }

        #[test]
        fn test_protocol_serialization_namespaced_protocol() {
            // The MSC4388 layout uses a protocol identifier that is unknown to
            // the MSC4108 variant, so it's kept as an unknown protocol.
            let json = json!({
                "type": "m.login.protocol",
                "protocol": "m.device_authorization_grant",
                "verification_uri": "https://id.matrix.org/device/abcde",
                "device_id": "ABCDEFGH"
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(
                QrAuthMessage::LoginProtocol {
                    protocol: LoginProtocolData::Unknown(protocol),
                    ..
                } = &message
            );
            assert_eq!(protocol.protocol().as_str(), "m.device_authorization_grant");
        }

        #[test]
        fn test_protocol_deserialization_missing_device_authorization_grant() {
            let error = from_value(
                &json!({
                    "type": "m.login.protocol",
                    "protocol": "device_authorization_grant",
                    "verification_uri": "https://id.matrix.org/device/abcde",
                    "device_id": "ABCDEFGH"
                }),
                CHANNEL_VARIANT,
            )
            .expect_err(
                "The device authorization grant protocol requires the device authorization grant",
            );
            let error = error.to_string();
            assert!(error.contains("missing field `device_authorization_grant`"), "{error}");
        }

        #[test]
        fn test_protocol_deserialization_invalid_device_authorization_grant() {
            let error = from_value(
                &json!({
                    "type": "m.login.protocol",
                    "protocol": "device_authorization_grant",
                    "device_authorization_grant": {},
                    "device_id": "ABCDEFGH"
                }),
                CHANNEL_VARIANT,
            )
            .expect_err("The device authorization grant requires the verification_uri field");
            let error = error.to_string();
            assert!(error.contains("device_authorization_grant"), "{error}");
            assert!(error.contains("verification_uri"), "{error}");
        }

        #[test]
        fn test_protocol_serialization_drops_unknown_fields_of_known_protocol() {
            let json = json!({
                "type": "m.login.protocol",
                "protocol": "device_authorization_grant",
                "device_authorization_grant": {
                    "verification_uri": "https://id.matrix.org/device/abcde"
                },
                "org.example.hint": "data",
                "device_id": "ABCDEFGH"
            });

            let message = from_value(&json, CHANNEL_VARIANT).unwrap();
            assert_eq!(
                to_value(message, CHANNEL_VARIANT),
                json!({
                    "type": "m.login.protocol",
                    "protocol": "device_authorization_grant",
                    "device_authorization_grant": {
                        "verification_uri": "https://id.matrix.org/device/abcde",
                    },
                    "device_id": "ABCDEFGH"
                })
            );
        }

        #[test]
        fn test_login_failure() {
            let reasons = [
                (LoginFailureReason::AuthorizationExpired, "authorization_expired"),
                (LoginFailureReason::DeviceAlreadyExists, "device_already_exists"),
                (LoginFailureReason::DeviceNotFound, "device_not_found"),
                (LoginFailureReason::UnexpectedMessageReceived, "unexpected_message_received"),
                (LoginFailureReason::UnsupportedProtocol, "unsupported_protocol"),
                (LoginFailureReason::UserCancelled, "user_cancelled"),
                ("org.example.reason".into(), "org.example.reason"),
            ];

            for (reason, msc4108_reason) in reasons {
                let json = json!({
                    "type": "m.login.failure",
                    "reason": msc4108_reason,
                    "homeserver": "matrix.org",
                });

                let message = assert_round_trip(&json, CHANNEL_VARIANT);
                assert_let!(
                    QrAuthMessage::LoginFailure { reason: deserialized_reason, homeserver } =
                        &message
                );
                assert_eq!(deserialized_reason, &reason);
                assert_eq!(homeserver.as_deref(), Some("matrix.org"));
            }

            // A missing homeserver must not be serialized as `null`.
            let message = assert_round_trip(
                &json!({ "type": "m.login.failure", "reason": "user_cancelled" }),
                CHANNEL_VARIANT,
            );
            assert_let!(QrAuthMessage::LoginFailure { homeserver: None, .. } = message);
        }

        #[test]
        fn test_login_failure_namespaced_reason() {
            // The namespaced identifiers of the MSC4388 variant are unknown
            // reasons.
            let message = assert_round_trip(
                &json!({ "type": "m.login.failure", "reason": "m.user_cancelled" }),
                CHANNEL_VARIANT,
            );
            assert_let!(QrAuthMessage::LoginFailure { reason, .. } = &message);
            assert_let!(LoginFailureReason::_Custom(_) = reason);
            assert_eq!(reason.as_str(), "m.user_cancelled");
        }

        #[test]
        fn test_login_secrets() {
            let json = json!({
                "type": "m.login.secrets",
                "cross_signing": {
                    "master_key": "rTtSv67XGS6k/rg6/yTG/m573cyFTPFRqluFhQY+hSw",
                    "self_signing_key": "4jbPt7jh5D2iyM4U+3IDa+WthgJB87IQN1ATdkau+xk",
                    "user_signing_key": "YkFKtkjcsTxF6UAzIIG/l6Nog/G2RigCRfWj3cjNWeM",
                },
                "backup": {
                    "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                    "backup_version": "2",
                    "key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                },
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(QrAuthMessage::LoginSecrets(bundle) = &message);
            assert_secrets_bundle(bundle);
        }
    }

    #[cfg(feature = "unstable-msc4388")]
    mod msc_4388 {
        use similar_asserts::assert_eq;

        use super::*;

        const CHANNEL_VARIANT: ChannelVariant = ChannelVariant::Msc4388;

        #[test]
        fn test_protocols_serialization() {
            const HOMESERVER: &str = "https://matrix-client.matrix.org/";

            let json = json!({
                "type": "m.login.protocols",
                "protocols": ["m.device_authorization_grant"],
                "base_url": HOMESERVER,
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(QrAuthMessage::LoginProtocols { protocols, base_url } = &message);
            assert_eq!(protocols, &[LoginProtocolType::DeviceAuthorizationGrant]);
            assert_eq!(base_url.as_str(), HOMESERVER);
        }

        #[test]
        fn test_protocols_deserialization_wrong_layout() {
            // The MSC4108 layout is rejected.
            from_value(
                &json!({
                    "type": "m.login.protocols",
                    "protocols": ["m.device_authorization_grant"],
                    "homeserver": "https://matrix-client.matrix.org/",
                }),
                CHANNEL_VARIANT,
            )
            .expect_err("The base_url field is required");
        }

        #[test]
        fn test_protocols_serialization_unprefixed_protocol() {
            // The identifier of the MSC4108 variant is an unknown protocol.
            let json = json!({
                "type": "m.login.protocols",
                "protocols": ["device_authorization_grant"],
                "base_url": "https://matrix-client.matrix.org/",
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(QrAuthMessage::LoginProtocols { protocols, .. } = &message);
            assert!(!protocols.contains(&LoginProtocolType::DeviceAuthorizationGrant));
            assert_eq!(protocols[0].as_str(), "device_authorization_grant");
        }

        #[test]
        fn test_protocol_serialization() {
            let json = json!({
                "type": "m.login.protocol",
                "protocol": "m.device_authorization_grant",
                "verification_uri_complete": "https://id.matrix.org/device/abcde",
                "verification_uri": "https://id.matrix.org/device/abcde?code=ABCDE",
                "device_id": "wjLpTLRqbqBzLs63aYaEv2Boi6cFEbbM/sSRQ2oAKk4"
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(
                QrAuthMessage::LoginProtocol {
                    protocol: LoginProtocolData::DeviceAuthorizationGrant(
                        device_authorization_grant
                    ),
                    device_id,
                } = &message
            );
            assert_eq!(
                device_authorization_grant.verification_uri.as_str(),
                "https://id.matrix.org/device/abcde?code=ABCDE"
            );
            assert_eq!(device_id, "wjLpTLRqbqBzLs63aYaEv2Boi6cFEbbM/sSRQ2oAKk4");
        }

        #[test]
        fn test_protocol_serialization_unprefixed_protocol() {
            // The MSC4108 layout uses a protocol identifier that is unknown to
            // the MSC4388 variant, so it's kept as an unknown protocol.
            let json = json!({
                "type": "m.login.protocol",
                "protocol": "device_authorization_grant",
                "device_authorization_grant": {
                    "verification_uri": "https://id.matrix.org/device/abcde"
                },
                "device_id": "ABCDEFGH"
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(
                QrAuthMessage::LoginProtocol {
                    protocol: LoginProtocolData::Unknown(protocol),
                    ..
                } = &message
            );
            assert_eq!(protocol.protocol().as_str(), "device_authorization_grant");
        }

        #[test]
        fn test_protocol_deserialization_missing_device_authorization_grant() {
            let error = from_value(
                &json!({
                    "type": "m.login.protocol",
                    "protocol": "m.device_authorization_grant",
                    "device_id": "ABCDEFGH"
                }),
                CHANNEL_VARIANT,
            )
            .expect_err(
                "The device authorization grant protocol requires the device authorization grant",
            );
            let error = error.to_string();
            assert!(error.contains("device_authorization_grant"), "{error}");
            assert!(error.contains("verification_uri"), "{error}");
        }

        #[test]
        fn test_protocol_serialization_drops_unknown_fields_of_known_protocol() {
            let json = json!({
                "type": "m.login.protocol",
                "protocol": "m.device_authorization_grant",
                "verification_uri": "https://id.matrix.org/device/abcde",
                "org.example.hint": "data",
                "device_id": "ABCDEFGH"
            });

            let message = from_value(&json, CHANNEL_VARIANT).unwrap();
            assert_eq!(
                to_value(message, CHANNEL_VARIANT),
                json!({
                    "type": "m.login.protocol",
                    "protocol": "m.device_authorization_grant",
                    "verification_uri": "https://id.matrix.org/device/abcde",
                    "device_id": "ABCDEFGH"
                })
            );
        }

        #[test]
        fn test_login_failure() {
            let json = json!({
                "type": "m.login.failure",
                "reason": "m.unsupported_protocol",
                "homeserver": "https://matrix-client.matrix.org/"
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(QrAuthMessage::LoginFailure { reason, homeserver } = &message);
            assert_eq!(reason, &LoginFailureReason::UnsupportedProtocol);
            // Older implementations send a URL, which we keep as is.
            assert_eq!(homeserver.as_deref(), Some("https://matrix-client.matrix.org/"));
        }

        #[test]
        fn test_login_failure_with_server_name() {
            // The MSC defines the homeserver as a server name, not a URL.
            let json = json!({
                "type": "m.login.failure",
                "reason": "m.unsupported_protocol",
                "homeserver": "matrix.org"
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(QrAuthMessage::LoginFailure { reason, homeserver } = &message);
            assert_eq!(reason, &LoginFailureReason::UnsupportedProtocol);
            assert_eq!(homeserver.as_deref(), Some("matrix.org"));
        }

        #[test]
        fn test_login_failure_without_homeserver() {
            // A missing homeserver must not be serialized as `null`.
            let json = json!({
                "type": "m.login.failure",
                "reason": "m.user_cancelled",
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(QrAuthMessage::LoginFailure { reason, homeserver } = &message);
            assert_eq!(reason, &LoginFailureReason::UserCancelled);
            assert!(homeserver.is_none());

            // But we accept an explicit `null` from other implementations.
            let message = from_value(
                &json!({
                    "type": "m.login.failure",
                    "reason": "m.user_cancelled",
                    "homeserver": null,
                }),
                CHANNEL_VARIANT,
            )
            .unwrap();
            assert_let!(QrAuthMessage::LoginFailure { homeserver: None, .. } = &message);
        }

        #[test]
        fn test_login_failure_unprefixed_reason() {
            // The identifiers of the MSC4108 variant are unknown reasons.
            let message = assert_round_trip(
                &json!({ "type": "m.login.failure", "reason": "user_cancelled" }),
                CHANNEL_VARIANT,
            );
            assert_let!(QrAuthMessage::LoginFailure { reason, .. } = &message);
            assert_ne!(reason, &LoginFailureReason::UserCancelled);
            assert_eq!(reason.as_str(), "user_cancelled");
        }

        #[test]
        fn test_login_secrets() {
            let json = json!({
                "type": "m.login.secrets",
                "secrets": {
                    "m.cross_signing.master": "rTtSv67XGS6k/rg6/yTG/m573cyFTPFRqluFhQY+hSw",
                    "m.cross_signing.self_signing": "4jbPt7jh5D2iyM4U+3IDa+WthgJB87IQN1ATdkau+xk",
                    "m.cross_signing.user_signing": "YkFKtkjcsTxF6UAzIIG/l6Nog/G2RigCRfWj3cjNWeM",
                    "m.megolm_backup.v1": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                },
                "backup": {
                    "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                    "version": "2",
                },
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(QrAuthMessage::LoginSecrets(bundle) = &message);
            assert_secrets_bundle(bundle);
        }

        #[test]
        fn test_login_secrets_without_backup() {
            let json = json!({
                "type": "m.login.secrets",
                "secrets": {
                    "m.cross_signing.master": "rTtSv67XGS6k/rg6/yTG/m573cyFTPFRqluFhQY+hSw",
                    "m.cross_signing.self_signing": "4jbPt7jh5D2iyM4U+3IDa+WthgJB87IQN1ATdkau+xk",
                    "m.cross_signing.user_signing": "YkFKtkjcsTxF6UAzIIG/l6Nog/G2RigCRfWj3cjNWeM",
                },
            });

            let message = assert_round_trip(&json, CHANNEL_VARIANT);
            assert_let!(QrAuthMessage::LoginSecrets(SecretsBundle { backup: None, .. }) = &message);
        }

        #[test]
        fn test_login_secrets_invalid_backup() {
            let secrets = json!({
                "m.cross_signing.master": "rTtSv67XGS6k/rg6/yTG/m573cyFTPFRqluFhQY+hSw",
                "m.cross_signing.self_signing": "4jbPt7jh5D2iyM4U+3IDa+WthgJB87IQN1ATdkau+xk",
                "m.cross_signing.user_signing": "YkFKtkjcsTxF6UAzIIG/l6Nog/G2RigCRfWj3cjNWeM",
            });
            let mut secrets_with_backup_key = secrets.clone();
            secrets_with_backup_key["m.megolm_backup.v1"] =
                json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
            let backup = json!({
                "algorithm": "m.megolm_backup.v1.curve25519-aes-sha2",
                "version": "2",
            });

            // The backup key without the details of the backup.
            let error = from_value(
                &json!({
                    "type": "m.login.secrets",
                    "secrets": secrets_with_backup_key,
                }),
                CHANNEL_VARIANT,
            )
            .expect_err("The backup key requires the details of the backup");
            assert!(error.to_string().contains("backup"), "{error}");

            // The details of the backup without the backup key.
            let error = from_value(
                &json!({
                    "type": "m.login.secrets",
                    "secrets": secrets,
                    "backup": backup,
                }),
                CHANNEL_VARIANT,
            )
            .expect_err("The details of the backup require the backup key");
            assert!(error.to_string().contains("m.megolm_backup.v1"), "{error}");

            // An unsupported backup algorithm.
            let error = from_value(
                &json!({
                    "type": "m.login.secrets",
                    "secrets": secrets_with_backup_key,
                    "backup": {
                        "algorithm": "org.example.backup",
                        "version": "2",
                    },
                }),
                CHANNEL_VARIANT,
            )
            .expect_err("The backup algorithm must be supported");
            assert!(error.to_string().contains("org.example.backup"), "{error}");

            // An invalid backup key.
            let mut secrets_with_invalid_backup_key = secrets;
            secrets_with_invalid_backup_key["m.megolm_backup.v1"] = json!("not a key");
            from_value(
                &json!({
                    "type": "m.login.secrets",
                    "secrets": secrets_with_invalid_backup_key,
                    "backup": backup,
                }),
                CHANNEL_VARIANT,
            )
            .expect_err("The backup key must be valid");

            // The MSC4108 layout.
            from_value(
                &json!({
                    "type": "m.login.secrets",
                    "cross_signing": {
                        "master_key": "rTtSv67XGS6k/rg6/yTG/m573cyFTPFRqluFhQY+hSw",
                        "self_signing_key": "4jbPt7jh5D2iyM4U+3IDa+WthgJB87IQN1ATdkau+xk",
                        "user_signing_key": "YkFKtkjcsTxF6UAzIIG/l6Nog/G2RigCRfWj3cjNWeM",
                    },
                }),
                CHANNEL_VARIANT,
            )
            .expect_err("The MSC4108 layout should be rejected");
        }
    }
}
