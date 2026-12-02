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
/// The [`Serialize`] and [`Deserialize`] implementations use the wire format of
/// the MSC4388 variant of the secure channel, which uses namespaced identifiers
/// for the login protocols and the failure reasons, and the secret storage
/// identifiers for the secrets of the `m.login.secrets` message.
///
/// The MSC4108 variant of the secure channel predates these changes, and uses
/// identifiers without the `m.` prefix and a different layout for the
/// `m.login.secrets` message. The `m.login.protocols` and `m.login.protocol`
/// messages record which variant they use, but the other messages don't, so
/// the secure channel serializes them according to its variant.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum QrAuthMessage {
    /// Message declaring the available protocols for sign in. Sent by the
    /// existing device.
    #[serde(rename = "m.login.protocols")]
    LoginProtocols(LoginProtocolsMessage),

    /// Message declaring which protocols from the previous `m.login.protocols`
    /// message the new device has picked. Sent by the new device.
    #[serde(rename = "m.login.protocol")]
    LoginProtocol {
        /// The protocol the new device has picked, along with the data specific
        /// to that protocol.
        #[serde(flatten)]
        protocol: LoginProtocolData,
        /// The device ID the new device will be using.
        device_id: String,
    },

    /// Message declaring that the protocol in the previous `m.login.protocol`
    /// message was accepted. Sent by the existing device.
    #[serde(rename = "m.login.protocol_accepted")]
    LoginProtocolAccepted,

    /// Message that informs the existing device that it successfully obtained
    /// an access token from the OAuth 2.0 server. Sent by the new device.
    #[serde(rename = "m.login.success")]
    LoginSuccess,

    /// Message that informs the existing device that the OAuth 2.0 server has
    /// declined to give us an access token, i.e. because the user declined the
    /// log in. Sent by the new device.
    #[serde(rename = "m.login.declined")]
    LoginDeclined,

    /// Message signaling that a failure happened during the login. Can be sent
    /// by either device.
    #[serde(rename = "m.login.failure")]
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        homeserver: Option<String>,
    },

    /// Message containing end-to-end encryption related secrets, the new device
    /// can use these secrets to mark itself as verified, connect to a room key
    /// backup, and login other devices via a QR login. Sent by the existing
    /// device.
    #[serde(rename = "m.login.secrets")]
    LoginSecrets(#[serde(with = "login_secrets")] SecretsBundle),
}

/// Message declaring the available protocols for sign in. Sent by the
/// existing device.
///
/// Supports both the MSC4108 variant of the m.login.protocols message as well
/// as the MSC4388 variant.
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LoginProtocolsMessage {
    Msc4388 {
        /// The login protocols the existing device supports.
        protocols: Vec<LoginProtocolType>,
        /// The homeserver we're going to log in to.
        base_url: Url,
    },
    Msc4108 {
        /// The login protocols the existing device supports.
        #[serde(with = "msc4108::login_protocol_types")]
        protocols: Vec<LoginProtocolType>,
        /// The homeserver we're going to log in to.
        ///
        /// Note: this doesn't match the MSC which says that it is a server name
        /// not a full URL. This is an implementation mistake in the first
        /// version of the QR code login support.
        homeserver: Url,
    },
}

impl QrAuthMessage {
    /// Create a new [`QrAuthMessage::LoginProtocol`] message with the
    /// [`LoginProtocolType::DeviceAuthorizationGrant`] protocol type, using the
    /// layout of the given channel variant.
    pub(super) fn authorization_grant_login_protocol(
        device_authorization_grant: AuthorizationGrant,
        device_id: Curve25519PublicKey,
        channel_variant: ChannelVariant,
    ) -> QrAuthMessage {
        QrAuthMessage::LoginProtocol {
            device_id: device_id.to_base64(),
            protocol: LoginProtocolData::device_authorization_grant(
                device_authorization_grant,
                channel_variant,
            ),
        }
    }

    /// Serialize this message using the wire format of the given channel
    /// variant.
    pub(super) fn to_json(&self, channel_variant: ChannelVariant) -> serde_json::Result<String> {
        match channel_variant {
            ChannelVariant::Msc4108 => match self {
                Self::LoginFailure { reason, homeserver } => {
                    serde_json::to_string(&msc4108::QrAuthMessageRef::LoginFailure {
                        reason: msc4108::login_failure_reason_as_str(reason),
                        homeserver: homeserver.as_deref(),
                    })
                }
                Self::LoginSecrets(bundle) => {
                    serde_json::to_string(&msc4108::QrAuthMessageRef::LoginSecrets(bundle))
                }
                _ => serde_json::to_string(self),
            },
            #[cfg(feature = "unstable-msc4388")]
            ChannelVariant::Msc4388 => serde_json::to_string(self),
        }
    }

    /// Deserialize a message using the wire format of the given channel
    /// variant.
    pub(super) fn from_json(
        json: &str,
        channel_variant: ChannelVariant,
    ) -> serde_json::Result<Self> {
        match channel_variant {
            ChannelVariant::Msc4108 => Ok(match serde_json::from_str(json)? {
                msc4108::QrAuthMessage::LoginFailure { reason, homeserver } => Self::LoginFailure {
                    reason: msc4108::login_failure_reason_from_str(&reason),
                    homeserver,
                },
                msc4108::QrAuthMessage::LoginSecrets(bundle) => Self::LoginSecrets(bundle),
                msc4108::QrAuthMessage::Other => serde_json::from_str(json)?,
            }),
            #[cfg(feature = "unstable-msc4388")]
            ChannelVariant::Msc4388 => serde_json::from_str(json),
        }
    }
}

/// The login protocol the new device has picked in a
/// [`QrAuthMessage::LoginProtocol`] message, along with the data specific to
/// that protocol.
///
/// On the wire, the protocol name is in the `protocol` field, and the protocol
/// specific fields sit next to it, like other Matrix structures keyed on a
/// discriminator field.
///
/// For the device authorization grant protocol, clients using the MSC4108
/// variant of the secure channel instead use the protocol identifier without
/// the `m.` prefix, and nest the data in a field named after the protocol, i.e.
/// `"protocol": "device_authorization_grant"` comes with a
/// `"device_authorization_grant": { ... }` field. Which layout is used depends
/// on the variant of the secure channel.
///
/// Like other known message types, a known protocol only keeps the fields it
/// knows about, while an [`UnknownLoginProtocol`] keeps all the fields, as we
/// don't know which ones are relevant.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "LoginProtocolDataHelper")]
#[non_exhaustive]
pub enum LoginProtocolData {
    /// The device authorization grant login protocol, as sent over the
    /// MSC4108 variant of the secure channel, with the
    /// `device_authorization_grant` protocol identifier and the data nested in
    /// a `device_authorization_grant` field.
    ///
    /// Contains the device authorization grant the OAuth 2.0 server has given
    /// to the new device, with the URL the existing device should use to
    /// confirm the log in.
    Msc4108DeviceAuthorizationGrant(AuthorizationGrant),
    /// The device authorization grant login protocol, as sent over the
    /// MSC4388 variant of the secure channel, with the
    /// `m.device_authorization_grant` protocol identifier and the data next to
    /// the `protocol` field.
    ///
    /// Contains the device authorization grant the OAuth 2.0 server has given
    /// to the new device, with the URL the existing device should use to
    /// confirm the log in.
    Msc4388DeviceAuthorizationGrant(AuthorizationGrant),
    /// An unknown and unsupported login protocol.
    Unknown(UnknownLoginProtocol),
}

impl LoginProtocolData {
    /// Create a new [`LoginProtocolData`] from the given login protocol and its
    /// data.
    ///
    /// The `data` contains the fields of the [`QrAuthMessage::LoginProtocol`]
    /// message other than `type`, `protocol` and `device_id`. If the protocol
    /// is a known one, the data is deserialized into the corresponding
    /// variant and only the fields that protocol knows about are kept.
    /// Otherwise a [`LoginProtocolData::Unknown`] is created, which keeps all
    /// the fields verbatim.
    ///
    /// For the [`LoginProtocolType::DeviceAuthorizationGrant`] protocol, the
    /// layout is detected from the data: if it contains a
    /// `device_authorization_grant` field, a
    /// [`LoginProtocolData::Msc4108DeviceAuthorizationGrant`] is created,
    /// otherwise a [`LoginProtocolData::Msc4388DeviceAuthorizationGrant`].
    ///
    /// Returns an error if the protocol is a known one and the data is not
    /// valid for it, or if the protocol is unknown and the data contains one
    /// of the `type`, `protocol` or `device_id` fields, as they would clash
    /// with the fields of the message when serialized.
    pub fn new(protocol: LoginProtocolType, data: JsonObject) -> Result<Self, serde_json::Error> {
        match protocol {
            LoginProtocolType::DeviceAuthorizationGrant
                if data.contains_key(msc4108::DEVICE_AUTHORIZATION_GRANT) =>
            {
                Self::msc4108_device_authorization_grant(data)
            }
            LoginProtocolType::DeviceAuthorizationGrant => {
                Self::msc4388_device_authorization_grant(data)
            }
            protocol => Self::unknown(protocol, data),
        }
    }

    /// Create a new [`LoginProtocolData::Msc4108DeviceAuthorizationGrant`]
    /// from the given data, where the device authorization grant is nested in
    /// a `device_authorization_grant` field.
    fn msc4108_device_authorization_grant(mut data: JsonObject) -> Result<Self, serde_json::Error> {
        let device_authorization_grant = data
            .remove(msc4108::DEVICE_AUTHORIZATION_GRANT)
            .ok_or_else(|| serde::de::Error::missing_field(msc4108::DEVICE_AUTHORIZATION_GRANT))?;

        Ok(Self::Msc4108DeviceAuthorizationGrant(
            serde_json::from_value(device_authorization_grant)
                .map_err(invalid_device_authorization_grant)?,
        ))
    }

    /// Create a new [`LoginProtocolData::Msc4388DeviceAuthorizationGrant`]
    /// from the given data, where the fields of the device authorization grant
    /// are next to the `protocol` field.
    fn msc4388_device_authorization_grant(data: JsonObject) -> Result<Self, serde_json::Error> {
        Ok(Self::Msc4388DeviceAuthorizationGrant(
            serde_json::from_value(data.into()).map_err(invalid_device_authorization_grant)?,
        ))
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

    /// Create a new [`LoginProtocolData`] for the
    /// [`LoginProtocolType::DeviceAuthorizationGrant`] protocol, using the
    /// layout of the given channel variant.
    pub(super) fn device_authorization_grant(
        device_authorization_grant: AuthorizationGrant,
        channel_variant: ChannelVariant,
    ) -> Self {
        match channel_variant {
            ChannelVariant::Msc4108 => {
                Self::Msc4108DeviceAuthorizationGrant(device_authorization_grant)
            }
            #[cfg(feature = "unstable-msc4388")]
            ChannelVariant::Msc4388 => {
                Self::Msc4388DeviceAuthorizationGrant(device_authorization_grant)
            }
        }
    }

    /// Get the login protocol.
    pub fn protocol(&self) -> LoginProtocolType {
        match self {
            Self::Msc4108DeviceAuthorizationGrant(_) | Self::Msc4388DeviceAuthorizationGrant(_) => {
                LoginProtocolType::DeviceAuthorizationGrant
            }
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

#[derive(Deserialize)]
struct LoginProtocolDataHelper {
    protocol: String,
    #[serde(flatten)]
    other: JsonObject,
}

#[derive(Serialize)]
struct LoginProtocolDataSerHelper<'a, T: Serialize> {
    protocol: &'a str,
    #[serde(flatten)]
    data: &'a T,
}

#[derive(Serialize)]
struct Msc4108DeviceAuthorizationGrantSerHelper<'a> {
    device_authorization_grant: &'a AuthorizationGrant,
}

impl Serialize for LoginProtocolData {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Msc4108DeviceAuthorizationGrant(device_authorization_grant) => {
                LoginProtocolDataSerHelper {
                    protocol: msc4108::DEVICE_AUTHORIZATION_GRANT,
                    data: &Msc4108DeviceAuthorizationGrantSerHelper { device_authorization_grant },
                }
                .serialize(serializer)
            }
            Self::Msc4388DeviceAuthorizationGrant(device_authorization_grant) => {
                LoginProtocolDataSerHelper {
                    protocol: LoginProtocolType::DeviceAuthorizationGrant.as_str(),
                    data: device_authorization_grant,
                }
                .serialize(serializer)
            }
            Self::Unknown(c) => {
                LoginProtocolDataSerHelper { protocol: c.protocol.as_str(), data: &c.other }
                    .serialize(serializer)
            }
        }
    }
}

impl TryFrom<LoginProtocolDataHelper> for LoginProtocolData {
    type Error = serde_json::Error;

    fn try_from(value: LoginProtocolDataHelper) -> Result<Self, Self::Error> {
        // The protocol identifier tells us which layout is used: the MSC4108
        // variant uses an identifier without the `m.` prefix and nests the data
        // in a field named after the protocol, while the MSC4388 variant uses
        // the namespaced identifier and puts the data next to the `protocol`
        // field.
        if value.protocol == msc4108::DEVICE_AUTHORIZATION_GRANT {
            return Self::msc4108_device_authorization_grant(value.other);
        }

        match LoginProtocolType::from(value.protocol) {
            LoginProtocolType::DeviceAuthorizationGrant => {
                Self::msc4388_device_authorization_grant(value.other)
            }
            protocol => Self::unknown(protocol, value.other),
        }
    }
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
/// secure channel, where it differs from the MSC4388 variant.
///
/// The MSC4108 variant uses identifiers without the `m.` prefix for the login
/// protocols and the failure reasons, and its own layout for the secrets of
/// the `m.login.secrets` message, which matches the [`Serialize`] and
/// [`Deserialize`] implementations of [`SecretsBundle`].
mod msc4108 {
    use matrix_sdk_base::crypto::types::SecretsBundle;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::{LoginFailureReason, LoginProtocolType};

    /// The identifier of the device authorization grant login protocol.
    pub(super) const DEVICE_AUTHORIZATION_GRANT: &str = "device_authorization_grant";

    /// Get the identifier used for the given login protocol.
    fn login_protocol_type_as_str(protocol: &LoginProtocolType) -> &str {
        match protocol {
            LoginProtocolType::DeviceAuthorizationGrant => DEVICE_AUTHORIZATION_GRANT,
            LoginProtocolType::_Custom(_) => protocol.as_str(),
        }
    }

    /// Get the login protocol for the given identifier.
    fn login_protocol_type_from_str(protocol: &str) -> LoginProtocolType {
        match protocol {
            DEVICE_AUTHORIZATION_GRANT => LoginProtocolType::DeviceAuthorizationGrant,
            _ => protocol.into(),
        }
    }

    /// Get the identifier used for the given failure reason.
    pub(super) fn login_failure_reason_as_str(reason: &LoginFailureReason) -> &str {
        match reason {
            LoginFailureReason::AuthorizationExpired => "authorization_expired",
            LoginFailureReason::DeviceAlreadyExists => "device_already_exists",
            LoginFailureReason::DeviceNotFound => "device_not_found",
            LoginFailureReason::UnexpectedMessageReceived => "unexpected_message_received",
            LoginFailureReason::UnsupportedProtocol => "unsupported_protocol",
            LoginFailureReason::UserCancelled => "user_cancelled",
            LoginFailureReason::_Custom(_) => reason.as_str(),
        }
    }

    /// Get the failure reason for the given identifier.
    pub(super) fn login_failure_reason_from_str(reason: &str) -> LoginFailureReason {
        match reason {
            "authorization_expired" => LoginFailureReason::AuthorizationExpired,
            "device_already_exists" => LoginFailureReason::DeviceAlreadyExists,
            "device_not_found" => LoginFailureReason::DeviceNotFound,
            "unexpected_message_received" => LoginFailureReason::UnexpectedMessageReceived,
            "unsupported_protocol" => LoginFailureReason::UnsupportedProtocol,
            "user_cancelled" => LoginFailureReason::UserCancelled,
            _ => reason.into(),
        }
    }

    /// (De)serialize a list of login protocols.
    pub(super) mod login_protocol_types {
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

    /// The messages that use a different wire format, to serialize them.
    #[derive(Serialize)]
    #[serde(tag = "type")]
    pub(super) enum QrAuthMessageRef<'a> {
        #[serde(rename = "m.login.failure")]
        LoginFailure {
            reason: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            homeserver: Option<&'a str>,
        },

        #[serde(rename = "m.login.secrets")]
        LoginSecrets(&'a SecretsBundle),
    }

    /// The messages that use a different wire format, to deserialize them.
    #[derive(Deserialize)]
    #[serde(tag = "type")]
    pub(super) enum QrAuthMessage {
        #[serde(rename = "m.login.failure")]
        LoginFailure {
            reason: String,
            #[serde(default)]
            homeserver: Option<String>,
        },

        #[serde(rename = "m.login.secrets")]
        LoginSecrets(SecretsBundle),

        /// Any other message, which uses the same wire format as the MSC4388
        /// variant.
        #[serde(other)]
        Other,
    }
}

/// (De)serialize the secrets of the `m.login.secrets` message, as sent over
/// the MSC4388 variant of the secure channel.
///
/// The secrets are keyed by the identifiers used for them in secret storage,
/// and the details of the server-side key backup are in a separate `backup`
/// object.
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
    use serde_json::json;
    use similar_asserts::assert_eq;
    use strass::assert_let;

    use super::*;

    #[test]
    fn test_protocols_serialization_msc_4108() {
        const HOMESERVER: &str = "https://matrix-client.matrix.org/";

        let json = json!({
            "type": "m.login.protocols",
            "protocols": ["device_authorization_grant"],
            "homeserver": HOMESERVER,

        });

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(
            QrAuthMessage::LoginProtocols(LoginProtocolsMessage::Msc4108 {
                protocols,
                homeserver
            }) = &message
        );
        assert!(protocols.contains(&LoginProtocolType::DeviceAuthorizationGrant));
        assert_eq!(homeserver.as_str(), HOMESERVER);

        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
    }

    #[test]
    fn test_protocols_serialization_msc_4388() {
        const HOMESERVER: &str = "https://matrix-client.matrix.org/";

        let json = json!({
            "type": "m.login.protocols",
            "protocols": ["m.device_authorization_grant"],
            "base_url": HOMESERVER,

        });

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(
            QrAuthMessage::LoginProtocols(LoginProtocolsMessage::Msc4388 { protocols, base_url }) =
                &message
        );
        assert!(protocols.contains(&LoginProtocolType::DeviceAuthorizationGrant));
        assert_eq!(base_url.as_str(), HOMESERVER);

        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
    }

    #[test]
    fn test_protocols_serialization_msc_4388_unprefixed_protocol() {
        // The MSC4388 variant only knows the namespaced identifier, so the
        // identifier of the MSC4108 variant is an unknown protocol.
        let json = json!({
            "type": "m.login.protocols",
            "protocols": ["device_authorization_grant"],
            "base_url": "https://matrix-client.matrix.org/",
        });

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(
            QrAuthMessage::LoginProtocols(LoginProtocolsMessage::Msc4388 { protocols, .. }) =
                &message
        );
        assert!(!protocols.contains(&LoginProtocolType::DeviceAuthorizationGrant));
        assert_eq!(protocols[0].as_str(), "device_authorization_grant");

        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
    }

    #[test]
    fn test_protocol_serialization_msc_4108() {
        let json = json!({
            "type": "m.login.protocol",
            "protocol": "device_authorization_grant",
            "device_authorization_grant": {
                "verification_uri_complete": "https://id.matrix.org/device/abcde",
                "verification_uri": "https://id.matrix.org/device/abcde?code=ABCDE"
            },
            "device_id": "wjLpTLRqbqBzLs63aYaEv2Boi6cFEbbM/sSRQ2oAKk4"
        });

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(
            QrAuthMessage::LoginProtocol {
                protocol: LoginProtocolData::Msc4108DeviceAuthorizationGrant(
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
        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
    }

    #[test]
    fn test_protocol_serialization_msc_4388() {
        let json = json!({
            "type": "m.login.protocol",
            "protocol": "m.device_authorization_grant",
            "verification_uri_complete": "https://id.matrix.org/device/abcde",
            "verification_uri": "https://id.matrix.org/device/abcde?code=ABCDE",
            "device_id": "wjLpTLRqbqBzLs63aYaEv2Boi6cFEbbM/sSRQ2oAKk4"
        });

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(
            QrAuthMessage::LoginProtocol {
                protocol: LoginProtocolData::Msc4388DeviceAuthorizationGrant(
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
        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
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

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(
            QrAuthMessage::LoginProtocol {
                protocol: LoginProtocolData::Unknown(protocol),
                device_id
            } = &message
        );
        assert_eq!(protocol.protocol().as_str(), "org.example.future_protocol");
        assert_eq!(
            protocol.data(),
            &JsonObject::from_iter([("org.example.field".to_owned(), json!({ "some": "data" }))])
        );
        assert_eq!(device_id, "ABCDEFGH");

        // The data of the unknown protocol is kept, and no device
        // authorization grant fields are added.
        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
    }

    #[test]
    fn test_protocol_deserialization_missing_device_authorization_grant() {
        // The MSC4108 identifier requires the nested device authorization
        // grant.
        let json = json!({
            "type": "m.login.protocol",
            "protocol": "device_authorization_grant",
            "verification_uri": "https://id.matrix.org/device/abcde",
            "device_id": "ABCDEFGH"
        });

        let error = serde_json::from_value::<QrAuthMessage>(json).expect_err(
            "The device authorization grant protocol requires the device authorization grant",
        );
        let error = error.to_string();
        assert!(error.contains("missing field `device_authorization_grant`"), "{error}");

        // The MSC4388 identifier requires the device authorization grant next
        // to the protocol.
        let json = json!({
            "type": "m.login.protocol",
            "protocol": "m.device_authorization_grant",
            "device_authorization_grant": {
                "verification_uri": "https://id.matrix.org/device/abcde"
            },
            "device_id": "ABCDEFGH"
        });

        let error = serde_json::from_value::<QrAuthMessage>(json).expect_err(
            "The device authorization grant protocol requires the device authorization grant",
        );
        let error = error.to_string();
        assert!(error.contains("device_authorization_grant"), "{error}");
        assert!(error.contains("verification_uri"), "{error}");
    }

    #[test]
    fn test_protocol_deserialization_invalid_device_authorization_grant() {
        let json = json!({
            "type": "m.login.protocol",
            "protocol": "device_authorization_grant",
            "device_authorization_grant": {},
            "device_id": "ABCDEFGH"
        });

        let error = serde_json::from_value::<QrAuthMessage>(json)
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

        let message: QrAuthMessage = serde_json::from_value(json).unwrap();
        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(
            serialized,
            json!({
                "type": "m.login.protocol",
                "protocol": "device_authorization_grant",
                "device_authorization_grant": {
                    "verification_uri": "https://id.matrix.org/device/abcde",
                },
                "device_id": "ABCDEFGH"
            })
        );

        let json = json!({
            "type": "m.login.protocol",
            "protocol": "m.device_authorization_grant",
            "verification_uri": "https://id.matrix.org/device/abcde",
            "org.example.hint": "data",
            "device_id": "ABCDEFGH"
        });

        let message: QrAuthMessage = serde_json::from_value(json).unwrap();
        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(
            serialized,
            json!({
                "type": "m.login.protocol",
                "protocol": "m.device_authorization_grant",
                "verification_uri": "https://id.matrix.org/device/abcde",
                "device_id": "ABCDEFGH"
            })
        );
    }

    #[test]
    fn test_login_protocol_data_new() {
        let grant = json!({
            "verification_uri": "https://id.matrix.org/device/abcde",
        });
        let assert_grant = |device_authorization_grant: AuthorizationGrant| {
            assert_eq!(
                device_authorization_grant.verification_uri.as_str(),
                "https://id.matrix.org/device/abcde"
            );
        };

        // A known protocol with valid data nested in a field named after it
        // gets the MSC4108 variant.
        let data = LoginProtocolData::new(
            LoginProtocolType::DeviceAuthorizationGrant,
            JsonObject::from_iter([("device_authorization_grant".to_owned(), grant.clone())]),
        )
        .unwrap();
        assert_let!(
            LoginProtocolData::Msc4108DeviceAuthorizationGrant(device_authorization_grant) = data
        );
        assert_grant(device_authorization_grant);

        // A known protocol with valid data next to the protocol gets the
        // MSC4388 variant.
        let data = LoginProtocolData::new(
            LoginProtocolType::DeviceAuthorizationGrant,
            serde_json::from_value(grant.clone()).unwrap(),
        )
        .unwrap();
        assert_let!(
            LoginProtocolData::Msc4388DeviceAuthorizationGrant(device_authorization_grant) = data
        );
        assert_grant(device_authorization_grant);

        // A known protocol with missing data is an error.
        LoginProtocolData::new(LoginProtocolType::DeviceAuthorizationGrant, JsonObject::new())
            .expect_err("The device authorization grant protocol requires its data");

        // An unknown protocol keeps its data, even if it looks like the data of
        // a known protocol.
        let other =
            JsonObject::from_iter([("device_authorization_grant".to_owned(), grant.clone())]);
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
                ("device_authorization_grant".to_owned(), grant.clone()),
                ("type".to_owned(), json!("foo")),
                ("org.example.hint".to_owned(), json!(1)),
            ]),
        )
        .unwrap();
        assert_let!(LoginProtocolData::Msc4108DeviceAuthorizationGrant(_) = data);

        let data = LoginProtocolData::new(
            LoginProtocolType::DeviceAuthorizationGrant,
            JsonObject::from_iter([
                ("verification_uri".to_owned(), grant["verification_uri"].clone()),
                ("type".to_owned(), json!("foo")),
                ("org.example.hint".to_owned(), json!(1)),
            ]),
        )
        .unwrap();
        assert_let!(LoginProtocolData::Msc4388DeviceAuthorizationGrant(_) = data);
    }

    #[test]
    fn test_protocol_accepted_serialization() {
        let json = json!({
            "type": "m.login.protocol_accepted",
        });

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(QrAuthMessage::LoginProtocolAccepted = &message);
        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
    }

    #[test]
    fn test_login_success() {
        let json = json!({
            "type": "m.login.success",
        });

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(QrAuthMessage::LoginSuccess = &message);
        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
    }

    #[test]
    fn test_login_declined() {
        let json = json!({
            "type": "m.login.declined",
        });

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(QrAuthMessage::LoginDeclined = &message);
        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
    }

    #[test]
    fn test_login_failure() {
        let json = json!({
            "type": "m.login.failure",
            "reason": "m.unsupported_protocol",
            "homeserver": "https://matrix-client.matrix.org/"
        });

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(QrAuthMessage::LoginFailure { reason, homeserver } = &message);
        assert_eq!(reason, &LoginFailureReason::UnsupportedProtocol);
        // Older implementations send a URL, which we keep as is.
        assert_eq!(homeserver.as_deref(), Some("https://matrix-client.matrix.org/"));
        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
    }

    #[test]
    fn test_login_failure_with_server_name() {
        // The MSC defines the homeserver as a server name, not a URL.
        let json = json!({
            "type": "m.login.failure",
            "reason": "m.unsupported_protocol",
            "homeserver": "matrix.org"
        });

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(QrAuthMessage::LoginFailure { reason, homeserver } = &message);
        assert_eq!(reason, &LoginFailureReason::UnsupportedProtocol);
        assert_eq!(homeserver.as_deref(), Some("matrix.org"));
        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
    }

    #[test]
    fn test_login_failure_without_homeserver() {
        let json = json!({
            "type": "m.login.failure",
            "reason": "m.user_cancelled",
        });

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(QrAuthMessage::LoginFailure { reason, homeserver } = &message);
        assert_eq!(reason, &LoginFailureReason::UserCancelled);
        assert!(homeserver.is_none());

        // A missing homeserver must not be serialized as `null`.
        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);

        // But we accept an explicit `null` from other implementations.
        let message: QrAuthMessage = serde_json::from_value(json!({
            "type": "m.login.failure",
            "reason": "m.user_cancelled",
            "homeserver": null,
        }))
        .unwrap();
        assert_let!(QrAuthMessage::LoginFailure { homeserver: None, .. } = &message);
    }

    #[test]
    fn test_login_failure_unprefixed_reason() {
        // The MSC4388 variant only knows the namespaced identifiers, so the
        // identifier of the MSC4108 variant is an unknown reason.
        let json = json!({
            "type": "m.login.failure",
            "reason": "user_cancelled",
        });

        let message: QrAuthMessage = serde_json::from_value(json).unwrap();
        assert_let!(QrAuthMessage::LoginFailure { reason, .. } = &message);
        assert_ne!(reason, &LoginFailureReason::UserCancelled);
        assert_eq!(reason.as_str(), "user_cancelled");
    }

    #[test]
    fn test_login_failure_msc_4108() {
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
            // The MSC4108 variant uses the identifiers without the `m.` prefix.
            let json = json!({
                "type": "m.login.failure",
                "reason": msc4108_reason,
                "homeserver": "matrix.org",
            });

            let message =
                QrAuthMessage::from_json(&json.to_string(), ChannelVariant::Msc4108).unwrap();
            assert_let!(
                QrAuthMessage::LoginFailure { reason: deserialized_reason, homeserver } = &message
            );
            assert_eq!(deserialized_reason, &reason);
            assert_eq!(homeserver.as_deref(), Some("matrix.org"));

            let serialized: serde_json::Value =
                serde_json::from_str(&message.to_json(ChannelVariant::Msc4108).unwrap()).unwrap();
            assert_eq!(json, serialized);
        }

        // A missing homeserver must not be serialized as `null`.
        let message = QrAuthMessage::LoginFailure {
            reason: LoginFailureReason::UserCancelled,
            homeserver: None,
        };
        let serialized: serde_json::Value =
            serde_json::from_str(&message.to_json(ChannelVariant::Msc4108).unwrap()).unwrap();
        assert_eq!(serialized, json!({ "type": "m.login.failure", "reason": "user_cancelled" }));
    }

    #[test]
    fn test_messages_msc_4108() {
        // The messages that don't depend on the channel variant use the same
        // wire format.
        let json = json!({
            "type": "m.login.protocols",
            "protocols": ["device_authorization_grant"],
            "homeserver": "https://matrix-client.matrix.org/",
        });

        let message = QrAuthMessage::from_json(&json.to_string(), ChannelVariant::Msc4108).unwrap();
        assert_let!(
            QrAuthMessage::LoginProtocols(LoginProtocolsMessage::Msc4108 { protocols, .. }) =
                &message
        );
        assert_eq!(protocols, &[LoginProtocolType::DeviceAuthorizationGrant]);

        let serialized: serde_json::Value =
            serde_json::from_str(&message.to_json(ChannelVariant::Msc4108).unwrap()).unwrap();
        assert_eq!(json, serialized);

        let message =
            QrAuthMessage::from_json(r#"{"type":"m.login.success"}"#, ChannelVariant::Msc4108)
                .unwrap();
        assert_let!(QrAuthMessage::LoginSuccess = message);

        // Unknown messages are still rejected.
        QrAuthMessage::from_json(r#"{"type":"m.login.bogus"}"#, ChannelVariant::Msc4108)
            .expect_err("Unknown messages should be rejected");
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

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(QrAuthMessage::LoginSecrets(bundle) = &message);
        assert_secrets_bundle(bundle);

        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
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

        let message: QrAuthMessage = serde_json::from_value(json.clone()).unwrap();
        assert_let!(QrAuthMessage::LoginSecrets(SecretsBundle { backup: None, .. }) = &message);

        let serialized = serde_json::to_value(&message).unwrap();
        assert_eq!(json, serialized);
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
        let error = serde_json::from_value::<QrAuthMessage>(json!({
            "type": "m.login.secrets",
            "secrets": secrets_with_backup_key,
        }))
        .expect_err("The backup key requires the details of the backup");
        assert!(error.to_string().contains("backup"), "{error}");

        // The details of the backup without the backup key.
        let error = serde_json::from_value::<QrAuthMessage>(json!({
            "type": "m.login.secrets",
            "secrets": secrets,
            "backup": backup,
        }))
        .expect_err("The details of the backup require the backup key");
        assert!(error.to_string().contains("m.megolm_backup.v1"), "{error}");

        // An unsupported backup algorithm.
        let error = serde_json::from_value::<QrAuthMessage>(json!({
            "type": "m.login.secrets",
            "secrets": secrets_with_backup_key,
            "backup": {
                "algorithm": "org.example.backup",
                "version": "2",
            },
        }))
        .expect_err("The backup algorithm must be supported");
        assert!(error.to_string().contains("org.example.backup"), "{error}");

        // An invalid backup key.
        let mut secrets_with_invalid_backup_key = secrets;
        secrets_with_invalid_backup_key["m.megolm_backup.v1"] = json!("not a key");
        serde_json::from_value::<QrAuthMessage>(json!({
            "type": "m.login.secrets",
            "secrets": secrets_with_invalid_backup_key,
            "backup": backup,
        }))
        .expect_err("The backup key must be valid");

        // The MSC4108 layout.
        serde_json::from_value::<QrAuthMessage>(json!({
            "type": "m.login.secrets",
            "cross_signing": {
                "master_key": "rTtSv67XGS6k/rg6/yTG/m573cyFTPFRqluFhQY+hSw",
                "self_signing_key": "4jbPt7jh5D2iyM4U+3IDa+WthgJB87IQN1ATdkau+xk",
                "user_signing_key": "YkFKtkjcsTxF6UAzIIG/l6Nog/G2RigCRfWj3cjNWeM",
            },
        }))
        .expect_err("The MSC4108 layout should be rejected");
    }

    #[test]
    fn test_login_secrets_msc_4108() {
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

        let message = QrAuthMessage::from_json(&json.to_string(), ChannelVariant::Msc4108).unwrap();
        assert_let!(QrAuthMessage::LoginSecrets(bundle) = &message);
        assert_secrets_bundle(bundle);

        let serialized: serde_json::Value =
            serde_json::from_str(&message.to_json(ChannelVariant::Msc4108).unwrap()).unwrap();
        assert_eq!(json, serialized);
    }
}
