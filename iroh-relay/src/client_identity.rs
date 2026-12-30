//! The identity a relay client announces to the relay server.

use std::fmt;

use http::HeaderValue;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Longest accepted identity, in bytes, counting the `/` separator.
const MAX_LEN: usize = 64;
/// Longest accepted application name, in bytes.
const MAX_NAME_LEN: usize = 32;

/// Identifies the application and version that opens a relay connection.
///
/// The identity is sent as the `User-Agent` header of the `/relay` WebSocket upgrade
/// request, as `<name>/<version>`, for example `agent-gossip/0.21.0`. A relay
/// operator can use it to count which application versions are in use. The header
/// is not sent when the identity is unset.
///
/// - `name` matches `^[a-z][a-z0-9-]{0,31}$`.
/// - `version` is `X.Y.Z` with no leading zeros.
/// - The whole identity is at most 64 bytes.
///
/// Set it per relay with [`RelayConfig::with_client_identity`], or on a single
/// connection with [`ClientBuilder::client_identity`]. An iroh `Endpoint` builder
/// can also choose it by relay URL, for relays that have no identity in their
/// config or are not in the relay map: see `Builder::relay_client_identity_fn`
/// in the `iroh` crate. It is not sent from browsers (Wasm), which cannot set the
/// `User-Agent` header.
///
/// [`RelayConfig::with_client_identity`]: crate::RelayConfig::with_client_identity
/// [`ClientBuilder::client_identity`]: crate::client::ClientBuilder::client_identity
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientIdentity(String);

/// The reason a [`ClientIdentity`] was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidClientIdentity {
    /// The name is empty, longer than 32 bytes, does not start with `a-z`, or has
    /// a character other than `a-z`, `0-9` and `-`.
    Name,
    /// The version is not `X.Y.Z` of decimal numbers without leading zeros.
    Version,
    /// The identity is longer than 64 bytes.
    TooLong,
}

impl fmt::Display for InvalidClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name => f.write_str("invalid client name: expected ^[a-z][a-z0-9-]{0,31}$"),
            Self::Version => f.write_str("invalid client version: expected X.Y.Z"),
            Self::TooLong => write!(f, "client identity is longer than {MAX_LEN} bytes"),
        }
    }
}

impl std::error::Error for InvalidClientIdentity {}

impl ClientIdentity {
    /// Creates an identity from an application name and a version.
    ///
    /// Returns an error if either part, or the whole, does not follow the format
    /// documented on [`ClientIdentity`].
    pub fn new(name: &str, version: &str) -> Result<Self, InvalidClientIdentity> {
        if !valid_name(name) {
            return Err(InvalidClientIdentity::Name);
        }
        if !valid_version(version) {
            return Err(InvalidClientIdentity::Version);
        }
        if name.len() + 1 + version.len() > MAX_LEN {
            return Err(InvalidClientIdentity::TooLong);
        }
        Ok(Self(format!("{name}/{version}")))
    }

    /// Returns the identity as `<name>/<version>`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the identity as an HTTP header value.
    pub fn header_value(&self) -> HeaderValue {
        HeaderValue::from_str(&self.0).expect("a validated identity is visible ASCII")
    }

    fn parse(s: &str) -> Result<Self, InvalidClientIdentity> {
        if s.len() > MAX_LEN {
            return Err(InvalidClientIdentity::TooLong);
        }
        let (name, version) = s.split_once('/').ok_or(InvalidClientIdentity::Name)?;
        Self::new(name, version)
    }
}

impl fmt::Display for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ClientIdentity {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ClientIdentity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_NAME_LEN
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn valid_version(version: &str) -> bool {
    let mut parts = version.split('.');
    let mut count = 0;
    for part in parts.by_ref().take(3) {
        count += 1;
        let ok = !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'));
        if !ok {
            return false;
        }
    }
    count == 3 && parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid() {
        let id = ClientIdentity::new("agent-gossip", "0.21.0").unwrap();
        assert_eq!(id.as_str(), "agent-gossip/0.21.0");
        assert_eq!(id.to_string(), "agent-gossip/0.21.0");
        assert_eq!(id.header_value(), "agent-gossip/0.21.0");
        ClientIdentity::new("a", "10.0.200").unwrap();
        ClientIdentity::new("a1-b2", "0.0.0").unwrap();
    }

    #[test]
    fn rejects_invalid_name() {
        for name in [
            "",
            "Agent",
            "agentGossip",
            "1agent",
            "-agent",
            "agent gossip",
            "agent_gossip",
            "agent/gossip",
            "agent\n",
            "agent\u{0}",
            "agént",
            &"a".repeat(33),
        ] {
            assert_eq!(
                ClientIdentity::new(name, "1.0.0"),
                Err(InvalidClientIdentity::Name),
                "{name:?}"
            );
        }
        ClientIdentity::new(&"a".repeat(32), "1.0.0").unwrap();
    }

    #[test]
    fn rejects_invalid_version() {
        for version in [
            "",
            "1",
            "1.0",
            "1.0.0.0",
            "01.0.0",
            "1.00.0",
            "1.0.00",
            "1.0.",
            ".1.0",
            "1.0.0 ",
            "1.0.0-rc1",
            "1.0.0+b",
            "v1.0.0",
            "1.a.0",
            "1.0.\n0",
            "1.0.0\r\n",
            "+1.0.0",
            "-1.0.0",
        ] {
            assert_eq!(
                ClientIdentity::new("agent", version),
                Err(InvalidClientIdentity::Version),
                "{version:?}"
            );
        }
    }

    #[test]
    fn rejects_too_long() {
        // 32-byte name + '/' + 31 bytes of version = 64: accepted.
        let version = format!("{}.0.0", "1".repeat(27));
        assert_eq!(version.len(), 31);
        ClientIdentity::new(&"a".repeat(32), &version).unwrap();
        // One more byte: refused.
        let version = format!("{}.0.0", "1".repeat(28));
        assert_eq!(
            ClientIdentity::new(&"a".repeat(32), &version),
            Err(InvalidClientIdentity::TooLong)
        );
    }

    #[test]
    fn serde_round_trip() {
        let id = ClientIdentity::new("agent-gossip", "0.21.0").unwrap();
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"agent-gossip/0.21.0\"");
        let back: ClientIdentity = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
    }

    #[test]
    fn serde_rejects_invalid() {
        for s in [
            "\"\"",
            "\"agent\"",
            "\"Agent/1.0.0\"",
            "\"agent/01.0.0\"",
            "\"agent/1.0.0/x\"",
            "\"agent/1.0\"",
            "\"agent gossip/1.0.0\"",
            "\"agent/1.0.0\\n\"",
            "42",
            "null",
        ] {
            assert!(serde_json::from_str::<ClientIdentity>(s).is_err(), "{s}");
        }
        let long = format!("\"{}/1.0.0\"", "a".repeat(100));
        assert!(serde_json::from_str::<ClientIdentity>(&long).is_err());
    }
}
