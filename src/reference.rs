//! Parsed OpenShell `vault://` Vault references.

use crate::backend::Error;
use crate::config::Prefix;

/// A Vault KV v2 data reference. `path` is the logical path; the reader adds
/// the `data/` segment itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub mount: String,
    pub path: String,
    pub key: String,
}

/// OpenShell's reference scheme. The gateway's `is_reference_value` test is a
/// prefix match on this string, and nothing else marks a value as a reference.
pub const SCHEME: &str = "vault://";
const KV_DATA_ROUTE: &str = "data/";
const MAX_REFERENCE_BYTES: usize = 4096;

impl Reference {
    /// Canonical text form, and the shape [`parse`] accepts.
    pub fn text(&self) -> String {
        format!(
            "vault://{mount}/{KV_DATA_ROUTE}{path}#{key}",
            mount = self.mount,
            path = self.path,
            key = self.key
        )
    }
}

/// Accept OpenShell's own reference scheme, `vault://<mount>/data/<logical-path>#<key>`.
/// The gateway routes a value to a credential driver as a reference only when it
/// carries this scheme, so the bridge speaks exactly it. The first `/data/`
/// separates a possibly multi-segment mount from the logical path.
pub fn parse(value: &str) -> Result<Reference, Error> {
    if value.len() > MAX_REFERENCE_BYTES || !value.starts_with(SCHEME) {
        return Err(Error::InvalidData);
    }
    let (location, key) = value[SCHEME.len()..]
        .split_once('#')
        .filter(|(_, rest)| !rest.contains('#'))
        .ok_or(Error::InvalidData)?;
    let (mount, path) = location
        .split_once(&format!("/{KV_DATA_ROUTE}"))
        .ok_or(Error::InvalidData)?;
    if !segment(key) {
        return Err(Error::InvalidData);
    }
    if mount.split('/').any(|part| !segment(part)) || path.split('/').any(|part| !segment(part)) {
        return Err(Error::InvalidData);
    }
    Ok(Reference {
        mount: mount.to_string(),
        path: path.to_string(),
        key: key.to_string(),
    })
}

/// Rebuild a reference from stored payload fields, rejecting anything that does
/// not round-trip through [`parse`].
pub fn from_parts(mount: &str, path: &str, key: &str) -> Result<Reference, Error> {
    let reference = Reference {
        mount: mount.to_string(),
        path: path.to_string(),
        key: key.to_string(),
    };
    if parse(&reference.text())? != reference {
        return Err(Error::InvalidData);
    }
    Ok(reference)
}

fn segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// Whether a reference is in scope. An empty `allowed_prefixes` list authorizes
/// every mount: the boundary is the Vault policy bound to the gateway identity,
/// not a second list maintained here. `allowed_prefixes` only ever narrows.
pub fn authorized(reference: &Reference, scopes: &[Prefix]) -> bool {
    scopes.is_empty()
        || scopes.iter().any(|scope| {
            scope.mount == reference.mount
                && (scope.prefix.is_empty()
                    || scope.prefix == "*"
                    || scope.prefix == reference.path
                    || (scope.prefix.ends_with('/') && reference.path.starts_with(&scope.prefix)))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(mount: &str, prefix: &str) -> Prefix {
        Prefix {
            mount: mount.to_string(),
            prefix: prefix.to_string(),
        }
    }

    #[test]
    fn the_scheme_is_the_one_the_gateway_routes_on() {
        // The gateway decides a value is a reference by prefix-matching this
        // string; any other scheme is stored as an opaque value and never
        // reaches the bridge as a reference. Pin it so a rename cannot pass
        // review quietly.
        assert_eq!(SCHEME, "vault://");
        assert!(
            Reference {
                mount: "secret".into(),
                path: "tenant-a/db".into(),
                key: "password".into(),
            }
            .text()
            .starts_with(SCHEME)
        );
    }

    #[test]
    fn parses_kv_v2_data_paths() {
        let reference = parse("vault://secret/data/tenant-a/db#password").unwrap();
        assert_eq!(reference.mount, "secret");
        assert_eq!(reference.path, "tenant-a/db");
        assert_eq!(reference.key, "password");

        // Multi-segment mounts, including an enterprise URL prefix.
        let reference = parse("vault://lob/teams/secret/data/a/b#token").unwrap();
        assert_eq!(reference.mount, "lob/teams/secret");
        assert_eq!(reference.path, "a/b");
    }

    #[test]
    fn rejects_traversal_and_malformed_references() {
        for value in [
            "",
            "vault://secret/data/a",
            "vault://secret/data/a#b#c",
            "vault://secret/tenant/a#b",
            "vault://secret/data/../admin#key",
            "vault://secret/data/a#../b",
            "vault://secret/data/a#b c",
            "vault:///data/a#b",
            &format!("vault://secret/data/{}#k", "x".repeat(MAX_REFERENCE_BYTES)),
        ] {
            assert!(parse(value).is_err(), "accepted {value:?}");
        }
    }

    #[test]
    fn empty_scopes_authorize_everything_and_listed_scopes_narrow() {
        let reference = parse("vault://secret/data/tenant-a/db#password").unwrap();
        assert!(authorized(&reference, &[]));
        assert!(authorized(&reference, &[scope("secret", "")]));
        assert!(authorized(&reference, &[scope("secret", "*")]));
        // An exact match is the whole logical path, so a shorter prefix does not match.
        assert!(!authorized(&reference, &[scope("secret", "tenant-a")]));
        assert!(authorized(&reference, &[scope("secret", "tenant-a/db")]));
        assert!(authorized(&reference, &[scope("secret", "tenant-a/")]));
        assert!(!authorized(&reference, &[scope("secret", "tenant-b")]));
        assert!(!authorized(&reference, &[scope("kv", "")]));
    }

    #[test]
    fn stored_parts_round_trip() {
        let reference = parse("vault://secret/data/tenant-a/db#password").unwrap();
        assert_eq!(
            from_parts(&reference.mount, &reference.path, &reference.key).unwrap(),
            reference
        );
        assert!(from_parts("secret", "../admin", "k").is_err());
    }
}
