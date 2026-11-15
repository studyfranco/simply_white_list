//! Client IP canonicalization, IPv4 `/32` and IPv6 `/64` normalization, loopback/link-local
//! filtering, per-link private-IP gating, and HMAC-signed dual-stack probe proof tokens.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use ipnet::{Ipv4Net, Ipv6Net};
use rand::Rng;
use serde::Serialize;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Address family reported by a probe or extracted from a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IpFamily {
    /// IPv4 address.
    V4,
    /// IPv6 address.
    V6,
}

impl IpFamily {
    /// Returns the short canonical protocol tag (`"v4"` or `"v6"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "v4",
            Self::V6 => "v6",
        }
    }
}

/// Reason an observed IP address cannot be used for whitelisting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpRejectReason {
    /// Always ignored/rejected regardless of link configuration: loopback, link-local,
    /// unspecified, multicast, or broadcast.
    LoopbackOrUnusable(&'static str),
    /// RFC1918 / CGNAT / IPv6 ULA local address observed when `allow_private_ips == false`.
    PrivateNotAllowed(&'static str),
}

impl IpRejectReason {
    /// Returns a visitor-safe human explanation.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::LoopbackOrUnusable(msg) | Self::PrivateNotAllowed(msg) => msg,
        }
    }
}

/// Normalized client IP ready to be pushed to `simply_ip_vault` (`x.x.x.x/32` or `xxxx::/64`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedClientIp {
    /// Protocol family (`v4` or `v6`).
    pub family: IpFamily,
    /// Canonical observed IP string before prefix masking.
    pub raw_ip: String,
    /// Canonical CIDR sent to Vault (`203.0.113.45/32` for IPv4; `2001:db8:abcd:12::/64` for IPv6).
    pub vault_target: String,
    /// Whether the IP belongs to a private/local range (`RFC1918`, `CGNAT`, `ULA`).
    pub is_private: bool,
}

/// Canonicalizes an [`IpAddr`] for `/public/probe`: ALWAYS rejects loopback, link-local,
/// unspecified, multicast, and broadcast addresses, while preserving both public and private/local
/// ranges so the submitted link's `allow_private_ips` flag can decide whether local IPs apply.
///
/// # Errors
///
/// Returns an [`IpRejectReason::LoopbackOrUnusable`] description for unusable/loopback/link-local
/// addresses.
pub fn normalize_for_probe(ip: IpAddr) -> Result<NormalizedClientIp, IpRejectReason> {
    let canonical = ip.to_canonical();
    match canonical {
        IpAddr::V4(v4) => {
            if let Some(reason) = unusable_v4_reason(v4) {
                return Err(IpRejectReason::LoopbackOrUnusable(reason));
            }
            let cidr =
                Ipv4Net::new(v4, 32).map_or_else(|_| format!("{v4}/32"), |net| net.to_string());
            Ok(NormalizedClientIp {
                family: IpFamily::V4,
                raw_ip: v4.to_string(),
                vault_target: cidr,
                is_private: is_private_v4(v4),
            })
        }
        IpAddr::V6(v6) => {
            if let Some(reason) = unusable_v6_reason(v6) {
                return Err(IpRejectReason::LoopbackOrUnusable(reason));
            }
            let cidr = mask_ipv6_to_64(v6);
            Ok(NormalizedClientIp {
                family: IpFamily::V6,
                raw_ip: v6.to_string(),
                vault_target: cidr,
                is_private: is_private_v6(v6),
            })
        }
    }
}

/// Canonicalizes an [`IpAddr`] against a link's `allow_private_ips` policy.
///
/// Loopback and link-local addresses are ALWAYS rejected (`LoopbackOrUnusable`). RFC1918,
/// CGNAT, and IPv6 ULA ranges are accepted iff `allow_private_ips` is `true`.
///
/// # Errors
///
/// Returns [`IpRejectReason`] explaining why the address is ignored or disallowed.
pub fn normalize_for_whitelist(
    ip: IpAddr,
    allow_private_ips: bool,
) -> Result<NormalizedClientIp, IpRejectReason> {
    let norm = normalize_for_probe(ip)?;
    if norm.is_private && !allow_private_ips {
        return Err(IpRejectReason::PrivateNotAllowed(
            "Local/private IP addresses are disabled for this whitelist link",
        ));
    }
    Ok(norm)
}

/// Masks an IPv6 address down to its canonical `/64` network CIDR string (e.g.
/// `2001:db8:abcd:12::/64`).
#[must_use]
pub fn mask_ipv6_to_64(addr: Ipv6Addr) -> String {
    let masked = Ipv6Addr::from(u128::from(addr) & (!0u128 << 64));
    match Ipv6Net::new(masked, 64) {
        Ok(net) => net.to_string(),
        Err(_) => format!("{masked}/64"),
    }
}

const fn unusable_v4_reason(v4: Ipv4Addr) -> Option<&'static str> {
    if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
        return Some("Unspecified, multicast, or broadcast IPv4 addresses are ignored");
    }
    if v4.is_loopback() || v4.is_link_local() {
        return Some("Loopback and link-local IPv4 addresses are ignored");
    }
    None
}

const fn is_private_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && octets[1] >= 64 && octets[1] <= 127;
    v4.is_private() || is_cgnat
}

const fn unusable_v6_reason(v6: Ipv6Addr) -> Option<&'static str> {
    if v6.is_unspecified() || v6.is_multicast() {
        return Some("Unspecified or multicast IPv6 addresses are ignored");
    }
    if v6.is_loopback() || v6.is_unicast_link_local() {
        return Some("Loopback and link-local IPv6 addresses are ignored");
    }
    None
}

const fn is_private_v6(v6: Ipv6Addr) -> bool {
    v6.is_unique_local()
}

/// Signs a short-lived anti-spoofing proof token attesting that the server observed `target` on
/// protocol `family` within `[now, now + ttl_seconds]`.
///
/// Format: `<hex(utf8 payload)>.<hex(hmac-sha256 tag)>`, where payload is
/// `v1|<family>|<vault_target>|<expires_unix>|<nonce_hex>`.
///
/// # Errors
///
/// Returns an error string if HMAC initialization fails.
pub fn sign_probe_token(
    probe_secret: &[u8; 32],
    family: IpFamily,
    vault_target: &str,
    ttl_seconds: u64,
) -> Result<String, &'static str> {
    let ttl_i64 = i64::try_from(ttl_seconds).unwrap_or(120);
    let expires_at = Utc::now().timestamp() + ttl_i64;
    let mut nonce = [0u8; 8];
    rand::rng().fill_bytes(&mut nonce);
    let payload = format!(
        "v1|{}|{}|{}|{}",
        family.as_str(),
        vault_target,
        expires_at,
        hex::encode(nonce)
    );

    let mut mac = HmacSha256::new_from_slice(probe_secret).map_err(|_| "HMAC init failed")?;
    mac.update(payload.as_bytes());
    let tag = mac.finalize().into_bytes();

    Ok(format!(
        "{}.{}",
        hex::encode(payload.as_bytes()),
        hex::encode(tag)
    ))
}

/// Verifies a signed probe proof token for `expected_family` and validates its contained IP
/// range against loopback/link-local rules and the target link's `allow_private_ips` flag.
///
/// # Errors
///
/// Returns [`ProbeTokenError::MalformedOrForged`] when cryptographic signature, expiry, or syntax
/// fails, or [`ProbeTokenError::RejectedPolicy`] if the validly signed token's IP is rejected by
/// local/loopback policy.
pub fn verify_probe_token(
    probe_secret: &[u8; 32],
    token: &str,
    expected_family: IpFamily,
    max_ttl_seconds: u64,
    allow_private_ips: bool,
) -> Result<String, ProbeTokenError> {
    let (payload_hex, tag_hex) =
        token
            .split_once('.')
            .ok_or(ProbeTokenError::MalformedOrForged(
                "Malformed probe token format",
            ))?;
    if tag_hex.contains('.') {
        return Err(ProbeTokenError::MalformedOrForged(
            "Malformed probe token format",
        ));
    }

    let payload_bytes = hex::decode(payload_hex)
        .map_err(|_| ProbeTokenError::MalformedOrForged("Invalid probe token payload"))?;
    let tag_bytes = hex::decode(tag_hex)
        .map_err(|_| ProbeTokenError::MalformedOrForged("Invalid probe token signature"))?;

    let mut mac = HmacSha256::new_from_slice(probe_secret)
        .map_err(|_| ProbeTokenError::MalformedOrForged("HMAC init failed"))?;
    mac.update(&payload_bytes);
    mac.verify_slice(&tag_bytes)
        .map_err(|_| ProbeTokenError::MalformedOrForged("Invalid probe token signature"))?;

    let payload = std::str::from_utf8(&payload_bytes)
        .map_err(|_| ProbeTokenError::MalformedOrForged("Invalid probe token encoding"))?;
    let mut parts = payload.split('|');
    let version = parts
        .next()
        .ok_or(ProbeTokenError::MalformedOrForged("Missing token version"))?;
    let family_str = parts
        .next()
        .ok_or(ProbeTokenError::MalformedOrForged("Missing token family"))?;
    let target = parts
        .next()
        .ok_or(ProbeTokenError::MalformedOrForged("Missing token target"))?;
    let expires_str = parts
        .next()
        .ok_or(ProbeTokenError::MalformedOrForged("Missing token expiry"))?;
    let _nonce = parts
        .next()
        .ok_or(ProbeTokenError::MalformedOrForged("Missing token nonce"))?;
    if parts.next().is_some() || version != "v1" {
        return Err(ProbeTokenError::MalformedOrForged(
            "Unsupported probe token payload",
        ));
    }

    if family_str != expected_family.as_str() {
        return Err(ProbeTokenError::MalformedOrForged(
            "Probe token family mismatch",
        ));
    }

    let expires_at: i64 = expires_str
        .parse()
        .map_err(|_| ProbeTokenError::MalformedOrForged("Invalid probe token expiry"))?;
    let now = Utc::now().timestamp();
    if expires_at < now {
        return Err(ProbeTokenError::MalformedOrForged(
            "Probe token has expired; please reload the page",
        ));
    }
    let max_future = now + i64::try_from(max_ttl_seconds).unwrap_or(900) + 60;
    if expires_at > max_future {
        return Err(ProbeTokenError::MalformedOrForged(
            "Probe token expiry out of bounds",
        ));
    }

    let ip_for_check: IpAddr = match expected_family {
        IpFamily::V4 => {
            let net: Ipv4Net = target
                .parse()
                .map_err(|_| ProbeTokenError::MalformedOrForged("Invalid IPv4 probe target"))?;
            if net.prefix_len() != 32 {
                return Err(ProbeTokenError::MalformedOrForged(
                    "IPv4 probe target must be /32",
                ));
            }
            IpAddr::V4(net.addr())
        }
        IpFamily::V6 => {
            let net: Ipv6Net = target
                .parse()
                .map_err(|_| ProbeTokenError::MalformedOrForged("Invalid IPv6 probe target"))?;
            if net.prefix_len() != 64 {
                return Err(ProbeTokenError::MalformedOrForged(
                    "IPv6 probe target must be /64",
                ));
            }
            IpAddr::V6(net.network())
        }
    };

    let norm = normalize_for_whitelist(ip_for_check, allow_private_ips)
        .map_err(ProbeTokenError::RejectedPolicy)?;
    Ok(norm.vault_target)
}

/// Failure category returned by [`verify_probe_token`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeTokenError {
    /// Cryptographic, expiry, or structural failure (must fail submission loudly).
    MalformedOrForged(&'static str),
    /// Cryptographically valid token whose IP falls under an ignored/disallowed policy.
    RejectedPolicy(IpRejectReason),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_formats_as_32_and_ipv6_masks_to_64() {
        let v4: IpAddr = "203.0.113.45".parse().expect("valid v4");
        let n4 = normalize_for_whitelist(v4, false).expect("public v4");
        assert_eq!(n4.family, IpFamily::V4);
        assert_eq!(n4.vault_target, "203.0.113.45/32");

        let v6: IpAddr = "2001:db8:abcd:0012:dead:beef:cafe:1234"
            .parse()
            .expect("valid v6");
        let n6 = normalize_for_whitelist(v6, false).expect("public documentation v6");
        assert_eq!(n6.family, IpFamily::V6);
        assert_eq!(n6.vault_target, "2001:db8:abcd:12::/64");
    }

    #[test]
    fn loopback_and_link_local_are_always_ignored() {
        for addr in ["127.0.0.1", "::1", "169.254.10.20", "fe80::1234"] {
            let ip: IpAddr = addr.parse().expect("valid");
            assert!(matches!(
                normalize_for_whitelist(ip, true),
                Err(IpRejectReason::LoopbackOrUnusable(_))
            ));
            assert!(matches!(
                normalize_for_probe(ip),
                Err(IpRejectReason::LoopbackOrUnusable(_))
            ));
        }
    }

    #[test]
    fn private_local_ips_depend_on_link_flag() {
        let lan: IpAddr = "192.168.1.42".parse().expect("valid");
        assert!(matches!(
            normalize_for_whitelist(lan, false),
            Err(IpRejectReason::PrivateNotAllowed(_))
        ));
        let ok_lan = normalize_for_whitelist(lan, true).expect("allowed when link permits");
        assert_eq!(ok_lan.vault_target, "192.168.1.42/32");

        let ula: IpAddr = "fd12:3456:789a:1::99".parse().expect("valid");
        assert!(matches!(
            normalize_for_whitelist(ula, false),
            Err(IpRejectReason::PrivateNotAllowed(_))
        ));
        let ok_ula = normalize_for_whitelist(ula, true).expect("allowed when link permits");
        assert_eq!(ok_ula.vault_target, "fd12:3456:789a:1::/64");
    }

    #[test]
    fn signed_probe_token_roundtrip_and_tamper_rejection() {
        let secret = [0x42u8; 32];
        let token = sign_probe_token(&secret, IpFamily::V6, "2001:db8:abcd:12::/64", 120)
            .expect("sign succeeds");
        let verified =
            verify_probe_token(&secret, &token, IpFamily::V6, 120, false).expect("verify succeeds");
        assert_eq!(verified, "2001:db8:abcd:12::/64");

        assert!(verify_probe_token(&secret, &token, IpFamily::V4, 120, false).is_err());

        let mut forged = token.into_bytes();
        forged[0] = if forged[0] == b'a' { b'b' } else { b'a' };
        let forged = String::from_utf8(forged).expect("ascii");
        assert!(matches!(
            verify_probe_token(&secret, &forged, IpFamily::V6, 120, false),
            Err(ProbeTokenError::MalformedOrForged(_))
        ));
    }
}
