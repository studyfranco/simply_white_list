//! Client IP canonicalization, IPv4 `/32` and IPv6 `/64` normalization, complete bogon
//! table filtering aligned with `simply_ip_sync`, per-link private-IP gating, and challenge-bound
//! dual-stack probe proof tokens.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use hmac::{Hmac, KeyInit, Mac};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rand::Rng;
use serde::Serialize;
use sha2::Sha256;
use time::OffsetDateTime;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

static ALWAYS_UNUSABLE_RANGES: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    let mut nets = Vec::with_capacity(20);
    for (a, b, c, d, prefix, label) in [
        (0u8, 0u8, 0u8, 0u8, 8u8, "unspecified v4"),
        (127, 0, 0, 0, 8, "loopback v4"),
        (169, 254, 0, 0, 16, "link-local v4"),
        (192, 0, 0, 0, 24, "IETF protocol assignments"),
        (192, 0, 2, 0, 24, "TEST-NET-1"),
        (192, 88, 99, 0, 24, "former 6to4 relay anycast"),
        (198, 18, 0, 0, 15, "benchmarking"),
        (198, 51, 100, 0, 24, "TEST-NET-2"),
        (203, 0, 113, 0, 24, "TEST-NET-3"),
        (224, 0, 0, 0, 4, "multicast v4"),
        (240, 0, 0, 0, 4, "reserved v4"),
        (255, 255, 255, 255, 32, "limited broadcast v4"),
    ] {
        match Ipv4Net::new(Ipv4Addr::new(a, b, c, d), prefix) {
            Ok(net) => nets.push(IpNet::V4(net)),
            Err(err) => tracing::error!(label, error = %err, "Invalid static IPv4 bogon net"),
        }
    }
    for (segments, prefix, label) in [
        ([0u16, 0, 0, 0, 0, 0, 0, 0], 128u8, "unspecified v6"),
        ([0, 0, 0, 0, 0, 0, 0, 1], 128, "loopback v6"),
        ([0, 0, 0, 0, 0, 0xffff, 0, 0], 96, "ipv4-mapped v6"),
        ([0x0100, 0, 0, 0, 0, 0, 0, 0], 64, "discard-only v6"),
        ([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32, "documentation v6"),
        ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10, "link-local v6"),
        ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8, "multicast v6"),
    ] {
        let addr = Ipv6Addr::from(segments);
        match Ipv6Net::new(addr, prefix) {
            Ok(net) => nets.push(IpNet::V6(net)),
            Err(err) => tracing::error!(label, error = %err, "Invalid static IPv6 bogon net"),
        }
    }
    nets
});

static PRIVATE_RANGES: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    let mut nets = Vec::with_capacity(5);
    for (a, b, c, d, prefix) in [
        (10u8, 0u8, 0u8, 0u8, 8u8),
        (172, 16, 0, 0, 12),
        (192, 168, 0, 0, 16),
        (100, 64, 0, 0, 10),
    ] {
        if let Ok(net) = Ipv4Net::new(Ipv4Addr::new(a, b, c, d), prefix) {
            nets.push(IpNet::V4(net));
        }
    }
    if let Ok(net) = Ipv6Net::new(Ipv6Addr::from([0xfc00, 0, 0, 0, 0, 0, 0, 0]), 7) {
        nets.push(IpNet::V6(net));
    }
    nets
});

fn net_overlaps(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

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
    /// unspecified, multicast, broadcast, documentation, or reserved bogon ranges.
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
    /// Canonical CIDR sent to Vault (`93.184.216.45/32` for IPv4; `2606:4700:4700:12::/64` for IPv6).
    pub vault_target: String,
    /// Whether the IP belongs to a private/local range (`RFC1918`, `CGNAT`, `ULA`).
    pub is_private: bool,
}

/// Canonicalizes an [`IpAddr`] for `/public/probe`: ALWAYS rejects loopback, link-local,
/// unspecified, multicast, broadcast, documentation, and reserved bogon ranges, while preserving
/// private/local ranges (`RFC1918`, `CGNAT`, `ULA`) so the link's `allow_private_ips` flag governs them.
///
/// # Errors
///
/// Returns [`IpRejectReason::LoopbackOrUnusable`] if the normalized `/32` or `/64` target overlaps
/// any reserved bogon range.
pub fn normalize_for_probe(ip: IpAddr) -> Result<NormalizedClientIp, IpRejectReason> {
    let canonical = ip.to_canonical();
    let (family, raw_ip, target_net) = match canonical {
        IpAddr::V4(v4) => {
            let net = Ipv4Net::new(v4, 32).map_or_else(|_| IpNet::from(IpAddr::V4(v4)), IpNet::V4);
            (IpFamily::V4, v4.to_string(), net)
        }
        IpAddr::V6(v6) => {
            let masked = Ipv6Addr::from(u128::from(v6) & (!0u128 << 64));
            let net = Ipv6Net::new(masked, 64)
                .map_or_else(|_| IpNet::from(IpAddr::V6(masked)), IpNet::V6);
            (IpFamily::V6, v6.to_string(), net)
        }
    };

    if ALWAYS_UNUSABLE_RANGES
        .iter()
        .any(|reserved| net_overlaps(&target_net, reserved))
    {
        return Err(IpRejectReason::LoopbackOrUnusable(
            "Loopback, link-local, documentation, or reserved bogon addresses cannot be whitelisted",
        ));
    }

    let is_private = PRIVATE_RANGES
        .iter()
        .any(|priv_net| net_overlaps(&target_net, priv_net));

    Ok(NormalizedClientIp {
        family,
        raw_ip,
        vault_target: target_net.to_string(),
        is_private,
    })
}

/// Canonicalizes an [`IpAddr`] against a link's `allow_private_ips` policy.
///
/// Loopback, link-local, and bogon ranges are ALWAYS rejected (`LoopbackOrUnusable`). RFC1918,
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

/// Masks an IPv6 address down to its canonical `/64` network CIDR string.
#[must_use]
pub fn mask_ipv6_to_64(addr: Ipv6Addr) -> String {
    let masked = Ipv6Addr::from(u128::from(addr) & (!0u128 << 64));
    match Ipv6Net::new(masked, 64) {
        Ok(net) => net.to_string(),
        Err(_) => format!("{masked}/64"),
    }
}

/// Validated data extracted from a verified probe proof token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProbeToken {
    /// Canonical target CIDR (`x.x.x.x/32` or `xxxx::/64`).
    pub target: String,
    /// Whitelist link UUID bound to this proof token.
    pub link_id: Uuid,
    /// Ephemeral single-use challenge ID bound to this proof token.
    pub challenge_id: String,
}

/// Signs a short-lived, challenge-bound anti-spoofing proof token attesting that the server
/// observed `vault_target` on `family` for `link_id` & `challenge_id`.
///
/// Format: `<hex(utf8 payload)>.<hex(hmac-sha256 tag)>`, where payload is
/// `v2|<family>|<vault_target>|<expires_unix>|<link_id>|<challenge_id>|<nonce_hex>`.
///
/// # Errors
///
/// Returns an error string if HMAC initialization fails or `challenge_id` contains `|`.
pub fn sign_probe_token(
    probe_secret: &[u8; 32],
    family: IpFamily,
    vault_target: &str,
    link_id: Uuid,
    challenge_id: &str,
    ttl_seconds: u64,
) -> Result<String, &'static str> {
    if challenge_id.is_empty() || challenge_id.contains('|') {
        return Err("Invalid probe challenge identifier");
    }
    let ttl_i64 = i64::try_from(ttl_seconds).unwrap_or(120);
    let expires_at = OffsetDateTime::now_utc().unix_timestamp() + ttl_i64;
    let mut nonce = [0u8; 8];
    rand::rng().fill_bytes(&mut nonce);
    let payload = format!(
        "v2|{}|{}|{}|{}|{}|{}",
        family.as_str(),
        vault_target,
        expires_at,
        link_id,
        challenge_id,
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

/// Verifies a signed probe proof token for `expected_family` and `expected_link_id`, checking
/// cryptographic tag, expiry bounds, bogon table, and `allow_private_ips`.
///
/// # Errors
///
/// Returns [`ProbeTokenError::MalformedOrForged`] when signature, link binding, expiry, or syntax
/// fails, or [`ProbeTokenError::RejectedPolicy`] if the IP fails policy checks.
pub fn verify_probe_token(
    probe_secret: &[u8; 32],
    token: &str,
    expected_family: IpFamily,
    expected_link_id: Uuid,
    max_ttl_seconds: u64,
    allow_private_ips: bool,
) -> Result<VerifiedProbeToken, ProbeTokenError> {
    let payload_bytes = decode_and_verify_probe_mac(probe_secret, token)?;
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
    let link_id_str = parts.next().ok_or(ProbeTokenError::MalformedOrForged(
        "Missing token link binding",
    ))?;
    let challenge_id = parts.next().ok_or(ProbeTokenError::MalformedOrForged(
        "Missing token challenge",
    ))?;
    let _nonce = parts
        .next()
        .ok_or(ProbeTokenError::MalformedOrForged("Missing token nonce"))?;
    if parts.next().is_some() || version != "v2" || challenge_id.is_empty() {
        return Err(ProbeTokenError::MalformedOrForged(
            "Unsupported probe token payload",
        ));
    }

    if family_str != expected_family.as_str() {
        return Err(ProbeTokenError::MalformedOrForged(
            "Probe token family mismatch",
        ));
    }

    let token_link_id = Uuid::parse_str(link_id_str)
        .map_err(|_| ProbeTokenError::MalformedOrForged("Invalid token link binding"))?;
    if token_link_id != expected_link_id {
        return Err(ProbeTokenError::MalformedOrForged(
            "Probe token belongs to a different whitelist link",
        ));
    }

    let expires_at: i64 = expires_str
        .parse()
        .map_err(|_| ProbeTokenError::MalformedOrForged("Invalid probe token expiry"))?;
    let now = OffsetDateTime::now_utc().unix_timestamp();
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

    let ip_for_check = parse_probe_target_ip(target, expected_family)?;

    let norm = normalize_for_whitelist(ip_for_check, allow_private_ips).map_err(|reason| {
        ProbeTokenError::RejectedPolicy {
            challenge_id: challenge_id.to_owned(),
            reason,
        }
    })?;
    Ok(VerifiedProbeToken {
        target: norm.vault_target,
        link_id: token_link_id,
        challenge_id: challenge_id.to_owned(),
    })
}

fn decode_and_verify_probe_mac(
    probe_secret: &[u8; 32],
    token: &str,
) -> Result<Vec<u8>, ProbeTokenError> {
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
    Ok(payload_bytes)
}

fn parse_probe_target_ip(
    target: &str,
    expected_family: IpFamily,
) -> Result<IpAddr, ProbeTokenError> {
    match expected_family {
        IpFamily::V4 => {
            let net: Ipv4Net = target
                .parse()
                .map_err(|_| ProbeTokenError::MalformedOrForged("Invalid IPv4 probe target"))?;
            if net.prefix_len() != 32 {
                return Err(ProbeTokenError::MalformedOrForged(
                    "IPv4 probe target must be /32",
                ));
            }
            Ok(IpAddr::V4(net.addr()))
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
            Ok(IpAddr::V6(net.network()))
        }
    }
}

/// Failure category returned by [`verify_probe_token`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeTokenError {
    /// Cryptographic, expiry, link-binding, or structural failure.
    MalformedOrForged(&'static str),
    /// Cryptographically valid token whose IP falls under an ignored/disallowed policy.
    RejectedPolicy {
        /// Session challenge bound to this cryptographically authentic probe token.
        challenge_id: String,
        /// Policy reason why this stack's IP is ignored.
        reason: IpRejectReason,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ipv4_and_ipv6_normalize_correctly() {
        let v4: IpAddr = "93.184.216.34".parse().expect("valid v4");
        let n4 = normalize_for_whitelist(v4, false).expect("public v4");
        assert_eq!(n4.family, IpFamily::V4);
        assert_eq!(n4.vault_target, "93.184.216.34/32");

        let v6: IpAddr = "2606:4700:4700:0012:dead:beef:cafe:1234"
            .parse()
            .expect("valid v6");
        let n6 = normalize_for_whitelist(v6, false).expect("public v6");
        assert_eq!(n6.family, IpFamily::V6);
        assert_eq!(n6.vault_target, "2606:4700:4700:12::/64");
    }

    #[test]
    fn documentation_and_special_bogons_are_always_rejected() {
        for addr in [
            "127.0.0.1",
            "::1",
            "::2",
            "169.254.10.20",
            "fe80::1234",
            "192.0.2.1",
            "198.51.100.4",
            "203.0.113.9",
            "198.18.1.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "2001:db8:abcd:12::1",
            "100::1",
            "ff02::1",
        ] {
            let ip: IpAddr = addr.parse().expect("valid");
            assert!(
                matches!(
                    normalize_for_whitelist(ip, true),
                    Err(IpRejectReason::LoopbackOrUnusable(_))
                ),
                "{addr} must always be rejected even when allow_private_ips=true"
            );
        }
    }

    #[test]
    fn private_local_ips_depend_on_link_flag() {
        for addr in ["10.1.2.3", "172.16.0.5", "192.168.1.42", "100.64.1.2"] {
            let lan: IpAddr = addr.parse().expect("valid");
            assert!(matches!(
                normalize_for_whitelist(lan, false),
                Err(IpRejectReason::PrivateNotAllowed(_))
            ));
            let ok_lan = normalize_for_whitelist(lan, true).expect("allowed when link permits");
            assert!(ok_lan.is_private);
        }

        let ula: IpAddr = "fd12:3456:789a:1::99".parse().expect("valid");
        assert!(matches!(
            normalize_for_whitelist(ula, false),
            Err(IpRejectReason::PrivateNotAllowed(_))
        ));
        let ok_ula = normalize_for_whitelist(ula, true).expect("allowed when link permits");
        assert_eq!(ok_ula.vault_target, "fd12:3456:789a:1::/64");
    }

    #[test]
    fn challenge_bound_probe_token_roundtrip_and_cross_link_rejection() {
        let secret = [0x42u8; 32];
        let link_a = Uuid::new_v4();
        let link_b = Uuid::new_v4();
        let ch = "ch_abc123";

        let token = sign_probe_token(
            &secret,
            IpFamily::V6,
            "2606:4700:4700:12::/64",
            link_a,
            ch,
            120,
        )
        .expect("sign succeeds");

        let verified = verify_probe_token(&secret, &token, IpFamily::V6, link_a, 120, false)
            .expect("verify succeeds");
        assert_eq!(verified.target, "2606:4700:4700:12::/64");
        assert_eq!(verified.link_id, link_a);
        assert_eq!(verified.challenge_id, ch);

        // Wrong link or wrong family fails
        assert!(verify_probe_token(&secret, &token, IpFamily::V6, link_b, 120, false).is_err());
        assert!(verify_probe_token(&secret, &token, IpFamily::V4, link_a, 120, false).is_err());

        // Tampering fails
        let mut forged = token.into_bytes();
        forged[0] = if forged[0] == b'a' { b'b' } else { b'a' };
        let forged = String::from_utf8(forged).expect("ascii");
        assert!(matches!(
            verify_probe_token(&secret, &forged, IpFamily::V6, link_a, 120, false),
            Err(ProbeTokenError::MalformedOrForged(_))
        ));
    }
}
