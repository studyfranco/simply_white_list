//! Parsing and evaluation of `bound_ips` ACL rules (CIDRs, bare IPs, and DNS/Docker
//! hostnames) for API key source-address restriction.

use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;

use crate::dns_cache::{DnsCache, hostname_rejection};

/// Validates and normalizes a comma-separated `bound_ips` specification.
///
/// Bare IP addresses are canonicalized alongside CIDRs (`IpNet`) and valid DNS/Docker hostnames
/// (single-label names and underscores allowed via [`hostname_rejection`]). Returns `Ok(None)` when
/// blank/empty so callers can clear restrictions.
///
/// # Errors
///
/// Returns an error description if any comma-separated item is empty or fails CIDR/IP/hostname
/// validation.
pub fn validate_bound_ips(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let mut normalized = Vec::new();
    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return Err("bound_ips contains an empty entry".to_owned());
        }
        if let Ok(net) = IpNet::from_str(token) {
            normalized.push(normalize_net(net).to_string());
        } else if let Ok(ip) = IpAddr::from_str(token) {
            normalized.push(ip.to_canonical().to_string());
        } else if hostname_rejection(token).is_none() {
            normalized.push(token.to_ascii_lowercase());
        } else {
            return Err(format!("Invalid bound_ips entry: '{token}'"));
        }
    }

    Ok(Some(normalized.join(", ")))
}

/// Checks whether `client_ip` matches the optional comma-separated `bound_ips` allowlist.
///
/// Returns `true` when `bound_ips` is `None` or whitespace-only.
pub async fn matches_bound_ips(
    bound_ips: Option<&str>,
    client_ip: IpAddr,
    dns_cache: &DnsCache,
) -> bool {
    let Some(raw) = bound_ips.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };

    let canonical_client = client_ip.to_canonical();
    let mut hostnames = Vec::new();

    for part in raw.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if let Ok(net) = IpNet::from_str(token) {
            if normalize_net(net).contains(&canonical_client) {
                return true;
            }
        } else if let Ok(ip) = IpAddr::from_str(token) {
            if ip.to_canonical() == canonical_client {
                return true;
            }
        } else if hostname_rejection(token).is_none() {
            hostnames.push(token);
        }
    }

    for host in hostnames {
        let resolved = dns_cache.resolve(host).await;
        if resolved
            .iter()
            .any(|ip| ip.to_canonical() == canonical_client)
        {
            return true;
        }
    }

    false
}

fn normalize_net(net: IpNet) -> IpNet {
    match net.addr().to_canonical() {
        IpAddr::V4(v4) => {
            if let IpNet::V6(v6net) = net {
                let v4_prefix = v6net.prefix_len().saturating_sub(96).min(32);
                if let Ok(v4net) = ipnet::Ipv4Net::new(v4, v4_prefix) {
                    return IpNet::V4(v4net.trunc());
                }
            }
            net.trunc()
        }
        IpAddr::V6(_) => net.trunc(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cidr_bare_ip_and_docker_hostname_validation() {
        let cache = DnsCache::new();
        let allowed =
            validate_bound_ips("198.51.100.0/24, 2001:db8:1::2, traefik_proxy, localhost")
                .expect("valid");
        let mapped: IpAddr = "::ffff:198.51.100.55".parse().expect("valid");
        assert!(matches_bound_ips(allowed.as_deref(), mapped, &cache).await);

        let outside: IpAddr = "93.184.216.34".parse().expect("valid");
        assert!(!matches_bound_ips(allowed.as_deref(), outside, &cache).await);
    }

    #[test]
    fn invalid_entries_are_rejected() {
        assert!(validate_bound_ips("-bad-host").is_err());
        assert!(validate_bound_ips("10.0.0.256").is_err());
        assert!(validate_bound_ips("10.0.0.0/99").is_err());
        assert!(validate_bound_ips("10.0.0.1, ").is_err());
        assert!(validate_bound_ips("   ").expect("empty").is_none());
    }
}
