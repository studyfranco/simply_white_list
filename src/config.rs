//! Runtime configuration loaded from environment variables / Docker secrets (`_FILE` and
//! `/run/secrets/<var>`), validated eagerly on startup, and shared [`TrustedProxies`] matcher.

use std::env;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;

use crate::bound_ips::validate_bound_ips;
use crate::dns_cache::{DnsCache, hostname_rejection};

const DEFAULT_BOOT_GRACE_PERIOD: Duration = Duration::from_secs(5);
const MASTER_HEX_LEN: usize = 64;
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Default retention period (days) for `audit_logs` before scheduled purge (`0` = keep forever).
pub const DEFAULT_AUDIT_LOG_RETENTION_DAYS: i64 = 365;

/// Default rate limit for `/public/*` and `/l/*` per client IP per minute.
pub const DEFAULT_PUBLIC_RATE_LIMIT_PER_MINUTE: u32 = 180;

/// Default rate limit for `/api/*` per client IP per minute.
pub const DEFAULT_API_RATE_LIMIT_PER_MINUTE: u32 = 300;

/// Reads a configuration secret using Docker/container precedence:
///
/// 1. `<VAR>_FILE` path contents (trimmed). If `<VAR>_FILE` is explicitly set and non-empty, this
///    function **fails closed** (`Err`) when the referenced file is missing, unreadable, exceeds
///    64 KiB, or is empty after trimming — it never falls back to `/run/secrets` or `<VAR>`.
/// 2. `/run/secrets/<var_lowercase>` contents (trimmed). Absence (`NotFound`) falls through to
///    `<VAR>`, while unreadable, oversized, or empty mounted secret files **fail closed** (`Err`).
/// 3. `<VAR>` environment variable (trimmed, ignored if empty).
///
/// # Errors
///
/// Returns an error if `<VAR>_FILE` cannot be read/is empty/oversized, or if an existing
/// `/run/secrets/<var_lowercase>` file cannot be read/is empty/oversized.
pub fn get_secret_or_env(var_name: &str) -> Result<Option<String>, String> {
    read_secret_or_env_with(
        var_name,
        &|name| match env::var_os(name) {
            Some(val) => val
                .into_string()
                .map(Some)
                .map_err(|_| format!("{name} is not valid UTF-8")),
            None => Ok(None),
        },
        Path::new("/run/secrets"),
    )
}

fn open_secret_file_hardened(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "riscv64")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        const LINUX_O_NONBLOCK: i32 = 0o4000;
        const LINUX_O_NOFOLLOW: i32 = 0o400_000;
        const LINUX_O_CLOEXEC: i32 = 0o2_000_000;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(LINUX_O_NOFOLLOW | LINUX_O_NONBLOCK | LINUX_O_CLOEXEC)
            .open(path)
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        const LINUX_O_NONBLOCK: i32 = 0o4000;
        const LINUX_O_NOFOLLOW: i32 = 0o100_000;
        const LINUX_O_CLOEXEC: i32 = 0o2_000_000;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(LINUX_O_NOFOLLOW | LINUX_O_NONBLOCK | LINUX_O_CLOEXEC)
            .open(path)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    )))]
    {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
        }
        std::fs::File::open(path)
    }
}

fn read_bounded_secret_file(
    label: &str,
    path: &Path,
) -> Result<Result<String, std::io::ErrorKind>, String> {
    use std::io::Read;

    let file = match open_secret_file_hardened(path) {
        Ok(f) => f,
        Err(err) => return Ok(Err(err.kind())),
    };
    let metadata = file.metadata().map_err(|err| {
        format!(
            "{label} secret file metadata could not be read ({})",
            err.kind()
        )
    })?;
    if !metadata.is_file() {
        return Err(format!(
            "{label} secret file is not a regular file (NotRegularFile)"
        ));
    }
    let mut buf = Vec::new();
    file.take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("{label} secret file could not be read ({})", err.kind()))?;
    if buf.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(format!(
            "{label} secret file exceeds maximum size ({MAX_SECRET_FILE_BYTES} bytes)"
        ));
    }
    let content =
        String::from_utf8(buf).map_err(|_| format!("{label} secret file is not valid UTF-8"))?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} secret file is empty"));
    }
    Ok(Ok(trimmed.to_owned()))
}

fn read_secret_or_env_with<F>(
    var_name: &str,
    get_env: &F,
    secrets_dir: &Path,
) -> Result<Option<String>, String>
where
    F: Fn(&str) -> Result<Option<String>, String>,
{
    let file_var = format!("{var_name}_FILE");
    if let Some(raw_path) = get_env(&file_var)? {
        let trimmed_path = raw_path.trim();
        if !trimmed_path.is_empty() {
            return match read_bounded_secret_file(&file_var, Path::new(trimmed_path))? {
                Ok(secret) => Ok(Some(secret)),
                Err(kind) => Err(format!(
                    "{file_var} references unreadable secret file ({kind})"
                )),
            };
        }
    }

    let default_secret_path = secrets_dir.join(var_name.to_ascii_lowercase());
    let default_label = format!("/run/secrets/{}", var_name.to_ascii_lowercase());
    match read_bounded_secret_file(&default_label, &default_secret_path)? {
        Ok(secret) => return Ok(Some(secret)),
        Err(std::io::ErrorKind::NotFound) => {}
        Err(kind) => {
            return Err(format!(
                "{default_label} exists or is mounted but could not be read ({kind})"
            ));
        }
    }

    Ok(get_env(var_name)?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty()))
}

/// One validated `TRUSTED_PROXIES` matcher entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyMatcher {
    /// Static IPv4/IPv6 host or CIDR range.
    Network(IpNet),
    /// Dynamic hostname (resolved through [`DnsCache`] with `30s` positive / `5s` negative TTL).
    Hostname(String),
}

impl ProxyMatcher {
    /// Returns the human/operator representation serialized by `GET /api/settings`.
    #[must_use]
    pub fn as_display_string(&self) -> String {
        match self {
            Self::Network(net) => net.to_string(),
            Self::Hostname(host) => host.clone(),
        }
    }
}

/// Dynamic/static trusted reverse-proxy boundary (`TRUSTED_PROXIES`), supporting bare IPs, CIDRs,
/// and Docker container/service hostnames (including single-label names & underscores).
#[derive(Clone, Debug, Default)]
pub struct TrustedProxies {
    matchers: Arc<Vec<ProxyMatcher>>,
    static_nets: Arc<Vec<IpNet>>,
    hostnames: Arc<Vec<String>>,
    dns_cache: DnsCache,
}

impl TrustedProxies {
    /// Builds [`TrustedProxies`] from parsed [`ProxyMatcher`] items sharing `dns_cache`.
    #[must_use]
    pub fn from_matchers(matchers: Vec<ProxyMatcher>, dns_cache: DnsCache) -> Self {
        let static_nets: Vec<IpNet> = matchers
            .iter()
            .filter_map(|m| match m {
                ProxyMatcher::Network(net) => Some(*net),
                ProxyMatcher::Hostname(_) => None,
            })
            .collect();
        let hostnames: Vec<String> = matchers
            .iter()
            .filter_map(|m| match m {
                ProxyMatcher::Hostname(name) => Some(name.clone()),
                ProxyMatcher::Network(_) => None,
            })
            .collect();

        Self {
            matchers: Arc::new(matchers),
            static_nets: Arc::new(static_nets),
            hostnames: Arc::new(hostnames),
            dns_cache,
        }
    }

    /// Parses comma-separated `TRUSTED_PROXIES` text (empty/None yields trust-nothing default).
    ///
    /// # Errors
    ///
    /// Fails loudly if any non-empty item is neither a valid IP/CIDR nor a valid DNS/Docker
    /// hostname (catching typos such as `10.0.0.256` or `10.0.0.0/99`).
    pub fn parse(raw: Option<&str>, dns_cache: DnsCache) -> Result<Self, String> {
        let Some(list) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::from_matchers(Vec::new(), dns_cache));
        };

        let mut matchers = Vec::new();
        for part in list.split(',') {
            let token = part.trim();
            if token.is_empty() {
                continue;
            }
            if let Ok(net) = IpNet::from_str(token) {
                matchers.push(ProxyMatcher::Network(normalize_ipnet(net)));
            } else if let Ok(ip) = std::net::IpAddr::from_str(token) {
                matchers.push(ProxyMatcher::Network(IpNet::from(ip.to_canonical())));
            } else if let Some(reason) = hostname_rejection(token) {
                return Err(format!("Invalid TRUSTED_PROXIES entry '{token}': {reason}"));
            } else {
                matchers.push(ProxyMatcher::Hostname(token.to_ascii_lowercase()));
            }
        }
        Ok(Self::from_matchers(matchers, dns_cache))
    }

    /// Parses a comma-separated list with a fresh [`DnsCache`] (convenient for tests).
    ///
    /// # Errors
    ///
    /// Returns an error string if any entry is invalid.
    pub fn parse_list(raw: &str) -> Result<Self, String> {
        Self::parse(Some(raw), DnsCache::new())
    }

    /// Constructs a static-only [`TrustedProxies`] from pre-parsed networks.
    #[must_use]
    pub fn from_networks(nets: Vec<IpNet>) -> Self {
        let matchers = nets
            .into_iter()
            .map(|n| ProxyMatcher::Network(normalize_ipnet(n)))
            .collect();
        Self::from_matchers(matchers, DnsCache::new())
    }

    /// Returns `true` when no trusted proxies are configured (forwarding headers ignored).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.matchers.is_empty()
    }

    /// Returns a reference to the shared [`DnsCache`].
    #[must_use]
    pub const fn dns_cache(&self) -> &DnsCache {
        &self.dns_cache
    }

    /// Returns the configured proxy entries formatted for `GET /api/settings`.
    #[must_use]
    pub fn display_entries(&self) -> Vec<String> {
        self.matchers
            .iter()
            .map(ProxyMatcher::as_display_string)
            .collect()
    }

    /// Resolves all static networks plus any currently-resolved hostname entries.
    pub async fn resolved_networks(&self) -> std::borrow::Cow<'_, [IpNet]> {
        if self.hostnames.is_empty() {
            return std::borrow::Cow::Borrowed(&self.static_nets);
        }
        let mut all = (*self.static_nets).clone();
        for host in self.hostnames.iter() {
            all.extend(self.dns_cache.resolve_nets(host).await);
        }
        std::borrow::Cow::Owned(all)
    }

    /// Primes hostname resolution once at boot and, if any hostname failed (e.g. Docker DNS race),
    /// schedules one background retry after a short grace period without blocking startup.
    pub fn prime_with_grace(&self) {
        if self.hostnames.is_empty() {
            return;
        }
        let proxies = self.clone();
        tokio::spawn(async move {
            let mut failed = Vec::new();
            for host in proxies.hostnames.iter() {
                if proxies.dns_cache.force_resolve_nets(host).await.is_empty() {
                    failed.push(host.clone());
                }
            }
            if failed.is_empty() {
                tracing::info!(
                    count = proxies.hostnames.len(),
                    "All TRUSTED_PROXIES hostname entries resolved at startup"
                );
                return;
            }
            tracing::warn!(
                unresolved = ?failed,
                grace_secs = DEFAULT_BOOT_GRACE_PERIOD.as_secs(),
                "Some TRUSTED_PROXIES hostnames failed startup DNS lookup; retrying after grace period"
            );
            tokio::time::sleep(DEFAULT_BOOT_GRACE_PERIOD).await;
            let mut still_failing = Vec::new();
            for host in &failed {
                if proxies.dns_cache.force_resolve_nets(host).await.is_empty() {
                    still_failing.push(host.clone());
                }
            }
            if still_failing.is_empty() {
                tracing::info!("All TRUSTED_PROXIES hostnames resolved after boot grace period");
            } else {
                tracing::error!(
                    unresolved = ?still_failing,
                    "TRUSTED_PROXIES hostnames remain unresolvable after boot grace period; continuing without trusting unresolved names"
                );
            }
        });
    }
}

fn normalize_ipnet(net: IpNet) -> IpNet {
    match net.addr().to_canonical() {
        std::net::IpAddr::V4(v4) => {
            if let IpNet::V6(v6net) = net {
                let prefix = v6net.prefix_len().saturating_sub(96).min(32);
                if let Ok(v4net) = ipnet::Ipv4Net::new(v4, prefix) {
                    return IpNet::V4(v4net.trunc());
                }
            }
            net.trunc()
        }
        std::net::IpAddr::V6(_) => net.trunc(),
    }
}

/// Validated runtime configuration for `simply_white_list`.
#[derive(Clone, Debug)]
pub struct Config {
    /// Bind host address (`BIND_HOST`, fallback `HOST`, default `"0.0.0.0"`).
    pub host: String,
    /// Bind port (`PORT`, default `3004`).
    pub port: u16,
    /// `SeaORM` database connection string (`DATABASE_URL` or `DATABASE_URL_FILE`).
    pub database_url: String,
    /// Maximum HTTP request body size in bytes (`MAX_BODY_SIZE_MIB`, clamped `1..=16` MiB).
    pub max_body_bytes: usize,
    /// Raw `WHITELIST_ENCRYPTION_KEY` (or alias `SIGNING_SECRET_KEY`, `_FILE` supported).
    pub encryption_key_raw: Option<String>,
    /// Linked `simply_ip_vault` base URL (`VAULT_BASE_URL`).
    pub vault_base_url: Option<String>,
    /// Linked `simply_ip_vault` API key (`VAULT_API_KEY` or `_FILE`).
    pub vault_api_key: Option<String>,
    /// Linked `simply_ip_vault` signing secret (`VAULT_SIGNING_SECRET` or `_FILE`).
    pub vault_signing_secret: Option<String>,
    /// HTTP timeout in seconds when talking to `simply_ip_vault` (`VAULT_TIMEOUT_SECONDS`).
    pub vault_timeout_secs: u64,
    /// Whether cleanup uses Vault hard delete (`hard=true`) instead of soft delete (`false`).
    pub vault_delete_hard: bool,
    /// Optional IPv4-only probe endpoint URL (`IPV4_PROBE_URL`).
    pub ipv4_probe_url: Option<String>,
    /// Optional IPv6-only probe endpoint URL (`IPV6_PROBE_URL`).
    pub ipv6_probe_url: Option<String>,
    /// Explicit CORS origin header emitted on `/public/probe` (`PROBE_ALLOWED_ORIGIN`).
    ///
    /// `None` by default (never emits wildcard `Access-Control-Allow-Origin: *`).
    pub probe_allowed_origin: Option<String>,
    /// Validity window in seconds for signed probe tokens (`PROBE_TOKEN_TTL_SECONDS`).
    pub probe_token_ttl_secs: u64,
    /// Optional explicit HMAC secret for probe proof tokens (`PROBE_SIGNING_SECRET` or `_FILE`).
    pub probe_signing_secret: Option<String>,
    /// Default whitelist link validity TTL in hours (`DEFAULT_LINK_TTL_HOURS`, default `24`).
    pub default_link_ttl_hours: i64,
    /// Maximum allowed whitelist link validity TTL in hours (`MAX_LINK_TTL_HOURS`, default `72`).
    pub max_link_ttl_hours: i64,
    /// Default usage limit per link (`DEFAULT_LINK_MAX_USES`, default `1`).
    pub default_link_max_uses: i32,
    /// Maximum allowed usage limit per link (`MAX_LINK_MAX_USES`, default `1`; `0` = unlimited).
    pub max_link_max_uses: i32,
    /// Default IP whitelist grant duration in days (`DEFAULT_WHITELIST_DURATION_DAYS`, default `1`;
    /// `0` = infinite).
    pub default_whitelist_duration_days: i32,
    /// Maximum allowed IP whitelist grant duration in days (`MAX_WHITELIST_DURATION_DAYS`,
    /// default `0` = unlimited/infinite permitted).
    pub max_whitelist_duration_days: i32,
    /// Hour of day (UTC, `0..=23`) when the daily cleanup cron runs
    /// (`WHITELIST_CLEANUP_HOUR`, default `5`).
    pub whitelist_cleanup_hour: u32,
    /// Minute of hour (`0..=59`) for the daily cleanup cron (`WHITELIST_CLEANUP_MINUTE`, default `0`).
    pub whitelist_cleanup_minute: u32,
    /// Retention in days for audit log entries (`AUDIT_LOG_RETENTION_DAYS`, default `365`; `0` =
    /// disabled).
    pub audit_log_retention_days: i64,
    /// Whether the Master key may bypass `MAX_LINK_*` / `MAX_WHITELIST_DURATION_DAYS` ceilings.
    pub master_bypass_link_limits: bool,
    /// Trusted proxy CIDRs / IPs / hostnames permitted to supply forwarding headers.
    pub trusted_proxies: TrustedProxies,
    /// Optional CIDR/IP/hostname ACL applied to the auto-bootstrapped Master key.
    pub bootstrap_subnet: Option<String>,
    /// Optional fixed 64-hex API key used only when bootstrapping an empty database (`_FILE` ok).
    pub initial_master_key: Option<String>,
    /// Optional fixed 64-hex signing secret used only when bootstrapping (`_FILE` ok).
    pub initial_master_signing_secret: Option<String>,
    /// Maximum requests per minute per client IP for `/public/*` and `/l/*` (`default 180`).
    pub public_rate_limit_per_minute: u32,
    /// Maximum requests per minute per client IP for `/api/*` (`default 300`).
    pub api_rate_limit_per_minute: u32,
    /// Directory containing static `WebUI` assets (`STATIC_DIR`, default `"static"`).
    pub static_dir: PathBuf,
}

impl Config {
    /// Reads and validates configuration from environment variables and Docker secret files.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string when numeric bounds, URLs, `INITIAL_MASTER_*` hex
    /// secrets, `TRUSTED_PROXIES`, `PROBE_ALLOWED_ORIGIN`, or `BOOTSTRAP_SUBNET` fail validation.
    pub fn from_env() -> Result<Self, String> {
        let host = env_non_empty("BIND_HOST")
            .or_else(|| env_non_empty("HOST"))
            .unwrap_or_else(|| "0.0.0.0".to_owned());
        let port = parse_env::<u16>("PORT", 3004)?;
        let database_url = get_secret_or_env("DATABASE_URL")?
            .unwrap_or_else(|| "sqlite://simply_white_list.db?mode=rwc".to_owned());

        let mib = parse_env::<i64>("MAX_BODY_SIZE_MIB", 1)?.clamp(1, 16);
        let max_body_bytes = usize::try_from(mib)
            .map_err(|_| "MAX_BODY_SIZE_MIB conversion overflow".to_owned())?
            * 1024
            * 1024;

        let encryption_key_raw = match get_secret_or_env("WHITELIST_ENCRYPTION_KEY")? {
            Some(val) => Some(val),
            None => get_secret_or_env("SIGNING_SECRET_KEY")?,
        };

        let vault = parse_vault_config()?;
        let probe = parse_probe_config()?;
        let policy = parse_policy_config()?;

        let dns_cache = DnsCache::new();
        let trusted_proxies =
            TrustedProxies::parse(env_non_empty("TRUSTED_PROXIES").as_deref(), dns_cache)?;
        let bootstrap_subnet = match env_non_empty("BOOTSTRAP_SUBNET") {
            Some(raw) => validate_bound_ips(&raw)
                .map_err(|err| format!("Invalid BOOTSTRAP_SUBNET: {err}"))?,
            None => None,
        };

        let initial_master_key = get_secret_or_env("INITIAL_MASTER_KEY")?;
        if let Some(ref key) = initial_master_key {
            validate_hex_256("INITIAL_MASTER_KEY", key)?;
        }
        let initial_master_signing_secret = get_secret_or_env("INITIAL_MASTER_SIGNING_SECRET")?;
        if let Some(ref secret) = initial_master_signing_secret {
            validate_hex_256("INITIAL_MASTER_SIGNING_SECRET", secret)?;
        }

        let public_rate_limit_per_minute = parse_env::<u32>(
            "PUBLIC_RATE_LIMIT_PER_MINUTE",
            DEFAULT_PUBLIC_RATE_LIMIT_PER_MINUTE,
        )?
        .max(1);
        let api_rate_limit_per_minute = parse_env::<u32>(
            "API_RATE_LIMIT_PER_MINUTE",
            DEFAULT_API_RATE_LIMIT_PER_MINUTE,
        )?
        .max(1);

        let static_dir =
            PathBuf::from(env_non_empty("STATIC_DIR").unwrap_or_else(|| "static".to_owned()));

        Ok(Self {
            host,
            port,
            database_url,
            max_body_bytes,
            encryption_key_raw,
            vault_base_url: vault.base_url,
            vault_api_key: vault.api_key,
            vault_signing_secret: vault.signing_secret,
            vault_timeout_secs: vault.timeout_secs,
            vault_delete_hard: vault.delete_hard,
            ipv4_probe_url: probe.ipv4_url,
            ipv6_probe_url: probe.ipv6_url,
            probe_allowed_origin: probe.allowed_origin,
            probe_token_ttl_secs: probe.token_ttl_secs,
            probe_signing_secret: probe.signing_secret,
            default_link_ttl_hours: policy.default_link_ttl_hours,
            max_link_ttl_hours: policy.max_link_ttl_hours,
            default_link_max_uses: policy.default_link_max_uses,
            max_link_max_uses: policy.max_link_max_uses,
            default_whitelist_duration_days: policy.default_whitelist_duration_days,
            max_whitelist_duration_days: policy.max_whitelist_duration_days,
            whitelist_cleanup_hour: policy.whitelist_cleanup_hour,
            whitelist_cleanup_minute: policy.whitelist_cleanup_minute,
            audit_log_retention_days: policy.audit_log_retention_days,
            master_bypass_link_limits: policy.master_bypass_link_limits,
            trusted_proxies,
            bootstrap_subnet,
            initial_master_key,
            initial_master_signing_secret,
            public_rate_limit_per_minute,
            api_rate_limit_per_minute,
            static_dir,
        })
    }

    /// Returns `true` when `VAULT_BASE_URL`, `VAULT_API_KEY`, and `VAULT_SIGNING_SECRET` are all
    /// configured.
    #[must_use]
    pub const fn is_vault_configured(&self) -> bool {
        self.vault_base_url.is_some()
            && self.vault_api_key.is_some()
            && self.vault_signing_secret.is_some()
    }
}

fn validate_hex_256(name: &str, raw: &str) -> Result<(), String> {
    if raw.len() != MASTER_HEX_LEN || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{name} must be exactly {MASTER_HEX_LEN} hexadecimal characters (32 bytes); got {} chars",
            raw.chars().count()
        ));
    }
    Ok(())
}

struct VaultConfig {
    base_url: Option<String>,
    api_key: Option<String>,
    signing_secret: Option<String>,
    timeout_secs: u64,
    delete_hard: bool,
}

struct ProbeConfig {
    ipv4_url: Option<String>,
    ipv6_url: Option<String>,
    allowed_origin: Option<String>,
    token_ttl_secs: u64,
    signing_secret: Option<String>,
}

struct PolicyConfig {
    default_link_ttl_hours: i64,
    max_link_ttl_hours: i64,
    default_link_max_uses: i32,
    max_link_max_uses: i32,
    default_whitelist_duration_days: i32,
    max_whitelist_duration_days: i32,
    whitelist_cleanup_hour: u32,
    whitelist_cleanup_minute: u32,
    audit_log_retention_days: i64,
    master_bypass_link_limits: bool,
}

fn parse_vault_config() -> Result<VaultConfig, String> {
    let base_url = env_non_empty("VAULT_BASE_URL")
        .map(|u| validate_http_url("VAULT_BASE_URL", &u))
        .transpose()?
        .map(|u| u.trim_end_matches('/').to_owned());
    let api_key = get_secret_or_env("VAULT_API_KEY")?;
    let signing_secret = get_secret_or_env("VAULT_SIGNING_SECRET")?;
    let timeout_secs = u64::try_from(parse_env::<i64>("VAULT_TIMEOUT_SECONDS", 10)?.clamp(1, 60))
        .map_err(|_| "Invalid VAULT_TIMEOUT_SECONDS".to_owned())?;
    let delete_hard = parse_bool_env("VAULT_DELETE_HARD", false)?;
    Ok(VaultConfig {
        base_url,
        api_key,
        signing_secret,
        timeout_secs,
        delete_hard,
    })
}

fn parse_probe_config() -> Result<ProbeConfig, String> {
    let ipv4_url = env_non_empty("IPV4_PROBE_URL")
        .map(|u| validate_http_url("IPV4_PROBE_URL", &u))
        .transpose()?;
    let ipv6_url = env_non_empty("IPV6_PROBE_URL")
        .map(|u| validate_http_url("IPV6_PROBE_URL", &u))
        .transpose()?;
    let allowed_origin = match env_non_empty("PROBE_ALLOWED_ORIGIN") {
        None => None,
        Some(raw) if raw == "*" => {
            tracing::warn!(
                "Ignoring wildcard PROBE_ALLOWED_ORIGIN='*'; CORS will only be emitted when set to an explicit http(s) origin"
            );
            None
        }
        Some(raw) => Some(validate_origin("PROBE_ALLOWED_ORIGIN", &raw)?),
    };
    let token_ttl_secs =
        u64::try_from(parse_env::<i64>("PROBE_TOKEN_TTL_SECONDS", 120)?.clamp(15, 900))
            .map_err(|_| "Invalid PROBE_TOKEN_TTL_SECONDS".to_owned())?;
    let signing_secret = get_secret_or_env("PROBE_SIGNING_SECRET")?;
    Ok(ProbeConfig {
        ipv4_url,
        ipv6_url,
        allowed_origin,
        token_ttl_secs,
        signing_secret,
    })
}

/// Extracts the canonical `scheme://host[:port]` origin from an `http://` or `https://` URL
/// using strict authority validation (IPv6 `[...]`, IPv4, or DNS host; optional port `1..=65535`;
/// default ports `80`/`443` omitted; rejects userinfo `@`, `\`, whitespace, control chars, and `*`).
///
/// # Errors
///
/// Returns a descriptive validation error if `raw` does not begin with `http://` or `https://` or
/// contains a malformed authority or forbidden characters.
pub fn extract_http_origin(raw: &str) -> Result<String, String> {
    let (origin, _) = parse_http_url_parts("URL", raw)?;
    Ok(origin)
}

fn validate_origin(name: &str, raw: &str) -> Result<String, String> {
    let (origin, rest) = parse_http_url_parts(name, raw)?;
    if !matches!(rest, "" | "/") {
        return Err(format!(
            "{name} must contain only scheme://host[:port] without paths, queries, or fragments (got '{raw}')"
        ));
    }
    Ok(origin)
}

fn parse_http_url_parts<'a>(name: &str, raw: &'a str) -> Result<(String, &'a str), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    if trimmed.contains('\\') || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "{name} must not contain whitespace, control characters, or backslashes"
        ));
    }
    let (scheme, after_scheme, default_port) = if let Some(rest) = trimmed.strip_prefix("https://")
    {
        ("https", rest, 443_u16)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http", rest, 80_u16)
    } else {
        return Err(format!("{name} must start with http:// or https://"));
    };

    let split_idx = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let (authority, rest) = after_scheme.split_at(split_idx);
    let canonical_authority = validate_authority(name, authority, default_port)?;
    Ok((format!("{scheme}://{canonical_authority}"), rest))
}

fn validate_authority(name: &str, authority: &str, default_port: u16) -> Result<String, String> {
    if authority.is_empty() {
        return Err(format!("{name} is missing a host"));
    }
    if authority.contains('@') || authority.contains('*') {
        return Err(format!(
            "{name} authority must not contain userinfo '@' or wildcards '*'"
        ));
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_raw, tail)) = after_open.split_once(']') else {
            return Err(format!("{name} has an unclosed IPv6 literal"));
        };
        let ipv6 = ipv6_raw
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| format!("{name} has an invalid IPv6 literal"))?;
        let port = if tail.is_empty() {
            None
        } else if let Some(port_raw) = tail.strip_prefix(':') {
            Some(parse_strict_port(name, port_raw)?)
        } else {
            return Err(format!(
                "{name} has unexpected characters after IPv6 literal"
            ));
        };
        (format!("[{ipv6}]"), port)
    } else {
        if authority.contains(['[', ']']) {
            return Err(format!("{name} has malformed IPv6 brackets"));
        }
        let (host_raw, port) = match authority.split_once(':') {
            Some((h, port_raw)) => {
                if port_raw.contains(':') {
                    return Err(format!("{name} must bracket IPv6 literals as [addr]"));
                }
                (h, Some(parse_strict_port(name, port_raw)?))
            }
            None => (authority, None),
        };
        if host_raw.parse::<std::net::Ipv4Addr>().is_err()
            && let Some(reason) = hostname_rejection(host_raw)
        {
            return Err(format!("{name} has an invalid host ({reason})"));
        }
        (host_raw.to_ascii_lowercase(), port)
    };

    match port {
        Some(p) if p != default_port => Ok(format!("{host}:{p}")),
        _ => Ok(host),
    }
}

fn parse_strict_port(name: &str, raw: &str) -> Result<u16, String> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{name} has an invalid port"));
    }
    raw.parse::<u16>()
        .map_err(|_| format!("{name} port must be in 1..=65535"))
}

fn parse_policy_config() -> Result<PolicyConfig, String> {
    let default_link_ttl_hours = parse_env::<i64>("DEFAULT_LINK_TTL_HOURS", 24)?;
    let max_link_ttl_hours = parse_env::<i64>("MAX_LINK_TTL_HOURS", 72)?;
    if default_link_ttl_hours < 1 {
        return Err("DEFAULT_LINK_TTL_HOURS must be >= 1".to_owned());
    }
    if max_link_ttl_hours < default_link_ttl_hours {
        return Err("MAX_LINK_TTL_HOURS must be >= DEFAULT_LINK_TTL_HOURS".to_owned());
    }

    let max_link_max_uses = parse_env::<i32>("MAX_LINK_MAX_USES", 1)?;
    let default_link_max_uses = parse_env::<i32>("DEFAULT_LINK_MAX_USES", 1)?;
    validate_zero_or_bounded_default(
        "DEFAULT_LINK_MAX_USES",
        default_link_max_uses,
        "MAX_LINK_MAX_USES",
        max_link_max_uses,
    )?;

    let max_whitelist_duration_days = parse_env::<i32>("MAX_WHITELIST_DURATION_DAYS", 0)?;
    let default_whitelist_duration_days = parse_env::<i32>("DEFAULT_WHITELIST_DURATION_DAYS", 1)?;
    validate_zero_or_bounded_default(
        "DEFAULT_WHITELIST_DURATION_DAYS",
        default_whitelist_duration_days,
        "MAX_WHITELIST_DURATION_DAYS",
        max_whitelist_duration_days,
    )?;

    let whitelist_cleanup_hour = parse_env::<u32>("WHITELIST_CLEANUP_HOUR", 5)?;
    if whitelist_cleanup_hour > 23 {
        return Err("WHITELIST_CLEANUP_HOUR must be between 0 and 23".to_owned());
    }
    let whitelist_cleanup_minute = parse_env::<u32>("WHITELIST_CLEANUP_MINUTE", 0)?;
    if whitelist_cleanup_minute > 59 {
        return Err("WHITELIST_CLEANUP_MINUTE must be between 0 and 59".to_owned());
    }

    let audit_log_retention_days =
        parse_env::<i64>("AUDIT_LOG_RETENTION_DAYS", DEFAULT_AUDIT_LOG_RETENTION_DAYS)?;
    if audit_log_retention_days < 0 {
        return Err("AUDIT_LOG_RETENTION_DAYS must be >= 0 (0 disables pruning)".to_owned());
    }

    let master_bypass_link_limits = parse_bool_env("MASTER_BYPASS_LINK_LIMITS", false)?;
    Ok(PolicyConfig {
        default_link_ttl_hours,
        max_link_ttl_hours,
        default_link_max_uses,
        max_link_max_uses,
        default_whitelist_duration_days,
        max_whitelist_duration_days,
        whitelist_cleanup_hour,
        whitelist_cleanup_minute,
        audit_log_retention_days,
        master_bypass_link_limits,
    })
}

fn validate_zero_or_bounded_default(
    default_name: &str,
    default_val: i32,
    max_name: &str,
    max_val: i32,
) -> Result<(), String> {
    if max_val < 0 {
        return Err(format!("{max_name} must be >= 0 (0 means unlimited)"));
    }
    if default_val < 0 {
        return Err(format!("{default_name} must be >= 0"));
    }
    if max_val > 0 {
        if default_val < 1 {
            return Err(format!(
                "{default_name} cannot be 0 (unlimited) while {max_name} > 0"
            ));
        }
        if default_val > max_val {
            return Err(format!("{default_name} must be <= {max_name}"));
        }
    }
    Ok(())
}

fn env_non_empty(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_env<T>(name: &str, default: T) -> Result<T, String>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    match env_non_empty(name) {
        Some(raw) => raw
            .parse::<T>()
            .map_err(|err| format!("Invalid value for {name}='{raw}': {err}")),
        None => Ok(default),
    }
}

fn parse_bool_env(name: &str, default: bool) -> Result<bool, String> {
    match env_non_empty(name) {
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" => Ok(false),
            _ => Err(format!("Invalid boolean for {name}: '{raw}'")),
        },
        None => Ok(default),
    }
}

fn validate_http_url(name: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let _ = parse_http_url_parts(name, trimmed)?;
    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Write;

    #[test]
    fn secret_or_env_respects_file_then_run_secrets_then_env() {
        let dir = tempfile::tempdir().expect("tempdir");
        let explicit_file = dir.path().join("explicit_secret");
        std::fs::File::create(&explicit_file)
            .expect("create")
            .write_all(b"  from_explicit_file\n")
            .expect("write");

        let default_secret = dir.path().join("vault_api_key");
        std::fs::File::create(&default_secret)
            .expect("create")
            .write_all(b"from_run_secrets\n")
            .expect("write");

        let mut env_map = HashMap::new();
        env_map.insert(
            "VAULT_API_KEY_FILE".to_owned(),
            explicit_file.display().to_string(),
        );
        env_map.insert("VAULT_API_KEY".to_owned(), "from_env".to_owned());

        assert_eq!(
            read_secret_or_env_with(
                "VAULT_API_KEY",
                &|k: &str| Ok(env_map.get(k).cloned()),
                dir.path()
            )
            .expect("ok")
            .as_deref(),
            Some("from_explicit_file")
        );

        env_map.remove("VAULT_API_KEY_FILE");
        assert_eq!(
            read_secret_or_env_with(
                "VAULT_API_KEY",
                &|k: &str| Ok(env_map.get(k).cloned()),
                dir.path()
            )
            .expect("ok")
            .as_deref(),
            Some("from_run_secrets")
        );

        std::fs::remove_file(&default_secret).expect("remove");
        assert_eq!(
            read_secret_or_env_with(
                "VAULT_API_KEY",
                &|k: &str| Ok(env_map.get(k).cloned()),
                dir.path()
            )
            .expect("ok")
            .as_deref(),
            Some("from_env")
        );
    }

    #[test]
    fn explicit_file_secret_fails_closed_without_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let default_secret = dir.path().join("vault_api_key");
        std::fs::write(&default_secret, "from_run_secrets\n").expect("write");

        let empty_file = dir.path().join("empty_secret");
        std::fs::write(&empty_file, "   \n\t  ").expect("write");

        let missing_file = dir.path().join("does_not_exist");

        let mut env_map = HashMap::new();
        env_map.insert("VAULT_API_KEY".to_owned(), "from_env".to_owned());

        // Missing file -> Err (no fallback to /run/secrets or env)
        env_map.insert(
            "VAULT_API_KEY_FILE".to_owned(),
            missing_file.display().to_string(),
        );
        assert!(
            read_secret_or_env_with(
                "VAULT_API_KEY",
                &|k: &str| Ok(env_map.get(k).cloned()),
                dir.path()
            )
            .is_err()
        );

        // Empty/whitespace-only file -> Err (no fallback to /run/secrets or env)
        env_map.insert(
            "VAULT_API_KEY_FILE".to_owned(),
            empty_file.display().to_string(),
        );
        assert!(
            read_secret_or_env_with(
                "VAULT_API_KEY",
                &|k: &str| Ok(env_map.get(k).cloned()),
                dir.path()
            )
            .is_err()
        );

        // Unreadable directory path -> Err
        env_map.insert(
            "VAULT_API_KEY_FILE".to_owned(),
            dir.path().display().to_string(),
        );
        assert!(
            read_secret_or_env_with(
                "VAULT_API_KEY",
                &|k: &str| Ok(env_map.get(k).cloned()),
                dir.path()
            )
            .is_err()
        );

        // Empty/whitespace _FILE variable behaves as unset
        env_map.insert("VAULT_API_KEY_FILE".to_owned(), "   ".to_owned());
        assert_eq!(
            read_secret_or_env_with(
                "VAULT_API_KEY",
                &|k: &str| Ok(env_map.get(k).cloned()),
                dir.path()
            )
            .expect("ok")
            .as_deref(),
            Some("from_run_secrets")
        );

        // Oversized _FILE fails closed
        let huge_file = dir.path().join("huge_secret");
        std::fs::write(
            &huge_file,
            vec![b'a'; usize::try_from(MAX_SECRET_FILE_BYTES + 1).expect("fits")],
        )
        .expect("write");
        env_map.insert(
            "VAULT_API_KEY_FILE".to_owned(),
            huge_file.display().to_string(),
        );
        assert!(
            read_secret_or_env_with(
                "VAULT_API_KEY",
                &|k: &str| Ok(env_map.get(k).cloned()),
                dir.path()
            )
            .is_err()
        );
    }

    #[test]
    fn mounted_run_secrets_file_fails_closed_when_empty_or_unreadable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mounted = dir.path().join("vault_api_key");
        let mut env_map = HashMap::new();
        env_map.insert("VAULT_API_KEY".to_owned(), "from_env".to_owned());

        // Absent /run/secrets/<var> falls through to env cleanly
        assert_eq!(
            read_secret_or_env_with(
                "VAULT_API_KEY",
                &|k: &str| Ok(env_map.get(k).cloned()),
                dir.path()
            )
            .expect("ok")
            .as_deref(),
            Some("from_env")
        );

        // Empty mounted /run/secrets/<var> fails closed (no fallback to env)
        std::fs::write(&mounted, "  \n ").expect("write");
        assert!(
            read_secret_or_env_with(
                "VAULT_API_KEY",
                &|k: &str| Ok(env_map.get(k).cloned()),
                dir.path()
            )
            .is_err()
        );

        // Unreadable directory at /run/secrets/<var> fails closed (no fallback to env)
        std::fs::remove_file(&mounted).expect("remove");
        std::fs::create_dir(&mounted).expect("mkdir");
        assert!(
            read_secret_or_env_with(
                "VAULT_API_KEY",
                &|k: &str| Ok(env_map.get(k).cloned()),
                dir.path()
            )
            .is_err()
        );
    }

    #[test]
    fn initial_master_hex_validation_enforces_strict_64_hex() {
        assert!(validate_hex_256("INITIAL_MASTER_KEY", &"a".repeat(64)).is_ok());
        assert!(validate_hex_256("INITIAL_MASTER_KEY", "short").is_err());
        assert!(validate_hex_256("INITIAL_MASTER_KEY", &"z".repeat(64)).is_err());
    }

    #[test]
    fn trusted_proxies_accepts_docker_hostnames_and_rejects_typos() {
        let parsed = TrustedProxies::parse_list("127.0.0.1, 10.0.0.0/8, traefik_proxy, localhost")
            .expect("valid list");
        assert_eq!(
            parsed.display_entries(),
            vec!["127.0.0.1/32", "10.0.0.0/8", "traefik_proxy", "localhost",]
        );
        assert!(TrustedProxies::parse_list("10.0.0.256").is_err());
        assert!(TrustedProxies::parse_list("10.0.0.0/99").is_err());
    }

    #[test]
    fn origin_validation_strips_trailing_slash_and_rejects_wildcards_or_paths() {
        assert_eq!(
            validate_origin("PROBE_ALLOWED_ORIGIN", "https://wl.example.com/").expect("ok"),
            "https://wl.example.com"
        );
        assert_eq!(
            validate_origin("PROBE_ALLOWED_ORIGIN", "https://wl.example.com:443").expect("ok"),
            "https://wl.example.com"
        );
        assert_eq!(
            validate_origin("PROBE_ALLOWED_ORIGIN", "http://[2001:db8::1]:8443").expect("ok"),
            "http://[2001:db8::1]:8443"
        );
        assert_eq!(
            validate_origin("PROBE_ALLOWED_ORIGIN", "http://198.51.100.10:80").expect("ok"),
            "http://198.51.100.10"
        );
        assert_eq!(
            extract_http_origin("https://PROBE6.Example.COM:8443/public/probe?x=1").expect("ok"),
            "https://probe6.example.com:8443"
        );
        assert_eq!(
            validate_http_url("VAULT_BASE_URL", "http://simply-ip-vault:3000/").expect("ok"),
            "http://simply-ip-vault:3000/"
        );
        assert_eq!(
            validate_http_url("IPV6_PROBE_URL", "http://[2001:db8::1]:3004/public/probe")
                .expect("ok"),
            "http://[2001:db8::1]:3004/public/probe"
        );

        for invalid_origin in [
            "https://wl.example.com/path",
            "https://wl.example.com//",
            "https://wl.example.com?a=1",
            "https://wl.example.com#frag",
            "https://*.example.com",
            "wl.example.com",
        ] {
            assert!(
                validate_origin("PROBE_ALLOWED_ORIGIN", invalid_origin).is_err(),
                "{invalid_origin}"
            );
        }

        for invalid_url in [
            "https://user:pass@wl.example.com",
            "https://wl.example.com\\@evil.example",
            "https://wl.example.com:0/probe",
            "https://wl.example.com:0443/probe",
            "https://wl.example.com:65536/probe",
            "https://wl.example.com:abc/probe",
            "https://wl.example.com:+443/probe",
            "http://2001:db8::1:3004/probe",
            "http://[2001:db8::1/probe",
            "http://[not-ipv6]/probe",
            "http://[2001:db8::1]extra/probe",
            "http://198.51.100.999/probe",
            "http://wl example.com/probe",
            "http://wl.example.com/\nprobe",
            "http://wl.example.com/\0probe",
            "http:///probe",
            "ftp://wl.example.com/probe",
        ] {
            assert!(
                validate_http_url("TEST_URL", invalid_url).is_err(),
                "{invalid_url}"
            );
            assert!(
                validate_origin("TEST_ORIGIN", invalid_url).is_err(),
                "{invalid_url}"
            );
        }
    }
}
