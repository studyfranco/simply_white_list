//! Runtime configuration loaded from environment variables and validated eagerly on startup.

use std::env;
use std::path::PathBuf;
use std::str::FromStr;

use ipnet::IpNet;

use crate::bound_ips::validate_bound_ips;

/// Validated runtime configuration for `simply_white_list`.
#[derive(Clone, Debug)]
pub struct Config {
    /// Bind host address (`HOST`, default `"0.0.0.0"`).
    pub host: String,
    /// Bind port (`PORT`, default `3004`).
    pub port: u16,
    /// `SeaORM` database connection string (`DATABASE_URL`).
    pub database_url: String,
    /// Maximum HTTP request body size in bytes (`MAX_BODY_SIZE_MIB`, clamped 1..=16 MiB).
    pub max_body_bytes: usize,
    /// Raw `WHITELIST_ENCRYPTION_KEY` (or alias `SIGNING_SECRET_KEY`).
    pub encryption_key_raw: Option<String>,
    /// Linked `simply_ip_vault` base URL (`VAULT_BASE_URL`).
    pub vault_base_url: Option<String>,
    /// Linked `simply_ip_vault` API key (`VAULT_API_KEY`).
    pub vault_api_key: Option<String>,
    /// Linked `simply_ip_vault` signing secret (`VAULT_SIGNING_SECRET`).
    pub vault_signing_secret: Option<String>,
    /// HTTP timeout in seconds when talking to `simply_ip_vault` (`VAULT_TIMEOUT_SECONDS`).
    pub vault_timeout_secs: u64,
    /// Whether cleanup uses Vault hard delete (`hard=true`) instead of soft delete (`false`).
    pub vault_delete_hard: bool,
    /// Optional IPv4-only probe endpoint URL (`IPV4_PROBE_URL`).
    pub ipv4_probe_url: Option<String>,
    /// Optional IPv6-only probe endpoint URL (`IPV6_PROBE_URL`).
    pub ipv6_probe_url: Option<String>,
    /// CORS origin header emitted on `/public/probe` (`PROBE_ALLOWED_ORIGIN`, default `"*"`).
    pub probe_allowed_origin: String,
    /// Validity window in seconds for signed probe tokens (`PROBE_TOKEN_TTL_SECONDS`).
    pub probe_token_ttl_secs: u64,
    /// Optional explicit HMAC secret for probe proof tokens (`PROBE_SIGNING_SECRET`).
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
    /// Hour of day (local container time, 0..=23) when the daily whitelist cleanup cron runs
    /// (`WHITELIST_CLEANUP_HOUR`, default `5`).
    pub whitelist_cleanup_hour: u32,
    /// Minute of hour (0..=59) for the daily cleanup cron (`WHITELIST_CLEANUP_MINUTE`, default `0`).
    pub whitelist_cleanup_minute: u32,
    /// Whether the Master key may bypass `MAX_LINK_*` / `MAX_WHITELIST_DURATION_DAYS` ceilings.
    pub master_bypass_link_limits: bool,
    /// Trusted proxy CIDRs permitted to supply forwarding headers (`TRUSTED_PROXIES`).
    pub trusted_proxies: Vec<IpNet>,
    /// Optional CIDR/IP/hostname ACL applied to the auto-bootstrapped Master key.
    pub bootstrap_subnet: Option<String>,
    /// Optional fixed API key secret used only when bootstrapping an empty database.
    pub initial_master_key: Option<String>,
    /// Optional fixed signing secret used only when bootstrapping an empty database.
    pub initial_master_signing_secret: Option<String>,
    /// Directory containing static `WebUI` assets (`STATIC_DIR`, default `"static"`).
    pub static_dir: PathBuf,
}

impl Config {
    /// Reads and validates configuration from process environment variables.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string when numeric bounds, URLs, `TRUSTED_PROXIES`, or
    /// `BOOTSTRAP_SUBNET` fail validation.
    pub fn from_env() -> Result<Self, String> {
        let host = env_non_empty("HOST").unwrap_or_else(|| "0.0.0.0".to_owned());
        let port = parse_u16_env("PORT", 3004)?;
        let database_url = env_non_empty("DATABASE_URL")
            .unwrap_or_else(|| "sqlite://simply_white_list.db?mode=rwc".to_owned());

        let mib = parse_i64_env("MAX_BODY_SIZE_MIB", 1)?.clamp(1, 16);
        let max_body_bytes = usize::try_from(mib)
            .map_err(|_| "MAX_BODY_SIZE_MIB conversion overflow".to_owned())?
            * 1024
            * 1024;

        let encryption_key_raw = env_non_empty("WHITELIST_ENCRYPTION_KEY")
            .or_else(|| env_non_empty("SIGNING_SECRET_KEY"));

        let vault = parse_vault_config()?;
        let probe = parse_probe_config()?;
        let policy = parse_policy_config()?;

        let trusted_proxies = parse_trusted_proxies(env_non_empty("TRUSTED_PROXIES").as_deref())?;
        let bootstrap_subnet = match env_non_empty("BOOTSTRAP_SUBNET") {
            Some(raw) => validate_bound_ips(&raw)
                .map_err(|err| format!("Invalid BOOTSTRAP_SUBNET: {err}"))?,
            None => None,
        };
        let initial_master_key = env_non_empty("INITIAL_MASTER_KEY");
        let initial_master_signing_secret = env_non_empty("INITIAL_MASTER_SIGNING_SECRET");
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
            master_bypass_link_limits: policy.master_bypass_link_limits,
            trusted_proxies,
            bootstrap_subnet,
            initial_master_key,
            initial_master_signing_secret,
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
    allowed_origin: String,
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
    master_bypass_link_limits: bool,
}

fn parse_vault_config() -> Result<VaultConfig, String> {
    let base_url = env_non_empty("VAULT_BASE_URL")
        .map(|u| validate_http_url("VAULT_BASE_URL", &u))
        .transpose()?
        .map(|u| u.trim_end_matches('/').to_owned());
    let api_key = env_non_empty("VAULT_API_KEY");
    let signing_secret = env_non_empty("VAULT_SIGNING_SECRET");
    let timeout_secs = u64::try_from(parse_i64_env("VAULT_TIMEOUT_SECONDS", 10)?.clamp(1, 60))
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
    let allowed_origin = env_non_empty("PROBE_ALLOWED_ORIGIN").unwrap_or_else(|| "*".to_owned());
    let token_ttl_secs =
        u64::try_from(parse_i64_env("PROBE_TOKEN_TTL_SECONDS", 120)?.clamp(15, 900))
            .map_err(|_| "Invalid PROBE_TOKEN_TTL_SECONDS".to_owned())?;
    let signing_secret = env_non_empty("PROBE_SIGNING_SECRET");
    Ok(ProbeConfig {
        ipv4_url,
        ipv6_url,
        allowed_origin,
        token_ttl_secs,
        signing_secret,
    })
}

fn parse_policy_config() -> Result<PolicyConfig, String> {
    let default_link_ttl_hours = parse_i64_env("DEFAULT_LINK_TTL_HOURS", 24)?;
    let max_link_ttl_hours = parse_i64_env("MAX_LINK_TTL_HOURS", 72)?;
    if default_link_ttl_hours < 1 {
        return Err("DEFAULT_LINK_TTL_HOURS must be >= 1".to_owned());
    }
    if max_link_ttl_hours < default_link_ttl_hours {
        return Err("MAX_LINK_TTL_HOURS must be >= DEFAULT_LINK_TTL_HOURS".to_owned());
    }

    let max_link_max_uses = parse_i32_env("MAX_LINK_MAX_USES", 1)?;
    let default_link_max_uses = parse_i32_env("DEFAULT_LINK_MAX_USES", 1)?;
    validate_zero_or_bounded_default(
        "DEFAULT_LINK_MAX_USES",
        default_link_max_uses,
        "MAX_LINK_MAX_USES",
        max_link_max_uses,
    )?;

    let max_whitelist_duration_days = parse_i32_env("MAX_WHITELIST_DURATION_DAYS", 0)?;
    let default_whitelist_duration_days = parse_i32_env("DEFAULT_WHITELIST_DURATION_DAYS", 1)?;
    validate_zero_or_bounded_default(
        "DEFAULT_WHITELIST_DURATION_DAYS",
        default_whitelist_duration_days,
        "MAX_WHITELIST_DURATION_DAYS",
        max_whitelist_duration_days,
    )?;

    let whitelist_cleanup_hour = parse_u32_env("WHITELIST_CLEANUP_HOUR", 5)?;
    if whitelist_cleanup_hour > 23 {
        return Err("WHITELIST_CLEANUP_HOUR must be between 0 and 23".to_owned());
    }
    let whitelist_cleanup_minute = parse_u32_env("WHITELIST_CLEANUP_MINUTE", 0)?;
    if whitelist_cleanup_minute > 59 {
        return Err("WHITELIST_CLEANUP_MINUTE must be between 0 and 59".to_owned());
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

fn parse_u16_env(name: &str, default: u16) -> Result<u16, String> {
    match env_non_empty(name) {
        Some(raw) => raw
            .parse::<u16>()
            .map_err(|err| format!("Invalid integer for {name}='{raw}': {err}")),
        None => Ok(default),
    }
}

fn parse_u32_env(name: &str, default: u32) -> Result<u32, String> {
    match env_non_empty(name) {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|err| format!("Invalid integer for {name}='{raw}': {err}")),
        None => Ok(default),
    }
}

fn parse_i32_env(name: &str, default: i32) -> Result<i32, String> {
    match env_non_empty(name) {
        Some(raw) => raw
            .parse::<i32>()
            .map_err(|err| format!("Invalid integer for {name}='{raw}': {err}")),
        None => Ok(default),
    }
}

fn parse_i64_env(name: &str, default: i64) -> Result<i64, String> {
    match env_non_empty(name) {
        Some(raw) => raw
            .parse::<i64>()
            .map_err(|err| format!("Invalid integer for {name}='{raw}': {err}")),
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
    if !raw.starts_with("http://") && !raw.starts_with("https://") {
        return Err(format!("{name} must start with http:// or https://"));
    }
    Ok(raw.to_owned())
}

fn parse_trusted_proxies(raw: Option<&str>) -> Result<Vec<IpNet>, String> {
    let Some(list) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut nets = Vec::new();
    for entry in list.split(',') {
        let token = entry.trim();
        if token.is_empty() {
            continue;
        }
        if let Ok(net) = IpNet::from_str(token) {
            nets.push(net);
        } else if let Ok(ip) = std::net::IpAddr::from_str(token) {
            nets.push(IpNet::from(ip.to_canonical()));
        } else {
            return Err(format!("Invalid TRUSTED_PROXIES entry: '{token}'"));
        }
    }
    Ok(nets)
}
