//! Shared RBAC guards, input sanitizers, and Vault whitelist-group authorization checks.

use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};

use crate::entities::{api_key, vault_group_permission};
use crate::error::AppError;
use crate::vault_client::{VaultClient, VaultGroup};

/// Ensures the authenticated caller is the Master key.
///
/// # Errors
///
/// Returns `403 Forbidden` for any non-Master key.
pub fn require_master(caller: &api_key::Model) -> Result<(), AppError> {
    if caller.is_master {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "Only the Master key is authorized to perform this operation".to_owned(),
        ))
    }
}

/// Validates and trims a single-line human string (disallowing ASCII control characters such as
/// CR/LF/NUL that could break audit logs or Vault cause lines).
///
/// # Errors
///
/// Returns `400 BadRequest` if `allow_empty` is `false` and the trimmed string is empty, if it
/// exceeds `max_chars`, or if it contains ASCII control characters.
pub fn sanitize_single_line(
    raw: &str,
    field: &str,
    max_chars: usize,
    allow_empty: bool,
) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if !allow_empty && trimmed.is_empty() {
        return Err(AppError::BadRequest(format!("{field} cannot be empty")));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::BadRequest(format!(
            "{field} must not contain control characters or newlines"
        )));
    }
    if trimmed.chars().count() > max_chars {
        return Err(AppError::BadRequest(format!(
            "{field} must not exceed {max_chars} characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates and trims multi-line text such as `welcome_message` (disallowing NUL and non-newline
/// ASCII control characters).
///
/// # Errors
///
/// Returns `400 BadRequest` if empty, too long, or containing disallowed control characters.
pub fn sanitize_multiline(raw: &str, field: &str, max_chars: usize) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(format!("{field} cannot be empty")));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
    {
        return Err(AppError::BadRequest(format!(
            "{field} contains disallowed control characters"
        )));
    }
    if trimmed.chars().count() > max_chars {
        return Err(AppError::BadRequest(format!(
            "{field} must not exceed {max_chars} characters"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Finds `group_name` inside `groups` and verifies its `group_type` is strictly `"whitelist"`.
///
/// # Errors
///
/// Returns `400 BadRequest` if the group does not exist or has any type other than `"whitelist"`
/// (such as `"banlist"`).
pub fn require_whitelist_group(
    groups: &[VaultGroup],
    group_name: &str,
) -> Result<VaultGroup, AppError> {
    let group = groups
        .iter()
        .find(|g| g.name == group_name)
        .ok_or_else(|| {
            AppError::BadRequest(format!(
                "Vault group '{group_name}' does not exist in simply_ip_vault"
            ))
        })?;

    if !group.group_type.eq_ignore_ascii_case("whitelist") {
        return Err(AppError::BadRequest(format!(
            "Vault group '{}' has type '{}'; only 'whitelist' groups may be targeted",
            group.name, group.group_type
        )));
    }

    Ok(group.clone())
}

/// Fetches all Vault groups and resolves `group_name`, asserting it exists and is of type
/// `"whitelist"`.
///
/// # Errors
///
/// Returns `400 BadRequest` if unknown/non-whitelist or `502`/`503` on Vault communication errors.
pub async fn resolve_whitelist_group(
    vault_client: &VaultClient,
    group_name: &str,
) -> Result<VaultGroup, AppError> {
    let groups = vault_client.list_all_groups().await?;
    require_whitelist_group(&groups, group_name)
}

/// Validates that `group_name` exists in `simply_ip_vault`, is strictly of type `"whitelist"`, and
/// (for non-Master keys) is explicitly granted to `caller` via `vault_group_permissions`.
///
/// # Errors
///
/// Returns `400 BadRequest` if the group does not exist or is a `banlist`, `403 Forbidden` if a
/// Daughter key lacks permission for that group, or `502`/`503` on Vault communication errors.
pub async fn ensure_can_target_group(
    db: &DatabaseConnection,
    vault_client: &VaultClient,
    caller: &api_key::Model,
    group_name: &str,
) -> Result<VaultGroup, AppError> {
    if !caller.is_master {
        let perm = vault_group_permission::Entity::find()
            .filter(vault_group_permission::Column::ApiKeyId.eq(caller.id))
            .filter(vault_group_permission::Column::VaultGroupName.eq(group_name))
            .one(db)
            .await?;
        if perm.is_none() {
            return Err(AppError::Forbidden(format!(
                "API key '{}' is not permitted to create whitelist links for Vault group '{group_name}'",
                caller.name
            )));
        }
    }

    resolve_whitelist_group(vault_client, group_name).await
}
