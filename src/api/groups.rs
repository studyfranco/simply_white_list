//! `GET /api/vault-groups`: discovers selectable Vault `whitelist` groups visible to the caller.

use std::collections::HashSet;

use axum::Extension;
use axum::Json;
use axum::extract::State;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

use crate::entities::vault_group_permission;
use crate::error::AppError;
use crate::middleware::AuthenticatedKey;
use crate::state::AppState;
use crate::vault_client::VaultGroup;

/// Lists Vault `whitelist` groups that the authenticated caller is permitted to target.
///
/// - Master sees every `whitelist` group in `simply_ip_vault`.
/// - Daughter keys see only `whitelist` groups present in their `vault_group_permissions`.
///
/// # Errors
///
/// Propagates Vault communication or database errors.
pub async fn list_vault_groups(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
) -> Result<Json<Vec<VaultGroup>>, AppError> {
    let whitelist_groups = state.vault_client.list_whitelist_groups().await?;
    if caller.is_master {
        return Ok(Json(whitelist_groups));
    }

    let granted = vault_group_permission::Entity::find()
        .filter(vault_group_permission::Column::ApiKeyId.eq(caller.id))
        .all(&state.db)
        .await?;
    let allowed_names: HashSet<String> = granted.into_iter().map(|g| g.vault_group_name).collect();

    let filtered = whitelist_groups
        .into_iter()
        .filter(|g| allowed_names.contains(&g.name))
        .collect();
    Ok(Json(filtered))
}
