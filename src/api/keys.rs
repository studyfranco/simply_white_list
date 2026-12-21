//! Master-only API key lifecycle management and per-key Vault whitelist group permissions.

use std::collections::{HashMap, HashSet};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use sea_orm::sea_query::{Expr, ExprTrait};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, FromQueryResult, QueryFilter,
    QueryOrder, QuerySelect, TransactionTrait,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::audit::{AuditActor, create_audit_log};
use crate::api::guards::{
    require_master, require_whitelist_group, resolve_whitelist_group, sanitize_single_line,
};
use crate::bound_ips::validate_bound_ips;
use crate::crypto::{generate_api_key, generate_signing_secret, safe_prefix, sha256_hex};
use crate::entities::{api_key, vault_group_permission, whitelist_link};
use crate::error::{AppError, begin_immediate_tx, is_unique_constraint_violation};
use crate::extract::{StrictJson, StrictPath, StrictQuery};
use crate::middleware::{AuthenticatedKey, ClientIp};
use crate::state::AppState;

/// Tri-state field helper for `PATCH`/`PUT` payloads so omitted JSON fields keep their existing
/// value while explicit `null` or `""` clears the stored field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PatchField<T> {
    /// Field omitted from JSON object: leave database value unchanged.
    #[default]
    Omit,
    /// Explicit JSON `null`: clear stored value.
    Clear,
    /// Explicit JSON value: validate and set/clear if empty.
    Set(T),
}

impl<'de, T> Deserialize<'de> for PatchField<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match Option::<T>::deserialize(deserializer)? {
            None => Ok(Self::Clear),
            Some(v) => Ok(Self::Set(v)),
        }
    }
}

/// Request payload for `POST /api/keys`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateKeyPayload {
    /// Human-readable label for the new Daughter API key.
    pub name: String,
    /// Optional comma-separated IP/CIDR/hostname caller allowlist.
    pub bound_ips: Option<String>,
    /// Optional Vault whitelist group names to grant immediately to this key.
    pub allowed_groups: Option<Vec<String>>,
}

/// Request payload for `PATCH` / `PUT /api/keys/{id}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateKeyPayload {
    /// Optional updated name for the key.
    pub name: Option<String>,
    /// Optional updated `bound_ips` policy (`null` or `""` clears the restriction).
    #[serde(default)]
    pub bound_ips: PatchField<String>,
}

/// Optional query parameters for `DELETE /api/keys/{id}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteKeyQuery {
    /// Target key UUID to inherit all whitelist links currently owned by the deleted key.
    pub reassign_to: Option<Uuid>,
}

/// Request payload for `POST /api/keys/{id}/groups`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantGroupPayload {
    /// Exact Vault `whitelist` group name to authorize for this API key.
    pub group_name: String,
}

/// Public representation of a `vault_group_permissions` entry.
#[derive(Clone, Serialize)]
pub struct GroupPermissionView {
    /// Permission binding UUID.
    pub id: Uuid,
    /// Authorized API key ID.
    pub api_key_id: Uuid,
    /// Optional resolved Vault group UUID.
    pub vault_group_id: Option<Uuid>,
    /// Vault group name.
    pub vault_group_name: String,
    /// Creation timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Summary representation of an `api_keys` entry (secrets omitted).
#[derive(Serialize)]
pub struct ApiKeyView {
    /// Key UUID.
    pub id: Uuid,
    /// Key display name.
    pub name: String,
    /// Non-secret key prefix.
    pub prefix: String,
    /// True only for the sole bootstrap Master key.
    pub is_master: bool,
    /// Lineage pointer to the creating Master key.
    pub parent_key_id: Option<Uuid>,
    /// Normalized comma-separated CIDR/IP/hostname ACL, if configured.
    pub bound_ips: Option<String>,
    /// Number of whitelist links currently owned by this key.
    pub owned_link_count: u64,
    /// Explicit Vault group grants attached to this key.
    pub allowed_groups: Vec<GroupPermissionView>,
    /// Creation timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last modification timestamp (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Response returned once on `POST /api/keys` containing the newly generated credentials.
#[derive(Serialize)]
pub struct CreatedKeyResponse {
    /// Stored metadata for the created key.
    pub key: ApiKeyView,
    /// Raw API key bearer token (`X-API-Key`), displayed only once.
    pub api_key: String,
    /// Raw HMAC-SHA256 signing secret, displayed only once.
    pub signing_secret: String,
}

#[derive(FromQueryResult)]
struct OwnerLinkCount {
    owner_key_id: Option<Uuid>,
    cnt: i64,
}

/// Lists all API keys with their Vault group permissions and SQL-aggregated owned link counts
/// (Master-only).
///
/// # Errors
///
/// Returns `403 Forbidden` for Daughter keys or `AppError::Database` on query errors.
pub async fn list_keys(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
) -> Result<Json<Vec<ApiKeyView>>, AppError> {
    require_master(&caller)?;

    let keys = api_key::Entity::find()
        .order_by_desc(api_key::Column::IsMaster)
        .order_by_asc(api_key::Column::CreatedAt)
        .all(&state.db)
        .await?;

    let all_perms = vault_group_permission::Entity::find()
        .order_by_asc(vault_group_permission::Column::VaultGroupName)
        .all(&state.db)
        .await?;
    let mut perms_by_key: HashMap<Uuid, Vec<GroupPermissionView>> = HashMap::new();
    for perm in all_perms {
        perms_by_key
            .entry(perm.api_key_id)
            .or_default()
            .push(GroupPermissionView {
                id: perm.id,
                api_key_id: perm.api_key_id,
                vault_group_id: perm.vault_group_id,
                vault_group_name: perm.vault_group_name,
                created_at: perm.created_at,
            });
    }

    let grouped_counts = whitelist_link::Entity::find()
        .select_only()
        .column(whitelist_link::Column::OwnerKeyId)
        .column_as(Expr::col(whitelist_link::Column::Id).count(), "cnt")
        .filter(whitelist_link::Column::OwnerKeyId.is_not_null())
        .group_by(whitelist_link::Column::OwnerKeyId)
        .into_model::<OwnerLinkCount>()
        .all(&state.db)
        .await?;
    let mut link_counts: HashMap<Uuid, u64> = HashMap::with_capacity(grouped_counts.len());
    for row in grouped_counts {
        if let Some(owner_id) = row.owner_key_id {
            link_counts.insert(owner_id, u64::try_from(row.cnt).unwrap_or(0));
        }
    }

    let views = keys
        .into_iter()
        .map(|k| ApiKeyView {
            owned_link_count: link_counts.get(&k.id).copied().unwrap_or(0),
            allowed_groups: perms_by_key.remove(&k.id).unwrap_or_default(),
            id: k.id,
            name: k.name,
            prefix: k.prefix,
            is_master: k.is_master,
            parent_key_id: k.parent_key_id,
            bound_ips: k.bound_ips,
            created_at: k.created_at,
            updated_at: k.updated_at,
        })
        .collect();

    Ok(Json(views))
}

/// Creates a new Daughter API key (Master-only) and optionally assigns initial Vault whitelist
/// group permissions.
///
/// # Errors
///
/// Returns `403` for non-Master callers, `400` for invalid inputs or non-whitelist/unknown Vault
/// groups, or `502`/`503` if Vault verification fails.
pub async fn create_key(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    StrictJson(payload): StrictJson<CreateKeyPayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let name = sanitize_single_line(&payload.name, "name", 120, false)?;
    let bound_ips = match payload.bound_ips.as_deref() {
        Some(raw) => validate_bound_ips(raw).map_err(AppError::BadRequest)?,
        None => None,
    };

    let requested_groups = resolve_initial_groups(&state, payload.allowed_groups).await?;

    let raw_key = generate_api_key();
    let signing_secret = generate_signing_secret();
    let sealed_secret = state.cipher.seal(&signing_secret)?;

    let now = OffsetDateTime::now_utc();
    let key_id = Uuid::new_v4();
    let prefix = safe_prefix(&raw_key);
    let actor = AuditActor::from_key(&caller);

    let txn = state.db.begin().await?;
    let inserted = api_key::ActiveModel {
        id: Set(key_id),
        name: Set(name.clone()),
        key_hash: Set(sha256_hex(raw_key.as_bytes())),
        signing_secret: Set(Some(sealed_secret)),
        prefix: Set(prefix),
        is_master: Set(false),
        parent_key_id: Set(Some(caller.id)),
        bound_ips: Set(bound_ips),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;

    let mut granted_views = Vec::with_capacity(requested_groups.len());
    for (vault_group_id, vault_group_name) in requested_groups {
        let perm = vault_group_permission::ActiveModel {
            id: Set(Uuid::new_v4()),
            api_key_id: Set(key_id),
            vault_group_id: Set(Some(vault_group_id)),
            vault_group_name: Set(vault_group_name.clone()),
            created_at: Set(now),
        }
        .insert(&txn)
        .await?;

        granted_views.push(GroupPermissionView {
            id: perm.id,
            api_key_id: perm.api_key_id,
            vault_group_id: perm.vault_group_id,
            vault_group_name: perm.vault_group_name,
            created_at: perm.created_at,
        });
    }

    let perm_names: Vec<&str> = granted_views
        .iter()
        .map(|g| g.vault_group_name.as_str())
        .collect();
    create_audit_log(
        &txn,
        actor,
        client_ip,
        "KEY_CREATE",
        Some(format!("api_key:{} ({name})", inserted.id)),
        Some(format!("groups=[{}]", perm_names.join(","))),
    )
    .await?;

    txn.commit().await?;

    let resp = CreatedKeyResponse {
        key: ApiKeyView {
            id: inserted.id,
            name: inserted.name,
            prefix: inserted.prefix,
            is_master: inserted.is_master,
            parent_key_id: inserted.parent_key_id,
            bound_ips: inserted.bound_ips,
            owned_link_count: 0,
            allowed_groups: granted_views,
            created_at: inserted.created_at,
            updated_at: inserted.updated_at,
        },
        api_key: raw_key,
        signing_secret,
    };
    Ok((StatusCode::CREATED, Json(resp)))
}

async fn resolve_initial_groups(
    state: &AppState,
    allowed_groups: Option<Vec<String>>,
) -> Result<Vec<(Uuid, String)>, AppError> {
    let Some(raw_list) = allowed_groups else {
        return Ok(Vec::new());
    };
    if raw_list.is_empty() {
        return Ok(Vec::new());
    }

    let vault_groups = state.vault_client.list_all_groups().await?;
    let mut seen = HashSet::new();
    let mut resolved = Vec::new();
    for raw_name in raw_list {
        let clean = sanitize_single_line(&raw_name, "allowed_groups[]", 120, false)?;
        if !seen.insert(clean.clone()) {
            continue;
        }
        let group = require_whitelist_group(&vault_groups, &clean)?;
        resolved.push((group.id, group.name));
    }
    Ok(resolved)
}

/// Updates a key's `bound_ips` policy and (for Daughter keys) display name (`PATCH`/`PUT`,
/// Master-only).
///
/// # Errors
///
/// Returns `403` for non-Master callers or Master rename attempts, `404` if the key does not
/// exist, or `400` on invalid fields.
pub async fn update_key(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    StrictPath(target_id): StrictPath<Uuid>,
    StrictJson(payload): StrictJson<UpdateKeyPayload>,
) -> Result<Json<ApiKeyView>, AppError> {
    require_master(&caller)?;

    let target = api_key::Entity::find_by_id(target_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound("API key not found".to_owned()))?;

    let mut active: api_key::ActiveModel = target.clone().into();
    let mut changes = Vec::new();
    let mut new_name: Option<String> = None;

    if let Some(raw_name) = payload.name {
        let clean = sanitize_single_line(&raw_name, "name", 120, false)?;
        if target.is_master && clean != target.name {
            return Err(AppError::Forbidden(
                "Master key name cannot be modified".to_owned(),
            ));
        }
        if clean != target.name {
            changes.push(format!("name='{}'->'{}'", target.name, clean));
            active.name = Set(clean.clone());
            new_name = Some(clean);
        }
    }

    match payload.bound_ips {
        PatchField::Omit => {}
        PatchField::Clear => {
            if target.bound_ips.is_some() {
                changes.push("bound_ips".to_owned());
                active.bound_ips = Set(None);
            }
        }
        PatchField::Set(raw) => {
            let normalized = validate_bound_ips(&raw).map_err(AppError::BadRequest)?;
            if normalized != target.bound_ips {
                changes.push("bound_ips".to_owned());
                active.bound_ips = Set(normalized);
            }
        }
    }

    let now = OffsetDateTime::now_utc();
    active.updated_at = Set(now);

    let txn = begin_immediate_tx(&state.db).await?;
    let updated = active.update(&txn).await?;

    if let Some(ref updated_name) = new_name {
        whitelist_link::Entity::update_many()
            .col_expr(
                whitelist_link::Column::OwnerKeyName,
                Expr::value(updated_name.clone()),
            )
            .filter(whitelist_link::Column::OwnerKeyId.eq(target_id))
            .exec(&txn)
            .await?;
    }

    create_audit_log(
        &txn,
        AuditActor::from_key(&caller),
        client_ip,
        "KEY_UPDATE",
        Some(format!("api_key:{} ({})", updated.id, updated.name)),
        Some(if changes.is_empty() {
            "no-op".to_owned()
        } else {
            changes.join(", ")
        }),
    )
    .await?;
    txn.commit().await?;

    build_key_view(&state, updated).await.map(Json)
}

/// Rotates a Daughter API key's bearer token (`X-API-Key`), returning the new token once
/// (Master-only; Master key rotation via API is refused with `403`).
///
/// # Errors
///
/// Returns `403` for non-Master callers or when targeting the Master key, or `404` if not found.
pub async fn rotate_key_token(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    StrictPath(target_id): StrictPath<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_master(&caller)?;

    let target = api_key::Entity::find_by_id(target_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound("API key not found".to_owned()))?;

    if target.is_master {
        return Err(AppError::Forbidden(
            "Master key credentials cannot be rotated via API".to_owned(),
        ));
    }

    let new_raw = generate_api_key();
    let new_prefix = safe_prefix(&new_raw);
    let new_hash = sha256_hex(new_raw.as_bytes());
    let now = OffsetDateTime::now_utc();

    let mut active: api_key::ActiveModel = target.clone().into();
    active.key_hash = Set(new_hash);
    active.prefix = Set(new_prefix.clone());
    active.updated_at = Set(now);

    let txn = state.db.begin().await?;
    active.update(&txn).await?;
    create_audit_log(
        &txn,
        AuditActor::from_key(&caller),
        client_ip,
        "KEY_ROTATE",
        Some(format!("api_key:{} ({})", target.id, target.name)),
        Some(format!("new_prefix={new_prefix}")),
    )
    .await?;
    txn.commit().await?;

    Ok(Json(json!({
        "id": target.id,
        "name": target.name,
        "prefix": new_prefix,
        "api_key": new_raw,
        "plaintext_key": new_raw
    })))
}

/// Rotates a Daughter API key's HMAC-SHA256 `signing_secret`, returning the new secret once
/// (Master-only; Master key secret rotation via API is refused with `403`).
///
/// # Errors
///
/// Returns `403` for non-Master callers or when targeting the Master key, or `404` if not found.
pub async fn rotate_signing_secret(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    StrictPath(target_id): StrictPath<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_master(&caller)?;

    let target = api_key::Entity::find_by_id(target_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound("API key not found".to_owned()))?;

    if target.is_master {
        return Err(AppError::Forbidden(
            "Master key signing secret cannot be rotated via API".to_owned(),
        ));
    }

    let new_secret = generate_signing_secret();
    let sealed = state.cipher.seal(&new_secret)?;

    let mut active: api_key::ActiveModel = target.clone().into();
    active.signing_secret = Set(Some(sealed));
    active.updated_at = Set(OffsetDateTime::now_utc());

    let txn = state.db.begin().await?;
    active.update(&txn).await?;
    create_audit_log(
        &txn,
        AuditActor::from_key(&caller),
        client_ip,
        "KEY_SECRET_ROTATE",
        Some(format!("api_key:{} ({})", target.id, target.name)),
        None,
    )
    .await?;
    txn.commit().await?;

    Ok(Json(json!({
        "id": target.id,
        "name": target.name,
        "prefix": target.prefix,
        "signing_secret": new_secret
    })))
}

/// Deletes a Daughter API key inside an `Immediate` transaction (Master-only). Refuses with `409`
/// (including `owned_link_count` + `owned_links` summary) if the key still owns links unless
/// `?reassign_to=<uuid>` transfers ownership atomically in the same transaction.
///
/// # Errors
///
/// Returns `403` for non-Master callers or Master deletion attempts, `400` if reassigning to self,
/// `404` if key/recipient is missing, or `409` if links remain unreassigned.
pub async fn delete_key(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    StrictPath(target_id): StrictPath<Uuid>,
    StrictQuery(query): StrictQuery<DeleteKeyQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_master(&caller)?;

    if let Some(dest_id) = query.reassign_to
        && dest_id == target_id
    {
        return Err(AppError::BadRequest(
            "Cannot reassign links to the key being deleted".to_owned(),
        ));
    }

    let txn = begin_immediate_tx(&state.db).await?;

    let target = api_key::Entity::find_by_id(target_id)
        .one(&txn)
        .await?
        .ok_or_else(|| AppError::NotFound("API key not found".to_owned()))?;

    if target.is_master {
        return Err(AppError::Forbidden(
            "The Master key cannot be deleted".to_owned(),
        ));
    }

    let owned_links = whitelist_link::Entity::find()
        .filter(whitelist_link::Column::OwnerKeyId.eq(target_id))
        .order_by_asc(whitelist_link::Column::CreatedAt)
        .all(&txn)
        .await?;
    let owned_count = owned_links.len();

    let recipient = if let Some(dest_id) = query.reassign_to {
        let dest = api_key::Entity::find_by_id(dest_id)
            .one(&txn)
            .await?
            .ok_or_else(|| AppError::NotFound("Reassignment target key not found".to_owned()))?;
        Some(dest)
    } else if !owned_links.is_empty() {
        return Err(build_owned_links_conflict(&target.name, &owned_links));
    } else {
        None
    };

    if let Some(dest) = recipient
        && owned_count > 0
    {
        reassign_owned_links(&txn, &caller, client_ip, &target, &dest, owned_count).await?;
    }

    let del_res = api_key::Entity::delete_by_id(target_id).exec(&txn).await?;
    if del_res.rows_affected == 0 {
        return Err(AppError::NotFound("API key not found".to_owned()));
    }

    create_audit_log(
        &txn,
        AuditActor::from_key(&caller),
        client_ip,
        "KEY_DELETE",
        Some(format!("api_key:{} ({})", target.id, target.name)),
        None,
    )
    .await?;
    txn.commit().await?;

    Ok(Json(json!({
        "status": "deleted",
        "id": target_id
    })))
}

fn build_owned_links_conflict(
    target_name: &str,
    owned_links: &[whitelist_link::Model],
) -> AppError {
    let link_summaries: Vec<serde_json::Value> = owned_links
        .iter()
        .map(|l| {
            json!({
                "id": l.id,
                "token_prefix": l.token_prefix,
                "vault_group_name": l.vault_group_name,
                "expires_at": l.expires_at,
                "is_revoked": l.is_revoked,
            })
        })
        .collect();
    AppError::ConflictWithDetails {
        message: format!(
            "Key '{target_name}' still owns {} whitelist link(s); pass ?reassign_to=<key_id> to transfer ownership",
            owned_links.len()
        ),
        details: json!({
            "owned_link_count": owned_links.len(),
            "owned_links": link_summaries
        }),
    }
}

async fn reassign_owned_links<C: sea_orm::ConnectionTrait>(
    conn: &C,
    caller: &api_key::Model,
    client_ip: std::net::IpAddr,
    target: &api_key::Model,
    dest: &api_key::Model,
    owned_count: usize,
) -> Result<(), AppError> {
    whitelist_link::Entity::update_many()
        .col_expr(
            whitelist_link::Column::OwnerKeyId,
            Expr::value(Some(dest.id)),
        )
        .col_expr(
            whitelist_link::Column::OwnerKeyName,
            Expr::value(dest.name.clone()),
        )
        .filter(whitelist_link::Column::OwnerKeyId.eq(target.id))
        .exec(conn)
        .await?;

    create_audit_log(
        conn,
        AuditActor::from_key(caller),
        client_ip,
        "LINK_OWNER_REASSIGN",
        Some(format!("from:{} -> to:{}", target.id, dest.id)),
        Some(format!("reassigned {owned_count} link(s)")),
    )
    .await?;
    Ok(())
}

/// Lists Vault whitelist group permissions assigned to `target_id` (Master-only).
///
/// # Errors
///
/// Returns `403` for non-Master callers or `404` if the key does not exist.
pub async fn list_key_groups(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    StrictPath(target_id): StrictPath<Uuid>,
) -> Result<Json<Vec<GroupPermissionView>>, AppError> {
    require_master(&caller)?;

    let exists = api_key::Entity::find_by_id(target_id)
        .one(&state.db)
        .await?
        .is_some();
    if !exists {
        return Err(AppError::NotFound("API key not found".to_owned()));
    }

    let perms = vault_group_permission::Entity::find()
        .filter(vault_group_permission::Column::ApiKeyId.eq(target_id))
        .order_by_asc(vault_group_permission::Column::VaultGroupName)
        .all(&state.db)
        .await?;

    Ok(Json(
        perms
            .into_iter()
            .map(|p| GroupPermissionView {
                id: p.id,
                api_key_id: p.api_key_id,
                vault_group_id: p.vault_group_id,
                vault_group_name: p.vault_group_name,
                created_at: p.created_at,
            })
            .collect(),
    ))
}

/// Grants a Daughter key permission to target a specific Vault `whitelist` group (Master-only).
///
/// # Errors
///
/// Returns `403` for non-Master callers, `404` if the key does not exist, `400` for Master targets
/// or non-whitelist/unknown Vault groups, and `409` on duplicate grants.
pub async fn grant_key_group(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    StrictPath(target_id): StrictPath<Uuid>,
    StrictJson(payload): StrictJson<GrantGroupPayload>,
) -> Result<impl IntoResponse, AppError> {
    require_master(&caller)?;

    let target = api_key::Entity::find_by_id(target_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound("API key not found".to_owned()))?;

    if target.is_master {
        return Err(AppError::BadRequest(
            "Master key inherently accesses every Vault whitelist group".to_owned(),
        ));
    }

    let group_name = sanitize_single_line(&payload.group_name, "group_name", 120, false)?;
    let vault_group = resolve_whitelist_group(&state.vault_client, &group_name).await?;

    let txn = begin_immediate_tx(&state.db).await?;

    let duplicate = vault_group_permission::Entity::find()
        .filter(vault_group_permission::Column::ApiKeyId.eq(target_id))
        .filter(vault_group_permission::Column::VaultGroupName.eq(&vault_group.name))
        .one(&txn)
        .await?;
    if duplicate.is_some() {
        return Err(AppError::Conflict(format!(
            "API key already holds permission for Vault group '{}'",
            vault_group.name
        )));
    }

    let now = OffsetDateTime::now_utc();
    let perm = vault_group_permission::ActiveModel {
        id: Set(Uuid::new_v4()),
        api_key_id: Set(target_id),
        vault_group_id: Set(Some(vault_group.id)),
        vault_group_name: Set(vault_group.name.clone()),
        created_at: Set(now),
    }
    .insert(&txn)
    .await
    .map_err(|err| map_group_permission_insert_err(err, &vault_group.name))?;

    create_audit_log(
        &txn,
        AuditActor::from_key(&caller),
        client_ip,
        "GROUP_PERMISSION_GRANT",
        Some(format!("api_key:{} ({})", target.id, target.name)),
        Some(format!("group={}", vault_group.name)),
    )
    .await?;
    txn.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(GroupPermissionView {
            id: perm.id,
            api_key_id: perm.api_key_id,
            vault_group_id: perm.vault_group_id,
            vault_group_name: perm.vault_group_name,
            created_at: perm.created_at,
        }),
    ))
}

/// Revokes a Vault group permission binding from `target_id` (Master-only).
///
/// # Errors
///
/// Returns `403` for non-Master callers or `404` if the permission does not belong to `target_id`.
pub async fn revoke_key_group(
    State(state): State<AppState>,
    Extension(AuthenticatedKey(caller)): Extension<AuthenticatedKey>,
    Extension(ClientIp(client_ip)): Extension<ClientIp>,
    StrictPath((target_id, permission_id)): StrictPath<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_master(&caller)?;

    let target = api_key::Entity::find_by_id(target_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| AppError::NotFound("API key not found".to_owned()))?;

    let perm = vault_group_permission::Entity::find_by_id(permission_id)
        .one(&state.db)
        .await?
        .filter(|p| p.api_key_id == target_id)
        .ok_or_else(|| {
            AppError::NotFound("Group permission not found for this API key".to_owned())
        })?;

    let txn = state.db.begin().await?;
    vault_group_permission::Entity::delete_by_id(perm.id)
        .exec(&txn)
        .await?;
    create_audit_log(
        &txn,
        AuditActor::from_key(&caller),
        client_ip,
        "GROUP_PERMISSION_REVOKE",
        Some(format!("api_key:{} ({})", target.id, target.name)),
        Some(format!("group={}", perm.vault_group_name)),
    )
    .await?;
    txn.commit().await?;

    Ok(Json(json!({
        "status": "revoked",
        "id": permission_id
    })))
}

async fn build_key_view(state: &AppState, k: api_key::Model) -> Result<ApiKeyView, AppError> {
    use sea_orm::PaginatorTrait;

    let perms = vault_group_permission::Entity::find()
        .filter(vault_group_permission::Column::ApiKeyId.eq(k.id))
        .order_by_asc(vault_group_permission::Column::VaultGroupName)
        .all(&state.db)
        .await?;
    let owned_link_count = whitelist_link::Entity::find()
        .filter(whitelist_link::Column::OwnerKeyId.eq(k.id))
        .count(&state.db)
        .await?;

    Ok(ApiKeyView {
        id: k.id,
        name: k.name,
        prefix: k.prefix,
        is_master: k.is_master,
        parent_key_id: k.parent_key_id,
        bound_ips: k.bound_ips,
        owned_link_count,
        allowed_groups: perms
            .into_iter()
            .map(|p| GroupPermissionView {
                id: p.id,
                api_key_id: p.api_key_id,
                vault_group_id: p.vault_group_id,
                vault_group_name: p.vault_group_name,
                created_at: p.created_at,
            })
            .collect(),
        created_at: k.created_at,
        updated_at: k.updated_at,
    })
}

fn map_group_permission_insert_err(err: sea_orm::DbErr, group_name: &str) -> AppError {
    if is_unique_constraint_violation(&err) {
        AppError::Conflict(format!(
            "API key already holds permission for Vault group '{group_name}'"
        ))
    } else {
        AppError::Database(err)
    }
}
