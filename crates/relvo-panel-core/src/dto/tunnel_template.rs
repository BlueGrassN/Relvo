//! A saved path contains only node references, listener addresses and
//! display fields. Never accept a full route, node or hop payload.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TunnelTemplateLeg {
    pub node_id: Uuid,
    pub transport: String,
    pub endpoint: String,
    pub automatic: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TunnelTemplate {
    pub name: String,
    pub group: Uuid,
    /// Empty selects the ingress group. Otherwise a pinned node UUID.
    pub pin: String,
    pub legs: Vec<TunnelTemplateLeg>,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TunnelTemplateUpdate {
    pub expected_user_id: Uuid,
    /// Revision from the last GET. A nil UUID is valid only before the first save.
    pub revision: Uuid,
    pub paths: Vec<TunnelTemplate>,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TunnelTemplateCatalog {
    pub workspace_id: Uuid,
    pub user_id: Uuid,
    pub revision: Uuid,
    pub paths: Vec<TunnelTemplate>,
}
