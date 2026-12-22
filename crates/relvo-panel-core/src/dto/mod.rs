//! Shared REST DTOs with utoipa `ToSchema` schemas.
//!
//! ## REST conventions
//!
//! - **Success envelope**: every JSON success body is
//!   `ApiResponse<T> { data, request_id? }` (`envelope.rs`), with one
//!   exception: `GET /health` returns the bare frontend-pinned
//!   `HealthResponse { status }` body with no envelope. Errors reuse
//!   the frozen `crate::error::ApiErrorBody` untouched; this module adds
//!   no new error type.
//! - **Pagination**: offset-based `PageQuery { page?, per_page?, q?, sort? }`
//!   (1-based page, default 20, max 200 per page) and
//!   `PageResponse<T> { items, total, page, per_page }` as the `data` body.
//! - **Health/capabilities**: `HealthResponse { status }` (frontend-pinned,
//!   bare body, see above) and `CapabilitiesResponse { capabilities }`
//!   with no edition checks and no paid-lock fields.
//! - **Enums** use `snake_case` matching database values (see
//!   `enums.rs`). The separate `ErrorCode` uses `SCREAMING_SNAKE_CASE`.
//! - **Timestamps**: RFC3339 UTC `DateTime<Utc>`; proto `*_unix: i64`
//!   mirrors convert in the service layer. `billing_timezone` stays an
//!   IANA-name `String` on node DTOs.
//! - **IDs** use `Uuid`. Byte counters use `i64`/`u64`, so JavaScript
//!   clients risk losing precision for large values.
//! - **Secrets**: `SecretString` (zeroizing storage, `[REDACTED]` Debug);
//!   inbound-only secrets are `skip_serializing`. Responses never emit
//!   `password_hash` or hop credentials.
//! - **Strictness**: every DTO struct (requests, responses and nested
//!   types alike) uses `deny_unknown_fields`, so a typo'd key anywhere
//!   in a payload is rejected instead of silently dropped; update DTOs
//!   are all-`Option`. Optional response fields are omitted when `None`.
//! - **`OpenAPI`** types derive `ToSchema` here. The API document,
//!   `#[utoipa::path]` attributes and TypeScript generation are
//!   maintained separately.

pub mod auth;
pub mod billing;
pub mod diag;
pub mod enums;
pub mod envelope;
pub mod node;
pub mod ops;
pub mod port_inventory;
pub mod quota;
pub mod route;
pub mod route_parts;
pub mod secret;
pub mod tunnel_template;

pub use auth::{
    ChangePasswordRequest, ChangePasswordResponse, LoginRequest, LogoutRequest, MeResponse,
    UserCreateRequest, UserResponse, UserUpdateRequest,
};
pub use billing::{NodeTrafficRollupResponse, TrafficRollupQuery, TrafficRollupResponse};
pub use diag::{
    DiagErrorDto, DiagProgressEventDto, DiagSegmentResultDto, DiagTaskRequestDto,
    DiagThroughputRequestDto, DiagTriggerResponse, ReachabilityProbeRequestDto,
    ReachabilityProbeResultDto, RingLogEntryDto, RingLogRequestDto, RingLogSnapshotDto,
};
pub use enums::{
    BatchMode, BucketType, CutoffMode, DiagStage, DnsPolicy, LogLevel, MatcherType,
    NodeBillingDirection, NodeGroupBillingDirection, NodeGroupMultiplierMode, NodeGroupRole,
    NodeOrigin, NodeStatus, OutboundProxyProto, OverLimitAction, PortMapMode, Protocol,
    ProxyProtoMode, ResetCycle, RouteLifecycleState, SyncState, TunnelDirection, UserRole,
    WorkspaceKind,
};
pub use envelope::{
    ApiResponse, CapabilitiesResponse, DEFAULT_PAGE, DEFAULT_PER_PAGE, HealthResponse,
    MAX_PER_PAGE, PageQuery, PageResponse,
};
pub use node::{
    EnrollRequest, EnrollResponse, EnrollTokenCreateRequest, EnrollTokenResponse,
    NodeCreateRequest, NodeDrainRequest, NodeGroupCreateRequest, NodeGroupMemberDto,
    NodeGroupMembersRequest, NodeGroupResponse, NodeGroupUpdateRequest, NodeMetricsResponse,
    NodeResponse, NodeUpdateRequest,
};
pub use ops::{
    AnnouncementCreateRequest, AnnouncementResponse, AnnouncementSeverity,
    AnnouncementUpdateRequest, BatchOpItemResult, BatchOpKind, BatchOpParams, BatchOpsRequest,
    BatchOpsResponse, ExportPortTableResponse, MAX_ANNOUNCEMENT_BODY_LEN,
    MAX_ANNOUNCEMENT_TITLE_LEN, MAX_BATCH_OP_ROUTES, NodeStatusCounts, PortTableRow,
    PublicNodeStatus, PublicStatusResponse, RouteStatusCounts, SortOrderItem, SyncStatusCounts,
};
pub use port_inventory::{NodeGroupPortsQuery, NodeGroupPortsResponse, PortInterval};
pub use quota::{
    QuotaGrantAdjustRequest, QuotaGrantCreateRequest, QuotaGrantExtendRequest,
    QuotaGrantResetRequest, QuotaGrantResponse, QuotaPolicyCreateRequest, QuotaPolicyResponse,
    QuotaPolicyUpdateRequest, WorkspaceCreateRequest, WorkspaceResponse, WorkspaceUpdateRequest,
};
pub use route::{
    BatchRouteItemResult, BatchRoutesRequest, BatchRoutesResponse, RouteCreateRequest,
    RouteExtendRequest, RouteNodeStatusResponse, RoutePreviewResponse, RouteResponse,
    RouteUpdateRequest, TrafficAdjustRequest,
};
pub use route_parts::{GuardDto, HopDto, RateLimitDto, TargetDto};
pub use secret::SecretString;
