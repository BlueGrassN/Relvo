//! Operational endpoints share the production request and response DTOs.
use super::schema::{body, query, reference, success};
use anyhow::Context as _;
use relvo_panel_core::{
    dto::{
        AnnouncementCreateRequest, AnnouncementResponse, AnnouncementUpdateRequest,
        DiagProgressEventDto, DiagTaskRequestDto, DiagThroughputRequestDto, PageResponse,
        PublicStatusResponse, ReachabilityProbeRequestDto, ReachabilityProbeResultDto,
        diag::DiagPathRequestDto,
    },
    importer::{FORMAT_REGISTRY, MAX_IMPORT_BYTES},
    routes::{
        diag::{
            links::Link,
            listener::{ListenerCheck, ListenerResult},
        },
        import_routes::{ImportPreviewOutcome, ImportPreviewRequest},
    },
};
use relvo_proto::diag::{
    DEFAULT_PAYLOAD_BYTES, MAX_BANDWIDTH_BPS, MAX_DURATION_SECS, MAX_PAYLOAD_BYTES,
    MIN_BANDWIDTH_BPS,
};
use serde_json::{Value, json};
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(components(schemas(
    AnnouncementCreateRequest, AnnouncementResponse, AnnouncementUpdateRequest,
    PageResponse<AnnouncementResponse>, PublicStatusResponse,
    ImportPreviewRequest, ImportPreviewOutcome, DiagProgressEventDto, DiagTaskRequestDto,
    DiagThroughputRequestDto, DiagPathRequestDto, ReachabilityProbeRequestDto,
    ReachabilityProbeResultDto, ListenerCheck, ListenerResult, Link,
)))]
struct Operations;

pub(super) fn register(doc: &mut Value) -> anyhow::Result<()> {
    let components = Operations::openapi()
        .components
        .context("missing operation schemas")?;
    let schemas = doc["components"]["schemas"]
        .as_object_mut()
        .context("missing schemas")?;
    for (name, schema) in components.schemas {
        schemas.entry(name).or_insert_with(|| json!(schema));
    }
    announcements(doc)?;
    diagnostics(doc);
    let status = &mut doc["paths"]["/api/v1/status-page"]["get"];
    success(status, reference("PublicStatusResponse"));
    status["security"] = json!([]);

    let formats = FORMAT_REGISTRY
        .iter()
        .filter(|row| row.supported)
        .map(|row| row.id)
        .collect::<Vec<_>>();
    let props = &mut doc["components"]["schemas"]["ImportPreviewRequest"]["properties"];
    props["format"]["enum"] = json!(formats);
    props["content"]["description"] = json!(format!(
        "Import document, up to {MAX_IMPORT_BYTES} UTF-8 bytes"
    ));
    let preview = &mut doc["paths"]["/api/v1/import/preview"]["post"];
    body(preview, reference("ImportPreviewRequest"));
    success(preview, reference("ImportPreviewOutcome"));
    Ok(())
}

fn announcements(doc: &mut Value) -> anyhow::Result<()> {
    let collection = &mut doc["paths"]["/api/v1/announcements"];
    let list = &mut collection["get"];
    query(
        list,
        "include_inactive",
        json!({"type":"boolean","default":false,"description":"Requires administrator access"}),
        false,
    )?;
    query(
        list,
        "page",
        json!({"type":"integer","minimum":1,"default":1}),
        false,
    )?;
    query(
        list,
        "per_page",
        json!({"type":"integer","minimum":1,"maximum":200,"default":20}),
        false,
    )?;
    query(
        list,
        "q",
        json!({"type":"string","description":"Search title or body"}),
        false,
    )?;
    query(
        list,
        "sort",
        json!({"type":"string","description":"Reserved. Results are ordered by pinned status and publication time."}),
        false,
    )?;
    success(list, reference("PageResponse_AnnouncementResponse"));

    let create = &mut collection["post"];
    body(create, reference("AnnouncementCreateRequest"));
    success(create, reference("AnnouncementResponse"));
    let content = create["responses"]["200"]["content"].take();
    create["responses"]["201"]["content"] = content;
    create["responses"]
        .as_object_mut()
        .context("missing responses")?
        .remove("200");

    let item = &mut doc["paths"]["/api/v1/announcements/{id}"];
    success(&mut item["get"], reference("AnnouncementResponse"));
    for method in ["put", "patch"] {
        body(&mut item[method], reference("AnnouncementUpdateRequest"));
        success(&mut item[method], reference("AnnouncementResponse"));
    }
    Ok(())
}

fn diagnostics(doc: &mut Value) {
    let schemas = &mut doc["components"]["schemas"];
    for name in ["DiagThroughputRequestDto", "DiagPathRequestDto"] {
        let props = &mut schemas[name]["properties"];
        props["duration_secs"]["minimum"] = json!(1);
        props["duration_secs"]["maximum"] = json!(MAX_DURATION_SECS);
        props["protocol"] = json!({"type":"string","enum":["tcp","udp"],"default":"tcp"});
        props["streams"] = json!({"type":"integer","minimum":1,"maximum":8,"description":"Use exactly one stream for UDP"});
        props["max_bytes"]["minimum"] = json!(1024);
        props["max_bytes"]["maximum"] = json!(MAX_PAYLOAD_BYTES);
        props["max_bytes"]["default"] = json!(DEFAULT_PAYLOAD_BYTES);
        props["bandwidth_bps"]["minimum"] = json!(MIN_BANDWIDTH_BPS);
        props["bandwidth_bps"]["maximum"] = json!(MAX_BANDWIDTH_BPS);
    }
    for (name, port) in [
        ("DiagTaskRequestDto", "target_port"),
        ("ReachabilityProbeRequestDto", "port"),
    ] {
        let props = &mut schemas[name]["properties"];
        props[port]["minimum"] = json!(1);
        props[port]["maximum"] = json!(65535);
        props["timeout_ms"]["minimum"] = json!(1);
        props["timeout_ms"]["maximum"] = json!(15000);
    }
    let probes = &mut schemas["DiagTaskRequestDto"]["properties"]["probe_count"];
    probes["minimum"] = json!(1);
    probes["maximum"] = json!(8);
    let links = &mut doc["paths"]["/api/v1/diag/links"]["get"];
    success(links, json!({"type":"array","items":reference("Link")}));
    for (operation, request, response) in [
        ("segment", "DiagTaskRequestDto", "DiagProgressEventDto"),
        (
            "reachability",
            "ReachabilityProbeRequestDto",
            "ReachabilityProbeResultDto",
        ),
        (
            "throughput",
            "DiagThroughputRequestDto",
            "DiagProgressEventDto",
        ),
        (
            "throughput-path",
            "DiagPathRequestDto",
            "DiagProgressEventDto",
        ),
        ("listener", "ListenerCheck", "ListenerResult"),
    ] {
        let path = format!("/api/v1/nodes/{{node_id}}/diag-{operation}");
        let op = &mut doc["paths"][&path]["post"];
        body(op, reference(request));
        success(op, reference(response));
    }
}
