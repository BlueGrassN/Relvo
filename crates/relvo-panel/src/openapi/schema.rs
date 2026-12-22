//! Complete the generated operations using the common HTTP envelopes.
use anyhow::Context as _;
use serde_json::{Value, json};

pub(super) fn reference(name: &str) -> Value {
    json!({"$ref": format!("#/components/schemas/{name}")})
}

pub(super) fn object(properties: Value, required: &[&str]) -> Value {
    let mut value = json!({"type":"object", "required":required});
    value["properties"] = properties;
    value
}

pub(super) fn body(op: &mut Value, schema: Value) {
    op["requestBody"] = json!({"required":true});
    op["requestBody"]["content"]["application/json"]["schema"] = schema;
}

pub(super) fn success(op: &mut Value, data: Value) {
    let mut properties = json!({"request_id":{"type":"string"}});
    properties["data"] = data;
    let schema = object(properties, &["data"]);
    let response = &mut op["responses"]["200"];
    if response["description"].is_null() {
        response["description"] = json!("Success");
    }
    response["content"]["application/json"]["schema"] = schema;
}

pub(super) fn query(
    op: &mut Value,
    name: &str,
    schema: Value,
    required: bool,
) -> anyhow::Result<()> {
    if op["parameters"].is_null() {
        op["parameters"] = json!([]);
    }
    let params = op["parameters"]
        .as_array_mut()
        .context("missing OpenAPI parameters")?;
    params.retain(|param| param["in"] != "query" || param["name"] != name);
    let mut parameter = json!({"name":name,"in":"query","required":required});
    parameter["schema"] = schema;
    params.push(parameter);
    Ok(())
}

pub(super) fn complete(doc: &mut Value) -> anyhow::Result<()> {
    let error = json!({
        "description":"Request rejected",
        "content":{"application/json":{"schema":reference("ApiErrorBody")}}
    });
    for (path, methods) in doc["paths"]
        .as_object_mut()
        .context("missing OpenAPI paths")?
    {
        if !path.starts_with("/api/v1/") {
            continue;
        }
        for (method, operation) in methods
            .as_object_mut()
            .context("missing OpenAPI path item")?
        {
            if !matches!(method.as_str(), "get" | "put" | "post" | "patch" | "delete") {
                continue;
            }
            operation["responses"]["default"] = error.clone();
            // Explicit status codes override the default in OpenAPI clients.
            // Keep the endpoint-specific description and the shared body.
            for (status, response) in operation["responses"]
                .as_object_mut()
                .context("missing responses")?
            {
                if status.starts_with(['4', '5']) && response.get("content").is_none() {
                    response["content"] = error["content"].clone();
                }
            }
            for name in path
                .split('/')
                .filter_map(|part| part.strip_prefix('{')?.strip_suffix('}'))
            {
                if operation["parameters"].is_null() {
                    operation["parameters"] = json!([]);
                }
                let params = operation["parameters"]
                    .as_array_mut()
                    .context("missing OpenAPI parameters")?;
                if !params
                    .iter()
                    .any(|p| p["in"] == "path" && p["name"] == name)
                {
                    params.push(json!({
                        "name":name,"in":"path","required":true,"schema":{"type":"string"}
                    }));
                }
            }
        }
    }
    Ok(())
}

fn route_inputs(doc: &mut Value) -> anyhow::Result<()> {
    let schemas = &mut doc["components"]["schemas"];
    schemas["MatcherType"]["description"] = json!(
        "Use port for ordinary listeners. Exact tls_sni matching requires one forward TCP port, one direct target and inbound PROXY disabled. Shared listeners require the same workspace and address and distinct exact hostnames."
    );
    schemas["TunnelDirection"]["description"] = json!(
        "A reverse tunnel requires one fixed local TLS hop, a pinned public ingress, a different enrolled exit and one TCP or UDP target."
    );
    // The response can report an existing assignment. Callers can only
    // submit fixed local hops to this router.
    schemas["HopDto"]["description"] = json!("One forwarding hop as stored by the panel.");
    let mut write = schemas["HopDto"].clone();
    write["description"] = json!("A local forwarding hop using the selected node identity.");
    let fields = write["properties"]
        .as_object_mut()
        .context("missing hop properties")?;
    for name in ["grant_id", "proof", "tunnel_credential"] {
        fields.remove(name);
    }
    write["properties"]["origin"] = json!({"type":"string","enum":["local"]});
    write["properties"]["scheme"]["enum"] = json!(["tls", "wss", "cdn_wss"]);
    schemas["HopWrite"] = write;
    for name in ["RouteCreateRequest", "RouteUpdateRequest"] {
        schemas[name]["properties"]["hops"]["items"] = reference("HopWrite");
    }
    Ok(())
}

pub(super) fn collections(doc: &mut Value) -> anyhow::Result<()> {
    route_inputs(doc)?;
    for path in [
        "nodes",
        "node-groups",
        "quota-policies",
        "quota-grants",
        "routes",
        "traffic/routes/{route_id}/rollups",
        "traffic/nodes/{node_id}/rollups",
        "traffic/nodes/{node_id}/interfaces",
    ] {
        let op = &mut doc["paths"][format!("/api/v1/{path}")]["get"];
        for name in ["page", "per_page"] {
            query(op, name, json!({"type":"integer","minimum":1}), false)?;
        }
        if path.starts_with("traffic/") {
            query(
                op,
                "bucket_type",
                json!({"type":"string","enum":["minute","hour","day"]}),
                false,
            )?;
            for name in ["from", "to"] {
                query(
                    op,
                    name,
                    json!({"type":"string","format":"date-time"}),
                    false,
                )?;
            }
        } else {
            for name in ["q", "sort"] {
                query(op, name, json!({"type":"string"}), false)?;
            }
            if path == "quota-grants" {
                query(
                    op,
                    "workspace_id",
                    json!({"type":"string","format":"uuid"}),
                    false,
                )?;
            }
        }
    }
    let ports = &mut doc["paths"]["/api/v1/node-groups/{id}/ports"]["get"];
    query(
        ports,
        "protocol",
        json!({"allOf":[reference("Protocol")],"default":"tcp"}),
        false,
    )?;
    query(
        ports,
        "listen_ip",
        json!({"type":"string","default":"0.0.0.0"}),
        false,
    )?;
    doc["paths"]["/api/v1/stream/events"]["get"]["responses"]["200"]["content"] =
        json!({"text/event-stream":{"schema":{"type":"string"}}});
    Ok(())
}

#[test]
fn route_inputs_keep_native_listeners_and_local_nodes() -> anyhow::Result<()> {
    let doc: Value = serde_json::from_str(&crate::openapi::export_json()?)?;
    let schemas = &doc["components"]["schemas"];
    assert_eq!(
        schemas["ProxyProtoMode"]["enum"],
        json!(["off", "v1", "v2", "auto"])
    );
    assert_eq!(
        schemas["OutboundProxyProto"]["enum"],
        json!(["off", "v1", "v2"])
    );
    assert_eq!(schemas["MatcherType"]["enum"], json!(["port", "tls_sni"]));
    assert_eq!(
        schemas["TunnelDirection"]["enum"],
        json!(["forward", "reverse"])
    );
    let node = &schemas["NodeCreateRequest"]["properties"];
    assert!(node.get("origin").is_none() && node.get("peer_grant_id").is_none());
    let hop = &schemas["HopWrite"]["properties"];
    assert_eq!(hop["origin"]["enum"], json!(["local"]));
    assert_eq!(hop["scheme"]["enum"], json!(["tls", "wss", "cdn_wss"]));
    for field in ["grant_id", "proof", "selection", "tunnel_credential"] {
        assert!(hop.get(field).is_none(), "{field}");
    }
    for name in ["RouteCreateRequest", "RouteUpdateRequest"] {
        assert_eq!(
            schemas[name]["properties"]["hops"]["items"],
            reference("HopWrite")
        );
    }
    assert_eq!(
        schemas["RouteResponse"]["properties"]["hops"]["items"],
        reference("HopDto")
    );
    for name in ["RouteCreateRequest", "RouteResponse"] {
        assert_eq!(
            schemas[name]["properties"]["matcher_type"],
            reference("MatcherType")
        );
    }
    assert_eq!(
        schemas["RouteUpdateRequest"]["properties"]["matcher_type"]["oneOf"][0],
        reference("MatcherType")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_collections_return_an_export_error() {
        let mut operation = json!({"parameters":{}});
        assert!(query(&mut operation, "page", json!({}), false).is_err());
        assert!(complete(&mut json!({"paths":[]})).is_err());
        let mut doc = json!({"paths":{"/api/v1/example/{id}":{"get":{"parameters":{}}}}});
        assert!(complete(&mut doc).is_err());
    }
}
