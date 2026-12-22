//! Wire contracts for session, account protection and portable backup routes.
use super::schema::{body, object, query, reference, success};
use anyhow::Context as _;
use relvo_panel_core::{
    backup::BackupManifest,
    dto::MeResponse,
    routes::{
        backup::{BackupConfigRequest, BackupConfigView},
        sessions::alerts::{AlertChannel, AlertTestStatus, TestAlertRequest, TestAlertResult},
        sessions::{SessionResponse, admin::SecurityEventResponse},
    },
    security::settings::{SecuritySettings, SecuritySettingsPatch},
};
use serde_json::{Value, json};
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(components(schemas(
    MeResponse,
    SessionResponse,
    AlertChannel,
    AlertTestStatus,
    TestAlertRequest,
    TestAlertResult,
    SecurityEventResponse,
    SecuritySettings,
    SecuritySettingsPatch,
    BackupConfigView,
    BackupConfigRequest,
    BackupManifest,
)))]
struct Schemas;

pub(super) fn register(doc: &mut Value) -> anyhow::Result<()> {
    let components = doc["components"]["schemas"]
        .as_object_mut()
        .context("missing schema map")?;
    for (name, value) in Schemas::openapi()
        .components
        .context("missing security schemas")?
        .schemas
    {
        components.insert(name, json!(value));
    }
    let paths = &mut doc["paths"];
    success(
        &mut paths["/api/v1/capabilities"]["get"],
        reference("CapabilitiesResponse"),
    );
    auth(paths)?;
    security(paths)?;
    backup(paths);
    Ok(())
}

fn uuid() -> Value {
    json!({"type":"string","format":"uuid"})
}

fn secret() -> Value {
    json!({"type":"string","writeOnly":true,"format":"password"})
}

fn page(op: &mut Value, default: u64) -> anyhow::Result<()> {
    query(
        op,
        "limit",
        json!({
            "type":"integer","minimum":0,"default":default,
            "description":"Zero selects the default. At most 200 rows are returned."
        }),
        false,
    )?;
    query(
        op,
        "offset",
        json!({"type":"integer","minimum":0,"default":0}),
        false,
    )?;
    Ok(())
}

fn empty() -> Value {
    json!({"type":"object","additionalProperties":false})
}

fn auth(paths: &mut Value) -> anyhow::Result<()> {
    let email = json!({"type":"string","format":"email"});
    let login = &mut paths["/api/v1/auth/login"]["post"];
    body(
        login,
        object(
            json!({"email":email,"password":secret()}),
            &["email", "password"],
        ),
    );
    success(login, reference("MeResponse"));
    success(
        &mut paths["/api/v1/auth/me"]["get"],
        reference("MeResponse"),
    );
    let logout = &mut paths["/api/v1/auth/logout"]["post"];
    body(logout, empty());
    logout["requestBody"]["required"] = json!(false);
    success(logout, empty());

    let register = &mut paths["/api/v1/auth/register"]["post"];
    body(
        register,
        object(
            json!({
                "email":email,"password":secret(),"invite_code":secret()
            }),
            &["email", "password"],
        ),
    );
    success(
        register,
        object(
            json!({
                "user_id":uuid(),"workspace_id":uuid(),"email":email
            }),
            &["user_id", "workspace_id", "email"],
        ),
    );
    let response = register["responses"]
        .as_object_mut()
        .context("missing registration responses")?
        .remove("200")
        .context("missing success response")?;
    register["responses"]["201"]["content"] = response["content"].clone();

    let sessions = &mut paths["/api/v1/auth/sessions"]["get"];
    page(sessions, 20)?;
    query(sessions, "user_id", uuid(), false)?;
    sessions["description"] =
        json!("List own sessions, or another user's sessions as a security administrator.");
    success(
        sessions,
        json!({"type":"array","items":reference("SessionResponse")}),
    );
    let revoke_all = &mut paths["/api/v1/auth/sessions/revoke-all"]["post"];
    body(revoke_all, object(json!({"user_id":uuid()}), &["user_id"]));
    success(
        revoke_all,
        object(
            json!({
                "revoked_count":{"type":"integer","minimum":0}
            }),
            &["revoked_count"],
        ),
    );
    // Both handlers return Json<ApiResponse<{}>> at the default 200.
    for path in ["/api/v1/auth/sessions/{id}", "/api/v1/auth/invites/{id}"] {
        let op = &mut paths[path]["delete"];
        op["responses"]
            .as_object_mut()
            .context("missing revocation responses")?
            .remove("204");
        success(op, empty());
    }
    Ok(())
}

fn security(paths: &mut Value) -> anyhow::Result<()> {
    let probe = &mut paths["/api/v1/auth/alerts/test"]["post"];
    body(probe, reference("TestAlertRequest"));
    success(probe, reference("TestAlertResult"));
    let settings = &mut paths["/api/v1/auth/security-settings"];
    success(&mut settings["get"], reference("SecuritySettings"));
    body(&mut settings["put"], reference("SecuritySettingsPatch"));
    success(&mut settings["put"], reference("SecuritySettings"));
    let unlock = &mut paths["/api/v1/auth/login-lockouts/unlock"]["post"];
    body(
        unlock,
        json!({
            "oneOf":[
                {"type":"object","required":["email"],"additionalProperties":false,
                 "properties":{"email":{"type":"string","format":"email"}}},
                {"type":"object","required":["ip"],"additionalProperties":false,
                 "properties":{"ip":{"oneOf":[{"type":"string","format":"ipv4"},{"type":"string","format":"ipv6"}]}}}
            ]
        }),
    );
    success(unlock, empty());

    let date = json!({"type":"string","format":"date-time"});
    let invites = &mut paths["/api/v1/auth/invites"];
    success(
        &mut invites["post"],
        object(
            json!({
                "id":uuid(),"code":{"type":"string","description":"Only returned on creation."},
                "expires_at":date
            }),
            &["id", "code", "expires_at"],
        ),
    );
    page(&mut invites["get"], 20)?;
    let invite = object(
        json!({
            "id":uuid(),"created_by":uuid(),"created_at":date,"expires_at":date,
            "used_by":{"type":["string","null"],"format":"uuid"},
            "used_at":{"type":["string","null"],"format":"date-time"}
        }),
        &[
            "id",
            "created_by",
            "created_at",
            "expires_at",
            "used_by",
            "used_at",
        ],
    );
    success(
        &mut invites["get"],
        object(
            json!({
                "items":{"type":"array","items":invite}
            }),
            &["items"],
        ),
    );
    let events = &mut paths["/api/v1/auth/security-events"]["get"];
    page(events, 50)?;
    query(events, "action", json!({"type":"string"}), false)?;
    success(
        events,
        json!({"type":"array","items":reference("SecurityEventResponse")}),
    );
    Ok(())
}

fn backup(paths: &mut Value) {
    let config = &mut paths["/api/v1/backup/config"];
    body(&mut config["put"], reference("BackupConfigRequest"));
    for method in ["get", "put"] {
        success(&mut config[method], reference("BackupConfigView"));
    }
    let passphrase = json!({
        "type":"string","format":"password","writeOnly":true,
        "description":"12–1024 UTF-8 bytes."
    });
    let export = &mut paths["/api/v1/backup/export"]["post"];
    body(
        export,
        object(json!({"passphrase":passphrase}), &["passphrase"]),
    );
    export["responses"]["200"]["content"] = json!({
        "application/octet-stream":{"schema":{"type":"string","format":"binary"}}
    });
    export["responses"]["200"]["headers"] = json!({
        "Content-Disposition":{"schema":{"type":"string"}}
    });

    let restore = object(
        json!({
            "passphrase":passphrase,
            "bundle_base64":{"type":"string","contentEncoding":"base64","writeOnly":true,
                "description":"Complete encrypted backup file using standard base64."}
        }),
        &["passphrase", "bundle_base64"],
    );
    let validation = object(
        json!({
            "manifest":reference("BackupManifest"),"ca_verified":{"type":"boolean"},
            "requires_offline_import":{"type":"boolean",
                "description":"When true, import into an empty database offline. Online staging is unavailable."}
        }),
        &["manifest", "ca_verified", "requires_offline_import"],
    );
    let validate = &mut paths["/api/v1/backup/restore/validate"]["post"];
    body(validate, restore.clone());
    success(validate, validation.clone());
    let stage = &mut paths["/api/v1/backup/restore/stage"]["post"];
    body(stage, restore);
    success(
        stage,
        object(
            json!({
                "validation":validation,"restart_required":{"type":"boolean","const":true}
            }),
            &["validation", "restart_required"],
        ),
    );

    let push = &mut paths["/api/v1/backup/push"]["post"];
    let sink = reference("BackupDestination");
    body(push, object(json!({"sink":sink}), &["sink"]));
    success(
        push,
        object(
            json!({
                "sink":sink,"pushed":{"type":"boolean","const":true}
            }),
            &["sink", "pushed"],
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::{Value, json, reference};

    #[test]
    fn session_admin_and_backup_contracts_match_wire_responses() {
        let doc: Value = serde_json::from_str(&crate::openapi::export_json().expect("export"))
            .expect("parse exported document");
        let paths = &doc["paths"];
        let schemas = &doc["components"]["schemas"];
        for name in [
            "MeResponse",
            "SessionResponse",
            "SecurityEventResponse",
            "SecuritySettings",
            "SecuritySettingsPatch",
            "BackupConfigRequest",
            "BackupConfigView",
            "BackupManifest",
            "CapabilitiesResponse",
            "RotationStatus",
            "RotationRequest",
        ] {
            assert!(schemas[name].is_object(), "missing schema {name}");
        }
        assert_eq!(
            schemas["BackupDestination"]["enum"],
            json!(["telegram", "s3", "webdav"])
        );
        assert_eq!(
            schemas["BackupConfigRequest"]["properties"]["passphrase"]["writeOnly"],
            true
        );
        assert!(schemas["BackupConfigView"]["properties"]["passphrase"].is_null());
        for path in ["/api/v1/auth/sessions/{id}", "/api/v1/auth/invites/{id}"] {
            let responses = &paths[path]["delete"]["responses"];
            assert!(responses["204"].is_null());
            assert!(
                responses["200"]["content"]["application/json"]["schema"]["properties"]["data"]
                    .is_object()
            );
        }
        let register = &paths["/api/v1/auth/register"]["post"]["responses"];
        assert!(register["200"].is_null());
        assert!(register["201"]["content"]["application/json"]["schema"].is_object());
        let export = &paths["/api/v1/backup/export"]["post"]["responses"]["200"]["content"];
        assert_eq!(
            export["application/octet-stream"]["schema"]["format"],
            "binary"
        );
        assert!(export["application/json"].is_null());
        let caps = &paths["/api/v1/capabilities"]["get"]["responses"]["200"];
        assert_eq!(
            caps["content"]["application/json"]["schema"]["properties"]["data"],
            reference("CapabilitiesResponse")
        );
    }
}
