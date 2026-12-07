//! Invoke boundary tests use the production handler and generated capabilities, in the dev context
//! `cargo test` builds, which also admits `127.0.0.1:1420`. MockRuntime does not establish native
//! WebView privacy or OS isolation.

use tauri::Manager;
use tauri::test::{MockRuntime, get_ipc_response, mock_builder};
use tauri::webview::InvokeRequest;

fn test_app(data_dir: &std::path::Path) -> tauri::App<MockRuntime> {
    let app = super::presentation_builder(mock_builder())
        .build(super::app_context())
        .expect("build production permission context");
    let state = app.state::<super::ask_command::AskState>();
    state.use_test_keys();
    state.set_data_dir(data_dir.to_path_buf());
    app
}

fn request(command: &str, origin: &str, body: serde_json::Value) -> InvokeRequest {
    InvokeRequest {
        cmd: command.to_owned(),
        callback: tauri::ipc::CallbackFn(0),
        error: tauri::ipc::CallbackFn(1),
        url: origin.parse().expect("test origin"),
        body: tauri::ipc::InvokeBody::Json(body),
        headers: Default::default(),
        invoke_key: tauri::test::INVOKE_KEY.to_owned(),
    }
}

fn local_origin() -> &'static str {
    if cfg!(any(windows, target_os = "android")) {
        "http://tauri.localhost"
    } else {
        "tauri://localhost"
    }
}

fn question() -> serde_json::Value {
    serde_json::json!({ "question": "Does veltrixamine help adults with glimmer syndrome?" })
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("se-perm-{}-{label}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_main_local_window_can_ask() {
    let dir = TempDir::new("main");
    let app = test_app(&dir.0);
    let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("main mock window");
    let response = get_ipc_response(&window, request("ask_question", local_origin(), question()))
        .expect("admitted command")
        .deserialize::<serde_json::Value>()
        .expect("json");
    assert_eq!(response["outcome"], "ANSWER_WITH_CAUTION");
    assert!(response["brief"].is_string());

    let overview = get_ipc_response(
        &window,
        request(
            "workstation_overview",
            local_origin(),
            serde_json::json!({}),
        ),
    )
    .expect("admitted workstation_overview command")
    .deserialize::<serde_json::Value>()
    .expect("overview json");
    assert_eq!(overview["schemaVersion"], 1);
    assert_eq!(overview["evidence"]["totalDocuments"], 7);
    assert_eq!(
        overview["evidence"]["guidelinesAndFhir"]["snapshotActiveState"],
        "FULL_REPRODUCTION"
    );
    assert_eq!(
        overview["evidence"]["guidelinesAndFhir"]["snapshotRevokedState"],
        "PARTIAL_REPRODUCTION"
    );
    assert_eq!(overview["documents"]["pageCount"], 2);
    assert_eq!(
        overview["deepReview"]["systematicReview"]["deduplicatedCount"],
        3
    );
    assert_eq!(
        overview["deepReview"]["systematicReview"]["screenedCount"],
        3
    );
    assert_eq!(overview["analysis"]["benchSplitCount"], 12);
    assert_eq!(overview["analysis"]["benchAllGatesPassed"], true);
    assert_eq!(
        overview["privacyAndDiagnostics"]["networkPosture"],
        "NETWORK_LOCKED"
    );
    assert_eq!(
        overview["privacyAndDiagnostics"]["completedEngineering"],
        true
    );
    assert_eq!(
        overview["privacyAndDiagnostics"]["independentlyVerifiedEngineering"],
        true
    );
    assert_eq!(
        overview["privacyAndDiagnostics"]["researchReleaseQualification"],
        true
    );
    assert_eq!(
        overview["privacyAndDiagnostics"]["actualClinicalValidation"],
        false
    );
    assert_eq!(
        overview["privacyAndDiagnostics"]["actualRegulatoryAuthorization"],
        false
    );

    let bi = get_ipc_response(
        &window,
        request(
            "bilingual_research_ask",
            local_origin(),
            serde_json::json!({
                "query": "\u{0647}\u{0644} \u{064a}\u{0633}\u{0627}\u{0639}\u{062f} \u{0641}\u{0644}\u{062a}\u{0631}\u{064a}\u{0643}\u{0633}\u{0627}\u{0645}\u{064a}\u{0646} \u{0627}\u{0644}\u{0628}\u{0627}\u{0644}\u{063a}\u{064a}\u{0646} \u{0645}\u{0639} \u{0645}\u{062a}\u{0644}\u{0627}\u{0632}\u{0645}\u{0629} \u{0627}\u{0644}\u{0648}\u{0645}\u{064a}\u{0636}\u{061f}"
            }),
        ),
    )
    .expect("admitted bilingual_research_ask command")
    .deserialize::<serde_json::Value>()
    .expect("bilingual json");
    assert_eq!(bi["detectedLanguage"], "ar");
    assert_eq!(bi["outcome"], "ANSWER_WITH_CAUTION");
    assert_eq!(bi["nliEntailmentVerified"], true);
    assert_eq!(bi["alreadyCommitted"], false);
    assert!(
        bi["proofId"]
            .as_str()
            .is_some_and(|p| p.starts_with("wp06-"))
    );

    let confirmed = get_ipc_response(
        &window,
        request(
            "confirm_review_item",
            local_origin(),
            serde_json::json!({ "itemId": "ext-orbalin-a" }),
        ),
    )
    .expect("admitted confirm_review_item command")
    .deserialize::<serde_json::Value>()
    .expect("confirm json");
    assert_eq!(
        confirmed["deepReview"]["extractions"][0]["workflowState"],
        "CONFIRMED"
    );
    assert_eq!(confirmed["deepReview"]["auditEventCount"], 4);

    app.state::<super::ask_command::AskState>().close();
}

#[test]
fn a_too_long_question_gets_a_refusal() {
    let dir = TempDir::new("long");
    let app = test_app(&dir.0);
    let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("main mock window");
    let body = serde_json::json!({ "question": "x".repeat(1025) });
    let response = get_ipc_response(&window, request("ask_question", local_origin(), body))
        .expect("admitted command")
        .deserialize::<serde_json::Value>()
        .expect("json");
    assert_eq!(response["outcome"], "ABSTAIN");
    assert!(response["brief"].is_null());
}

#[test]
fn remote_origins_cannot_invoke_the_admitted_command() {
    let dir = TempDir::new("remote");
    let app = test_app(&dir.0);
    let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("main mock window");
    for origin in [
        "https://example.invalid",
        "http://tauri.localhost.example.invalid",
    ] {
        assert!(get_ipc_response(&window, request("ask_question", origin, question())).is_err());
        assert!(
            get_ipc_response(
                &window,
                request("workstation_overview", origin, serde_json::json!({}))
            )
            .is_err()
        );
        assert!(
            get_ipc_response(
                &window,
                request(
                    "bilingual_research_ask",
                    origin,
                    serde_json::json!({ "query": "test" })
                )
            )
            .is_err()
        );
        assert!(
            get_ipc_response(
                &window,
                request(
                    "confirm_review_item",
                    origin,
                    serde_json::json!({ "itemId": "ext-orbalin-a" })
                )
            )
            .is_err()
        );
    }
}

#[test]
fn an_ungranted_window_cannot_ask() {
    let dir = TempDir::new("ungranted");
    let app = test_app(&dir.0);
    let window = tauri::WebviewWindowBuilder::new(&app, "ungranted", Default::default())
        .build()
        .expect("ungranted mock window");
    assert!(
        get_ipc_response(&window, request("ask_question", local_origin(), question())).is_err()
    );
    assert!(
        get_ipc_response(
            &window,
            request(
                "workstation_overview",
                local_origin(),
                serde_json::json!({})
            )
        )
        .is_err()
    );
    assert!(
        get_ipc_response(
            &window,
            request(
                "bilingual_research_ask",
                local_origin(),
                serde_json::json!({ "query": "test" })
            )
        )
        .is_err()
    );
    assert!(
        get_ipc_response(
            &window,
            request(
                "confirm_review_item",
                local_origin(),
                serde_json::json!({ "itemId": "ext-orbalin-a" })
            )
        )
        .is_err()
    );
}

#[test]
fn generic_privilege_and_plugin_commands_are_refused() {
    let dir = TempDir::new("generic");
    let app = test_app(&dir.0);
    let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .expect("main mock window");
    for command in [
        "execute_sql",
        "run_shell",
        "read_any_file",
        "write_any_file",
        "call_arbitrary_core_method",
        "plugin:fs|read_file",
        "plugin:shell|execute",
        "plugin:http|fetch",
        "plugin:clipboard-manager|read_text",
        "plugin:event|listen",
        "plugin:window|close",
        "plugin:webview|create_webview",
        "plugin:app|version",
        "plugin:path|resolve_directory",
    ] {
        assert!(get_ipc_response(&window, request(command, local_origin(), question())).is_err());
    }
}
