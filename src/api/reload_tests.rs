use super::*;
use crate::config::ProxyConfig;

async fn config_file() -> (tempfile::TempDir, PathBuf, String) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.toml");
    let mut config = ProxyConfig::default();
    config.server.max_connections = 4_242;
    let body = toml::to_string_pretty(&config).unwrap();
    tokio::fs::write(&path, &body).await.unwrap();
    let revision = config_store::current_revision(&path).await.unwrap();
    (directory, path, revision)
}

#[tokio::test]
async fn reload_submission_uses_matching_disk_revision_and_snapshot() {
    let (_directory, path, revision) = config_file().await;
    let mutation_lock = Mutex::new(());
    let (control, mut commands) = ReloadControl::channel(1);
    let request = ReloadRequest::default();

    let (accepted, response_revision) = submit_reload_from_disk(
        &path,
        &mutation_lock,
        &control,
        Some(&revision),
        request.clone(),
    )
    .await
    .unwrap();
    let command = commands.recv().await.unwrap();

    assert_eq!(response_revision, revision);
    assert_eq!(accepted.config_revision, revision);
    assert_eq!(command.config_revision, revision);
    assert_eq!(command.request, request);
    assert_eq!(command.config.server.max_connections, 4_242);
}

#[tokio::test]
async fn revision_conflict_rejects_without_enqueuing_reload() {
    let (_directory, path, _revision) = config_file().await;
    let mutation_lock = Mutex::new(());
    let (control, _commands) = ReloadControl::channel(1);

    let error = submit_reload_from_disk(
        &path,
        &mutation_lock,
        &control,
        Some("stale-revision"),
        ReloadRequest::default(),
    )
    .await
    .unwrap_err();

    assert_eq!(error.status, StatusCode::CONFLICT);
    assert_eq!(error.code, "revision_conflict");
    assert_eq!(control.in_progress().await, None);
}

#[tokio::test]
async fn reload_conflict_and_closed_coordinator_map_to_http_contract() {
    let (_directory, path, _revision) = config_file().await;
    let mutation_lock = Mutex::new(());
    let (control, mut commands) = ReloadControl::channel(1);
    let _accepted = submit_reload_from_disk(
        &path,
        &mutation_lock,
        &control,
        None,
        ReloadRequest::default(),
    )
    .await
    .unwrap();
    let _command = commands.recv().await.unwrap();

    let conflict = submit_reload_from_disk(
        &path,
        &mutation_lock,
        &control,
        None,
        ReloadRequest::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert_eq!(conflict.code, "reload_in_progress");

    control.fail(1, "test cleanup").await;
    drop(commands);
    let unavailable = submit_reload_from_disk(
        &path,
        &mutation_lock,
        &control,
        None,
        ReloadRequest::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unavailable.code, "maestro_unavailable");
}

#[test]
fn reload_routes_expose_only_documented_methods_and_ids() {
    assert_eq!(
        allowed_methods_for_path("/v1/system/reload"),
        Some(ALLOW_POST)
    );
    assert_eq!(
        allowed_methods_for_path("/v1/system/restart"),
        Some(ALLOW_POST)
    );
    assert_eq!(
        allowed_methods_for_path("/v1/system/reload/42"),
        Some(ALLOW_GET)
    );
    assert_eq!(reload_status_route_id("/v1/system/reload/42"), Some(42));
    assert_eq!(allowed_methods_for_path("/web-status"), Some(ALLOW_GET));
    assert_eq!(
        reload_status_route_id("/v1/system/reload/not-a-number"),
        None
    );
}

#[tokio::test]
async fn restart_route_requires_writable_api_and_requests_graceful_shutdown() {
    let fixture = crate::api::discovery::http_tests::Fixture::new(false);

    let (status, allow, body) = fixture.request("GET", "/v1/system/restart", true).await;
    assert_eq!(status, 405);
    assert_eq!(allow, "POST");
    assert_eq!(body["error"]["code"], "method_not_allowed");

    let (status, _, body) = fixture.request("POST", "/v1/system/restart", false).await;
    assert_eq!(status, 401);
    assert_eq!(body["error"]["code"], "unauthorized");

    let (status, _, body) = fixture.request("POST", "/v1/system/restart", true).await;
    assert_eq!(status, 403);
    assert_eq!(body["error"]["code"], "read_only");

    let mut config = fixture
        .shared
        .active_runtime
        .load()
        .config()
        .as_ref()
        .clone();
    config.server.api.read_only = false;
    let source =
        "[server.api]\nenabled=true\nread_only=false\nauth_header='Bearer discovery-test'\n";
    std::fs::write(&fixture.shared.config_path, source).unwrap();
    fixture
        .shared
        .active_runtime
        .store(crate::maestro::generation::test_runtime_generation(
            1, config,
        ));

    let (status, _, body) = fixture.request("POST", "/v1/system/restart", true).await;
    assert_eq!(status, 202);
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["restarting"], true);
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        fixture.shared.control_plane.shutdown_requested(),
    )
    .await
    .expect("restart route must request a coordinated shutdown");
}
