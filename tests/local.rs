//! Gniazdo odczytu aury ([`aura_guard::local`]) i proces strażnika wspólnej usługi: prawdziwa binarka
//! z węzłami, których nie ma, więc każda odpowiedź jest odmową, a nie starym stanem. Same odczyty
//! sprawdza `tests/ledger.rs`.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use aura_chain_sdk::light::Checkpoint;
use aura_chain_sdk::proto::aura::guard::v1::__buffa::oneof::locate_request::Service;
use aura_chain_sdk::proto::aura::guard::v1::__buffa::oneof::proven_request::Entry;
use aura_chain_sdk::proto::aura::guard::v1::{
    BindingsRequest, HeaderRequest, LedgerClient, LocateRequest, MirrorboardsProvenRequest,
    ProvenRequest, RelayClient, ResourcesRequest,
};
use aura_guard::config::SharedConfig;
use aura_guard::local;
use aura_guard::local::relay::Installation;
use connectrpc::ErrorCode;
use connectrpc::client::{ClientConfig, Http2Connection, SharedHttp2Connection};
use korea::envelope::Variables;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _};

fn client(socket: &Path) -> LedgerClient<SharedHttp2Connection> {
    let uri: http::Uri = "http://guard".parse().unwrap();
    LedgerClient::new(
        Http2Connection::lazy_unix(socket, uri.clone()).shared(8),
        ClientConfig::new(uri),
    )
}

/// Katalog tylko dla strażnika.
fn private() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    mode(dir.path(), 0o700);
    dir
}

fn mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Gniazdo leży tylko w katalogu, do którego nie wejdzie nikt inny; gniazdo poprzedniego procesu
/// ustępuje nowemu, a cudzego pliku strażnik nie usuwa.
#[tokio::test]
async fn the_socket_is_in_a_directory_of_the_guard_alone() {
    let dir = private();
    let path = dir.path().join("guard.sock");
    drop(local::listen(&path).unwrap());
    assert!(path.exists(), "the socket of a stopped guard stays");
    let socket = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(socket & 0o777, 0o600, "{socket:o}");
    let _listener = local::listen(&path).unwrap();
    for wrong in [0o710, 0o701, 0o750, 0o705] {
        mode(dir.path(), wrong);
        let error = local::listen(&path).unwrap_err();
        assert!(error.contains("others than the guard may enter"), "{error}");
    }
    mode(dir.path(), 0o700);
    let file = dir.path().join("file");
    std::fs::write(&file, b"data").unwrap();
    let error = local::listen(&file).unwrap_err();
    assert!(error.contains("something other than a socket"), "{error}");
    assert_eq!(std::fs::read(&file).unwrap(), b"data");
    assert!(local::listen(Path::new("guard.sock")).is_err());
}

struct Files {
    state: tempfile::TempDir,
    token: tempfile::TempDir,
    key: tempfile::TempDir,
    socket: tempfile::TempDir,
}

/// Zmienne kopert strażnika wspólnej usługi instalacji `installation`, bez ścieżek plików.
fn envelope(installation: &str) -> Vec<(&'static str, &str)> {
    vec![
        ("AURA_GUARD_AURA", "127.0.0.1:9"),
        ("AURA_GUARD_AURA_RPC", "127.0.0.1:9"),
        ("AURA_GUARD_CHECKPOINT_HEIGHT", "3"),
        (
            "AURA_GUARD_CHECKPOINT_HASH",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        ("AURA_GUARD_CHAIN", "127.0.0.1:9"),
        ("AURA_GUARD_CHAIN_ID", "mirrorboards-test"),
        ("AURA_GUARD_INSTALLATION", installation),
        ("AURA_GUARD_UPSTREAM", "127.0.0.1:9"),
        (
            "AURA_GUARD_WORKLOAD_DIGEST",
            "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e",
        ),
        ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
        ("AURA_GUARD_CATALOG_VERSION", "1"),
        ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
        (
            "AURA_SHARED_PLACE",
            "akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f/echo",
        ),
        ("AURA_SHARED_ADDRESS", "localhost:8443"),
        ("AURA_SHARED_MEMORY", "75497472"),
        ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
    ]
}

/// Proces strażnika instalacji `installation` z plikami `files`.
fn process(installation: &str, files: &Files) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_aura-guard-shared"));
    command
        .env_clear()
        .envs(envelope(installation))
        .env("AURA_GUARD_STATE", files.state.path())
        .env(
            "KOREA_CALLER_GUARD_TOKEN_FILE",
            files.token.path().join("token"),
        )
        .env("AURA_SHARED_STATE_KEY_FILE", files.key.path().join("key"))
        .env(
            "AURA_SHARED_LEDGER_SOCKET",
            files.socket.path().join("guard.sock"),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

fn files() -> Files {
    let files = Files {
        state: private(),
        token: private(),
        key: private(),
        socket: private(),
    };
    let key = files.key.path().join("key");
    std::fs::write(&key, [7; 32]).unwrap();
    mode(&key, 0o600);
    files
}

/// `Relay` bierze chain-id Mirrorboards i punkt kontrolny z koperty strażnika wspólnej usługi, każde
/// do swojego pola: chain-id aury jest w punkcie, nigdy w miejscu chain-id Mirrorboards.
#[test]
fn the_relay_takes_its_installation_from_the_envelope_of_the_guard() {
    let pairs = envelope("aura-localnet").into_iter().chain([
        ("AURA_GUARD_STATE", "/run/echo/state"),
        ("KOREA_CALLER_GUARD_TOKEN_FILE", "/run/echo/token"),
        ("AURA_SHARED_STATE_KEY_FILE", "/run/echo/key"),
        ("AURA_SHARED_LEDGER_SOCKET", "/run/echo/guard/guard.sock"),
    ]);
    let config = SharedConfig::read(&Variables::from_pairs(pairs)).unwrap();
    let installation = Installation::of(&config.common);
    assert_eq!(installation.mirrorboards_chain_id, "mirrorboards-test");
    assert_eq!(
        installation.checkpoint,
        Checkpoint {
            chain_id: "aura-localnet".to_owned(),
            height: 3,
            hash: hex::decode("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .unwrap()
                .try_into()
                .unwrap(),
        }
    );
}

/// Proces wstaje bez węzłów, obsługuje gniazdo, odmawia bez żywego stanu i kończy się po sygnale.
#[tokio::test(flavor = "multi_thread")]
async fn the_process_of_a_shared_guard_answers_only_from_a_live_state() {
    let files = files();
    let mut child = process("aura-localnet", &files).spawn().unwrap();
    let mut lines = tokio::io::BufReader::new(child.stderr.take().unwrap()).lines();
    let waited = tokio::time::timeout(Duration::from_secs(30), async {
        let mut seen = Vec::new();
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.contains("serving") && line.contains("address") {
                return;
            }
            seen.push(line);
        }
        panic!("the guard ended: {seen:?}");
    });
    waited.await.unwrap();
    // Dziennik dalej ma odbiorcę.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

    let client = client(&files.socket.path().join("guard.sock"));
    let resources = |ids: Vec<u64>| {
        client.resources(ResourcesRequest {
            ids,
            ..Default::default()
        })
    };
    let locate = |service: Option<Service>| {
        client.locate(LocateRequest {
            service,
            ..Default::default()
        })
    };
    assert_eq!(
        resources(vec![1]).await.unwrap_err().code,
        ErrorCode::Unavailable
    );
    assert_eq!(
        locate(Some(Service::Number(7))).await.unwrap_err().code,
        ErrorCode::Unavailable
    );
    // Złe pytania odpadają przed stanem.
    for ids in [vec![], vec![0], vec![1, 1], (1..=101).collect()] {
        assert_eq!(
            resources(ids.clone()).await.unwrap_err().code,
            ErrorCode::InvalidArgument,
            "{ids:?}"
        );
    }
    assert_eq!(
        resources((1..=100).collect()).await.unwrap_err().code,
        ErrorCode::Unavailable
    );
    for service in [
        None,
        Some(Service::Number(0)),
        Some(Service::Name(String::new())),
    ] {
        assert_eq!(
            locate(service.clone()).await.unwrap_err().code,
            ErrorCode::InvalidArgument,
            "{service:?}"
        );
    }

    // Relay: bez żywego stanu każde pytanie w kształcie odmawia, a pytania spoza kształtu odpadają
    // przed stanem.
    let uri: http::Uri = "http://guard".parse().unwrap();
    let relay = RelayClient::new(
        Http2Connection::lazy_unix(files.socket.path().join("guard.sock"), uri.clone()).shared(8),
        ClientConfig::new(uri),
    );
    let socket = std::fs::metadata(files.socket.path().join("guard.sock")).unwrap();
    assert_eq!(socket.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        relay
            .header(HeaderRequest::default())
            .await
            .unwrap_err()
            .code,
        ErrorCode::Unavailable
    );
    let proven = |height: u64, entry: Option<Entry>| {
        relay.proven(ProvenRequest {
            height,
            entry,
            ..Default::default()
        })
    };
    assert_eq!(
        proven(5, Some(Entry::Binding(7))).await.unwrap_err().code,
        ErrorCode::Unavailable
    );
    for (height, entry) in [
        (5, None),
        (0, Some(Entry::Binding(7))),
        (5, Some(Entry::Binding(0))),
    ] {
        assert_eq!(
            proven(height, entry).await.unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }
    let identity = |height: u64| {
        relay.mirrorboards_proven(MirrorboardsProvenRequest {
            height,
            entry: None,
            ..Default::default()
        })
    };
    assert_eq!(
        identity(5).await.unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    let page = |after: Vec<u8>| {
        relay.bindings(BindingsRequest {
            after,
            ..Default::default()
        })
    };
    assert_eq!(
        page(Vec::new()).await.unwrap_err().code,
        ErrorCode::Unavailable
    );
    assert_eq!(
        page(vec![0; 65]).await.unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    let pid = rustix::process::Pid::from_raw(child.id().unwrap().cast_signed()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(ended.success(), "{ended}");
}

/// Poza localnetem i z kluczem, który czyta ktoś jeszcze, proces kończy się przed obsługą.
#[tokio::test]
async fn the_process_does_not_start_where_its_key_is_not_its_own() {
    let refused = async |installation: &str, files: &Files, part: &str| {
        let mut child = process(installation, files).spawn().unwrap();
        let mut said = String::new();
        let mut stderr = child.stderr.take().unwrap();
        stderr.read_to_string(&mut said).await.unwrap();
        assert_eq!(child.wait().await.unwrap().code(), Some(1));
        assert!(said.contains(part), "{said}");
    };
    let files = files();
    refused("aura-mainnet", &files, "runs only on aura-localnet").await;
    mode(&files.key.path().join("key"), 0o640);
    refused("aura-localnet", &files, "others than the guard may use it").await;
}

/// Strażnik komórki nie zna `Relay`: tylko gniazdo strażnika wspólnej usługi je podaje, czyta dla
/// niego ledger, a rachunek pamięci liczy jego odczyty. Liczą się typ i ścieżka modułu, nie nazwa
/// pliku na liście źródeł.
#[test]
fn only_the_shared_guard_knows_the_relay() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let knows = [
        "ledger.rs",
        "local.rs",
        "local/relay.rs",
        "memory.rs",
        "shared.rs",
    ];
    let mut files = vec![src.clone()];
    let mut read = 0;
    while let Some(path) = files.pop() {
        if path.is_dir() {
            files.extend(
                std::fs::read_dir(&path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
            continue;
        }
        let name = path
            .strip_prefix(&src)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let text = std::fs::read_to_string(&path).unwrap();
        let mentions = text.contains("Relay") || text.contains("relay::");
        assert_eq!(mentions, knows.contains(&name.as_str()), "{name}");
        read += 1;
    }
    assert!(read > knows.len());
}
