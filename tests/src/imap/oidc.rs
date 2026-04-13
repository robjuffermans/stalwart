/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: LicenseRef-SEL
 *
 * This file is subject to the Stalwart Enterprise License Agreement (SEL) and
 * is NOT open source software.
 *
 */

use super::{ImapConnection, Type};
use crate::{
    AssertConfig, add_test_certs,
    http_server::{HttpMessage, spawn_mock_http_server},
    store::{
        TempDir,
        cleanup::{search_store_destroy, store_destroy},
    },
};
use common::{
    Caches, Core, Data, Inner,
    config::{
        server::{Listeners, ServerProtocol},
        telemetry::Telemetry,
    },
    core::BuildServer,
    manager::boot::build_ipc,
};
use directory::{
    QueryParams,
    backend::internal::{
        PrincipalField, PrincipalUpdate, PrincipalValue,
        manage::{ManageDirectory, UpdatePrincipal},
    },
};
use http::HttpSessionManager;
use http_proto::{JsonProblemResponse, JsonResponse, ToHttpResponse};
use hyper::{Method, StatusCode};
use imap::core::ImapSessionManager;
use imap_proto::ResponseType;
use mail_send::Credentials;
use serde_json::json;
use services::SpawnServices;
use std::sync::Arc;
use store::Stores;
use tokio::sync::watch;
use utils::config::Config;

static TEST_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ";

#[tokio::test]
async fn imap_plain_auth_accepts_oidc_app_passwords_using_primary_email() {
    let _tx = spawn_mock_http_server(Arc::new(|req: HttpMessage| {
        let success_response = JsonResponse::new(json!({
            "email": "john@example.org",
            "preferred_username": "jdoe",
            "name": "John Doe",
        }))
        .into_http_response();

        match (req.method.clone(), req.uri.path().split('/').nth(1)) {
            (Method::GET, Some("userinfo")) => match req.headers.get("authorization") {
                Some(auth) if auth == &format!("Bearer {TEST_TOKEN}") => success_response,
                Some(_) => JsonProblemResponse(StatusCode::UNAUTHORIZED).into_http_response(),
                None => panic!("Missing Authorization header: {req:#?}"),
            },
            _ => panic!("Unexpected request: {:?}", req),
        }
    }))
    .await;

    let handle = init_oidc_imap_test_server(true).await;

    let principal = handle
        .server
        .directory()
        .query(
            QueryParams::credentials(&Credentials::OAuthBearer {
                token: TEST_TOKEN.to_string(),
            })
            .with_return_member_of(false),
        )
        .await
        .unwrap()
        .unwrap();

    handle
        .server
        .store()
        .update_principal(UpdatePrincipal::by_id(principal.id).with_updates(vec![
            PrincipalUpdate::add_item(
                PrincipalField::Secrets,
                PrincipalValue::String("$app$imap-legacy$proofpass123".into()),
            ),
        ]))
        .await
        .unwrap();

    let mut imap = ImapConnection::connect_to(b"_o ", "127.0.0.1:9191").await;
    imap.assert_read(Type::Untagged, ResponseType::Ok).await;
    imap.authenticate("john@example.org", "proofpass123").await;
}

#[allow(dead_code)]
struct OidcImapTest {
    server: common::Server,
    temp_dir: TempDir,
    shutdown_tx: watch::Sender<bool>,
}

async fn init_oidc_imap_test_server(delete_if_exists: bool) -> OidcImapTest {
    let temp_dir = TempDir::new("imap_oidc_tests", delete_if_exists);
    let mut config = Config::new(
        add_test_certs(&SERVER.replace("{TMP}", &temp_dir.path.display().to_string()))
            .replace("{TMP}", &temp_dir.path.display().to_string()),
    )
    .unwrap();
    config.resolve_all_macros().await;

    let mut servers = Listeners::parse(&mut config);
    servers.bind_and_drop_priv(&mut config);

    let stores = Stores::parse_all(&mut config, false).await;
    let tracers = Telemetry::parse(&mut config, &stores);
    let core = Core::parse(&mut config, stores, Default::default()).await;
    let data = Data::parse(&mut config);
    let cache = Caches::parse(&mut config);

    let store = core.storage.data.clone();
    let search_store = core.storage.fts.clone();
    let (ipc, mut ipc_rxs) = build_ipc(false);
    let inner = Arc::new(Inner {
        shared_core: core.into_shared(),
        data,
        ipc,
        cache,
    });

    servers.parse_tcp_acceptors(&mut config, inner.clone());
    tracers.enable(true);

    config.assert_no_errors();
    ipc_rxs.spawn_services(inner.clone());

    let (shutdown_tx, _) = servers.spawn(|server, acceptor, shutdown_rx| match &server.protocol {
        ServerProtocol::Http => server.spawn(
            HttpSessionManager::new(inner.clone()),
            inner.clone(),
            acceptor,
            shutdown_rx,
        ),
        ServerProtocol::Imap => server.spawn(
            ImapSessionManager::new(inner.clone()),
            inner.clone(),
            acceptor,
            shutdown_rx,
        ),
        protocol => panic!("Unexpected protocol: {:?}", protocol),
    });

    if delete_if_exists {
        store_destroy(&store).await;
        search_store_destroy(&search_store).await;
    }

    OidcImapTest {
        server: inner.build_server(),
        temp_dir,
        shutdown_tx,
    }
}

const SERVER: &str = r#"
[store."rocksdb"]
type = "rocksdb"
path = "{TMP}/rocks.db"

[storage]
data = "rocksdb"
fts = "rocksdb"
blob = "rocksdb"
lookup = "rocksdb"
directory = "oidc-userinfo"

[server]
hostname = "oidc-imap.example.org"

[server.listener.imap]
bind = ["127.0.0.1:9191"]
protocol = "imap"
max-connections = 1024

[server.socket]
reuse-addr = true

[server.tls]
enable = false

[imap.auth]
allow-plain-text = true

[resolver]
type = "system"

[spam-filter.pyzor]
enable = false

[tracer.console]
type = "console"
level = "disable"
multiline = false
ansi = true

[directory."oidc-userinfo"]
type = "oidc"
store = "rocksdb"
timeout = "1s"
endpoint.url = "https://127.0.0.1:9090/userinfo"
endpoint.method = "userinfo"
fields.email = "email"
fields.username = "preferred_username"
fields.full-name = "name"
"#;
