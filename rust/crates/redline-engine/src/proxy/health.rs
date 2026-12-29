//! `GET /health` of a running proxy, for the monitor of a load run. It lives
//! exactly as long as the proxy: the kill-switch closes it with everything
//! else.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{ALLOW, CONTENT_TYPE, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use redline_core::contracts::NetworkProfile;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use super::wait_shutdown;

const MAX_CONNECTIONS: usize = 32;
const CONNECTION_TIME: Duration = Duration::from_secs(5);

fn answer(request: &Request<Incoming>, profile: NetworkProfile) -> Response<Full<Bytes>> {
    let (status, body) = if request.uri().path() != "/health" {
        (StatusCode::NOT_FOUND, String::new())
    } else if request.method() != Method::GET {
        (StatusCode::METHOD_NOT_ALLOWED, String::new())
    } else {
        let body = format!(r#"{{"ok":true,"profile":"{}"}}"#, profile.as_str());
        (StatusCode::OK, body)
    };
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    if status == StatusCode::OK {
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    if status == StatusCode::METHOD_NOT_ALLOWED {
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET"));
    }
    response
}

pub(super) async fn serve(
    listener: TcpListener,
    profile: NetworkProfile,
    mut shutdown: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    continue;
                };
                tasks.spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| async move {
                        Ok::<_, Infallible>(answer(&request, profile))
                    });
                    // One request per connection: no idle connection is kept
                    // that the monitor could mistake for a live one.
                    let connection = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(stream), service);
                    let _ = tokio::time::timeout(CONNECTION_TIME, connection).await;
                    drop(permit);
                });
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}
