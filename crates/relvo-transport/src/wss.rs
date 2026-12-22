use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use http::header::{CONTENT_LENGTH, HOST, SEC_WEBSOCKET_PROTOCOL, TRANSFER_ENCODING};
use http::uri::{Authority, PathAndQuery};
use http::{HeaderMap, HeaderValue};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_tungstenite::{WebSocketStream, client_async_with_config, tungstenite};
use tungstenite::client::IntoClientRequest;
use tungstenite::handshake::machine::TryParse;
use tungstenite::handshake::server::{Request, create_response, write_response};
use tungstenite::protocol::{Role, WebSocketConfig};
use uuid::Uuid;

use crate::raw::{
    self, AcceptedTransport, LogicalEndpoint, SessionStream, check_scheme, deadline, invalid,
    session,
};
use crate::tls::{PrivateTlsAcceptor, TlsTransportModule, peer_node_id_from_chain};
use crate::{
    AsyncStream, BoxedSessionAcceptor, BoxedStream, ListenerConfig, TransportError,
    TransportFactory, TunnelEndpoint, TunnelSession,
};

mod stream;

use self::stream::WRITE_CHUNK;
pub(crate) use self::stream::WebSocketBytes;

type TransportResult<T> = Result<T, TransportError>;

const HEADER_LIMIT: usize = 16 * 1024;
const MESSAGE_LIMIT: usize = 64 * 1024;
const STREAM_PROTOCOL: &str = "relvo-stream-fin-v1";
const DECOY: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nNot Found\n";

type IoPoll<T = ()> = Poll<io::Result<T>>;

// WebSocket close can normalize an output reset to protocol-level success.
struct OutputIo<S> {
    inner: S,
    output_error: Option<ErrorKind>,
}

impl<S: AsyncStream> OutputIo<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            output_error: None,
        }
    }

    fn poll_output<T>(
        &mut self,
        cx: &mut Context<'_>,
        op: impl FnOnce(Pin<&mut S>, &mut Context<'_>) -> IoPoll<T>,
    ) -> IoPoll<T> {
        if let Some(kind) = self.output_error {
            return Poll::Ready(Err(kind.into()));
        }
        let result = op(Pin::new(&mut self.inner), cx);
        if let Poll::Ready(Err(error)) = &result {
            match error.kind() {
                ErrorKind::Interrupted => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                ErrorKind::WouldBlock => {}
                kind => self.output_error = Some(kind),
            }
        }
        result
    }
}

impl<S: AsyncStream> AsyncRead for OutputIo<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> IoPoll {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncStream> AsyncWrite for OutputIo<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> IoPoll<usize> {
        self.poll_output(cx, |inner, cx| match inner.poll_write(cx, buf) {
            Poll::Ready(Ok(0)) if !buf.is_empty() => {
                Poll::Ready(Err(ErrorKind::ConnectionReset.into()))
            }
            result => result,
        })
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll {
        self.poll_output(cx, AsyncWrite::poll_flush)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll {
        self.poll_output(cx, AsyncWrite::poll_shutdown)
    }
}

/// WebSocket over the same private mTLS trust boundary as the TLS transport.
#[derive(Clone)]
pub struct WssTransportModule {
    tls: TlsTransportModule,
    path: PathAndQuery,
}

impl WssTransportModule {
    pub(crate) fn listener_path(&self) -> &PathAndQuery {
        &self.path
    }

    pub fn new(tls: TlsTransportModule, path: &str) -> TransportResult<Self> {
        let path = parse_path(path)?;
        Ok(Self { tls, path })
    }

    pub(crate) async fn connect_peer(
        &self,
        target: &TunnelEndpoint,
        expected_node: Option<Uuid>,
    ) -> TransportResult<Arc<dyn TunnelSession>> {
        check_scheme(self.scheme(), &target.scheme)?;
        let endpoint = LogicalEndpoint::parse(target, self.scheme())?;
        let request = client_request(&endpoint)?;
        deadline(async {
            let tls = self.tls.dial(target, &endpoint, expected_node).await?;
            let peer = tls.get_ref().0.peer_addr()?;
            let peer_node_id = peer_node_id_from_chain(tls.get_ref().1.peer_certificates());
            Ok(session(
                peer,
                upgrade_client(tls, request, peer_node_id).await?,
            ))
        })
        .await
    }
}

#[async_trait]
impl TransportFactory for WssTransportModule {
    fn scheme(&self) -> &'static str {
        "wss"
    }
    async fn connect(&self, target: &TunnelEndpoint) -> TransportResult<Arc<dyn TunnelSession>> {
        self.connect_peer(target, None).await
    }
    async fn listen(&self, cfg: &ListenerConfig) -> TransportResult<BoxedSessionAcceptor> {
        check_scheme(self.scheme(), &cfg.scheme)?;
        let acceptor = WssAcceptor(self.tls.acceptor(cfg)?, self.path.clone());
        raw::listen(cfg.listen_addr, acceptor).await
    }
}
struct WssAcceptor(PrivateTlsAcceptor, PathAndQuery);

#[async_trait]
impl AcceptedTransport for WssAcceptor {
    async fn establish(&self, tcp: TcpStream) -> TransportResult<SessionStream> {
        let Self(tls, path) = self;
        let stream = tls.handshake(tcp).await?;
        let peer_node_id = peer_node_id_from_chain(stream.get_ref().1.peer_certificates());
        upgrade_server_with_peer(stream, path, |_| Some(peer_node_id)).await
    }
}

pub(crate) fn parse_path(path: &str) -> TransportResult<PathAndQuery> {
    if !path.starts_with('/') || path.contains('#') {
        let reason = "WebSocket path must start with '/' and have no fragment";
        return Err(invalid(reason));
    }
    path.parse()
        .map_err(|_| invalid("malformed WebSocket path"))
}

pub(crate) fn client_request(endpoint: &LogicalEndpoint) -> TransportResult<Request> {
    let Some(path) = &endpoint.path else {
        return Err(invalid("missing WebSocket path"));
    };
    let mut request = format!("wss://{}{path}", endpoint.authority)
        .into_client_request()
        .map_err(|_| invalid("malformed WebSocket request endpoint"))?;
    request.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(STREAM_PROTOCOL),
    );
    Ok(request)
}

fn has_stream_protocol(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(SEC_WEBSOCKET_PROTOCOL).iter();
    values.next().is_some_and(|value| value == STREAM_PROTOCOL) && values.next().is_none()
}

pub(crate) async fn upgrade_client(
    tls: impl AsyncStream + 'static,
    request: Request,
    peer_node_id: Option<Uuid>,
) -> TransportResult<SessionStream> {
    let tls: BoxedStream = Box::new(tls);
    let (websocket, response) = Box::pin(client_async_with_config(
        request,
        OutputIo::new(tls),
        Some(ws_config()),
    ))
    .await
    .map_err(ws_protocol)?;
    if !has_stream_protocol(response.headers()) {
        return Err(TransportError::Protocol(
            "invalid WebSocket stream subprotocol selection".into(),
        ));
    }
    Ok(SessionStream::WebSocket(
        WebSocketBytes::new(websocket),
        peer_node_id,
    ))
}

#[cfg(test)]
pub(crate) async fn upgrade_server(
    tls: impl AsyncStream + 'static,
    path: &PathAndQuery,
    authorize: impl FnOnce(&Request) -> bool,
) -> TransportResult<SessionStream> {
    upgrade_server_with_peer(tls, path, |request| authorize(request).then_some(None)).await
}

/// Like [`upgrade_server`], but the authorizer returns the authenticated peer
/// node identity (`Some(id)`) or just acceptance without one (`Some(None)`);
/// `None` rejects the upgrade. The identity travels with the session stream.
pub(crate) async fn upgrade_server_with_peer(
    mut tls: impl AsyncStream + 'static,
    path: &PathAndQuery,
    authorize: impl FnOnce(&Request) -> Option<Option<Uuid>>,
) -> TransportResult<SessionStream> {
    let mut request_bytes = read_header(&mut tls).await?;
    let upgrade = Request::try_parse(&request_bytes)
        .ok()
        .flatten()
        .filter(|(_, request)| {
            matches_request(request, path) && has_stream_protocol(request.headers())
        })
        .and_then(|(end, request)| {
            let mut response = create_response(&request).ok()?;
            response.headers_mut().insert(
                SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static(STREAM_PROTOCOL),
            );
            authorize(&request).map(|peer_node_id| (end, response, peer_node_id))
        });
    let Some((end, response, peer_node_id)) = upgrade else {
        tls.write_all(DECOY).await?;
        tls.shutdown().await?;
        let reason = "WebSocket upgrade rejected".into();
        return Err(TransportError::Protocol(reason));
    };
    let mut headers = Vec::new();
    write_response(&mut headers, &response).map_err(ws_protocol)?;
    tls.write_all(&headers).await?;
    tls.flush().await?;
    let extra = request_bytes.split_off(end);
    let tls: BoxedStream = Box::new(tls);
    let ws = WebSocketStream::from_partially_read(
        OutputIo::new(tls),
        extra,
        Role::Server,
        Some(ws_config()),
    )
    .await;
    Ok(SessionStream::WebSocket(
        WebSocketBytes::new(ws),
        peer_node_id,
    ))
}

async fn read_header(tls: &mut impl AsyncStream) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 2048];
    while bytes.len() < HEADER_LIMIT {
        let search_from = bytes.len().saturating_sub(3);
        let limit = (HEADER_LIMIT - bytes.len()).min(chunk.len());
        let read = tls.read(&mut chunk[..limit]).await?;
        bytes.extend_from_slice(&chunk[..read]);
        let tail = &bytes[search_from..];
        if read == 0 || tail.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    Ok(bytes)
}

fn matches_request(request: &Request, path: &PathAndQuery) -> bool {
    let headers = request.headers();
    let mut hosts = headers.get_all(HOST).iter();
    let host = hosts
        .next()
        .and_then(|host| host.to_str().ok())
        .and_then(|host| host.parse::<Authority>().ok());
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let empty_body = lengths.next().is_none_or(|length| length == "0") && lengths.next().is_none();
    request.uri().scheme().is_none()
        && request.uri().authority().is_none()
        && request.uri().path_and_query() == Some(path)
        && host.is_some_and(|host| !host.as_str().contains('@') && !host.host().is_empty())
        && hosts.next().is_none()
        && !headers.contains_key(TRANSFER_ENCODING)
        && empty_body
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(8 * 1024)
        .write_buffer_size(0)
        .max_write_buffer_size(2 * WRITE_CHUNK + 256)
        .max_message_size(Some(MESSAGE_LIMIT))
        .max_frame_size(Some(MESSAGE_LIMIT))
}

fn ws_protocol(error: tungstenite::Error) -> TransportError {
    match error {
        tungstenite::Error::Io(error) => error.into(),
        tungstenite::Error::Http(response) => TransportError::Protocol(format!(
            "WebSocket upgrade returned HTTP {}",
            response.status().as_u16()
        )),
        error => TransportError::Protocol(error.to_string()),
    }
}

#[cfg(test)]
#[path = "../tests/transport/wss_close.rs"]
mod wss_close;
