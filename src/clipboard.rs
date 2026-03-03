use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};

use log;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::spawn_local;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use thiserror::Error;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use webrtc_dtls::crypto::Certificate;

use crate::crypto;

/// Maximum clipboard text size: 64 KB
const MAX_CLIPBOARD_SIZE: usize = 64 * 1024;

// ── Clipboard read/write backends ──────────────────────────────────────

#[cfg(feature = "wayland_clipboard")]
fn read_clipboard_wayland() -> Option<String> {
    use std::io::Read;
    use wl_clipboard_rs::paste::{get_contents, ClipboardType, MimeType, Seat};

    match get_contents(ClipboardType::Regular, Seat::Unspecified, MimeType::Text) {
        Ok((mut pipe, _)) => {
            let mut text = String::new();
            if pipe.read_to_string(&mut text).is_ok() && !text.is_empty() {
                Some(text)
            } else {
                None
            }
        }
        Err(e) => {
            log::debug!("wayland clipboard read failed: {e}");
            None
        }
    }
}

#[cfg(feature = "wayland_clipboard")]
fn write_clipboard_wayland(text: &str) -> bool {
    use wl_clipboard_rs::copy::{MimeType, Options, Source};

    let opts = Options::new();
    match opts.copy(Source::Bytes(text.as_bytes().to_vec().into()), MimeType::Text) {
        Ok(()) => true,
        Err(e) => {
            log::debug!("wayland clipboard write failed: {e}");
            false
        }
    }
}

#[cfg(feature = "x11_clipboard")]
fn read_clipboard_x11() -> Option<String> {
    use std::time::Duration;
    use x11_clipboard::Clipboard;

    let clipboard = Clipboard::new().ok()?;
    let val = clipboard
        .load(
            clipboard.setter.atoms.clipboard,
            clipboard.setter.atoms.utf8_string,
            clipboard.setter.atoms.property,
            Duration::from_secs(1),
        )
        .ok()?;
    let text = String::from_utf8(val).ok()?;
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

#[cfg(feature = "x11_clipboard")]
fn write_clipboard_x11(text: String) {
    use x11_clipboard::Clipboard;

    let Ok(clipboard) = Clipboard::new() else {
        log::warn!("x11 clipboard: failed to open");
        return;
    };
    if let Err(e) = clipboard.store(
        clipboard.setter.atoms.clipboard,
        clipboard.setter.atoms.utf8_string,
        text.as_bytes(),
    ) {
        log::warn!("x11 clipboard write failed: {e}");
    }
}

/// Read text from the system clipboard, trying Wayland first, then X11.
fn read_clipboard() -> Option<String> {
    #[cfg(feature = "wayland_clipboard")]
    if let Some(text) = read_clipboard_wayland() {
        return Some(text);
    }
    #[cfg(feature = "x11_clipboard")]
    if let Some(text) = read_clipboard_x11() {
        return Some(text);
    }
    None
}

/// Write text to the system clipboard, trying Wayland first, then X11.
fn write_clipboard(text: String) {
    #[cfg(feature = "wayland_clipboard")]
    if write_clipboard_wayland(&text) {
        return;
    }
    #[cfg(feature = "x11_clipboard")]
    {
        write_clipboard_x11(text);
        return;
    }
    #[allow(unreachable_code)]
    {
        let _ = text;
        log::warn!("no clipboard backend available");
    }
}

// ── TLS certificate verifiers ──────────────────────────────────────────

/// Client certificate verifier that checks fingerprints against authorized keys.
#[derive(Debug)]
struct ClipboardClientVerifier {
    authorized_keys: Arc<RwLock<HashMap<String, String>>>,
}

impl ClientCertVerifier for ClipboardClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let fingerprint = crypto::generate_fingerprint(end_entity.as_ref());
        if self
            .authorized_keys
            .read()
            .expect("lock")
            .contains_key(&fingerprint)
        {
            Ok(ClientCertVerified::assertion())
        } else {
            log::warn!("clipboard: rejected unauthorized client: {fingerprint}");
            Err(rustls::Error::General("unauthorized certificate".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Server certificate verifier that accepts any certificate.
/// Matches the existing DTLS connector behavior (insecure_skip_verify).
#[derive(Debug)]
struct NoServerVerification;

impl ServerCertVerifier for NoServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ── TLS config builders ────────────────────────────────────────────────

fn make_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    authorized_keys: Arc<RwLock<HashMap<String, String>>>,
) -> Result<ServerConfig, rustls::Error> {
    let verifier = ClipboardClientVerifier { authorized_keys };
    ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(certs, key)
}

fn make_client_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, rustls::Error> {
    ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoServerVerification))
        .with_client_auth_cert(certs, key)
}

// ── Framing ────────────────────────────────────────────────────────────

/// Encode clipboard text as [u32 big-endian length][UTF-8 bytes].
fn encode_clipboard(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let len = bytes.len() as u32;
    let mut buf = Vec::with_capacity(4 + bytes.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    buf
}

// ── ClipboardService ───────────────────────────────────────────────────

/// Main clipboard service: spawns a TCP/TLS listener and provides
/// methods to send clipboard data to remote peers.
pub(crate) struct ClipboardService {
    tls_connector: TlsConnector,
    port: u16,
}

#[derive(Debug, Error)]
pub(crate) enum ClipboardError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] crypto::Error),
}

impl ClipboardService {
    /// Create a new ClipboardService and spawn the TCP/TLS listener.
    pub(crate) fn new(
        cert: &Certificate,
        port: u16,
        authorized_keys: Arc<RwLock<HashMap<String, String>>>,
    ) -> Result<Self, ClipboardError> {
        let (certs, key) = crypto::to_rustls_cert(cert)?;
        let (certs2, key2) = crypto::to_rustls_cert(cert)?;

        let server_config = make_server_config(certs, key, authorized_keys)?;
        let client_config = make_client_config(certs2, key2)?;

        let tls_acceptor = TlsAcceptor::from(Arc::new(server_config));

        // Spawn listener as background task
        spawn_local(run_listener(tls_acceptor, port));

        Ok(Self {
            tls_connector: TlsConnector::from(Arc::new(client_config)),
            port,
        })
    }

    /// Send current clipboard contents to a remote peer by IP list.
    /// Tries each IP until one succeeds. Fire-and-forget.
    pub(crate) fn send_clipboard_to(&self, target_ips: Vec<IpAddr>, port: u16) {
        let connector = self.tls_connector.clone();
        spawn_local(async move {
            if let Err(e) = send_clipboard(connector, target_ips, port).await {
                log::debug!("clipboard send failed: {e}");
            }
        });
    }

    /// Send current clipboard contents to a specific address.
    /// Fire-and-forget.
    pub(crate) fn send_clipboard_to_addr(&self, addr: SocketAddr) {
        let port = self.port;
        let connector = self.tls_connector.clone();
        spawn_local(async move {
            let target_addr = SocketAddr::new(addr.ip(), port);
            if let Err(e) = send_clipboard_to_addr(connector, target_addr).await {
                log::debug!("clipboard send to {target_addr} failed: {e}");
            }
        });
    }
}

// ── Listener ───────────────────────────────────────────────────────────

async fn run_listener(acceptor: TlsAcceptor, port: u16) {
    let addr = SocketAddr::new("0.0.0.0".parse().unwrap(), port);
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            log::warn!("clipboard: failed to bind TCP listener on {addr}: {e}");
            return;
        }
    };
    log::info!("clipboard listener started on {addr}");

    loop {
        let (stream, peer_addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                log::warn!("clipboard: accept error: {e}");
                continue;
            }
        };

        let acceptor = acceptor.clone();
        spawn_local(async move {
            if let Err(e) = handle_incoming(acceptor, stream, peer_addr).await {
                log::debug!("clipboard receive from {peer_addr} failed: {e}");
            }
        });
    }
}

async fn handle_incoming(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer_addr: SocketAddr,
) -> Result<(), ClipboardError> {
    let mut tls_stream = acceptor.accept(stream).await?;

    // Read 4-byte length prefix
    let mut len_buf = [0u8; 4];
    tls_stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CLIPBOARD_SIZE {
        return Err(ClipboardError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("clipboard data too large: {len} bytes"),
        )));
    }

    // Read exact payload
    let mut payload = vec![0u8; len];
    tls_stream.read_exact(&mut payload).await?;
    let text = String::from_utf8(payload)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))?;

    log::info!("clipboard: received {} bytes from {peer_addr}", text.len());
    tokio::task::spawn_blocking(move || write_clipboard(text))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    Ok(())
}

// ── Sender ─────────────────────────────────────────────────────────────

const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Read clipboard and validate size. Returns None if empty or too large.
async fn read_and_validate_clipboard() -> Result<Option<String>, ClipboardError> {
    let text = tokio::task::spawn_blocking(read_clipboard)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    match text {
        None => {
            log::debug!("clipboard: nothing to send (empty)");
            Ok(None)
        }
        Some(t) if t.len() > MAX_CLIPBOARD_SIZE => {
            log::info!("clipboard: content too large ({} bytes), skipping", t.len());
            Ok(None)
        }
        other => Ok(other),
    }
}

async fn send_clipboard(
    connector: TlsConnector,
    target_ips: Vec<IpAddr>,
    port: u16,
) -> Result<(), ClipboardError> {
    let Some(text) = read_and_validate_clipboard().await? else {
        return Ok(());
    };

    for ip in target_ips {
        let addr = SocketAddr::new(ip, port);
        match do_send(connector.clone(), addr, &text).await {
            Ok(()) => return Ok(()),
            Err(e) => log::debug!("clipboard: failed to send to {addr}: {e}"),
        }
    }

    Err(ClipboardError::Io(io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "failed to send clipboard to any target",
    )))
}

async fn send_clipboard_to_addr(
    connector: TlsConnector,
    addr: SocketAddr,
) -> Result<(), ClipboardError> {
    let Some(text) = read_and_validate_clipboard().await? else {
        return Ok(());
    };
    do_send(connector, addr, &text).await
}

async fn do_send(
    connector: TlsConnector,
    addr: SocketAddr,
    text: &str,
) -> Result<(), ClipboardError> {
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "clipboard connect timeout"))??;
    let server_name = ServerName::try_from("ignored").expect("valid server name");
    let mut tls_stream = connector.connect(server_name, stream).await?;
    let encoded = encode_clipboard(text);
    tls_stream.write_all(&encoded).await?;
    tls_stream.shutdown().await?;
    log::info!("clipboard: sent {} bytes to {addr}", text.len());
    Ok(())
}
