# Clipboard Sharing Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Add text clipboard sharing between lan-mouse peers, triggered on cursor transition, over a separate TCP/TLS channel.

**Architecture:** New `src/clipboard.rs` module handles clipboard read/write (via `wl-clipboard-rs`/`x11-clipboard`) and TCP/TLS transport (via `tokio-rustls`). The service layer triggers clipboard send on cursor transition events and runs a TCP/TLS listener for incoming clipboard data. Reuses existing certificate infrastructure from `crypto.rs`.

**Tech Stack:** `tokio-rustls`, `rustls-pemfile`, `wl-clipboard-rs`, `x11-clipboard`

**Design doc:** `docs/plans/2026-03-03-clipboard-sharing-design.md`

---

### Task 1: Add dependencies and feature flags

**Files:**
- Modify: `Cargo.toml:29-69` (dependencies), `Cargo.toml:74-92` (features)

**Step 1: Add dependencies to Cargo.toml**

Add after line 69 (`sha2 = "0.10.8"`):

```toml
tokio-rustls = { version = "0.26", default-features = false, features = ["ring"], optional = true }
rustls-pemfile = { version = "2", optional = true }
```

Add to `[target.'cfg(unix)'.dependencies]` section (after `libc`):

```toml
wl-clipboard-rs = { version = "0.9", optional = true }
x11-clipboard = { version = "0.9", optional = true }
```

**Step 2: Add feature flags**

Add to the `[features]` section after `rdp_emulation`:

```toml
clipboard = ["wayland_clipboard", "x11_clipboard", "dep:tokio-rustls", "dep:rustls-pemfile"]
wayland_clipboard = ["dep:wl-clipboard-rs"]
x11_clipboard = ["dep:x11-clipboard"]
```

Add `"clipboard"` to the `default` feature list.

**Step 3: Verify it compiles**

Run: `cargo check`
Expected: Compiles with no errors (features are optional, no code uses them yet)

**Step 4: Commit**

```bash
git add Cargo.toml
git commit -m "feat(clipboard): add dependencies and feature flags"
```

---

### Task 2: Add clipboard_sharing config field

**Files:**
- Modify: `src/config.rs:49-58` (ConfigToml struct), `src/config.rs:409-415` (after release_bind accessor)

**Step 1: Add field to ConfigToml struct**

In `src/config.rs`, add to the `ConfigToml` struct (after line 57, `authorized_fingerprints`):

```rust
    clipboard_sharing: Option<bool>,
```

**Step 2: Add accessor to Config**

In `src/config.rs`, add after `release_bind()` method (after line 415):

```rust
    /// whether clipboard sharing is enabled
    pub fn clipboard_sharing(&self) -> bool {
        self.config_toml
            .as_ref()
            .and_then(|c| c.clipboard_sharing)
            .unwrap_or(true)
    }
```

**Step 3: Verify it compiles**

Run: `cargo check`
Expected: Compiles with no errors

**Step 4: Commit**

```bash
git add src/config.rs
git commit -m "feat(clipboard): add clipboard_sharing config field"
```

---

### Task 3: Add certificate conversion to crypto.rs

**Files:**
- Modify: `src/crypto.rs:1-19` (imports), add new function after line 35

The existing `webrtc_dtls::crypto::Certificate` stores certs as PEM. We need to convert to rustls types for TCP/TLS. The PEM is already available via `cert.serialize_pem()`.

**Step 1: Add rustls conversion function**

In `src/crypto.rs`, add these imports (conditional on clipboard feature):

```rust
#[cfg(feature = "clipboard")]
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
```

Add this function after `certificate_fingerprint()` (after line 35):

```rust
/// Convert a webrtc_dtls Certificate to rustls-compatible DER types.
/// Parses the PEM serialization to extract certificate chain and private key.
#[cfg(feature = "clipboard")]
pub fn to_rustls_cert(
    cert: &Certificate,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), Error> {
    let pem = cert.serialize_pem();
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut pem.as_bytes())?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no private key in PEM"))?;
    Ok((certs, key))
}
```

**Step 2: Verify it compiles**

Run: `cargo check`
Expected: Compiles with no errors

**Step 3: Commit**

```bash
git add src/crypto.rs
git commit -m "feat(clipboard): add certificate conversion for rustls TLS"
```

---

### Task 4: Create clipboard module — clipboard backends

**Files:**
- Create: `src/clipboard.rs`
- Modify: `src/lib.rs` (add module registration)

**Step 1: Register the module**

In `src/lib.rs`, add after the `mod emulation;` line:

```rust
#[cfg(feature = "clipboard")]
mod clipboard;
```

**Step 2: Create clipboard.rs with backend abstraction**

Create `src/clipboard.rs` with the clipboard read/write backends:

```rust
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::collections::HashMap;

use log;
use tokio::task::spawn_local;

use crate::crypto;
use webrtc_dtls::crypto::Certificate;

/// Maximum clipboard text size: 64 KB
const MAX_CLIPBOARD_SIZE: usize = 64 * 1024;

// ── Clipboard read/write backends ──────────────────────────────────────

#[cfg(feature = "wayland_clipboard")]
fn read_clipboard_wayland() -> Option<String> {
    use wl_clipboard_rs::paste::{get_contents, ClipboardType, MimeType, Seat};
    use std::io::Read;

    let result = get_contents(ClipboardType::Regular, Seat::Unspecified, MimeType::Text);
    match result {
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
fn write_clipboard_wayland(text: String) {
    use wl_clipboard_rs::copy::{MimeType, Options, Source};

    let opts = Options::new();
    if let Err(e) = opts.copy(Source::Bytes(text.into_bytes().into()), MimeType::Text) {
        log::warn!("wayland clipboard write failed: {e}");
    }
}

#[cfg(feature = "x11_clipboard")]
fn read_clipboard_x11() -> Option<String> {
    use x11_clipboard::Clipboard;
    use std::time::Duration;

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
    if text.is_empty() { None } else { Some(text) }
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
    {
        write_clipboard_wayland(text);
        return;
    }
    #[cfg(feature = "x11_clipboard")]
    {
        write_clipboard_x11(text);
        return;
    }
    #[allow(unreachable_code)]
    {
        log::warn!("no clipboard backend available");
    }
}
```

**Step 3: Verify it compiles**

Run: `cargo check`
Expected: Compiles (warnings about unused imports are OK for now)

**Step 4: Commit**

```bash
git add src/clipboard.rs src/lib.rs
git commit -m "feat(clipboard): add clipboard read/write backends"
```

---

### Task 5: Add TCP/TLS transport to clipboard module

**Files:**
- Modify: `src/clipboard.rs` (append transport code)

**Step 1: Add TLS setup and TCP transport**

Append to `src/clipboard.rs`:

```rust
// ── TCP/TLS transport ──────────────────────────────────────────────────

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Clipboard TLS server certificate verifier.
/// Checks the client certificate fingerprint against authorized keys.
#[derive(Debug)]
struct ClipboardClientVerifier {
    authorized_keys: Arc<RwLock<HashMap<String, String>>>,
}

impl ClipboardClientVerifier {
    fn new(authorized_keys: Arc<RwLock<HashMap<String, String>>>) -> Self {
        Self { authorized_keys }
    }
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
        if self.authorized_keys.read().expect("lock").contains_key(&fingerprint) {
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

/// Server cert verifier that accepts any server certificate.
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

fn make_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    authorized_keys: Arc<RwLock<HashMap<String, String>>>,
) -> Result<ServerConfig, rustls::Error> {
    let verifier = ClipboardClientVerifier::new(authorized_keys);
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

/// Encode clipboard text as a length-prefixed message: [u32 big-endian length][UTF-8 bytes]
fn encode_clipboard(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let len = bytes.len() as u32;
    let mut buf = Vec::with_capacity(4 + bytes.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
    buf
}

/// Decode a length-prefixed clipboard message from a buffer.
/// Returns None if the data is invalid.
fn decode_clipboard(data: &[u8]) -> Option<String> {
    if data.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes(data[..4].try_into().ok()?) as usize;
    if data.len() < 4 + len {
        return None;
    }
    String::from_utf8(data[4..4 + len].to_vec()).ok()
}

// ── ClipboardService ───────────────────────────────────────────────────

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Main clipboard service that handles listening for incoming clipboard
/// data and sending clipboard data to remote peers.
pub(crate) struct ClipboardService {
    tls_acceptor: TlsAcceptor,
    tls_connector: TlsConnector,
    port: u16,
}

impl ClipboardService {
    pub(crate) fn new(
        cert: &Certificate,
        port: u16,
        authorized_keys: Arc<RwLock<HashMap<String, String>>>,
    ) -> Result<Self, ClipboardError> {
        let (certs, key) = crypto::to_rustls_cert(cert)?;
        let (certs2, key2) = crypto::to_rustls_cert(cert)?;

        let server_config = make_server_config(certs, key, authorized_keys)?;
        let client_config = make_client_config(certs2, key2)?;

        Ok(Self {
            tls_acceptor: TlsAcceptor::from(Arc::new(server_config)),
            tls_connector: TlsConnector::from(Arc::new(client_config)),
            port,
        })
    }

    /// Start the TCP/TLS listener. Returns a future that accepts clipboard
    /// connections and writes received text to the local clipboard.
    pub(crate) async fn run_listener(&self) -> Result<(), ClipboardError> {
        let addr = SocketAddr::new("0.0.0.0".parse().unwrap(), self.port);
        let listener = TcpListener::bind(addr).await?;
        log::info!("clipboard listener started on {addr}");

        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    log::warn!("clipboard: accept error: {e}");
                    continue;
                }
            };

            let acceptor = self.tls_acceptor.clone();
            spawn_local(async move {
                if let Err(e) = handle_incoming(acceptor, stream, peer_addr).await {
                    log::debug!("clipboard receive from {peer_addr} failed: {e}");
                }
            });
        }
    }

    /// Send the current clipboard contents to a remote peer.
    /// This is fire-and-forget: errors are logged but not propagated.
    pub(crate) fn send_clipboard_to(&self, target_ips: Vec<IpAddr>) {
        let port = self.port;
        let connector = self.tls_connector.clone();
        spawn_local(async move {
            if let Err(e) = send_clipboard(connector, target_ips, port).await {
                log::debug!("clipboard send failed: {e}");
            }
        });
    }

    /// Send the current clipboard contents to a specific address.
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

async fn handle_incoming(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer_addr: SocketAddr,
) -> Result<(), ClipboardError> {
    let mut tls_stream = acceptor.accept(stream).await?;
    let mut buf = vec![0u8; 4 + MAX_CLIPBOARD_SIZE];
    let n = tls_stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let text = decode_clipboard(&buf[..n])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid clipboard data"))?;
    log::info!("clipboard: received {} bytes from {peer_addr}", text.len());

    // Write to clipboard in a blocking task
    tokio::task::spawn_blocking(move || write_clipboard(text))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    Ok(())
}

async fn send_clipboard(
    connector: TlsConnector,
    target_ips: Vec<IpAddr>,
    port: u16,
) -> Result<(), ClipboardError> {
    // Read clipboard in a blocking task
    let text = tokio::task::spawn_blocking(read_clipboard)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

    let Some(text) = text else {
        log::debug!("clipboard: nothing to send (empty)");
        return Ok(());
    };

    if text.len() > MAX_CLIPBOARD_SIZE {
        log::info!("clipboard: content too large ({} bytes), skipping", text.len());
        return Ok(());
    }

    // Try each IP until one works
    for ip in target_ips {
        let addr = SocketAddr::new(ip, port);
        match send_clipboard_to_addr(connector.clone(), addr).await {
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
    // Read clipboard in a blocking task
    let text = tokio::task::spawn_blocking(read_clipboard)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

    let Some(text) = text else {
        log::debug!("clipboard: nothing to send (empty)");
        return Ok(());
    };

    if text.len() > MAX_CLIPBOARD_SIZE {
        log::info!("clipboard: content too large ({} bytes), skipping", text.len());
        return Ok(());
    }

    let stream = TcpStream::connect(addr).await?;
    let server_name = ServerName::try_from("ignored").expect("valid server name");
    let mut tls_stream = connector.connect(server_name, stream).await?;
    let encoded = encode_clipboard(&text);
    tls_stream.write_all(&encoded).await?;
    tls_stream.shutdown().await?;
    log::info!("clipboard: sent {} bytes to {addr}", text.len());
    Ok(())
}

// ── Error type ─────────────────────────────────────────────────────────

use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum ClipboardError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] crypto::Error),
}
```

**Step 2: Verify it compiles**

Run: `cargo check`
Expected: Compiles (may have dead_code warnings — that's expected)

**Step 3: Commit**

```bash
git add src/clipboard.rs
git commit -m "feat(clipboard): add TCP/TLS transport and clipboard service"
```

---

### Task 6: Integrate clipboard with service event loop

**Files:**
- Modify: `src/service.rs:1-73` (imports and struct), `src/service.rs:82-145` (Service::new), `src/service.rs:147-180` (run loop), `src/service.rs:314-335` (handle_capture_event)

This is the core integration. We need to:
1. Create a `ClipboardService` in `Service::new()`
2. Spawn the clipboard TCP listener
3. Trigger clipboard send on `ICaptureEvent::ClientEntered` (outgoing)
4. Trigger clipboard send on `ICaptureEvent::CaptureBegin` (incoming connections returning)

**Step 1: Add clipboard field to Service struct**

In `src/service.rs`, add the import (conditional):

```rust
#[cfg(feature = "clipboard")]
use crate::clipboard::ClipboardService;
```

Add to `Service` struct (after `next_trigger_handle: u64`):

```rust
    #[cfg(feature = "clipboard")]
    clipboard: Option<ClipboardService>,
```

**Step 2: Initialize clipboard in Service::new()**

In `Service::new()`, after the `let conn = ...` line (around line 114) and before the capture/emulation creation, add:

```rust
        // clipboard service
        #[cfg(feature = "clipboard")]
        let clipboard = if config.clipboard_sharing() {
            let clipboard_port = config.port() + 1;
            match ClipboardService::new(&cert, clipboard_port, authorized_keys.clone()) {
                Ok(c) => {
                    log::info!("clipboard sharing enabled on port {clipboard_port}");
                    Some(c)
                }
                Err(e) => {
                    log::warn!("clipboard sharing disabled: {e}");
                    None
                }
            }
        } else {
            log::info!("clipboard sharing disabled by config");
            None
        };
```

Add to the `Self { ... }` struct initialization:

```rust
            #[cfg(feature = "clipboard")]
            clipboard,
```

**Step 3: Spawn clipboard listener in Service::run()**

In `Service::run()`, before the main `loop { tokio::select! { ... } }`, add:

```rust
        // start clipboard listener
        #[cfg(feature = "clipboard")]
        if let Some(ref clipboard) = self.clipboard {
            let clipboard = clipboard.clone_listener();
            tokio::task::spawn_local(async move {
                if let Err(e) = clipboard.await {
                    log::warn!("clipboard listener exited: {e}");
                }
            });
        }
```

Wait — `ClipboardService` doesn't have a `clone_listener()` method. Instead, we need to restructure slightly. The listener should be started as a background task from `run()`. Let me adjust the `ClipboardService` to store the listener port and acceptor separately, and add a method that spawns the listener.

Actually, looking at the existing patterns (like `LanMouseListener`), the listener runs as a spawned task. Let's adjust the `ClipboardService` to spawn its listener internally on creation and just expose the `send_clipboard_to()` method.

Revise `ClipboardService::new()` in Task 5's code to spawn the listener:

```rust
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
        let acceptor = tls_acceptor.clone();
        spawn_local(async move {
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
        });

        Ok(Self {
            tls_connector: TlsConnector::from(Arc::new(client_config)),
            port,
        })
    }
```

And remove the `tls_acceptor` field and `run_listener()` method from the struct since the listener is spawned in `new()`. The struct becomes:

```rust
pub(crate) struct ClipboardService {
    tls_connector: TlsConnector,
    port: u16,
}
```

With this approach, `Service::run()` does NOT need to spawn anything — the listener starts when `ClipboardService::new()` is called. The only integration point in `Service::run()` is triggering sends.

**Step 4: Trigger clipboard send on cursor transition**

In `src/service.rs`, modify `handle_capture_event()`:

For outgoing clients (`ICaptureEvent::ClientEntered`), add clipboard send:

```rust
            ICaptureEvent::ClientEntered(handle) => {
                log::info!("entering client {handle} ...");
                self.spawn_hook_command(handle);
                #[cfg(feature = "clipboard")]
                self.send_clipboard_to_client(handle);
            }
```

For incoming connections (`ICaptureEvent::CaptureBegin`), add clipboard send alongside the existing `send_leave_event`:

```rust
            ICaptureEvent::CaptureBegin(handle) => {
                if let Some(incoming) = self.incoming_conn_info.get(&handle) {
                    self.emulation.send_leave_event(incoming.addr);
                    #[cfg(feature = "clipboard")]
                    self.send_clipboard_to_incoming(incoming.addr);
                }
            }
```

**Step 5: Add clipboard send helper methods to Service**

Add these methods to `impl Service` (at the end of the impl block):

```rust
    #[cfg(feature = "clipboard")]
    fn send_clipboard_to_client(&self, handle: ClientHandle) {
        if let Some(ref clipboard) = self.clipboard {
            if let Some(ips) = self.client_manager.get_ips(handle) {
                let port = self.client_manager.get_port(handle).unwrap_or(lan_mouse_ipc::DEFAULT_PORT) + 1;
                let target_ips: Vec<IpAddr> = ips.into_iter().collect();
                clipboard.send_clipboard_to(target_ips, port);
            }
        }
    }

    #[cfg(feature = "clipboard")]
    fn send_clipboard_to_incoming(&self, addr: SocketAddr) {
        if let Some(ref clipboard) = self.clipboard {
            clipboard.send_clipboard_to_addr(addr);
        }
    }
```

Note: `send_clipboard_to()` needs to accept a port parameter since the target's clipboard port might differ from our clipboard port. Update `ClipboardService::send_clipboard_to()` signature:

```rust
    pub(crate) fn send_clipboard_to(&self, target_ips: Vec<IpAddr>, port: u16) {
        let connector = self.tls_connector.clone();
        spawn_local(async move {
            if let Err(e) = send_clipboard(connector, target_ips, port).await {
                log::debug!("clipboard send failed: {e}");
            }
        });
    }
```

**Step 6: Verify it compiles**

Run: `cargo check`
Expected: Compiles with no errors

**Step 7: Commit**

```bash
git add src/service.rs src/clipboard.rs
git commit -m "feat(clipboard): integrate clipboard sharing with service event loop"
```

---

### Task 7: Manual end-to-end test

**No code changes.** This is a verification task.

**Step 1: Build**

Run: `cargo build`

**Step 2: Test with two machines**

On both machines:
1. Ensure `config.toml` has `clipboard_sharing = true` (or omit — defaults to true)
2. Ensure both machines have each other authorized (fingerprint exchange)
3. Run `LAN_MOUSE_LOG_LEVEL=debug lan-mouse daemon`
4. Copy text on Machine A
5. Move cursor to Machine B
6. Paste on Machine B — should have Machine A's clipboard text
7. Copy different text on Machine B
8. Move cursor back to Machine A
9. Paste on Machine A — should have Machine B's clipboard text

**Step 3: Verify logs**

Look for:
- `clipboard listener started on 0.0.0.0:4243`
- `clipboard: sent N bytes to <addr>`
- `clipboard: received N bytes from <addr>`

**Step 4: Test error cases**

- Test with `clipboard_sharing = false` — verify clipboard is NOT shared
- Test with clipboard > 64 KB — verify it's skipped with a log message
- Test with one machine's clipboard port firewalled — verify cursor still works, clipboard fails gracefully

**Step 5: Commit (if any fixes needed)**

---

### Task 8: Update config example and README

**Files:**
- Modify: `config.toml` (example config at project root)
- Modify: `README.md` (update roadmap checkbox)

**Step 1: Add clipboard_sharing to example config**

In `config.toml`, add:

```toml
# enable clipboard sharing between devices (default: true)
# clipboard_sharing = true
```

**Step 2: Update README roadmap**

In `README.md`, change:
```
- [ ] Clipboard support
```
to:
```
- [x] Clipboard support (text only, Linux)
```

**Step 3: Commit**

```bash
git add config.toml README.md
git commit -m "docs: update config example and roadmap for clipboard sharing"
```
