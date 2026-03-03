# Clipboard Sharing Design

## Summary

Add text clipboard sharing between lan-mouse peers, triggered on cursor transition. Clipboard content is sent over a separate TCP/TLS channel alongside the existing UDP/DTLS input channel.

## Decisions

- **Content type**: Plain text only (UTF-8), max 64 KB
- **Trigger**: On cursor transition (CaptureEvent::Begin / Leave)
- **Direction**: Bidirectional
- **Platforms**: Linux only (Wayland + X11)
- **Transport**: Separate TCP/TLS on port+1 (default 4243)
- **Clipboard libraries**: `wl-clipboard-rs` (Wayland) + `x11-clipboard` (X11), cfg-gated backends matching the project's existing pattern
- **Configuration**: Global `clipboard_sharing = true` toggle in config.toml, feature-flagged

## Architecture

### Transport

A TCP/TLS listener runs on `port + 1` (default 4243). It reuses the same self-signed certificate from `crypto.rs` for mutual TLS authentication. The same `authorized_keys` fingerprint list gates clipboard access.

Wire format: `[4-byte big-endian u32 length][N bytes UTF-8 text]`

Connections are short-lived: open, send clipboard, close. Clipboard transfer is fire-and-forget async — it does not block cursor transition.

### Clipboard Access

Platform-specific clipboard read/write via cfg-gated backends:

- `wayland_clipboard` feature: `wl-clipboard-rs` (uses wlr-data-control / ext-data-control protocol)
- `x11_clipboard` feature: `x11-clipboard`

Clipboard operations are blocking, wrapped in `tokio::task::spawn_blocking`.

### Cursor Transition Flow

**Sending side** (cursor leaves machine A to machine B):

1. `CaptureEvent::Begin` fires
2. Service reads A's clipboard
3. If text exists and is <= 64 KB: open TCP/TLS to B's port+1, send length-prefixed text, close
4. Existing `ProtoEvent::Enter` sent over UDP/DTLS (unchanged)

**Receiving side** (machine B):

1. TCP/TLS listener accepts connection, reads clipboard text
2. Writes text to B's local clipboard
3. Existing Enter/Ack flow runs as before (unchanged)

### Configuration

Feature flags in `Cargo.toml`:

- `clipboard` — meta-feature (default enabled)
- `wayland_clipboard` — Wayland backend
- `x11_clipboard` — X11 backend

Config in `~/.config/lan-mouse/config.toml`:

```toml
clipboard_sharing = true
```

## Files

### New

| File | Purpose |
|------|---------|
| `src/clipboard.rs` | Clipboard orchestration: TCP/TLS send/receive, clipboard read/write, backend selection |

### Modified

| File | Change |
|------|--------|
| `Cargo.toml` | Add `wl-clipboard-rs`, `x11-clipboard`, feature flags |
| `src/main.rs` | Register `clipboard` module |
| `src/service.rs` | Add clipboard TCP listener to event loop, trigger clipboard send on capture begin |
| `src/capture.rs` | Pass clipboard send channel to trigger clipboard transfer |
| `src/config.rs` | Add `clipboard_sharing` config field |

### Unchanged

- `lan-mouse-proto/` — binary UDP protocol unchanged
- `input-capture/`, `input-emulation/`, `input-event/` — no changes
- `lan-mouse-gtk/`, `lan-mouse-cli/` — no changes for v1
