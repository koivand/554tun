# rtspcloak

Personal censorship-circumvention tunnel disguised as RTSP/RTP camera traffic.

- `core/` — Go transport core (shared by all clients): X25519 + AEAD
  (ChaCha20-Poly1305 / AES-GCM), RTSP handshake, RTP-over-TCP framing, mux,
  UDP, traffic shaping.
- `androidlib/` — gomobile wrapper exported to the Android app.
- `android/` — Android VPN client (Kotlin VpnService + tun2socks).
- `server/` — server entry point.
- `.github/workflows/build.yml` — builds the Android APK in the cloud.

## Build the Android APK

See **[BUILD_ANDROID_RU.md](BUILD_ANDROID_RU.md)** — step by step, no PC
required (cloud build via GitHub Actions). Easiest path: push this repo to
GitHub, open the **Actions** tab, download the `rtspcloak-debug-apk` artifact.

The client settings (server address, PSK, cipher, shaping) must match the
server's `config.conf`.
