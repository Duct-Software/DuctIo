# DuctIo Rust SDK (v0.1.1)

This workspace is part of the DuctIo source distribution:

- `duct_ffi`: raw C23 FFI bindings generated directly from `bindings/ffi/include/duct_ffi.h` and `include/duct*.h`.
- `ductio`: thin, owner-thread cross-platform Rust wrapper over `duct_ffi` (`Linux`, `Android`, `macOS`, `iOS`, `Windows`) decomposed by subsystem (`duct_error`, `duct_crypto`, `duct_socket`, `duct_wire`, `duct_noise`, `duct_handler`, `duct_proto`, `duct_inter`, `duct_engine`).

## Build

Requires Rust 1.85+, CMake 3.21+, a C23 compiler, libclang 19+, OpenSSL development headers/libraries, and a supported target OS (`linux`, `android`, `macos`, `ios`, or `windows` via MSYS2 Clang64/MinGW64; MSVC is not supported by the C23 runtime).

```sh
cargo test --workspace -- --test-threads=1
```

Engine tests share one process-global native runtime and must run serially (`--test-threads=1`).

Platform notes:
- **macOS / iOS:** use Clang 19+ (e.g. Homebrew LLVM or Xcode toolchain with C23), set `LIBCLANG_PATH`, make OpenSSL discoverable via `pkg-config` or `OPENSSL_LIB_DIR`, and export `MACOSX_DEPLOYMENT_TARGET=14.4` (or `IPHONEOS_DEPLOYMENT_TARGET=17.4`). `DUCTIO_EVENTS_MODEL` selects `kqueue` (default) or `poll`.
- **Android:** requires NDK r29 / Clang 21+; `duct_ffi` links `m` without `pthread` (provided by Bionic `libc`).
- **Windows (MinGW64 / Clang64):** build with `x86_64-pc-windows-gnu` (matching CMake's MSYS2 toolchain), `LIBCLANG_PATH`, and `OPENSSL_LIB_DIR`/`OPENSSL_INCLUDE_DIR` if `tls-openssl` is enabled. `DUCTIO_EVENTS_MODEL` selects `poll` (default), `iocp`, or `wsaevent`.

Enable feature `tls-openssl` on `ductio` to expose `DuctTlsWire` (requires `DUCT_WITH_OPENSSL=ON`).

For a prebuilt or installed CMake package, pass:
- `DUCT_FFI_LIB_DIR`: directory containing `ductio` library
- `DUCT_FFI_NATIVE_DIR`: directory containing `duct_ffi` library
- `DUCT_FFI_INCLUDE_DIR`: public headers directory
- `DUCT_FFI_DIR`: `duct_ffi.h` directory (optional if merged into include root)
- `DUCT_FFI_GENERATED_INCLUDE_DIR`: `duct_build_config.h` directory (when consuming an uninstalled build tree)

## Ownership, Lifetimes and C-First Contract

The `ductio` crate keeps no shadow state or host-side queue ceilings; admission, timers, backpressure and peer state live in C:

| Symbol | Ownership and runtime contract |
|---|---|
| `DuctEngine` | Singleton per process (`DuctError::AlreadyRunning` if second active), `!Send + !Sync`. `stop` joins workers, destroys C runtime, shuts down `DuctInterHost`, then releases protocols. |
| `DuctProto` | Built via `plain(name, max_frame, ..)`, `datagram(name, max_dgram, ..)`, `custom`, `sealed`, or `tls_server`. `max_frame == 0` selects C defaults (`1 MiB` for length-prefix, `duct_udp4_payload_max` for datagram). |
| `DuctHandler` | Single `on_frame(session, ctx: &DuctFrameCtx)` entry point. Runs on workers inside `catch_unwind`; panics or responses exceeding `max_response` close the session (`close_internal_error`). |
| `DuctNoiseWire` | Owns boxed `duct_noise_cfg_t`, `vtbl`, key material and unbounded `hello` bytes (`with_hello` bounded only by C `engine_hs_budget`). Worker callbacks run concurrently. |
| `DuctSession` | Copyable generation-checked token carrying `max_response`; stale handles return `DuctError::Native(rc_closed)` from C. `DuctSession` does not block `post_to` before `on_peer_key` (`duct_worker.c` governs sealed-wire admission); `on_frame` drops sealed RX until `on_peer_key` accepts (`duct_worker.c#s_peer_auth_fire` may dispatch frames in the same unseal turn). |
| `DuctEngine::post_to` | Linear ownership via `duct_session_invoke_done`: unrun posts drop on `on_done`; staged buffers hand off to `(*out).release` (`fl_send_owned` + custom Rust release hook, never `duct_del`). No host `Mutex` on callback or invoke paths. Empty payloads advance tracked `on_send_done` frontiers without packing a wire frame. |
| `DuctEngine::timer_set` / `timer_cancel` | Backed directly by C keyed timers (`control.timer`, nonzero `u32` key, up to `DUCT_SESSION_TIMER_KEYS = 8` live keys per session; extra distinct keys are ignored by C; cancel is total). |
| `DuctInterIngress` | Non-`Clone`, exclusive SPSC ingress with `&mut self` (lock-free); `packet`/`batch` bounds are enforced natively by C (`duct_ffi_io_inter_batch`). |
| `DuctSocketAttach` | Moves `DuctOwnedSocket` (`OwnedFd` / `UnixStream` / `UnixDatagram` on Unix; `OwnedSocket` on Windows; `TcpStream` / `UdpSocket` everywhere) via `duct_session_invoke_done`; once `duct_run_attach_socket` runs, C owns the descriptor even on refusal. |
| `DuctError::Native` | Formats native `duct_result_t` via `duct_ffi_result_name`. |
