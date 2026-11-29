// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Duct Software, authors: Constantin Papizh, Dmitriy Puzyrkov
use std::{
    env, fs,
    hash::{Hash, Hasher},
    path::{Path, PathBuf},
    process::Command,
};

fn run(cmd: &mut Command) {
    let status = cmd.status().expect("failed to launch native build tool");
    assert!(status.success(), "native build failed: {cmd:?}");
}

fn config_has_flag(cfg_text: &str, name: &str) -> bool {
    let pat = format!("#define {name}");
    cfg_text
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            trimmed
                .strip_prefix(&pat)
                .map(|rest| rest.trim().starts_with('1'))
        })
        .unwrap_or(false)
}

fn link_windows_libs() {
    for lib in [
        "ws2_32",
        "mswsock",
        "iphlpapi",
        "bcrypt",
        "synchronization",
        "winpthread",
        "winmm",
    ] {
        println!("cargo:rustc-link-lib={lib}");
    }
}

fn link_openssl() {
    if let Some(path) = env::var_os("OPENSSL_LIB_DIR").map(PathBuf::from).or_else(|| {
        let output = Command::new("pkg-config")
            .args(["--variable=libdir", "openssl"])
            .output()
            .ok()?;
        output
            .status
            .success()
            .then(|| PathBuf::from(String::from_utf8_lossy(&output.stdout).trim()))
    }) {
        println!("cargo:rustc-link-search=native={}", path.display());
    }
    println!("cargo:rustc-link-lib=ssl");
    println!("cargo:rustc-link-lib=crypto");
}

fn probe_resource_dir(compiler: &Path) -> Option<String> {
    let out = Command::new(compiler)
        .arg("-print-resource-dir")
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn static_lib_name(base: &str, target: &str, target_env: &str) -> String {
    if target == "windows" && target_env == "msvc" {
        format!("{base}.lib")
    } else {
        format!("lib{base}.a")
    }
}

fn strip_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    if let Some(s) = path.to_str() {
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path
}

fn main() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    // Strip Windows \\?\ verbatim prefix so CMake globs in CollectSources.cmake resolve.
    let source = strip_verbatim(manifest.join("../../..").canonicalize().unwrap());
    let out = strip_verbatim(PathBuf::from(env::var_os("OUT_DIR").unwrap()));
    let target = env::var("CARGO_CFG_TARGET_OS").unwrap();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    assert!(
        matches!(
            target.as_str(),
            "linux" | "android" | "macos" | "ios" | "windows"
        ),
        "unsupported DuctIo target OS: {target}"
    );

    let mut compiler_key = std::collections::hash_map::DefaultHasher::new();
    for var in [
        "CC",
        "CXX",
        "AR",
        "RANLIB",
        "TARGET",
        "DUCTIO_EVENTS_MODEL",
        "MACOSX_DEPLOYMENT_TARGET",
        "IPHONEOS_DEPLOYMENT_TARGET",
    ] {
        env::var_os(var).hash(&mut compiler_key);
    }
    let build = out.join(format!("cmake-{:016x}", compiler_key.finish()));

    let tls = env::var_os("CARGO_FEATURE_TLS_OPENSSL").is_some();
    let prebuilt_core = env::var_os("DUCT_FFI_LIB_DIR").map(PathBuf::from);
    let (core_libdir, ffi_libdir) = if let Some(ref core_dir) = prebuilt_core {
        let ffi_dir = env::var_os("DUCT_FFI_NATIVE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| core_dir.join("bindings/ffi"));
        (core_dir.clone(), ffi_dir)
    } else {
        let mut configure = Command::new("cmake");
        configure
            .arg("-S")
            .arg(&source)
            .arg("-B")
            .arg(&build)
            .arg("-DCMAKE_BUILD_TYPE=Release")
            .arg("-DDUCT_WITH_NOISE=ON")
            .arg(format!("-DDUCT_WITH_OPENSSL={}", if tls { "ON" } else { "OFF" }))
            .arg("-DDUCT_BUILD_FFI=ON")
            .arg("-DDUCT_BUILD_FFI_SHARED=OFF")
            .arg("-DDUCT_BUILD_TESTS=OFF")
            .arg("-DDUCT_BUILD_EXAMPLES=OFF");
        if let Some(model) = env::var_os("DUCTIO_EVENTS_MODEL") {
            configure.arg(format!("-DDUCT_EVENTS_MODEL={}", model.to_string_lossy()));
        } else if matches!(target.as_str(), "macos" | "ios") {
            configure.arg("-DDUCT_EVENTS_MODEL=kqueue");
        }
        if matches!(target.as_str(), "macos" | "ios") {
            let ar = env::var_os("AR").unwrap_or_else(|| "/usr/bin/ar".into());
            let ranlib = env::var_os("RANLIB").unwrap_or_else(|| "/usr/bin/ranlib".into());
            configure.arg(format!("-DCMAKE_AR={}", ar.to_string_lossy()));
            configure.arg(format!("-DCMAKE_RANLIB={}", ranlib.to_string_lossy()));
            if target == "ios" {
                configure.arg("-DCMAKE_SYSTEM_NAME=iOS");
            }
        }
        run(&mut configure);
        let mut build_cmd = Command::new("cmake");
        build_cmd
            .arg("--build")
            .arg(&build)
            .arg("--target")
            .arg("duct_ffi")
            .arg("--parallel");
        if let Ok(jobs) = env::var("NUM_JOBS") {
            build_cmd.arg(jobs);
        }
        run(&mut build_cmd);
        (build.clone(), build.join("bindings/ffi"))
    };

    let include = if prebuilt_core.is_some() {
        PathBuf::from(
            env::var_os("DUCT_FFI_INCLUDE_DIR")
                .expect("DUCT_FFI_INCLUDE_DIR is required with DUCT_FFI_LIB_DIR"),
        )
    } else {
        source.join("include")
    };
    let ffi_include = env::var_os("DUCT_FFI_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| source.join("bindings/ffi/include"));
    let generated = if prebuilt_core.is_some() {
        env::var_os("DUCT_FFI_GENERATED_INCLUDE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| include.clone())
    } else {
        build.join("include")
    };

    let build_cfg = fs::read_to_string(generated.join("duct_build_config.h"))
        .expect("missing generated duct_build_config.h");
    let has_noise = config_has_flag(&build_cfg, "DUCT_BUILD_WITH_NOISE");
    let has_openssl = config_has_flag(&build_cfg, "DUCT_BUILD_WITH_OPENSSL");

    println!("cargo::rustc-check-cfg=cfg(duct_has_noise)");
    println!("cargo::rustc-check-cfg=cfg(duct_has_openssl)");
    if has_noise {
        println!("cargo:rustc-cfg=duct_has_noise");
    }
    if has_openssl {
        println!("cargo:rustc-cfg=duct_has_openssl");
    }
    if tls {
        assert!(has_openssl, "tls-openssl feature requires DUCT_WITH_OPENSSL=ON");
    }
    if !has_noise || !include.join("duct_noise.h").exists() {
        panic!("duct_ffi requires DuctIo built with DUCT_WITH_NOISE=ON and duct_noise.h present");
    }

    println!("cargo:rustc-link-search=native={}", ffi_libdir.display());
    println!("cargo:rustc-link-search=native={}", core_libdir.display());
    println!("cargo:rustc-link-lib=static=duct_ffi");
    println!("cargo:rustc-link-lib=static=ductio");
    if has_openssl {
        link_openssl();
    }
    match target.as_str() {
        "windows" => link_windows_libs(),
        // Android Bionic provides pthread symbols inside libc.
        "android" => println!("cargo:rustc-link-lib=m"),
        _ => {
            println!("cargo:rustc-link-lib=pthread");
            println!("cargo:rustc-link-lib=m");
        }
    }

    let cc_path = env::var_os("CC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("clang"));
    let mut builder = bindgen::Builder::default()
        .header(ffi_include.join("duct_ffi.h").to_string_lossy())
        .clang_arg(format!("-I{}", ffi_include.display()))
        .clang_arg(format!("-I{}", include.display()))
        .clang_arg(format!("-I{}", generated.display()))
        .clang_arg("-std=c23");

    match target.as_str() {
        "linux" | "android" => builder = builder.clang_arg("-D_GNU_SOURCE"),
        "macos" | "ios" => {
            builder = builder
                .clang_arg("-D_DARWIN_C_SOURCE")
                .clang_arg("-D__APPLE_USE_RFC_3542")
        }
        "windows" => {
            builder = builder
                .clang_arg("-DWIN32_LEAN_AND_MEAN")
                .clang_arg("-D_WIN32_WINNT=0x0603")
        }
        _ => {}
    }

    if let Some(openssl_inc) = env::var_os("OPENSSL_INCLUDE_DIR") {
        builder = builder.clang_arg(format!("-I{}", PathBuf::from(openssl_inc).display()));
    }
    if let Some(res_dir) = probe_resource_dir(&cc_path) {
        builder = builder.clang_arg(format!("-resource-dir={res_dir}"));
    }

    let bindings = builder
        .allowlist_type("duct_.*")
        .allowlist_function("duct_.*")
        .allowlist_var("duct_.*|rc_.*|x_.*|fl_.*|seal_.*|listener_.*|noise_.*|kex_.*|nonce_.*|aead_.*|close_.*|handle_null|wire_tx_hdr_max")
        // C23 constexpr with pointer/macro cast emits an unlinked extern static in bindgen; defined in lib.rs and verified by abi.rs.
        .blocklist_item("duct_sock_bad")
        .derive_default(true)
        .generate_comments(true)
        .generate()
        .expect("bindgen failed on duct_ffi.h; ensure libclang supports -std=c23");
    bindings.write_to_file(out.join("bindings.rs")).unwrap();

    for path in [
        ffi_libdir.join(static_lib_name("duct_ffi", &target, &target_env)),
        core_libdir.join(static_lib_name("ductio", &target, &target_env)),
        ffi_include,
        include,
        generated.join("duct_build_config.h"),
    ] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    if prebuilt_core.is_none() {
        for dir in ["src", "os", "cmake", "bindings/ffi", "CMakeLists.txt"] {
            println!("cargo:rerun-if-changed={}", source.join(dir).display());
        }
    }
    for var in [
        "DUCT_FFI_LIB_DIR",
        "DUCT_FFI_NATIVE_DIR",
        "DUCT_FFI_INCLUDE_DIR",
        "DUCT_FFI_DIR",
        "DUCT_FFI_GENERATED_INCLUDE_DIR",
        "CC",
        "CXX",
        "AR",
        "RANLIB",
        "LIBCLANG_PATH",
        "CLANG_PATH",
        "DUCTIO_EVENTS_MODEL",
        "MACOSX_DEPLOYMENT_TARGET",
        "IPHONEOS_DEPLOYMENT_TARGET",
        "ANDROID_NDK_HOME",
        "OPENSSL_LIB_DIR",
        "OPENSSL_INCLUDE_DIR",
        "PKG_CONFIG_PATH",
        "CARGO_FEATURE_TLS_OPENSSL",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }
}
