use std::path::PathBuf;

fn embed_singbox_runtime() {
    use std::fs::{self, File};
    use std::io::{self, BufReader, BufWriter, Write};

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let vendor_dir = workspace_root.join("vendor");
    let singbox_dir = vendor_dir.join("sing-box");
    let singbox_exe = singbox_dir.join("sing-box.exe");
    let singbox_manifest = vendor_dir.join("singbox-manifest.json");
    let singbox_license = singbox_dir.join("LICENSE");

    println!("cargo:rerun-if-changed={}", singbox_exe.display());
    println!("cargo:rerun-if-changed={}", singbox_manifest.display());
    println!("cargo:rerun-if-changed={}", singbox_license.display());

    for required in [&singbox_exe, &singbox_manifest, &singbox_license] {
        if !required.is_file() {
            panic!(
                "Missing {} — run scripts/prepare-singbox.ps1 before building with --features embed-runtime",
                required.display()
            );
        }
    }

    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let out_zstd = out_dir.join("sing-box.exe.zst");
    let cached_zstd = singbox_dir.join("sing-box.exe.zst");
    let cached_manifest = singbox_dir.join(".zstd-manifest.json");
    let manifest_bytes = fs::read(&singbox_manifest).expect("read singbox-manifest.json");
    let expected_stamp = [b"zstd-22-w22-v4\n".as_slice(), manifest_bytes.as_slice()].concat();

    let link_or_copy = |src: &std::path::Path, dst: &std::path::Path| -> io::Result<()> {
        if dst.exists() {
            let _ = fs::remove_file(dst);
        }
        fs::hard_link(src, dst).or_else(|_| fs::copy(src, dst).map(|_| ()))
    };

    let cache_hit = cached_zstd.is_file()
        && fs::read(&cached_manifest).ok().as_deref() == Some(expected_stamp.as_slice());

    if cache_hit {
        link_or_copy(&cached_zstd, &out_zstd).expect("link cached sing-box.exe.zst");
    } else {
        let tmp_zstd = singbox_dir.join(format!("sing-box-{}.exe.zst.tmp", std::process::id()));
        let compress_to = |dest: &std::path::Path| -> io::Result<()> {
            let in_file = File::open(&singbox_exe)?;
            let src_len = in_file.metadata()?.len();
            let mut reader = BufReader::with_capacity(512 * 1024, in_file);
            let out_file = File::create(dest)?;
            let mut encoder = zstd::stream::write::Encoder::new(
                BufWriter::with_capacity(512 * 1024, out_file),
                22,
            )?;
            encoder.set_pledged_src_size(Some(src_len))?;
            // Cap windowLog at 22 (4 MiB) instead of level 22's default 27 (128 MiB).
            encoder.window_log(22)?;
            io::copy(&mut reader, &mut encoder)?;
            let mut writer = encoder.finish()?;
            writer.flush()
        };

        if compress_to(&tmp_zstd).is_ok() {
            if cached_zstd.exists() {
                let _ = fs::remove_file(&cached_zstd);
            }
            if fs::rename(&tmp_zstd, &cached_zstd).is_ok() {
                let _ = fs::write(&cached_manifest, &expected_stamp);
                link_or_copy(&cached_zstd, &out_zstd).expect("link newly cached sing-box.exe.zst");
            } else {
                let _ = fs::remove_file(&tmp_zstd);
                compress_to(&out_zstd).expect("compress sing-box.exe to OUT_DIR");
            }
        } else {
            let _ = fs::remove_file(&tmp_zstd);
            compress_to(&out_zstd).expect("compress sing-box.exe to OUT_DIR");
        }
    }

    fs::copy(&singbox_manifest, out_dir.join("singbox-manifest.json"))
        .expect("copy singbox-manifest.json");
    fs::copy(&singbox_license, out_dir.join("SINGBOX_LICENSE")).expect("copy SINGBOX_LICENSE");
}

fn main() {
    println!("cargo:rerun-if-changed=assets/sharecord-br.ico");

    if std::env::var_os("CARGO_FEATURE_EMBED_RUNTIME").is_some() {
        embed_singbox_runtime();
    }

    if std::env::var_os("CARGO_CFG_TARGET_OS").as_deref() == Some("windows".as_ref()) {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/sharecord-br.ico");
        res.set("ProductName", "ShareCordBR");
        res.set("FileDescription", "ShareCordBR");
        res.set("CompanyName", "ShareCordBR");
        if let Err(err) = res.compile() {
            panic!("Failed to compile Windows icon/version resources: {err}");
        }
        if std::env::var_os("CARGO_CFG_TARGET_ENV").as_deref() == Some("msvc".as_ref()) {
            println!("cargo:rustc-link-arg-bin=sharecord-br=delayimp.lib");
            for dll in [
                "winhttp.dll",
                "crypt32.dll",
                "uiautomationcore.dll",
                "shell32.dll",
                "ole32.dll",
                "oleaut32.dll",
                "combase.dll",
                "dwmapi.dll",
                "uxtheme.dll",
                "imm32.dll",
                "shlwapi.dll",
                "iphlpapi.dll",
            ] {
                println!("cargo:rustc-link-arg-bin=sharecord-br=/DELAYLOAD:{dll}");
            }
            println!("cargo:rustc-link-arg-bin=sharecord-br=/IGNORE:4199");
        }
    }
}
