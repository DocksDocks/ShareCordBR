use std::path::PathBuf;

fn embed_singbox_runtime() {
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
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
    let out_deflate = out_dir.join("sing-box.exe.deflate");
    let cached_deflate = singbox_dir.join("sing-box.exe.deflate");
    let cached_manifest = singbox_dir.join(".deflate-manifest.json");
    let manifest_bytes = fs::read(&singbox_manifest).expect("read singbox-manifest.json");
    let expected_stamp = [b"deflate-best-v2\n".as_slice(), manifest_bytes.as_slice()].concat();

    let cache_hit = cached_deflate.is_file()
        && fs::read(&cached_manifest).ok().as_deref() == Some(expected_stamp.as_slice());

    if cache_hit {
        fs::copy(&cached_deflate, &out_deflate).expect("copy cached sing-box.exe.deflate");
    } else {
        let tmp_deflate =
            singbox_dir.join(format!("sing-box-{}.exe.deflate.tmp", std::process::id()));
        let compress_to = |dest: &std::path::Path| -> io::Result<()> {
            let mut reader = BufReader::new(File::open(&singbox_exe)?);
            let out_file = File::create(dest)?;
            let mut encoder = DeflateEncoder::new(BufWriter::new(out_file), Compression::best());
            io::copy(&mut reader, &mut encoder)?;
            let mut writer = encoder.finish()?;
            writer.flush()
        };

        if compress_to(&tmp_deflate).is_ok() {
            if cached_deflate.exists() {
                let _ = fs::remove_file(&cached_deflate);
            }
            if fs::rename(&tmp_deflate, &cached_deflate).is_ok() {
                let _ = fs::write(&cached_manifest, &expected_stamp);
                fs::copy(&cached_deflate, &out_deflate)
                    .expect("copy newly cached sing-box.exe.deflate");
            } else {
                let _ = fs::remove_file(&tmp_deflate);
                compress_to(&out_deflate).expect("compress sing-box.exe to OUT_DIR");
            }
        } else {
            let _ = fs::remove_file(&tmp_deflate);
            compress_to(&out_deflate).expect("compress sing-box.exe to OUT_DIR");
        }
    }

    fs::copy(&singbox_manifest, out_dir.join("singbox-manifest.json"))
        .expect("copy singbox-manifest.json");
    fs::copy(&singbox_license, out_dir.join("SINGBOX_LICENSE")).expect("copy SINGBOX_LICENSE");
}

fn main() {
    println!("cargo:rerun-if-changed=assets/sharecord-br.ico");
    println!("cargo:rerun-if-changed=assets/icon-256.png");

    if std::env::var_os("CARGO_FEATURE_EMBED_RUNTIME").is_some() {
        embed_singbox_runtime();
    }

    if std::env::var_os("CARGO_CFG_TARGET_OS").as_deref() == Some("windows".as_ref()) {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/sharecord-br.ico");
        res.set("ProductName", "ShareCordBR");
        res.set("FileDescription", "ShareCordBR");
        if let Err(err) = res.compile() {
            panic!("Failed to compile Windows icon/version resources: {err}");
        }
    }
}
