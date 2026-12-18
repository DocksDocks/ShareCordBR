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
    let singbox_exe = vendor_dir.join("sing-box").join("sing-box.exe");
    let singbox_manifest = vendor_dir.join("singbox-manifest.json");
    let singbox_license = vendor_dir.join("sing-box").join("LICENSE");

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
    let mut reader = BufReader::new(File::open(&singbox_exe).expect("open sing-box.exe"));
    let out_file = File::create(&out_deflate).expect("create sing-box.exe.deflate");
    let mut encoder = DeflateEncoder::new(BufWriter::new(out_file), Compression::best());
    io::copy(&mut reader, &mut encoder).expect("compress sing-box.exe");
    let mut writer = encoder.finish().expect("finish deflate stream");
    writer.flush().expect("flush deflate stream");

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
