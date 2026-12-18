use std::path::Path;

#[cfg(feature = "embed-runtime")]
pub fn ensure_extracted(data_dir: &Path) -> Result<(), String> {
    use flate2::read::DeflateDecoder;
    use golive_core::settings::embedded_runtime_dir;
    use golive_core::singbox::verify_singbox_binary;
    use std::fs::{self, File};
    use std::io::{self, BufWriter, Write};

    static SINGBOX_DEFLATE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/sing-box.exe.deflate"));
    static SINGBOX_MANIFEST: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/singbox-manifest.json"));
    static SINGBOX_LICENSE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/SINGBOX_LICENSE"));

    let bin_dir = embedded_runtime_dir(data_dir);
    let exe_path = bin_dir.join("sing-box.exe");
    let manifest_path = bin_dir.join("singbox-manifest.json");
    let license_path = bin_dir.join("SINGBOX_LICENSE");

    // Fast path when the embedded manifest and verified binary are already present.
    if let Ok(existing_manifest) = fs::read(&manifest_path)
        && existing_manifest == SINGBOX_MANIFEST
        && verify_singbox_binary(&exe_path, &manifest_path).is_ok()
    {
        if !license_path.is_file() {
            let _ = fs::write(&license_path, SINGBOX_LICENSE);
        }
        return Ok(());
    }

    fs::create_dir_all(&bin_dir).map_err(|e| format!("Falha ao preparar pasta do runtime: {e}"))?;

    let manifest_tmp = bin_dir.join("singbox-manifest.json.tmp");
    fs::write(&manifest_tmp, SINGBOX_MANIFEST)
        .map_err(|e| format!("Falha ao gravar manifesto do sing-box: {e}"))?;
    if manifest_path.exists() {
        let _ = fs::remove_file(&manifest_path);
    }
    fs::rename(&manifest_tmp, &manifest_path)
        .map_err(|e| format!("Falha ao atualizar manifesto do sing-box: {e}"))?;

    let _ = fs::write(&license_path, SINGBOX_LICENSE);

    let tmp_exe = bin_dir.join(format!("sing-box-{}.exe.tmp", std::process::id()));
    let extract_res = (|| -> Result<(), String> {
        let out_file = File::create(&tmp_exe)
            .map_err(|e| format!("Falha ao criar arquivo temporario do sing-box: {e}"))?;
        let mut writer = BufWriter::new(out_file);
        let mut decoder = DeflateDecoder::new(SINGBOX_DEFLATE);
        io::copy(&mut decoder, &mut writer)
            .map_err(|e| format!("Falha ao extrair sing-box embutido: {e}"))?;
        writer
            .flush()
            .map_err(|e| format!("Falha ao finalizar extracao do sing-box: {e}"))?;
        drop(writer);
        verify_singbox_binary(&tmp_exe, &manifest_path)
    })();
    if let Err(err) = extract_res {
        let _ = fs::remove_file(&tmp_exe);
        return Err(err);
    }

    if exe_path.exists() {
        let _ = fs::remove_file(&exe_path);
    }
    if let Err(rename_err) = fs::rename(&tmp_exe, &exe_path) {
        let _ = fs::remove_file(&tmp_exe);
        if verify_singbox_binary(&exe_path, &manifest_path).is_ok() {
            return Ok(());
        }
        return Err(format!("Falha ao instalar sing-box.exe: {rename_err}"));
    }

    Ok(())
}

#[cfg(not(feature = "embed-runtime"))]
pub fn ensure_extracted(_data_dir: &Path) -> Result<(), String> {
    Ok(())
}
