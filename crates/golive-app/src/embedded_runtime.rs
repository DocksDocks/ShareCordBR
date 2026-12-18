use std::path::Path;

#[cfg(feature = "embed-runtime")]
mod inner {
    use flate2::read::DeflateDecoder;
    use golive_core::settings::{atomic_replace_file, embedded_runtime_dir, unique_temp_path};
    use golive_core::singbox::verify_singbox_binary;
    use std::fs::{self, File};
    use std::io::{BufWriter, Read, Write};
    use std::path::Path;
    use std::time::UNIX_EPOCH;

    static SINGBOX_DEFLATE: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/sing-box.exe.deflate"));
    static SINGBOX_MANIFEST: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/singbox-manifest.json"));
    static SINGBOX_LICENSE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/SINGBOX_LICENSE"));

    const STAMP_FILE: &str = "sing-box.verified.txt";
    const EXTRACT_BUF_BYTES: usize = 512 * 1024;

    fn metadata_stamp(path: &Path) -> Option<(u64, u128)> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let mtime_nanos = meta
            .modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_nanos();
        Some((meta.len(), mtime_nanos))
    }

    fn stamp_matches(bin_dir: &Path, exe_path: &Path) -> bool {
        let Some((size, mtime_nanos)) = metadata_stamp(exe_path) else {
            return false;
        };
        let Ok(raw) = fs::read_to_string(bin_dir.join(STAMP_FILE)) else {
            return false;
        };
        let mut lines = raw.lines();
        let Some(s) = lines.next().and_then(|v| v.parse::<u64>().ok()) else {
            return false;
        };
        let Some(m) = lines.next().and_then(|v| v.parse::<u128>().ok()) else {
            return false;
        };
        let Some(ml) = lines.next().and_then(|v| v.parse::<usize>().ok()) else {
            return false;
        };
        s == size && m == mtime_nanos && ml == SINGBOX_MANIFEST.len()
    }

    fn write_stamp(bin_dir: &Path, exe_path: &Path) {
        let Some((size, mtime_nanos)) = metadata_stamp(exe_path) else {
            return;
        };
        let contents = format!("{size}\n{mtime_nanos}\n{}\n", SINGBOX_MANIFEST.len());
        let path = bin_dir.join(STAMP_FILE);
        let tmp = unique_temp_path(&path);
        if fs::write(&tmp, contents.as_bytes()).is_ok() && atomic_replace_file(&tmp, &path).is_err()
        {
            let _ = fs::remove_file(&tmp);
        }
    }

    fn write_file_atomic(dest: &Path, bytes: &[u8]) -> Result<(), String> {
        let tmp = unique_temp_path(dest);
        fs::write(&tmp, bytes).map_err(|e| format!("Falha ao gravar {}: {e}", dest.display()))?;
        if let Err(e) = atomic_replace_file(&tmp, dest) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("Falha ao atualizar {}: {e}", dest.display()));
        }
        Ok(())
    }

    pub fn is_stamp_valid(data_dir: &Path, exe_path: &Path) -> bool {
        let bin_dir = embedded_runtime_dir(data_dir);
        let manifest_path = bin_dir.join("singbox-manifest.json");
        fs::read(&manifest_path).ok().as_deref() == Some(SINGBOX_MANIFEST)
            && stamp_matches(&bin_dir, exe_path)
    }

    /// Warm launches trust the verified metadata stamp (0 bytes read); cold extractions write
    /// via a 512 KiB buffer and verify the full SHA-256 against the embedded manifest.
    pub fn ensure_extracted(data_dir: &Path, strict_verify: bool) -> Result<(), String> {
        let bin_dir = embedded_runtime_dir(data_dir);
        let exe_path = bin_dir.join("sing-box.exe");
        let manifest_path = bin_dir.join("singbox-manifest.json");
        let license_path = bin_dir.join("SINGBOX_LICENSE");

        if let Ok(existing_manifest) = fs::read(&manifest_path)
            && existing_manifest == SINGBOX_MANIFEST
        {
            if !strict_verify && stamp_matches(&bin_dir, &exe_path) {
                if !license_path.is_file() {
                    let _ = write_file_atomic(&license_path, SINGBOX_LICENSE);
                }
                return Ok(());
            }
            if verify_singbox_binary(&exe_path, &manifest_path).is_ok() {
                write_stamp(&bin_dir, &exe_path);
                if !license_path.is_file() {
                    let _ = write_file_atomic(&license_path, SINGBOX_LICENSE);
                }
                return Ok(());
            }
        }

        fs::create_dir_all(&bin_dir)
            .map_err(|e| format!("Falha ao preparar pasta do runtime: {e}"))?;

        let tmp_exe = unique_temp_path(&exe_path);
        let extract_res = (|| -> Result<(), String> {
            let out_file = File::create(&tmp_exe)
                .map_err(|e| format!("Falha ao criar arquivo temporario do sing-box: {e}"))?;
            let mut writer = BufWriter::with_capacity(EXTRACT_BUF_BYTES, out_file);
            let mut decoder = DeflateDecoder::new(SINGBOX_DEFLATE);
            let mut buf = vec![0u8; EXTRACT_BUF_BYTES];
            loop {
                let n = decoder
                    .read(&mut buf)
                    .map_err(|e| format!("Falha ao extrair sing-box embutido: {e}"))?;
                if n == 0 {
                    break;
                }
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| format!("Falha ao gravar sing-box embutido: {e}"))?;
            }
            writer
                .flush()
                .map_err(|e| format!("Falha ao finalizar extracao do sing-box: {e}"))?;
            drop(writer);
            let tmp_manifest = unique_temp_path(&manifest_path);
            fs::write(&tmp_manifest, SINGBOX_MANIFEST)
                .map_err(|e| format!("Falha ao gravar manifesto do sing-box: {e}"))?;
            let res = verify_singbox_binary(&tmp_exe, &tmp_manifest);
            let _ = fs::remove_file(&tmp_manifest);
            res
        })();
        if let Err(err) = extract_res {
            let _ = fs::remove_file(&tmp_exe);
            return Err(err);
        }

        // Replace binary FIRST, then manifest, then stamp so a crash heals cleanly on next boot.
        if let Err(rename_err) = atomic_replace_file(&tmp_exe, &exe_path) {
            let _ = fs::remove_file(&tmp_exe);
            if verify_singbox_binary(&exe_path, &manifest_path).is_ok() {
                write_stamp(&bin_dir, &exe_path);
                return Ok(());
            }
            return Err(format!("Falha ao instalar sing-box.exe: {rename_err}"));
        }
        write_file_atomic(&manifest_path, SINGBOX_MANIFEST)?;
        write_stamp(&bin_dir, &exe_path);
        if !license_path.is_file() {
            let _ = write_file_atomic(&license_path, SINGBOX_LICENSE);
        }
        Ok(())
    }
}

#[cfg(feature = "embed-runtime")]
pub fn is_stamp_valid(data_dir: &Path, exe_path: &Path) -> bool {
    inner::is_stamp_valid(data_dir, exe_path)
}

#[cfg(feature = "embed-runtime")]
pub fn ensure_extracted(data_dir: &Path) -> Result<(), String> {
    inner::ensure_extracted(data_dir, false)
}

#[cfg(feature = "embed-runtime")]
pub fn ensure_extracted_strict(data_dir: &Path) -> Result<(), String> {
    inner::ensure_extracted(data_dir, true)
}

#[cfg(not(feature = "embed-runtime"))]
pub fn is_stamp_valid(_data_dir: &Path, _exe_path: &Path) -> bool {
    false
}

#[cfg(not(feature = "embed-runtime"))]
pub fn ensure_extracted(_data_dir: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(not(feature = "embed-runtime"))]
pub fn ensure_extracted_strict(_data_dir: &Path) -> Result<(), String> {
    Ok(())
}
