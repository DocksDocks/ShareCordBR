use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Clone, Debug)]
pub struct ExtractedStamp {
    pub exe_path: PathBuf,
    pub size: u64,
    pub mtime: SystemTime,
}

#[cfg(feature = "embed-runtime")]
mod inner {
    use super::ExtractedStamp;
    use golive_core::settings::{
        atomic_replace_file, atomic_replace_file_with_budget, embedded_runtime_dir,
        unique_temp_path,
    };
    use golive_core::singbox::{
        FastSha256, parse_manifest_entry, verify_manifest_bytes_and_hash_bytes,
        verify_singbox_binary_against_manifest_bytes,
    };
    use std::fs::{self, File};
    use std::io::{BufWriter, Read, Write};
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    static SINGBOX_ZSTD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sing-box.exe.zst"));
    static SINGBOX_MANIFEST: &[u8] =
        include_bytes!(concat!(env!("OUT_DIR"), "/singbox-manifest.json"));
    static SINGBOX_LICENSE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/SINGBOX_LICENSE"));

    const STAMP_FILE: &str = "sing-box.verified.txt";
    const EXTRACT_BUF_BYTES: usize = 512 * 1024;
    const MAX_STAMP_BYTES: u64 = 256;
    const INSTALL_REPLACE_WAIT: Duration = Duration::from_millis(500);

    #[cfg(windows)]
    fn file_identity_times(meta: &fs::Metadata) -> Option<(u64, u64, u64, SystemTime)> {
        use std::os::windows::fs::MetadataExt;
        if !meta.is_file() {
            return None;
        }
        let mtime = meta.modified().ok()?;
        Some((
            meta.len(),
            meta.last_write_time(),
            meta.creation_time(),
            mtime,
        ))
    }

    #[cfg(not(windows))]
    fn file_identity_times(meta: &fs::Metadata) -> Option<(u64, u64, u64, SystemTime)> {
        use std::time::UNIX_EPOCH;
        if !meta.is_file() {
            return None;
        }
        let mtime = meta.modified().ok()?;
        let write_ns = mtime.duration_since(UNIX_EPOCH).ok()?.as_nanos() as u64;
        let create_ns = meta
            .created()
            .ok()
            .and_then(|c| c.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        Some((meta.len(), write_ns, create_ns, mtime))
    }

    fn expected_manifest_sha256() -> Option<String> {
        parse_manifest_entry(SINGBOX_MANIFEST)
            .ok()
            .map(|(_, _, hex)| hex.to_ascii_lowercase())
    }

    fn stamp_matches_meta(bin_dir: &Path, meta: &fs::Metadata, expected_sha_hex: &str) -> bool {
        let Some((size, write_time, create_time, _)) = file_identity_times(meta) else {
            return false;
        };
        let Ok(file) = File::open(bin_dir.join(STAMP_FILE)) else {
            return false;
        };
        let mut raw = String::new();
        if file.take(MAX_STAMP_BYTES).read_to_string(&mut raw).is_err() {
            return false;
        }
        let mut lines = raw.lines();
        let Some(s) = lines.next().and_then(|v| v.parse::<u64>().ok()) else {
            return false;
        };
        let Some(wt) = lines.next().and_then(|v| v.parse::<u64>().ok()) else {
            return false;
        };
        let Some(ct) = lines.next().and_then(|v| v.parse::<u64>().ok()) else {
            return false;
        };
        let Some(sha) = lines.next() else {
            return false;
        };
        if lines.next().is_some() {
            return false;
        }
        s == size
            && wt == write_time
            && ct == create_time
            && sha.eq_ignore_ascii_case(expected_sha_hex)
    }

    fn write_stamp(
        bin_dir: &Path,
        exe_path: &Path,
        expected_sha_hex: &str,
    ) -> Option<ExtractedStamp> {
        let meta = fs::metadata(exe_path).ok()?;
        let (size, write_time, create_time, mtime) = file_identity_times(&meta)?;
        let contents = format!("{size}\n{write_time}\n{create_time}\n{expected_sha_hex}\n");
        let path = bin_dir.join(STAMP_FILE);
        let tmp = unique_temp_path(&path);
        if fs::write(&tmp, contents.as_bytes()).is_ok() && atomic_replace_file(&tmp, &path).is_err()
        {
            let _ = fs::remove_file(&tmp);
        }
        Some(ExtractedStamp {
            exe_path: exe_path.to_path_buf(),
            size,
            mtime,
        })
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

    fn ensure_license(license_path: &Path) {
        if !license_path.is_file() {
            let _ = write_file_atomic(license_path, SINGBOX_LICENSE);
        }
    }

    /// Fast warm-boot metadata check (no extraction, no full binary hash).
    pub fn quick_stamp_check(data_dir: &Path) -> Option<ExtractedStamp> {
        let expected_sha = expected_manifest_sha256()?;
        let bin_dir = embedded_runtime_dir(data_dir);
        let manifest_path = bin_dir.join("singbox-manifest.json");
        if fs::read(&manifest_path).ok().as_deref() != Some(SINGBOX_MANIFEST) {
            return None;
        }
        let exe_path = bin_dir.join("sing-box.exe");
        let meta = fs::metadata(&exe_path).ok()?;
        if !stamp_matches_meta(&bin_dir, &meta, &expected_sha) {
            return None;
        }
        let (size, _, _, mtime) = file_identity_times(&meta)?;
        Some(ExtractedStamp {
            exe_path,
            size,
            mtime,
        })
    }

    /// Warm launches trust the verified 4-line metadata stamp (0 binary bytes read);
    /// cold extractions decompress zstd and compute SHA-256 in a single streaming pass.
    pub fn ensure_extracted(
        data_dir: &Path,
        strict_verify: bool,
    ) -> Result<Option<ExtractedStamp>, String> {
        let (_, expected_size, expected_sha_hex) = parse_manifest_entry(SINGBOX_MANIFEST)?;
        let expected_sha_lower = expected_sha_hex.to_ascii_lowercase();
        let bin_dir = embedded_runtime_dir(data_dir);
        let exe_path = bin_dir.join("sing-box.exe");
        let manifest_path = bin_dir.join("singbox-manifest.json");
        let license_path = bin_dir.join("SINGBOX_LICENSE");

        if let Ok(existing_manifest) = fs::read(&manifest_path)
            && existing_manifest == SINGBOX_MANIFEST
        {
            if let Ok(meta) = fs::metadata(&exe_path)
                && !strict_verify
                && stamp_matches_meta(&bin_dir, &meta, &expected_sha_lower)
            {
                ensure_license(&license_path);
                let stamp = file_identity_times(&meta).map(|(size, _, _, mtime)| ExtractedStamp {
                    exe_path: exe_path.clone(),
                    size,
                    mtime,
                });
                return Ok(stamp);
            }
            if verify_singbox_binary_against_manifest_bytes(&exe_path, SINGBOX_MANIFEST).is_ok() {
                let stamp = write_stamp(&bin_dir, &exe_path, &expected_sha_lower);
                ensure_license(&license_path);
                return Ok(stamp);
            }
        }

        fs::create_dir_all(&bin_dir)
            .map_err(|e| format!("Falha ao preparar pasta do runtime: {e}"))?;

        let tmp_exe = unique_temp_path(&exe_path);
        let extract_res = (|| -> Result<(), String> {
            let out_file = File::create(&tmp_exe)
                .map_err(|e| format!("Falha ao criar arquivo temporario do sing-box: {e}"))?;
            let _ = out_file.set_len(expected_size);
            let mut writer = BufWriter::with_capacity(EXTRACT_BUF_BYTES, out_file);
            let mut decoder = zstd::stream::read::Decoder::with_buffer(SINGBOX_ZSTD)
                .map_err(|e| format!("Falha ao iniciar descompressao zstd do sing-box: {e}"))?;
            let mut hasher = FastSha256::new();
            let mut buf = vec![0u8; EXTRACT_BUF_BYTES];
            let mut total_bytes: u64 = 0;
            loop {
                let n = decoder
                    .read(&mut buf)
                    .map_err(|e| format!("Falha ao extrair sing-box embutido: {e}"))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| format!("Falha ao gravar sing-box embutido: {e}"))?;
                total_bytes = total_bytes.saturating_add(n as u64);
            }
            writer
                .flush()
                .map_err(|e| format!("Falha ao finalizar extracao do sing-box: {e}"))?;
            drop(writer);
            let digest = hasher.finalize();
            verify_manifest_bytes_and_hash_bytes(SINGBOX_MANIFEST, total_bytes, &digest)?;
            Ok(())
        })();
        if let Err(err) = extract_res {
            let _ = fs::remove_file(&tmp_exe);
            return Err(err);
        }

        // Replace binary FIRST, then manifest, then stamp so a crash heals cleanly on next boot.
        if let Err(rename_err) =
            atomic_replace_file_with_budget(&tmp_exe, &exe_path, INSTALL_REPLACE_WAIT)
        {
            let _ = fs::remove_file(&tmp_exe);
            // Always verify against the EMBEDDED manifest, never a potentially stale on-disk file.
            if verify_singbox_binary_against_manifest_bytes(&exe_path, SINGBOX_MANIFEST).is_ok() {
                write_file_atomic(&manifest_path, SINGBOX_MANIFEST)?;
                let stamp = write_stamp(&bin_dir, &exe_path, &expected_sha_lower);
                ensure_license(&license_path);
                golive_core::settings::trim_process_memory();
                return Ok(stamp);
            }
            return Err(format!("Falha ao instalar sing-box.exe: {rename_err}"));
        }
        write_file_atomic(&manifest_path, SINGBOX_MANIFEST)?;
        let stamp = write_stamp(&bin_dir, &exe_path, &expected_sha_lower);
        ensure_license(&license_path);
        golive_core::settings::trim_process_memory();
        Ok(stamp)
    }
}

#[cfg(feature = "embed-runtime")]
pub fn quick_stamp_check(data_dir: &Path) -> Option<ExtractedStamp> {
    inner::quick_stamp_check(data_dir)
}

#[cfg(feature = "embed-runtime")]
pub fn ensure_extracted(data_dir: &Path) -> Result<Option<ExtractedStamp>, String> {
    inner::ensure_extracted(data_dir, false)
}

#[cfg(feature = "embed-runtime")]
pub fn ensure_extracted_strict(data_dir: &Path) -> Result<Option<ExtractedStamp>, String> {
    inner::ensure_extracted(data_dir, true)
}

#[cfg(not(feature = "embed-runtime"))]
pub fn quick_stamp_check(_data_dir: &Path) -> Option<ExtractedStamp> {
    None
}

#[cfg(not(feature = "embed-runtime"))]
pub fn ensure_extracted(_data_dir: &Path) -> Result<Option<ExtractedStamp>, String> {
    Ok(None)
}

#[cfg(not(feature = "embed-runtime"))]
pub fn ensure_extracted_strict(_data_dir: &Path) -> Result<Option<ExtractedStamp>, String> {
    Ok(None)
}
