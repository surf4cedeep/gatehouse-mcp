//! Single-file runtime extraction and SHA-256 verification.
//!
//! Embeds `gatehouse-core.exe` (which itself carries the verified Go sidecar
//! `gatehouse-net.exe` and UI assets) directly inside `Gatehouse.exe`, extracts
//! it atomically into `%USERPROFILE%\.gatehouse\runtime\`, and verifies its
//! SHA-256 digest before every launch.

use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[cfg(has_embedded_core)]
const EMBEDDED_CORE: &[u8] = include_bytes!("../embedded/gatehouse-core.exe");
#[cfg(has_embedded_core)]
const EMBEDDED_CORE_SHA256: &str = include_str!("../embedded/gatehouse-core.sha256");

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_lower(&h.finalize())
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex_lower(&h.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Extract `payload` into `runtime_dir/<filename>` if missing or mismatched,
/// verifying SHA-256 before and after writing.
pub fn extract_and_verify(
    payload: &[u8],
    expected_sha256: &str,
    runtime_dir: &Path,
    filename: &str,
) -> Result<PathBuf, String> {
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("SHA-256 esperado inválido para o runtime embutido.".into());
    }
    let payload_hash = sha256_bytes(payload);
    if payload_hash != expected {
        return Err(format!(
            "Integridade do runtime embutido falhou (esperado {expected}, obtido {payload_hash})."
        ));
    }

    fs::create_dir_all(runtime_dir)
        .map_err(|e| format!("Falha ao criar pasta runtime ({}): {e}", runtime_dir.display()))?;

    let target = runtime_dir.join(filename);
    if target.is_file() {
        if let Ok(existing) = sha256_file(&target) {
            if existing == expected {
                return Ok(target);
            }
        }
    }

    // Atomic write via PID-scoped temp file in the same directory
    let tmp = runtime_dir.join(format!("{filename}.tmp.{}", std::process::id()));
    {
        let mut f = File::create(&tmp)
            .map_err(|e| format!("Falha ao gravar runtime temporário: {e}"))?;
        f.write_all(payload)
            .map_err(|e| format!("Falha ao escrever bytes do runtime: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("Falha ao sincronizar runtime em disco: {e}"))?;
    }

    let written_hash = sha256_file(&tmp)
        .map_err(|e| format!("Falha ao verificar hash do runtime gravado: {e}"))?;
    if written_hash != expected {
        let _ = fs::remove_file(&tmp);
        return Err("Hash do arquivo extraído não confere com o esperado.".into());
    }

    if let Err(e) = fs::rename(&tmp, &target) {
        // On Windows, if target is locked/existing in an edge case, clean up tmp
        let _ = fs::remove_file(&tmp);
        return Err(format!("Falha ao instalar runtime em {}: {e}", target.display()));
    }

    // Final integrity gate immediately before execution
    let final_hash = sha256_file(&target)
        .map_err(|e| format!("Falha na checagem final do runtime: {e}"))?;
    if final_hash != expected {
        return Err("Checagem final de integridade do runtime falhou.".into());
    }

    Ok(target)
}

/// Ensure `gatehouse-core.exe` is extracted into `<gatehouse_home>/runtime/`
/// and passes SHA-256 verification.
pub fn ensure_core_binary(gatehouse_home: &Path) -> Result<PathBuf, String> {
    let runtime_dir = gatehouse_home.join("runtime");

    #[cfg(has_embedded_core)]
    {
        let fname = "gatehouse-core.exe";
        return extract_and_verify(
            EMBEDDED_CORE,
            EMBEDDED_CORE_SHA256,
            &runtime_dir,
            fname,
        );
    }

    #[cfg(not(has_embedded_core))]
    {
        // Development fallback when running `cargo run` without pre-embedded core
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                for cand in [
                    dir.join("gatehouse-core.exe"),
                    dir.join("dist").join("gatehouse-core.exe"),
                    PathBuf::from("dist").join("gatehouse-core.exe"),
                    PathBuf::from("embedded").join("gatehouse-core.exe"),
                ] {
                    if cand.is_file() {
                        return Ok(cand);
                    }
                }
            }
        }
        Err(format!(
            "Runtime embutido ausente e gatehouse-core.exe não encontrado (esperado em {}).",
            runtime_dir.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gh_rt_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn extract_verify_and_recover_corrupted() {
        let dir = temp_dir("ok");
        let payload = b"gatehouse-core-test-binary-v1";
        let expected = sha256_bytes(payload);

        let p1 = extract_and_verify(payload, &expected, &dir, "gatehouse-core.exe").unwrap();
        assert!(p1.is_file());
        assert_eq!(sha256_file(&p1).unwrap(), expected);

        // Second call reuses verified binary
        let p2 = extract_and_verify(payload, &expected, &dir, "gatehouse-core.exe").unwrap();
        assert_eq!(p1, p2);

        // Corrupt target on disk -> must detect mismatch and re-extract cleanly
        fs::write(&p1, b"tampered-bytes").unwrap();
        assert_ne!(sha256_file(&p1).unwrap(), expected);
        let p3 = extract_and_verify(payload, &expected, &dir, "gatehouse-core.exe").unwrap();
        assert_eq!(sha256_file(&p3).unwrap(), expected);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_wrong_expected_hash() {
        let dir = temp_dir("bad");
        let payload = b"gatehouse-core-test-binary-v2";
        let wrong = "0".repeat(64);
        let res = extract_and_verify(payload, &wrong, &dir, "gatehouse-core.exe");
        assert!(res.is_err());
        assert!(!dir.join("gatehouse-core.exe").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
