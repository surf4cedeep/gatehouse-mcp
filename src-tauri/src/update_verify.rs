//! The shell never trusts `pending_update.json` on its own.
//!
//! Before replacing the binary it rebuilds the exact signed bytes
//! (`gatehouse-update-v3:{profile}:{version}:{sha256}:{size}:{expires}`) from
//! the staged file it hashes itself, verifies the Ed25519 signature with the
//! embedded public key (same key as `gatehouse/updater.py`), recompares the
//! version (downgrade blocked at apply time too) and checks expiry.

use ed25519_dalek::{Signature, VerifyingKey};

/// Official release key (32 bytes hex). Must match `EMBEDDED_PUBLIC_KEY_HEX` in updater.py.
pub const EMBEDDED_UPDATE_PUBKEY_HEX: &str =
    "3aef89f5306457f4d9db38a6c6afe24b549e532ac03cd842a2ea37d0e9c75710";

fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Parse the embedded key; refuses weak (small-order) or non-canonical points.
pub fn embedded_key() -> Result<VerifyingKey, String> {
    parse_key(EMBEDDED_UPDATE_PUBKEY_HEX)
}

pub fn parse_key(hex: &str) -> Result<VerifyingKey, String> {
    let raw = hex_to_bytes(hex).ok_or("chave de atualização inválida (hex)")?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| "chave de atualização com tamanho errado")?;
    let key = VerifyingKey::from_bytes(&arr).map_err(|_| "chave de atualização não é um ponto válido")?;
    if key.is_weak() {
        return Err("chave de atualização fraca (ordem pequena)".into());
    }
    // Prime-order subgroup check: [L]P must be the identity.
    let pt = key.to_edwards();
    if !pt.is_torsion_free() {
        return Err("chave de atualização fora do subgrupo primo".into());
    }
    Ok(key)
}

pub fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.trim().trim_start_matches('v');
    let core = v.split(|c| c == '-' || c == '+').next()?;
    let mut it = core.split('.');
    let a = it.next()?.parse().ok()?;
    let b = it.next()?.parse().ok()?;
    let c = it.next().map(|x| x.parse().ok()).unwrap_or(Some(0))?;
    Some((a, b, c))
}

pub fn signing_payload(profile: &str, version: &str, sha256: &str, size: u64, expires: i64) -> String {
    format!(
        "gatehouse-update-v3:{}:{}:{}:{}:{}",
        profile.trim().to_ascii_lowercase(),
        version.trim(),
        sha256.trim().to_ascii_lowercase(),
        size,
        expires
    )
}

/// Pure verification used before applying a staged update (and by tests).
pub fn verify_staged(
    pending: &serde_json::Value,
    actual_sha256: &str,
    actual_size: u64,
    now_unix: i64,
    shell_version: &str,
    shell_profile: &str,
    key: &VerifyingKey,
) -> Result<(), String> {
    let get = |k: &str| pending.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let profile = get("profile").to_ascii_lowercase();
    if profile.is_empty() || profile != shell_profile.to_ascii_lowercase() {
        return Err("edição do pacote não corresponde".into());
    }
    let to_version = get("to_version");
    let (Some(new_v), Some(cur_v)) = (parse_semver(&to_version), parse_semver(shell_version)) else {
        return Err("versão inválida".into());
    };
    if new_v <= cur_v {
        return Err("versão não é mais nova que a instalada".into());
    }
    let expires = pending.get("expires").and_then(|v| v.as_i64()).unwrap_or(0);
    if expires <= now_unix {
        return Err("aviso de atualização expirado".into());
    }
    let expected_sha = get("staged_sha256").to_ascii_lowercase();
    if expected_sha.len() != 64 || expected_sha != actual_sha256.to_ascii_lowercase() {
        return Err("integridade do arquivo não confere".into());
    }
    let expected_size = pending.get("staged_size").and_then(|v| v.as_u64()).unwrap_or(0);
    if expected_size != actual_size {
        return Err("tamanho do arquivo não confere".into());
    }
    let sig_raw = hex_to_bytes(&get("signature")).ok_or("assinatura ausente")?;
    let sig_arr: [u8; 64] = sig_raw.try_into().map_err(|_| "assinatura com tamanho errado")?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = signing_payload(&profile, &to_version, actual_sha256, actual_size, expires);
    key.verify_strict(payload.as_bytes(), &sig)
        .map_err(|_| "assinatura oficial inválida".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE_MANIFEST: &str = include_str!("../../tests/fixtures/update_e2e/manifest.json");
    const FIXTURE_PACKAGE: &[u8] = include_bytes!("../../tests/fixtures/update_e2e/package.bin");
    /// Made by the Python implementation from public RFC 8032 seeds (tests/test_crypto_cross.py).
    const CROSS: &str = include_str!("../../tests/fixtures/crypto_cross/vectors.json");

    fn cross() -> serde_json::Value {
        serde_json::from_str(CROSS).unwrap()
    }

    fn sig_of(hex: &serde_json::Value) -> Signature {
        let raw: [u8; 64] = hex_to_bytes(hex.as_str().unwrap()).unwrap().try_into().unwrap();
        Signature::from_bytes(&raw)
    }

    fn pending_from(m: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "profile": m["profile"], "to_version": m["version"], "staged_sha256": m["sha256"],
            "staged_size": m["size"], "expires": m["expires"], "signature": m["signature"],
        })
    }

    /// verify_staged() of a manifest whose package matches it: only the signature is in play.
    fn check(m: &serde_json::Value, key: &VerifyingKey) -> Result<(), String> {
        verify_staged(&pending_from(m), m["sha256"].as_str().unwrap(), m["size"].as_u64().unwrap(),
            1_800_000_000, "1.0.0", m["profile"].as_str().unwrap(), key)
    }

    const REFUSED: &str = "assinatura oficial inválida";

    #[test]
    fn crypto_a_rfc8032_vectors_are_accepted() {
        for v in cross()["rfc8032"].as_array().unwrap() {
            let key = parse_key(v["public_key"].as_str().unwrap()).unwrap();
            let msg = hex_to_bytes(v["message"].as_str().unwrap()).unwrap();
            assert!(key.verify_strict(&msg, &sig_of(&v["signature"])).is_ok(), "{v}");
        }
    }

    #[test]
    fn crypto_b_manifest_with_one_byte_changed_is_refused() {
        let v = cross();
        let key = parse_key(v["public_key"].as_str().unwrap()).unwrap();
        let good = &v["manifests"][0];
        assert_eq!(check(good, &key), Ok(()));
        let mut payload = signing_payload("core", good["version"].as_str().unwrap(), good["sha256"].as_str().unwrap(),
            good["size"].as_u64().unwrap(), good["expires"].as_i64().unwrap()).into_bytes();
        let sig = sig_of(&good["signature"]);
        assert!(key.verify_strict(&payload, &sig).is_ok());
        for i in 0..payload.len() {
            payload[i] ^= 1;
            assert!(key.verify_strict(&payload, &sig).is_err(), "byte {i} changed and still accepted");
            payload[i] ^= 1;
        }
        // The same through the manifest: one digit of the version, the hash, the size and the date.
        let sha = good["sha256"].as_str().unwrap();
        let flipped = format!("{}{}", if sha.starts_with('0') { "1" } else { "0" }, &sha[1..]);
        for (field, value) in [
            ("version", serde_json::json!("2.0.1")),
            ("sha256", serde_json::json!(flipped)),
            ("size", serde_json::json!(good["size"].as_u64().unwrap() + 1)),
            ("expires", serde_json::json!(good["expires"].as_i64().unwrap() + 1)),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert_eq!(check(&bad, &key), Err(REFUSED.into()), "{field}");
        }
    }

    #[test]
    fn crypto_c_signature_of_another_key_is_refused() {
        let v = cross();
        let key = parse_key(v["public_key"].as_str().unwrap()).unwrap();
        let mut m = v["manifests"][0].clone();
        m["signature"] = v["signed_by_other_key"].clone();
        assert_eq!(check(&m, &key), Err(REFUSED.into()));
        let other = parse_key(v["rfc8032"][1]["public_key"].as_str().unwrap()).unwrap();
        assert_eq!(check(&m, &other), Ok(()), "the signature itself is valid, for its own key");
        // And the release key embedded in the app does not accept what a test key signed.
        assert_eq!(check(&v["manifests"][0], &embedded_key().unwrap()), Err(REFUSED.into()));
    }

    #[test]
    fn crypto_d_key_outside_the_prime_subgroup_is_refused_on_load() {
        let v = cross();
        let mixed = parse_key(v["key_outside_prime_subgroup"].as_str().unwrap());
        assert_eq!(mixed.unwrap_err(), "chave de atualização fora do subgrupo primo");
        let small = parse_key(v["key_small_order"].as_str().unwrap());
        assert_eq!(small.unwrap_err(), "chave de atualização fraca (ordem pequena)");
    }

    #[test]
    fn crypto_e_malleable_and_out_of_range_signatures_are_refused_by_verify_strict() {
        use ed25519_dalek::Verifier;
        let v = cross();
        let key = parse_key(v["public_key"].as_str().unwrap()).unwrap();
        let mut m = v["manifests"][0].clone();
        for bad in ["malleated_s_plus_l", "small_order_r"] {
            m["signature"] = v[bad].clone();
            assert_eq!(check(&m, &key), Err(REFUSED.into()), "{bad}");
        }
        // The loose check accepts the small-order R: the refusal above is verify_strict's.
        let payload = signing_payload("core", m["version"].as_str().unwrap(), m["sha256"].as_str().unwrap(),
            m["size"].as_u64().unwrap(), m["expires"].as_i64().unwrap());
        assert!(key.verify(payload.as_bytes(), &sig_of(&v["small_order_r"])).is_ok());
        assert!(key.verify_strict(payload.as_bytes(), &sig_of(&v["small_order_r"])).is_err());
    }

    #[test]
    fn crypto_f_manifests_signed_by_python_verify_here() {
        let v = cross();
        let key = parse_key(v["public_key"].as_str().unwrap()).unwrap();
        let all = v["manifests"].as_array().unwrap();
        assert_eq!(all.len(), 3);
        for m in all {
            assert_eq!(check(m, &key), Ok(()), "{m}");
        }
    }

    fn sha_hex(data: &[u8]) -> String {
        crate::runtime::sha256_bytes(data)
    }

    fn pending_from_fixture() -> serde_json::Value {
        let m: serde_json::Value = serde_json::from_str(FIXTURE_MANIFEST).unwrap();
        serde_json::json!({
            "state": "staged",
            "profile": m["profile"],
            "to_version": m["version"],
            "staged_sha256": m["sha256"],
            "staged_size": m["size"],
            "expires": m["expires"],
            "signature": m["signature"],
        })
    }

    #[test]
    fn embedded_key_is_valid_prime_order_point() {
        assert!(embedded_key().is_ok());
        // An earlier constant was not a valid key: it must be refused at start-up.
        assert!(parse_key("7c3f8a1e4d92b605c17e2a48f9306d5b81e4a72c9f053b6e8d12a4f7c90e513b").is_err());
    }

    #[test]
    fn signed_fixture_with_embedded_key_passes_and_tampering_fails() {
        let key = embedded_key().unwrap();
        let p = pending_from_fixture();
        let sha = sha_hex(FIXTURE_PACKAGE);
        let size = FIXTURE_PACKAGE.len() as u64;
        let exp = p["expires"].as_i64().unwrap();
        // Signed with the real private key that matches the embedded public key.
        assert_eq!(verify_staged(&p, &sha, size, exp - 3600, "1.0.0", "core", &key), Ok(()));
        // Tampered signature.
        let mut bad = p.clone();
        let mut s = bad["signature"].as_str().unwrap().to_string();
        let flipped = if s.starts_with('0') { "1" } else { "0" };
        s.replace_range(0..1, flipped);
        bad["signature"] = serde_json::Value::String(s);
        assert!(verify_staged(&bad, &sha, size, exp - 3600, "1.0.0", "core", &key).is_err());
        // Tampered package (hash in pending.json rewritten to match the evil file).
        let evil = b"evil";
        let mut forged = p.clone();
        forged["staged_sha256"] = serde_json::Value::String(sha_hex(evil));
        forged["staged_size"] = serde_json::json!(evil.len());
        assert!(verify_staged(&forged, &sha_hex(evil), evil.len() as u64, exp - 3600, "1.0.0", "core", &key).is_err());
    }

    #[test]
    fn downgrade_expiry_and_profile_are_rechecked_at_apply() {
        let key = embedded_key().unwrap();
        let p = pending_from_fixture();
        let sha = sha_hex(FIXTURE_PACKAGE);
        let size = FIXTURE_PACKAGE.len() as u64;
        let exp = p["expires"].as_i64().unwrap();
        assert!(verify_staged(&p, &sha, size, exp - 3600, "99.0.0", "core", &key).is_err());
        assert!(verify_staged(&p, &sha, size, exp - 3600, "100.0.0", "core", &key).is_err());
        assert!(verify_staged(&p, &sha, size, exp + 1, "1.0.0", "core", &key).is_err());
        assert!(verify_staged(&p, &sha, size, exp - 3600, "1.0.0", "other", &key).is_err());
    }
}
