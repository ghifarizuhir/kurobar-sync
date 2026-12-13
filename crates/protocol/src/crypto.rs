//! Crypto helpers shared by the relay and CLI.
//!
//! - Ed25519 for device identity, request auth, and op signatures.
//! - X25519 + HKDF for wrapping the space key during pairing.
//! - XChaCha20-Poly1305 for op payloads and wrapped space keys.
//!
//! The relay can verify signatures and store ciphertext, but it never has the
//! space key.

use crate::OpEnvelope;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

pub const SPACE_KEY_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 24;

#[derive(Debug, Clone)]
pub struct DeviceKeypair {
    pub ed25519_secret: [u8; 32],
    pub ed25519_public: [u8; 32],
    pub x25519_secret: [u8; 32],
    pub x25519_public: [u8; 32],
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn generate_device_keypair() -> DeviceKeypair {
    let signing = SigningKey::generate(&mut OsRng);
    let verifying = signing.verifying_key();
    let x_secret = StaticSecret::random_from_rng(OsRng);
    let x_public = X25519PublicKey::from(&x_secret);
    DeviceKeypair {
        ed25519_secret: signing.to_bytes(),
        ed25519_public: verifying.to_bytes(),
        x25519_secret: x_secret.to_bytes(),
        x25519_public: x_public.to_bytes(),
    }
}

pub fn b64_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64_decode(value: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|e| format!("invalid base64: {e}"))
}

pub fn b64_to_32(value: &str, name: &str) -> Result<[u8; 32], String> {
    let bytes = b64_decode(value)?;
    bytes
        .try_into()
        .map_err(|_| format!("{name} must be 32 bytes"))
}

pub fn b64_to_64(value: &str, name: &str) -> Result<[u8; 64], String> {
    let bytes = b64_decode(value)?;
    bytes
        .try_into()
        .map_err(|_| format!("{name} must be 64 bytes"))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sign_ed25519(secret: &[u8; 32], message: &[u8]) -> Result<[u8; 64], String> {
    let signing = SigningKey::from_bytes(secret);
    Ok(signing.sign(message).to_bytes())
}

pub fn verify_ed25519(
    public: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), String> {
    let verifying =
        VerifyingKey::from_bytes(public).map_err(|e| format!("invalid ed25519 key: {e}"))?;
    let signature = Signature::from_bytes(signature);
    verifying
        .verify_strict(message, &signature)
        .map_err(|e| format!("invalid signature: {e}"))
}

pub fn http_signature_message(
    method: &str,
    path_and_query: &str,
    body: &[u8],
    timestamp: i64,
    nonce: &str,
) -> Vec<u8> {
    format!(
        "{method}\n{path_and_query}\n{}\n{timestamp}\n{nonce}",
        b64_encode(&sha256(body))
    )
    .into_bytes()
}

pub fn ws_auth_message(space_id: &str, device_id: &str, timestamp: i64, nonce: &str) -> Vec<u8> {
    format!("ws-auth\n{space_id}\n{device_id}\n{timestamp}\n{nonce}").into_bytes()
}

/// Input covered by an op signature: header bytes followed by ciphertext bytes.
pub fn op_signature_input(envelope: &OpEnvelope) -> Result<Vec<u8>, String> {
    let mut input = envelope.header_bytes()?;
    input.extend_from_slice(&b64_decode(&envelope.ciphertext)?);
    Ok(input)
}

pub fn sign_envelope(secret: &[u8; 32], envelope: &mut OpEnvelope) -> Result<(), String> {
    let input = op_signature_input(envelope)?;
    envelope.sig = b64_encode(&sign_ed25519(secret, &input)?);
    Ok(())
}

pub fn verify_envelope(public: &[u8; 32], envelope: &OpEnvelope) -> Result<(), String> {
    let signature = b64_to_64(&envelope.sig, "signature")?;
    let input = op_signature_input(envelope)?;
    verify_ed25519(public, &input, &signature)
}

pub fn encrypt_payload(
    space_key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(String, String), String> {
    let nonce_bytes: [u8; NONCE_BYTES] = random_bytes();
    let ciphertext = encrypt_payload_with_nonce(space_key, aad, plaintext, &nonce_bytes)?;
    Ok((b64_encode(&nonce_bytes), ciphertext))
}

/// Encrypt with a caller-supplied nonce. This is required when the nonce is
/// part of the authenticated header (op envelopes).
pub fn encrypt_payload_with_nonce(
    space_key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
    nonce_bytes: &[u8; NONCE_BYTES],
) -> Result<String, String> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(space_key).map_err(|e| format!("invalid key: {e}"))?;
    let nonce = XNonce::from_slice(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| format!("encrypt failed: {e}"))?;
    Ok(b64_encode(&ciphertext))
}

pub fn decrypt_payload(
    space_key: &[u8; 32],
    aad: &[u8],
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> Result<Vec<u8>, String> {
    let nonce_bytes = b64_decode(nonce_b64)?;
    if nonce_bytes.len() != NONCE_BYTES {
        return Err("invalid nonce length".into());
    }
    let ciphertext = b64_decode(ciphertext_b64)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(space_key).map_err(|e| format!("invalid key: {e}"))?;
    cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|e| format!("decrypt failed: {e}"))
}

pub fn x25519_shared(secret: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*secret);
    let peer = X25519PublicKey::from(*peer_public);
    secret.diffie_hellman(&peer).to_bytes()
}

fn derive_key(shared: &[u8; 32], info: &str) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(b"kurobar-pair-v1"), shared);
    let mut key = [0u8; 32];
    hkdf.expand(info.as_bytes(), &mut key)
        .expect("32-byte HKDF output is valid");
    key
}

pub fn wrap_space_key(
    shared: &[u8; 32],
    pairing_id: &str,
    space_key: &[u8; 32],
) -> Result<String, String> {
    let wrapping_key = derive_key(shared, &format!("wrap:{pairing_id}"));
    let (nonce, ciphertext) = encrypt_payload(&wrapping_key, pairing_id.as_bytes(), space_key)?;
    let mut wrapped = b64_decode(&nonce)?;
    wrapped.extend_from_slice(&b64_decode(&ciphertext)?);
    Ok(b64_encode(&wrapped))
}

pub fn unwrap_space_key(
    shared: &[u8; 32],
    pairing_id: &str,
    wrapped_b64: &str,
) -> Result<[u8; 32], String> {
    let wrapped = b64_decode(wrapped_b64)?;
    if wrapped.len() <= NONCE_BYTES {
        return Err("wrapped key is too short".into());
    }
    let (nonce, ciphertext) = wrapped.split_at(NONCE_BYTES);
    let wrapping_key = derive_key(shared, &format!("wrap:{pairing_id}"));
    let plaintext = decrypt_payload(
        &wrapping_key,
        pairing_id.as_bytes(),
        &b64_encode(nonce),
        &b64_encode(ciphertext),
    )?;
    plaintext
        .try_into()
        .map_err(|_| "unwrapped key must be 32 bytes".to_string())
}

/// Wrap a rotated space key for one target device.
///
/// `shared` is X25519 between the rotating device and the target. The target
/// id and epoch are bound into both the HKDF info and the AEAD associated
/// data, so a wrapped key cannot be moved to another device or epoch.
pub fn wrap_epoch_key(
    shared: &[u8; 32],
    space_id: &str,
    epoch: u32,
    target_device_id: &str,
    space_key: &[u8; 32],
) -> Result<String, String> {
    let info = format!("epoch:{space_id}:{epoch}:{target_device_id}");
    let aad = format!("kurobar-epoch-key-v1:{space_id}:{epoch}:{target_device_id}");
    let wrapping_key = derive_key(shared, &info);
    let (nonce, ciphertext) = encrypt_payload(&wrapping_key, aad.as_bytes(), space_key)?;
    let mut wrapped = b64_decode(&nonce)?;
    wrapped.extend_from_slice(&b64_decode(&ciphertext)?);
    Ok(b64_encode(&wrapped))
}

pub fn unwrap_epoch_key(
    shared: &[u8; 32],
    space_id: &str,
    epoch: u32,
    target_device_id: &str,
    wrapped_b64: &str,
) -> Result<[u8; 32], String> {
    let wrapped = b64_decode(wrapped_b64)?;
    if wrapped.len() <= NONCE_BYTES {
        return Err("wrapped epoch key is too short".into());
    }
    let (nonce, ciphertext) = wrapped.split_at(NONCE_BYTES);
    let info = format!("epoch:{space_id}:{epoch}:{target_device_id}");
    let aad = format!("kurobar-epoch-key-v1:{space_id}:{epoch}:{target_device_id}");
    let wrapping_key = derive_key(shared, &info);
    let plaintext = decrypt_payload(
        &wrapping_key,
        aad.as_bytes(),
        &b64_encode(nonce),
        &b64_encode(ciphertext),
    )?;
    plaintext
        .try_into()
        .map_err(|_| "unwrapped epoch key must be 32 bytes".to_string())
}

pub fn sas_code(shared: &[u8; 32], pairing_id: &str) -> String {
    let key = derive_key(shared, &format!("sas:{pairing_id}"));
    let value = u32::from_be_bytes([key[0], key[1], key[2], key[3]]) % 1_000_000;
    format!("{value:06}")
}

pub fn pairing_token() -> String {
    b64_encode(&random_bytes::<32>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EntityType, Hlc, OpKind, PROTOCOL_VERSION};

    fn envelope() -> OpEnvelope {
        OpEnvelope {
            v: PROTOCOL_VERSION,
            op_id: "01JQ8Z6K3M4N5P6Q7R8S9T0V1W".into(),
            space_id: "spc_demo".into(),
            device_id: "dev_a".into(),
            epoch: 1,
            entity: EntityType::Note,
            entity_id: "note-1".into(),
            kind: OpKind::Upsert,
            hlc: Hlc::new(1_765_670_400_123, 0, "dev_a"),
            created_at: 1_765_670_400,
            nonce: "bm9uY2U".into(),
            ciphertext: b64_encode(b"ciphertext"),
            sig: String::new(),
        }
    }

    #[test]
    fn ed25519_roundtrip() {
        let keys = generate_device_keypair();
        let message = b"hello";
        let signature = sign_ed25519(&keys.ed25519_secret, message).unwrap();
        verify_ed25519(&keys.ed25519_public, message, &signature).unwrap();
        assert!(verify_ed25519(&keys.ed25519_public, b"other", &signature).is_err());
    }

    #[test]
    fn op_sign_and_verify() {
        let keys = generate_device_keypair();
        let mut op = envelope();
        sign_envelope(&keys.ed25519_secret, &mut op).unwrap();
        verify_envelope(&keys.ed25519_public, &op).unwrap();

        let mut tampered = op.clone();
        tampered.entity_id = "note-2".into();
        assert!(verify_envelope(&keys.ed25519_public, &tampered).is_err());
    }

    #[test]
    fn payload_encrypt_decrypt() {
        let key = random_bytes::<32>();
        let aad = b"header";
        let (nonce, ciphertext) = encrypt_payload(&key, aad, b"secret note").unwrap();
        let plaintext = decrypt_payload(&key, aad, &nonce, &ciphertext).unwrap();
        assert_eq!(plaintext, b"secret note");
        assert!(decrypt_payload(&key, b"wrong", &nonce, &ciphertext).is_err());
    }

    #[test]
    fn space_key_wrap_and_sas_are_symmetric() {
        let desktop = generate_device_keypair();
        let phone = generate_device_keypair();
        let pairing_id = "pair_demo";
        let space_key = random_bytes::<32>();

        let desktop_shared = x25519_shared(&desktop.x25519_secret, &phone.x25519_public);
        let phone_shared = x25519_shared(&phone.x25519_secret, &desktop.x25519_public);
        assert_eq!(desktop_shared, phone_shared);

        let wrapped = wrap_space_key(&desktop_shared, pairing_id, &space_key).unwrap();
        let unwrapped = unwrap_space_key(&phone_shared, pairing_id, &wrapped).unwrap();
        assert_eq!(unwrapped, space_key);

        assert_eq!(
            sas_code(&desktop_shared, pairing_id),
            sas_code(&phone_shared, pairing_id)
        );
        assert_eq!(sas_code(&desktop_shared, pairing_id).len(), 6);
    }

    #[test]
    fn auth_messages_are_deterministic() {
        let first = http_signature_message("POST", "/v1/ops", b"{}", 123, "n");
        let second = http_signature_message("POST", "/v1/ops", b"{}", 123, "n");
        assert_eq!(first, second);
        assert_ne!(
            first,
            http_signature_message("POST", "/v1/ops", b"[]", 123, "n")
        );

        let ws = ws_auth_message("spc", "dev", 123, "n");
        assert_eq!(ws, ws_auth_message("spc", "dev", 123, "n"));
    }

    #[test]
    fn epoch_key_round_trip_and_binding() {
        let a = generate_device_keypair();
        let b = generate_device_keypair();
        let shared_a = x25519_shared(&a.x25519_secret, &b.x25519_public);
        let shared_b = x25519_shared(&b.x25519_secret, &a.x25519_public);
        let space_key = [3u8; 32];
        let wrapped = wrap_epoch_key(&shared_a, "spc_1", 2, "dev_b", &space_key).unwrap();
        assert_eq!(
            unwrap_epoch_key(&shared_b, "spc_1", 2, "dev_b", &wrapped).unwrap(),
            space_key
        );
        assert!(unwrap_epoch_key(&shared_b, "spc_1", 3, "dev_b", &wrapped).is_err());
        assert!(unwrap_epoch_key(&shared_b, "spc_1", 2, "dev_c", &wrapped).is_err());
        assert!(unwrap_epoch_key(&shared_b, "spc_2", 2, "dev_b", &wrapped).is_err());
    }
}
