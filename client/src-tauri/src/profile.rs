// src/profile.rs
use aes_gcm::{Aes256Gcm, Key, Nonce}; // Or use aes_gcm::aead::{Aead, NewAead}
use aead::{Aead, KeyInit};
use base64::{engine::general_purpose, Engine as _};
use ed25519_dalek::{Keypair, PublicKey, SecretKey, Signature, Signer, Verifier};
use pbkdf2::pbkdf2_hmac;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::path::Path;
use thiserror::Error;
use uuid::Uuid;

const PBKDF2_ITERATIONS: u32 = 100_000;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12; // AES-GCM standard nonce size
const AES_KEY_LEN: usize = 32; // 256 bits

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serde JSON error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("Crypto error")]
    Crypto,

    #[error("Password required or wrong password")]
    WrongPassword,

    #[error("Ed25519 error: {0}")]
    Ed25519(#[from] ed25519_dalek::SignatureError),

    #[error("Base64 error: {0}")]
    Base64(#[from] base64::DecodeError),
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ProfileFile {
    pub username: String,
    pub uuid: String,
    pub public_key_b64: String,
    pub encrypted_secret_b64: Option<String>, // base64(ciphertext) if password was used
    pub salt_b64: Option<String>,             // base64(salt)
    pub nonce_b64: Option<String>,            // base64(nonce)
    pub created_at_iso: String,
}

impl ProfileFile {
    pub fn path<P: AsRef<Path>>(p: P) -> String {
        p.as_ref().to_string_lossy().to_string()
    }
}

pub struct Profile {
    pub username: String,
    pub uuid: Uuid,
    pub public_key: PublicKey,
    // secret key is not stored here in plaintext; use decrypt_secret to obtain Keypair
    pub encrypted_secret: Option<Vec<u8>>,
    pub salt: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
}

impl Profile {
    /// Create new profile: generates ed25519 keypair and optionally encrypts the secret with password.
    pub fn new(username: &str, password: Option<&str>) -> Result<(Self, Option<Keypair>), ProfileError> {
        // Generate ed25519 keypair
        let mut csprng = OsRng {};
        let keypair = Keypair::generate(&mut csprng);

        let public_key = keypair.public;
        let uuid = Uuid::new_v4();

        if let Some(pw) = password {
            // Derive AES key from password + salt
            let mut salt = [0u8; SALT_LEN];
            OsRng.fill_bytes(&mut salt);

            let mut key = [0u8; AES_KEY_LEN];
            // PBKDF2-HMAC-SHA256
            pbkdf2_hmac::<Sha256>(pw.as_bytes(), &salt, PBKDF2_ITERATIONS as usize, &mut key);

            // Encrypt secret
            let aes_key = Key::from_slice(&key);
            let cipher = Aes256Gcm::new(aes_key);

            let mut nonce_bytes = [0u8; NONCE_LEN];
            OsRng.fill_bytes(&mut nonce_bytes);
            let nonce = Nonce::from_slice(&nonce_bytes); // 96-bits

            // secret key as bytes
            let secret_bytes = keypair.secret.to_bytes();

            let ciphertext = cipher
                .encrypt(nonce, secret_bytes.as_ref())
                .map_err(|_| ProfileError::Crypto)?;

            let profile = Profile {
                username: username.to_string(),
                uuid,
                public_key,
                encrypted_secret: Some(ciphertext),
                salt: Some(salt.to_vec()),
                nonce: Some(nonce_bytes.to_vec()),
            };

            Ok((profile, None)) // we don't return the secret key to encourage decrypt flow
        } else {
            // No password => store secret in memory (caller can persist if they want)
            let profile = Profile {
                username: username.to_string(),
                uuid,
                public_key,
                encrypted_secret: None,
                salt: None,
                nonce: None,
            };

            Ok((profile, Some(keypair)))
        }
    }

    /// Save profile to a JSON file. If secret is stored encrypted, it's included.
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), ProfileError> {
        let public_key_b64 = general_purpose::STANDARD.encode(self.public_key.as_bytes());

        let encrypted_secret_b64 = self
            .encrypted_secret
            .as_ref()
            .map(|b| general_purpose::STANDARD.encode(b));

        let salt_b64 = self.salt.as_ref().map(|s| general_purpose::STANDARD.encode(s));
        let nonce_b64 = self.nonce.as_ref().map(|n| general_purpose::STANDARD.encode(n));

        let pf = ProfileFile {
            username: self.username.clone(),
            uuid: self.uuid.to_string(),
            public_key_b64,
            encrypted_secret_b64,
            salt_b64,
            nonce_b64,
            created_at_iso: chrono::Utc::now().to_rfc3339(),
        };

        let json = serde_json::to_string_pretty(&pf)?;
        fs::write(path, json)?;
        Ok(())
    }

    /// Load profile from file. Does NOT return secret key in plaintext.
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, ProfileError> {
        let data = fs::read_to_string(path)?;
        let pf: ProfileFile = serde_json::from_str(&data)?;

        let public_key_bytes = general_purpose::STANDARD.decode(&pf.public_key_b64)?;
        let public_key = PublicKey::from_bytes(&public_key_bytes)?;

        let encrypted_secret = match pf.encrypted_secret_b64 {
            Some(ref s) => Some(general_purpose::STANDARD.decode(s)?),
            None => None,
        };

        let salt = match pf.salt_b64 {
            Some(ref s) => Some(general_purpose::STANDARD.decode(s)?),
            None => None,
        };

        let nonce = match pf.nonce_b64 {
            Some(ref s) => Some(general_purpose::STANDARD.decode(s)?),
            None => None,
        };

        Ok(Profile {
            username: pf.username,
            uuid: Uuid::parse_str(&pf.uuid).map_err(|_| ProfileError::Crypto)?,
            public_key,
            encrypted_secret,
            salt,
            nonce,
        })
    }

    /// Decrypt secret with password and return Keypair.
    pub fn decrypt_secret(&self, password: &str) -> Result<Keypair, ProfileError> {
        // If no encrypted_secret found -> cannot decrypt
        let ciphertext = self.encrypted_secret.as_ref().ok_or(ProfileError::WrongPassword)?;
        let salt = self.salt.as_ref().ok_or(ProfileError::WrongPassword)?;
        let nonce_bytes = self.nonce.as_ref().ok_or(ProfileError::WrongPassword)?;

        // derive key via PBKDF2
        let mut key = [0u8; AES_KEY_LEN];
        pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, PBKDF2_ITERATIONS as usize, &mut key);

        let aes_key = Key::from_slice(&key);
        let cipher = Aes256Gcm::new(aes_key);
        let nonce = Nonce::from_slice(nonce_bytes);

        let secret_bytes = cipher
            .decrypt(nonce, ciphertext.as_ref())
            .map_err(|_| ProfileError::WrongPassword)?;

        // secret_bytes should be 32 bytes (ed25519 secret)
        if secret_bytes.len() != 32 {
            return Err(ProfileError::Crypto);
        }

        let secret = SecretKey::from_bytes(&secret_bytes)?;
        let public = PublicKey::from(&secret);
        let keypair = Keypair { secret, public };

        Ok(keypair)
    }

    /// Sign arbitrary message bytes with provided keypair
    pub fn sign_message(keypair: &Keypair, message: &[u8]) -> Signature {
        keypair.sign(message)
    }

    /// Verify signature
    pub fn verify_message(pubkey: &PublicKey, message: &[u8], sig: &Signature) -> Result<(), ProfileError> {
        pubkey.verify(message, sig).map_err(ProfileError::from)
    }

    /// Return public key as base64
    pub fn public_key_b64(&self) -> String {
        general_purpose::STANDARD.encode(self.public_key.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env::temp_dir;

    #[test]
    fn create_save_load_decrypt_profile() {
        // prepare
        let tmp = temp_dir().join(format!("p2p_profile_test_{}.json", Uuid::new_v4()));
        let path = tmp.as_path();

        let username = "test_user";
        let password = "strong_password_123";

        // create profile with password (secret encrypted)
        let (profile, _maybe_keypair) = Profile::new(username, Some(password)).expect("create");

        // save
        profile.save_to_file(path).expect("save");

        // load
        let loaded = Profile::load_from_file(path).expect("load");

        // decrypt
        let kp = loaded.decrypt_secret(password).expect("decrypt");

        // check pubkey matches
        assert_eq!(loaded.public_key.as_bytes(), kp.public.as_bytes());

        // sign and verify
        let message = b"hello test";
        let sig = Profile::sign_message(&kp, message);
        Profile::verify_message(&kp.public, message, &sig).expect("verify");
    }

    #[test]
    fn create_profile_no_password_returns_keypair() {
        let (profile, maybe_kp) = Profile::new("no_pw", None).expect("create");
        assert!(maybe_kp.is_some());
        let kp = maybe_kp.unwrap();
        assert_eq!(profile.public_key.as_bytes(), kp.public.as_bytes());
    }
}
