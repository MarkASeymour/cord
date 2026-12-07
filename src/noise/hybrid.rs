use hkdf::Hkdf;
use libcrux_ml_kem::mlkem768::{
    self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey,
};
use libcrux_ml_kem::{ENCAPS_SEED_SIZE, KEY_GENERATION_SEED_SIZE};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::NoiseError;

pub const ENCAPS_KEY_LEN: usize = 1184;
pub const CIPHERTEXT_LEN: usize = 1088;
pub const SHARED_LEN: usize = 32;
const DECAPS_KEY_LEN: usize = 2400;

const INFO_I2R: &[u8] = b"cord pq hybrid v1 i2r";
const INFO_R2I: &[u8] = b"cord pq hybrid v1 r2i";

pub type SessionKey = Zeroizing<[u8; SHARED_LEN]>;

pub struct Decapsulator {
    decaps_key: Box<Zeroizing<[u8; DECAPS_KEY_LEN]>>,
    encaps_key: Box<[u8; ENCAPS_KEY_LEN]>,
}

impl Decapsulator {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; KEY_GENERATION_SEED_SIZE]);
        OsRng.fill_bytes(seed.as_mut());
        let (private, public) = mlkem768::generate_key_pair(*seed).into_parts();
        let mut private_raw: [u8; DECAPS_KEY_LEN] = private.into();
        let decaps_key = Box::new(Zeroizing::new(private_raw));
        private_raw.zeroize();
        Self {
            decaps_key,
            encaps_key: Box::new(public.into()),
        }
    }

    pub fn encapsulation_key(&self) -> &[u8; ENCAPS_KEY_LEN] {
        &self.encaps_key
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SessionKey, NoiseError> {
        let ct = MlKem768Ciphertext::try_from(ciphertext)
            .map_err(|_| NoiseError::ProtocolMismatch)?;
        let private = MlKem768PrivateKey::from(&**self.decaps_key);
        let shared = Zeroizing::new(mlkem768::decapsulate(&private, &ct));
        let mut private_raw: [u8; DECAPS_KEY_LEN] = private.into();
        private_raw.zeroize();
        Ok(shared)
    }
}

pub fn encapsulate(
    encaps_key: &[u8],
) -> Result<(Box<[u8; CIPHERTEXT_LEN]>, SessionKey), NoiseError> {
    let public =
        MlKem768PublicKey::try_from(encaps_key).map_err(|_| NoiseError::ProtocolMismatch)?;
    if !mlkem768::validate_public_key(&public) {
        return Err(NoiseError::ProtocolMismatch);
    }
    let mut seed = Zeroizing::new([0u8; ENCAPS_SEED_SIZE]);
    OsRng.fill_bytes(seed.as_mut());
    let (ct, shared) = mlkem768::encapsulate(&public, *seed);
    Ok((Box::new(ct.into()), Zeroizing::new(shared)))
}

// combiner: secure if either the classical split or the ML-KEM secret holds
pub fn combine(
    split: (&[u8; SHARED_LEN], &[u8; SHARED_LEN]),
    pq_shared: &[u8; SHARED_LEN],
    handshake_hash: &[u8],
) -> (SessionKey, SessionKey) {
    (
        derive(split.0, pq_shared, handshake_hash, INFO_I2R),
        derive(split.1, pq_shared, handshake_hash, INFO_R2I),
    )
}

fn derive(
    classical: &[u8; SHARED_LEN],
    pq_shared: &[u8; SHARED_LEN],
    handshake_hash: &[u8],
    info: &[u8],
) -> SessionKey {
    let mut ikm = Zeroizing::new([0u8; SHARED_LEN * 2]);
    ikm[..SHARED_LEN].copy_from_slice(classical);
    ikm[SHARED_LEN..].copy_from_slice(pq_shared);
    let hkdf = Hkdf::<Sha256>::new(Some(handshake_hash), ikm.as_ref());
    let mut out = Zeroizing::new([0u8; SHARED_LEN]);
    hkdf.expand(info, out.as_mut())
        .expect("hkdf output 32 bytes always fits");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_round_trip_agrees() {
        let decaps = Decapsulator::generate();
        let (ct, sent) = encapsulate(decaps.encapsulation_key()).unwrap();
        let got = decaps.decapsulate(ct.as_ref()).unwrap();
        assert_eq!(*sent, *got);
    }

    #[test]
    fn wrong_lengths_are_protocol_mismatch() {
        assert!(matches!(
            encapsulate(&[0u8; 32]),
            Err(NoiseError::ProtocolMismatch)
        ));
        let decaps = Decapsulator::generate();
        assert!(matches!(
            decaps.decapsulate(&[0u8; 32]),
            Err(NoiseError::ProtocolMismatch)
        ));
    }

    #[test]
    fn combined_keys_depend_on_both_secrets() {
        let k1 = [1u8; SHARED_LEN];
        let k2 = [2u8; SHARED_LEN];
        let pq = [3u8; SHARED_LEN];
        let other_pq = [4u8; SHARED_LEN];
        let other_classical = [5u8; SHARED_LEN];
        let h = [6u8; 32];

        let (i2r, r2i) = combine((&k1, &k2), &pq, &h);
        assert_ne!(*i2r, *r2i);

        let (i2r_pq, _) = combine((&k1, &k2), &other_pq, &h);
        assert_ne!(*i2r, *i2r_pq);

        let (i2r_cl, _) = combine((&other_classical, &k2), &pq, &h);
        assert_ne!(*i2r, *i2r_cl);
    }
}
