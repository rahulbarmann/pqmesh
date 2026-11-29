//! Byte-oriented wrapper around RustCrypto's ML-KEM (FIPS 203).

use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem512, MlKem768};
use rand::rngs::OsRng;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kem {
    MlKem512,
    MlKem768,
}

impl Kem {
    pub fn name(&self) -> &'static str {
        match self {
            Kem::MlKem512 => "ML-KEM-512",
            Kem::MlKem768 => "ML-KEM-768",
        }
    }

    pub fn ek_len(&self) -> usize {
        match self {
            Kem::MlKem512 => 800,
            Kem::MlKem768 => 1184,
        }
    }

    pub fn ct_len(&self) -> usize {
        match self {
            Kem::MlKem512 => 768,
            Kem::MlKem768 => 1088,
        }
    }

    pub fn id(&self) -> u8 {
        match self {
            Kem::MlKem512 => 1,
            Kem::MlKem768 => 2,
        }
    }

    pub fn from_id(id: u8) -> Option<Kem> {
        match id {
            1 => Some(Kem::MlKem512),
            2 => Some(Kem::MlKem768),
            _ => None,
        }
    }

    /// Returns (decapsulation key bytes, encapsulation key bytes).
    pub fn generate(&self) -> (Vec<u8>, Vec<u8>) {
        match self {
            Kem::MlKem512 => generate::<MlKem512>(),
            Kem::MlKem768 => generate::<MlKem768>(),
        }
    }

    /// Returns (ciphertext, shared secret).
    pub fn encapsulate(&self, ek: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
        match self {
            Kem::MlKem512 => encapsulate::<MlKem512>(ek),
            Kem::MlKem768 => encapsulate::<MlKem768>(ek),
        }
    }

    pub fn decapsulate(&self, dk: &[u8], ct: &[u8]) -> Option<[u8; 32]> {
        match self {
            Kem::MlKem512 => decapsulate::<MlKem512>(dk, ct),
            Kem::MlKem768 => decapsulate::<MlKem768>(dk, ct),
        }
    }
}

fn generate<K: KemCore>() -> (Vec<u8>, Vec<u8>) {
    let (dk, ek) = K::generate(&mut OsRng);
    (dk.as_bytes().to_vec(), ek.as_bytes().to_vec())
}

fn encapsulate<K: KemCore>(ek: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    let enc = Encoded::<K::EncapsulationKey>::try_from(ek).ok()?;
    let ek = K::EncapsulationKey::from_bytes(&enc);
    let (ct, ss) = ek.encapsulate(&mut OsRng).ok()?;
    Some((ct.to_vec(), ss.as_slice().try_into().ok()?))
}

fn decapsulate<K: KemCore>(dk: &[u8], ct: &[u8]) -> Option<[u8; 32]> {
    let enc = Encoded::<K::DecapsulationKey>::try_from(dk).ok()?;
    let dk = K::DecapsulationKey::from_bytes(&enc);
    let ct = Ciphertext::<K>::try_from(ct).ok()?;
    let ss = dk.decapsulate(&ct).ok()?;
    ss.as_slice().try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_sizes() {
        for kem in [Kem::MlKem512, Kem::MlKem768] {
            let (dk, ek) = kem.generate();
            assert_eq!(ek.len(), kem.ek_len());
            let (ct, ss1) = kem.encapsulate(&ek).unwrap();
            assert_eq!(ct.len(), kem.ct_len());
            assert_eq!(kem.decapsulate(&dk, &ct).unwrap(), ss1);
        }
    }
}
