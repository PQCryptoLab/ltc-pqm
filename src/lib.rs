//! LTC-PQM, 1. lépés: a bizonyítandó reláció STARK nélkül (referenciaprogram).
//! KIZÁRÓLAG TESZTKULCSOKKAL használható. Nem auditált, nem konstans idejű garanciával készült.
//! Ez a program NEM bizonyítás: a `check_relation` megkapja a titkos kulcsot.

pub mod policy;

use k256::elliptic_curve::{sec1::ToEncodedPoint, Group, PrimeField};
use k256::{ProjectivePoint, Scalar};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

/// Nyilvános bemenetek. A bizonyításnak mindegyikhez kötődnie kell.
#[derive(Clone, Debug, PartialEq)]
pub struct PublicInputs {
    pub chain_id: [u8; 32],
    pub old_hash160: [u8; 20],
    /// Az ELKÖLTÖTT kimenetet tartalmazó tranzakció azonosítója.
    pub prevout_txid: [u8; 32],
    pub prevout_vout: u32,
    /// A tranzakció ÖSSZES kimenetének hash-e (benne az új PQ-cím és az összegek).
    /// A díj ebből és az elköltött UTXO összegéből adódik.
    pub outputs_hash: [u8; 32],
}

impl PublicInputs {
    /// Rögzített hosszú, egyértelmű kódolás, saját domain-címkével.
    pub fn digest(&self) -> [u8; 32] {
        let mut d = Sha256::new();
        d.update(b"LTC-PQM/public-inputs/v2");
        d.update(self.chain_id);
        d.update(self.old_hash160);
        d.update(self.prevout_txid);
        d.update(self.prevout_vout.to_le_bytes());
        d.update(self.outputs_hash);
        d.finalize().into()
    }
}

/// Titkos tanú (witness).
pub struct Witness {
    pub secret_key: [u8; 32],
    /// A régi cím tömörített vagy tömörítetlen kulcsból képződött-e.
    pub compressed: bool,
}

#[derive(Debug, PartialEq)]
pub enum RelationError {
    InvalidSecretKey,
    HashMismatch,
}

pub fn hash160(data: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(data)).into()
}

/// x -> Q = xG -> HASH160(Serialize(Q))
pub fn hash160_of_secret(w: &Witness) -> Result<[u8; 20], RelationError> {
    // from_repr elutasítja az x >= n értékeket; a nullát külön kell kizárni.
    let x: Scalar = Option::from(Scalar::from_repr(w.secret_key.into()))
        .ok_or(RelationError::InvalidSecretKey)?;
    if bool::from(x.is_zero()) {
        return Err(RelationError::InvalidSecretKey);
    }
    let q = (ProjectivePoint::generator() * x).to_affine();
    Ok(hash160(q.to_encoded_point(w.compressed).as_bytes()))
}

/// Ezt a függvényt kell a következő lépésben a zkVM-ben futtatni.
/// A visszaadott digest lesz a bizonyítás nyilvános kimenete.
pub fn check_relation(p: &PublicInputs, w: &Witness) -> Result<[u8; 32], RelationError> {
    if hash160_of_secret(w)? != p.old_hash160 {
        return Err(RelationError::HashMismatch);
    }
    Ok(p.digest())
}
