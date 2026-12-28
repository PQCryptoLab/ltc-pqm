//! A verifier saját számításai: semmit nem vesz át a bizonyítótól.

use crate::PublicInputs;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub struct TxOut {
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

/// Az első prototípus: pontosan egy bemenet.
#[derive(Clone, Debug)]
pub struct Tx {
    pub prevout_txid: [u8; 32],
    pub prevout_vout: u32,
    pub outputs: Vec<TxOut>,
}

#[derive(Debug, PartialEq)]
pub enum PolicyError {
    NotP2pkh,
    NoOutputs,
    ValueOverflow,
    OutputsExceedInput,
}

fn compact_size(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend((n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend((n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend(n.to_le_bytes());
        }
    }
}

/// Bitcoin/Litecoin szerinti kimenet-szerializáció: darabszám, majd (érték, scriptPubKey).
pub fn serialize_outputs(outputs: &[TxOut]) -> Vec<u8> {
    let mut v = Vec::new();
    compact_size(&mut v, outputs.len() as u64);
    for o in outputs {
        v.extend(o.value.to_le_bytes());
        compact_size(&mut v, o.script_pubkey.len() as u64);
        v.extend(&o.script_pubkey);
    }
    v
}

pub fn outputs_hash(outputs: &[TxOut]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(b"LTC-PQM/outputs/v1");
    d.update(serialize_outputs(outputs));
    d.finalize().into()
}

/// OP_DUP OP_HASH160 <20 bájt> OP_EQUALVERIFY OP_CHECKSIG
pub fn p2pkh_hash(script: &[u8]) -> Result<[u8; 20], PolicyError> {
    match script {
        [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] => h.try_into().map_err(|_| PolicyError::NotP2pkh),
        _ => Err(PolicyError::NotP2pkh),
    }
}

/// `chain_id`: a verifier konfigurációja. `spent`: az UTXO-halmazból, a
/// `tx` által hivatkozott kimenet. `tx`: a ténylegesen ellenőrzött tranzakció.
pub fn expected_public_inputs(chain_id: [u8; 32], spent: &TxOut, tx: &Tx) -> Result<PublicInputs, PolicyError> {
    if tx.outputs.is_empty() {
        return Err(PolicyError::NoOutputs);
    }
    let total = tx
        .outputs
        .iter()
        .try_fold(0u64, |s, o| s.checked_add(o.value))
        .ok_or(PolicyError::ValueOverflow)?;
    if total > spent.value {
        return Err(PolicyError::OutputsExceedInput);
    }
    Ok(PublicInputs {
        chain_id,
        old_hash160: p2pkh_hash(&spent.script_pubkey)?,
        prevout_txid: tx.prevout_txid,
        prevout_vout: tx.prevout_vout,
        outputs_hash: outputs_hash(&tx.outputs),
    })
}
