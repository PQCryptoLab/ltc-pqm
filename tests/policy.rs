use ltc_pqm::policy::*;

fn p2pkh() -> TxOut {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend([7u8; 20]);
    s.extend([0x88, 0xac]);
    TxOut { value: 1000, script_pubkey: s }
}
fn tx() -> Tx {
    Tx { prevout_txid: [2; 32], prevout_vout: 0, outputs: vec![TxOut { value: 900, script_pubkey: vec![0x52, 0x20, 9] }] }
}

#[test]
fn canonical_serialization() {
    let o = [TxOut { value: 1, script_pubkey: vec![0x51] }];
    assert_eq!(serialize_outputs(&o), [1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0x51]);
    let long = [TxOut { value: 0, script_pubkey: vec![0; 253] }];
    assert_eq!(&serialize_outputs(&long)[9..12], [0xfd, 0xfd, 0x00]);
}

#[test]
fn rejects_bad_utxo_or_amounts() {
    let mut spent = p2pkh();
    spent.value = 899;
    assert_eq!(expected_public_inputs([1; 32], &spent, &tx()), Err(PolicyError::OutputsExceedInput));
    let mut spent = p2pkh();
    spent.script_pubkey.pop();
    assert_eq!(expected_public_inputs([1; 32], &spent, &tx()), Err(PolicyError::NotP2pkh));
}

/// Bizonyítás nélkül futtatható: bármely kimeneti adat módosítása más digestet ad.
#[test]
fn any_output_change_changes_expected_digest() {
    let digest = |t: &Tx| expected_public_inputs([1; 32], &p2pkh(), t).unwrap().digest();
    let base = digest(&tx());
    let changes: [fn(&mut Tx); 5] = [
        |t| t.outputs[0].script_pubkey[2] ^= 1,
        |t| t.outputs[0].value -= 1,
        |t| t.outputs.push(TxOut { value: 1, script_pubkey: vec![0x51] }),
        |t| t.prevout_txid[0] ^= 1,
        |t| t.prevout_vout += 1,
    ];
    for change in changes {
        let mut t = tx();
        change(&mut t);
        assert_ne!(digest(&t), base);
    }
}
