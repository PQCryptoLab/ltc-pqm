use ltc_pqm::policy::*;

fn p2pkh(value: u64) -> TxOut {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend([7u8; 20]);
    script.extend([0x88, 0xac]);

    TxOut {
        value,
        script_pubkey: script,
    }
}

fn transaction(outputs: Vec<TxOut>) -> Tx {
    Tx {
        prevout_txid: [2; 32],
        prevout_vout: 0,
        outputs,
    }
}

#[test]
fn rejects_empty_outputs() {
    let spent = p2pkh(1000);
    let tx = transaction(vec![]);

    assert_eq!(
        expected_public_inputs([1; 32], &spent, &tx),
        Err(PolicyError::NoOutputs)
    );
}

#[test]
fn rejects_value_overflow() {
    let spent = p2pkh(u64::MAX);

    let tx = transaction(vec![
        TxOut {
            value: u64::MAX,
            script_pubkey: vec![0x51],
        },
        TxOut {
            value: 1,
            script_pubkey: vec![0x51],
        },
    ]);

    assert_eq!(
        expected_public_inputs([1; 32], &spent, &tx),
        Err(PolicyError::ValueOverflow)
    );
}

#[test]
fn accepts_outputs_equal_to_input_value() {
    let spent = p2pkh(1000);

    let tx = transaction(vec![
        TxOut {
            value: 600,
            script_pubkey: vec![0x51],
        },
        TxOut {
            value: 400,
            script_pubkey: vec![0x51],
        },
    ]);

    assert!(
        expected_public_inputs([1; 32], &spent, &tx).is_ok()
    );
}

#[test]
fn compact_size_boundary_252_and_253() {
    for (length, expected) in [
        (252usize, vec![252]),
        (253usize, vec![0xfd, 0xfd, 0x00]),
    ] {
        let outputs = [TxOut {
            value: 0,
            script_pubkey: vec![0; length],
        }];

        let serialized = serialize_outputs(&outputs);

        assert_eq!(&serialized[9..9 + expected.len()], expected);
    }
}

#[test]
fn compact_size_boundary_65535_and_65536() {
    for (length, expected) in [
        (65535usize, vec![0xfd, 0xff, 0xff]),
        (65536usize, vec![0xfe, 0x00, 0x00, 0x01, 0x00]),
    ] {
        let outputs = [TxOut {
            value: 0,
            script_pubkey: vec![0; length],
        }];

        let serialized = serialize_outputs(&outputs);

        assert_eq!(&serialized[9..9 + expected.len()], expected);
    }
}

#[test]
fn rejects_malformed_p2pkh_scripts() {
    let malformed_scripts = [
        vec![],
        vec![0x76, 0xa9, 0x14],
        vec![0x76, 0xa9, 0x14, 0x00],
        vec![0x76, 0xa9, 0x15],
        vec![0x76, 0xa9, 0x14, 0x00, 0x88, 0xac],
        vec![0x76, 0xa9, 0x14, 0x00, 0x88, 0xad],
    ];

    for script in malformed_scripts {
        let spent = TxOut {
            value: 1000,
            script_pubkey: script,
        };

        let tx = transaction(vec![TxOut {
            value: 900,
            script_pubkey: vec![0x51],
        }]);

        assert_eq!(
            expected_public_inputs([1; 32], &spent, &tx),
            Err(PolicyError::NotP2pkh)
        );
    }
}
