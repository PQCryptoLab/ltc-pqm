use ltc_pqm::policy::*;

fn spent() -> TxOut {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend([7u8; 20]);
    script.extend([0x88, 0xac]);

    TxOut {
        value: u64::MAX,
        script_pubkey: script,
    }
}

fn tx(outputs: Vec<TxOut>) -> Tx {
    Tx {
        prevout_txid: [2; 32],
        prevout_vout: 0,
        outputs,
    }
}

#[test]
fn output_count_compact_size_boundary() {
    for (count, expected) in [
        (252usize, vec![252]),
        (253usize, vec![0xfd, 0xfd, 0x00]),
    ] {
        let outputs: Vec<TxOut> = (0..count)
            .map(|_| TxOut {
                value: 0,
                script_pubkey: vec![],
            })
            .collect();

        let serialized = serialize_outputs(&outputs);
        assert_eq!(&serialized[..expected.len()], expected);
    }
}

#[test]
fn serialization_is_deterministic() {
    let outputs = vec![
        TxOut {
            value: 123456,
            script_pubkey: vec![0x51],
        },
        TxOut {
            value: 789,
            script_pubkey: vec![0x52, 0x20, 1, 2, 3],
        },
    ];

    assert_eq!(
        serialize_outputs(&outputs),
        serialize_outputs(&outputs)
    );

    assert_eq!(
        outputs_hash(&outputs),
        outputs_hash(&outputs)
    );
}

#[test]
fn output_value_changes_serialization_and_hash() {
    let original = vec![TxOut {
        value: 1000,
        script_pubkey: vec![0x51],
    }];

    let modified = vec![TxOut {
        value: 1001,
        script_pubkey: vec![0x51],
    }];

    assert_ne!(
        serialize_outputs(&original),
        serialize_outputs(&modified)
    );

    assert_ne!(
        outputs_hash(&original),
        outputs_hash(&modified)
    );
}

#[test]
fn malformed_scripts_never_match_p2pkh() {
    for length in 0..=64 {
        let script = vec![0u8; length];

        assert_eq!(
            p2pkh_hash(&script),
            Err(PolicyError::NotP2pkh),
            "unexpected acceptance at length {length}"
        );
    }
}

#[test]
fn deterministic_input_amount_sweep() {
    let input = spent();

    for value in 0..500u64 {
        let transaction = tx(vec![
            TxOut {
                value,
                script_pubkey: vec![0x51],
            },
        ]);

        assert!(
            expected_public_inputs([1; 32], &input, &transaction).is_ok(),
            "unexpected rejection at value {value}"
        );
    }
}
