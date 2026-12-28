//! Csak tesztkulccsal! `execute`: ciklusszám bizonyítás nélkül.
use ltc_pqm::{policy::*, PublicInputs, Witness};
use sp1_sdk::blocking::{ProveRequest, Prover, ProverClient};
use sp1_sdk::{include_elf, Elf, HashableKey, ProvingKey, SP1ProofWithPublicValues, SP1PublicValues, SP1Stdin, SP1VerifyingKey};

const ELF: Elf = include_elf!("ltc-pqm-program");
const CHAIN_ID: [u8; 32] = [1; 32]; // tesztérték, a verifier konfigurációja

fn stdin(p: &PublicInputs, w: &Witness) -> SP1Stdin {
    let mut s = SP1Stdin::new();
    s.write(&p.chain_id);
    s.write(&p.old_hash160);
    s.write(&p.prevout_txid);
    s.write(&p.prevout_vout);
    s.write(&p.outputs_hash);
    s.write(&w.secret_key);
    s.write(&w.compressed);
    s
}

/// A verifier: a várt értékeket maga számolja, és csak a rögzített programot fogadja el.
fn verify_migration<P: Prover>(
    client: &P,
    pinned_vkey: &str,
    chain_id: [u8; 32],
    spent: &TxOut,
    tx: &Tx,
    proof: &SP1ProofWithPublicValues,
    vk: &SP1VerifyingKey,
) -> Result<(), String> {
    if vk.bytes32() != pinned_vkey {
        return Err("ismeretlen programazonosító".into());
    }
    let expected = expected_public_inputs(chain_id, spent, tx).map_err(|e| format!("{e:?}"))?;
    if proof.public_values.as_slice() != expected.digest() {
        return Err("a nyilvános bemenetek nem egyeznek".into());
    }
    client.verify(proof, vk, None).map_err(|e| format!("érvénytelen bizonyítás: {e}"))
}

fn run_negative_tests<P: Prover>(client: &P, pin: &str, spent: &TxOut, tx: &Tx, proof: &SP1ProofWithPublicValues, vk: &SP1VerifyingKey) {
    let check = |chain, s: &TxOut, t: &Tx, pin: &str| verify_migration(client, pin, chain, s, t, proof, vk);
    check(CHAIN_ID, spent, tx, pin).expect("az eredeti proofnak el kell fogadódnia");
    let changes: [(&str, fn(&mut Tx)); 5] = [
        ("PQ-cím", |t| t.outputs[0].script_pubkey[2] ^= 1),
        ("összeg", |t| t.outputs[0].value -= 1),
        ("új kimenet", |t| t.outputs.push(TxOut { value: 1, script_pubkey: vec![0x51] })),
        ("prevout_txid", |t| t.prevout_txid[0] ^= 1),
        ("prevout_vout", |t| t.prevout_vout += 1),
    ];
    for (name, change) in changes {
        let mut t = tx.clone();
        change(&mut t);
        assert!(check(CHAIN_ID, spent, &t, pin).is_err(), "elfogadta: {name}");
        println!("elutasítva: {name}");
    }
    assert!(check([2; 32], spent, tx, pin).is_err());
    println!("elutasítva: másik lánc");
    assert!(check(CHAIN_ID, spent, tx, "0x00").is_err());
    println!("elutasítva: más programazonosító");
}

/// Nyilvános tesztadat a verifiernek: a régi cím hash-e (tests/vectors.txt, 6. sor).
/// Nem használ titkos kulcsot. Valós rendszerben az UTXO-halmazból jön.
fn public_test_data() -> (TxOut, Tx) {
    let hex = "2634dd0ff996637835ad06b313c3cd5adb77aa1d";
    let h: [u8; 20] = core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend(h);
    script.extend([0x88, 0xac]);
    // Helyőrző PQ-kimenet: a végleges scriptPubKey-formátum még nincs meghatározva.
    let mut pq = vec![0x52, 0x20];
    pq.extend([9u8; 32]);
    let tx = Tx { prevout_txid: [2; 32], prevout_vout: 0, outputs: vec![TxOut { value: 900, script_pubkey: pq }] };
    (TxOut { value: 1000, script_pubkey: script }, tx)
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "execute".into());
    if mode == "verify" {
        let path = std::env::args().nth(2).unwrap_or_else(|| "proof.bin".into());
        let pin = include_str!("../pinned_vkey.txt").trim();
        let client = ProverClient::builder().light().build();
        let vk = client.setup(ELF).unwrap().verifying_key().clone();
        let proof = SP1ProofWithPublicValues::load(&path).expect("nem olvasható a proof");
        let (spent, tx) = public_test_data();
        match verify_migration(&client, pin, CHAIN_ID, &spent, &tx, &proof, &vk) {
            Ok(()) => println!("ELFOGADVA: {path}"),
            Err(e) => {
                println!("ELUTASÍTVA: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    // NYILVÁNOS TESZTKULCS (tests/vectors.txt, 6. sor). Az x = 1 kulcs hamisan olcsó lenne.
    let hex = "5baf197eab31e6c65e9390ee936c2e9fdc935cd2a104c276242503a5b2d8992f";
    let key: [u8; 32] = core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
    let witness = Witness { secret_key: key, compressed: true };
    let (spent, tx) = public_test_data();
    let public = expected_public_inputs(CHAIN_ID, &spent, &tx).unwrap();

    if mode == "vkey" {
        let client = ProverClient::builder().light().build();
        println!("{}", client.setup(ELF).unwrap().verifying_key().bytes32());
        return;
    }
    if mode == "prove" {
        // A rögzített azonosítót fordításkor olvassuk be, nem a bizonyítótól.
        let pin = include_str!("../pinned_vkey.txt").trim();
        let client = ProverClient::builder().cpu().build();
        let pk = client.setup(ELF).unwrap();
        let vk = pk.verifying_key().clone();
        let started = std::time::Instant::now();
        let proof = client.prove(&pk, stdin(&public, &witness)).run().unwrap();
        println!("bizonyítás ideje: {:?}", started.elapsed());
        proof.save("proof.bin").unwrap();
        println!("proof mérete: {} bájt", std::fs::metadata("proof.bin").unwrap().len());
        let started = std::time::Instant::now();
        verify_migration(&client, pin, CHAIN_ID, &spent, &tx, &proof, &vk).unwrap();
        println!("ellenőrzés ideje: {:?}", started.elapsed());
        run_negative_tests(&client, pin, &spent, &tx, &proof, &vk);
        // Kriptográfiai kötés: a támadó a nyilvános értéket is átírja a módosított adatokhoz.
        // Ekkor a digest egyezik, ezért csak a bizonyítás ellenőrzése utasíthatja el.
        let mut pq = tx.clone();
        pq.outputs[0].script_pubkey[2] ^= 1;
        let mut amount = tx.clone();
        amount.outputs[0].value -= 1;
        let mut utxo = tx.clone();
        utxo.prevout_txid[0] ^= 1;
        for (name, chain, t) in [("PQ-cím", CHAIN_ID, &pq), ("összeg", CHAIN_ID, &amount), ("UTXO", CHAIN_ID, &utxo), ("chainID", [2; 32], &tx)] {
            let mut forged = proof.clone();
            let digest = expected_public_inputs(chain, &spent, t).unwrap().digest();
            forged.public_values = SP1PublicValues::from(&digest);
            let err = verify_migration(&client, pin, chain, &spent, t, &forged, &vk).expect_err(name);
            println!("hamisított nyilvános érték elutasítva ({name}): {err}");
        }
        return;
    }

    if mode == "mock" {
        // NEM kriptográfiai bizonyítás: csak a verifier saját ellenőrzéseit próbálja ki.
        let pin = include_str!("../pinned_vkey.txt").trim();
        let client = ProverClient::builder().mock().build();
        let pk = client.setup(ELF).unwrap();
        let vk = pk.verifying_key().clone();
        let proof = client.prove(&pk, stdin(&public, &witness)).run().unwrap();
        run_negative_tests(&client, pin, &spent, &tx, &proof, &vk);
        proof.save("mock-proof.bin").unwrap();
        println!("MOCK mód: kriptográfiai ellenőrzés nem történt.");
        return;
    }

    let client = ProverClient::builder().light().build();
    let started = std::time::Instant::now();
    let (values, report) = client.execute(ELF, stdin(&public, &witness)).run().unwrap();
    assert_eq!(report.exit_code, 0, "a program hibával állt le");
    assert_eq!(values.as_slice(), public.digest());
    println!("ciklusok: {}", report.total_instruction_count());
    println!("syscallok: {}", report.total_syscall_count());
    println!("futtatási idő: {:?}", started.elapsed());
}
