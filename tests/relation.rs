use ltc_pqm::*;

fn hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}
fn key(n: u8) -> [u8; 32] {
    let mut k = [0; 32];
    k[31] = n;
    k
}
fn w(n: u8, compressed: bool) -> Witness {
    Witness { secret_key: key(n), compressed }
}
const H_COMP: &str = "751e76e8199196d454941c45d1b3a323f1433bd6";
const H_UNCOMP: &str = "91b24bf9f5288532960ac687abb035127b1d28a5";
const ORDER: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

fn public() -> PublicInputs {
    PublicInputs {
        chain_id: [1; 32],
        old_hash160: hex(H_COMP),
        prevout_txid: [2; 32],
        prevout_vout: 0,
        outputs_hash: [3; 32],
    }
}

#[test]
fn known_vectors_for_key_one() {
    assert_eq!(hash160_of_secret(&w(1, true)).unwrap(), hex::<20>(H_COMP));
    assert_eq!(hash160_of_secret(&w(1, false)).unwrap(), hex::<20>(H_UNCOMP));
}

#[test]
fn litecoin_address_encoding() {
    let addr = bs58::encode(hex::<20>(H_COMP)).with_check_version(0x30).into_string();
    assert_eq!(addr, "LVuDpNCSSj6pQ7t9Pv6d6sUkLKoqDEVUnJ");
}

#[test]
fn correct_key_accepted() {
    assert_eq!(check_relation(&public(), &w(1, true)), Ok(public().digest()));
}

#[test]
fn wrong_key_address_or_serialization_rejected() {
    let p = public();
    assert_eq!(check_relation(&p, &w(2, true)), Err(RelationError::HashMismatch));
    assert_eq!(check_relation(&p, &w(1, false)), Err(RelationError::HashMismatch));
    let mut other = p.clone();
    other.old_hash160[0] ^= 1;
    assert_eq!(check_relation(&other, &w(1, true)), Err(RelationError::HashMismatch));
}

#[test]
fn out_of_range_keys_rejected() {
    for k in [[0u8; 32], hex::<32>(ORDER), [0xff; 32]] {
        let bad = Witness { secret_key: k, compressed: true };
        assert_eq!(check_relation(&public(), &bad), Err(RelationError::InvalidSecretKey));
    }
}

/// A digest minden mezőtől függ; az elutasítást a policy tesztek vizsgálják.
#[test]
fn every_public_field_changes_digest() {
    let base = public();
    let mut v = vec![base.clone(); 5];
    v[0].chain_id[0] ^= 1;
    v[1].old_hash160[0] ^= 1;
    v[2].prevout_txid[0] ^= 1;
    v[3].prevout_vout += 1;
    v[4].outputs_hash[0] ^= 1;
    for m in v {
        assert_ne!(m.digest(), base.digest());
    }
}

/// Differenciális teszt: a Python saját secp256k1 aritmetikájával előállított vektorok.
#[test]
fn matches_independent_python_vectors() {
    let mut count = 0;
    for line in include_str!("vectors.txt").lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        for (compressed, expected) in [(true, f[1]), (false, f[2])] {
            let witness = Witness { secret_key: hex(f[0]), compressed };
            assert_eq!(hash160_of_secret(&witness).unwrap(), hex::<20>(expected), "kulcs: {}", f[0]);
        }
        count += 1;
    }
    assert_eq!(count, 205);
}
