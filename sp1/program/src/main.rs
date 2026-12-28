#![no_main]
sp1_zkvm::entrypoint!(main);

use ltc_pqm::{check_relation, PublicInputs, Witness};
use sp1_zkvm::io;

pub fn main() {
    let p = PublicInputs {
        chain_id: io::read(),
        old_hash160: io::read(),
        prevout_txid: io::read(),
        prevout_vout: io::read(),
        outputs_hash: io::read(),
    };
    let w = Witness { secret_key: io::read(), compressed: io::read() };
    let digest = check_relation(&p, &w).expect("relation not satisfied");
    io::commit_slice(&digest);
}
