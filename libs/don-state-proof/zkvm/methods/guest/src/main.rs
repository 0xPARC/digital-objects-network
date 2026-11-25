//! Proves one DON state step: the state at an execution block, derived from
//! the previous state and the block's witness. The journal is the
//! bincode-encoded step output.

use don_state_proof::state::step::{StepInput, run_step};
use risc0_zkvm::guest::env;

fn main() {
    let input: StepInput = bincode::deserialize(&env::read_frame()).expect("step input");
    let output = run_step(input).expect("the block's state derives");
    env::commit_slice(&bincode::serialize(&output).expect("step output"));
}
