//! Runs the consensus `verify_blob_kzg_proof` test vectors from
//! https://github.com/ethereum/c-kzg-4844/tree/main/tests/verify_blob_kzg_proof/kzg-mainnet
//! against this crate's verifier. They are too large to vendor, so point
//! `KZG_VECTORS_DIR` at a checkout of that directory.

use std::path::Path;

use don_state_proof::kzg::verify_blob_kzg_proof;

fn field<'a>(data: &'a str, name: &str) -> &'a str {
    data.lines()
        .find_map(|line| line.trim().strip_prefix(&format!("{name}: ")))
        .unwrap_or_else(|| panic!("no {name} field"))
        .trim_matches('\'')
}

fn hex_bytes(text: &str) -> Vec<u8> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    (0..digits.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&digits[start..start + 2], 16).unwrap())
        .collect()
}

#[test]
#[ignore = "needs KZG_VECTORS_DIR"]
fn consensus_test_vectors() {
    let directory = std::env::var("KZG_VECTORS_DIR").expect("KZG_VECTORS_DIR is unset");
    let mut cases = 0;
    for case in std::fs::read_dir(Path::new(&directory)).unwrap() {
        let case = case.unwrap().path();
        let data = std::fs::read_to_string(case.join("data.yaml")).unwrap();
        let blob = hex_bytes(field(&data, "blob"));
        let commitment = hex_bytes(field(&data, "commitment"));
        let proof = hex_bytes(field(&data, "proof"));
        let expected = match field(&data, "output") {
            "true" => Some(true),
            "false" => Some(false),
            "null" => None,
            other => panic!("unexpected output {other}"),
        };

        let actual = match (
            <[u8; 48]>::try_from(commitment.as_slice()),
            <[u8; 48]>::try_from(proof.as_slice()),
        ) {
            (Ok(commitment), Ok(proof)) => verify_blob_kzg_proof(&blob, &commitment, &proof).ok(),
            _ => None,
        };
        assert_eq!(actual, expected, "{}", case.display());
        cases += 1;
    }
    assert!(cases > 0, "no test vectors in {directory}");
}
