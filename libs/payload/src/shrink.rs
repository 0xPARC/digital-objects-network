//! Check out common/src/lib.rs documentation for context.
//!

use std::time::Instant;

use anyhow::Result;
use plonky2::{
    fri::{FriConfig, reduction_strategies::FriReductionStrategy},
    iop::witness::{PartialWitness, WitnessWrite},
    plonk::{
        circuit_data::{CircuitConfig, CircuitData as PlonkyCircuitData},
        config::{GenericConfig, KeccakGoldilocksConfig},
        proof::{
            CompressedProof, ProofWithPublicInputs as PlonkyProofWithPublicInputs,
            ProofWithPublicInputsTarget,
        },
    },
};
use pod2::{
    backends::plonky2::{
        basetypes::{CircuitBuilder, Proof, ProofWithPublicInputs},
        mainpod::{
            cache_get_rec_main_pod_common_circuit_data,
            cache_get_rec_main_pod_verifier_circuit_data, public_inputs,
        },
        serialization::{CommonCircuitDataSerializer, VerifierCircuitDataSerializer},
    },
    cache,
    cache::CacheEntry,
    middleware::{C, CommonCircuitData, D, F, Params, VerifierCircuitData},
};
use tracing::info;

pub struct ShrunkMainPodSetup {
    params: Params,
    main_pod_common_circuit_data: CommonCircuitData,
    main_pod_verifier_circuit_data: VerifierCircuitData,
}

/// The outer proof's Merkle trees and transcript use Keccak, while the recursively verified MainPod
/// stays Poseidon.
pub type KeccakConfig = KeccakGoldilocksConfig;

/// Shrink circuit configuration for a Keccak outer proof: rate 1/64, 22 bits of grinding and 13
/// queries. Under the ethSTARK conjecture plonky2 checks at build time, that is 13 * 6 + 22 = 100
/// bits, the same as the standard 28 * 3 + 16, with fewer Merkle paths for a verifier to check.
pub fn keccak_shrink_config() -> CircuitConfig {
    let standard = CircuitConfig::standard_recursion_config();
    CircuitConfig {
        security_bits: 100,
        fri_config: FriConfig {
            rate_bits: 6,
            cap_height: 4,
            proof_of_work_bits: 22,
            reduction_strategy: FriReductionStrategy::ConstantArityBits(4, 5),
            num_query_rounds: 13,
        },
        ..standard
    }
}

/// The shrink circuit, generic over the configuration of the proof it produces.
pub struct ShrunkMainPodBuild<OuterC: GenericConfig<D, F = F> = C> {
    pub params: Params,
    pub main_pod_verifier_circuit_data: VerifierCircuitData,
    pub shrunk_main_pod: ShrunkMainPodTarget,
    pub circuit_data: PlonkyCircuitData<F, OuterC, D>,
}

impl ShrunkMainPodSetup {
    pub fn new(params: &Params) -> Self {
        let common_circuit_data = cache_get_rec_main_pod_common_circuit_data(params);
        let verifier_circuit_data = cache_get_rec_main_pod_verifier_circuit_data(params);
        Self {
            params: params.clone(),
            main_pod_common_circuit_data: (**common_circuit_data).clone(),
            main_pod_verifier_circuit_data: (**verifier_circuit_data).clone(),
        }
    }
}

pub struct ShrunkMainPodTarget {
    proof_with_pis_target: ProofWithPublicInputsTarget<D>,
}

impl ShrunkMainPodTarget {
    pub fn set_targets(
        &self,
        pw: &mut PartialWitness<F>,
        proof_with_public_inputs: &ProofWithPublicInputs,
    ) -> Result<()> {
        pw.set_proof_with_pis_target(&self.proof_with_pis_target, proof_with_public_inputs)?;
        Ok(())
    }
}

impl ShrunkMainPodSetup {
    pub fn new_virtual(&self, builder: &mut CircuitBuilder) -> ShrunkMainPodTarget {
        let proof_with_pis_target =
            builder.add_virtual_proof_with_pis(&self.main_pod_common_circuit_data);
        ShrunkMainPodTarget {
            proof_with_pis_target,
        }
    }

    pub fn verify_shrunk_mainpod_circuit(
        &self,
        builder: &mut CircuitBuilder,
        shrunk_main_pod: &ShrunkMainPodTarget,
    ) -> Result<()> {
        // create circuit logic
        let verifier_circuit_target =
            builder.constant_verifier_data(&self.main_pod_verifier_circuit_data.verifier_only);
        builder.verify_proof::<C>(
            &shrunk_main_pod.proof_with_pis_target,
            &verifier_circuit_target,
            &self.main_pod_common_circuit_data,
        );

        builder.register_public_inputs(&shrunk_main_pod.proof_with_pis_target.public_inputs);

        Ok(())
    }

    pub fn build(&self) -> Result<ShrunkMainPodBuild> {
        self.build_with::<C>(CircuitConfig::standard_recursion_config())
    }

    pub fn build_with<OuterC: GenericConfig<D, F = F>>(
        &self,
        config: CircuitConfig,
    ) -> Result<ShrunkMainPodBuild<OuterC>> {
        let mut builder = CircuitBuilder::new(config);
        let shrunk_main_pod = self.new_virtual(&mut builder);
        self.verify_shrunk_mainpod_circuit(&mut builder, &shrunk_main_pod)?;
        let circuit_data = builder.build::<OuterC>();
        Ok(ShrunkMainPodBuild {
            params: self.params.clone(),
            main_pod_verifier_circuit_data: self.main_pod_verifier_circuit_data.clone(),
            shrunk_main_pod,
            circuit_data,
        })
    }
}

impl<OuterC: GenericConfig<D, F = F>> ShrunkMainPodBuild<OuterC> {
    /// computes the one extra recirsive proof from the given MainPod's proof in
    /// order to shrink it, returns the shrank proof with the public inputs
    pub fn prove(
        &self,
        pod: pod2::frontend::MainPod,
    ) -> Result<PlonkyProofWithPublicInputs<F, OuterC, D>> {
        assert_eq!(pod.pod.params(), &self.params);
        assert_eq!(
            pod.pod.verifier_data(),
            self.main_pod_verifier_circuit_data.verifier_only
        );

        // generate first MainPod's proof
        let pod_proof: Proof = pod.pod.proof();
        let pod_proof_with_pis = ProofWithPublicInputs {
            proof: pod_proof.clone(),
            public_inputs: public_inputs(
                pod.pod.statements_root(),
                pod.pod.vd_set().root(),
                pod.pod.is_main(),
            ),
        };

        // shrink the MainPod's proof, obtaining a smaller plonky2 proof
        let start = Instant::now();
        let mut pw = PartialWitness::new();
        self.shrunk_main_pod
            .set_targets(&mut pw, &pod_proof_with_pis)?;
        let proof = self.circuit_data.prove(pw)?;
        info!("[TIME] shrunk MainPod proof took: {:?}", start.elapsed());

        // sanity check: verify proof
        self.circuit_data.verify(proof.clone())?;

        Ok(proof)
    }
}

/// first it shrinks the given MainPod's proof, and then compresses it,
/// returning the compressed proof (without public inputs)
pub fn shrink_compress_pod<OuterC: GenericConfig<D, F = F>>(
    shrunk_main_pod_build: &ShrunkMainPodBuild<OuterC>,
    pod: pod2::frontend::MainPod,
) -> Result<CompressedProof<F, OuterC, D>> {
    // generate new plonky2 proof from POD's proof. This is 1 extra recursion in
    // order to shrink the proof size, together with removing extra custom gates
    let start = Instant::now();
    let proof_with_pis = shrunk_main_pod_build.prove(pod)?;
    // let (verifier_data, common_circuit_data, proof_with_pis) = prove_pod(pod)?;
    info!("[TIME] plonky2 (wrapper) proof took: {:?}", start.elapsed());

    // this next line performs the method `fri_query_indices`, which is not exposed
    let indices = proof_with_pis
        .get_challenges(
            proof_with_pis.get_public_inputs_hash(),
            &shrunk_main_pod_build
                .circuit_data
                .verifier_only
                .circuit_digest,
            &shrunk_main_pod_build.circuit_data.common,
        )?
        .fri_challenges
        .fri_query_indices;
    let compressed_proof = proof_with_pis.proof.compress(
        &indices,
        &shrunk_main_pod_build.circuit_data.common.fri_params,
    );
    Ok(compressed_proof)
}

/// Returns the shrunk MainPod circuit data from the pod2 disk cache, building it on first use.
/// The result contains the `CommonCircuitData` (for proof deserialization) and
/// `VerifierCircuitData` (for proof verification) of the shrunk wrapper circuit.
pub fn cache_get_shrunk_main_pod_circuit_data(
    params: &Params,
) -> CacheEntry<(CommonCircuitDataSerializer, VerifierCircuitDataSerializer)> {
    cache::get("shrunk_main_pod_circuit_data", params, |params| {
        let shrunk_main_pod_build = ShrunkMainPodSetup::new(params)
            .build()
            .expect("successful build");
        let verifier = shrunk_main_pod_build.circuit_data.verifier_data();
        let common = shrunk_main_pod_build.circuit_data.common;
        (
            CommonCircuitDataSerializer(common),
            VerifierCircuitDataSerializer(verifier),
        )
    })
    .expect("cache ok")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use plonky2::{plonk::proof::CompressedProofWithPublicInputs, util::serialization::Write};
    use pod2::{
        backends::plonky2::{basetypes::DEFAULT_VD_SET, mainpod::Prover},
        frontend::{MainPodBuilder, Operation},
        middleware::{Value, containers::Set},
    };

    use super::*;

    const RUNS: usize = 3;

    /// A MainPod proving a statement shaped like txlib's `TxFinalized`, with that statement's
    /// hash. The shrink circuit verifies the recursive MainPod circuit, whose size does not depend
    /// on the statement.
    fn main_pod(params: &Params) -> (pod2::frontend::MainPod, pod2::middleware::Hash) {
        let module = pod2::lang::load_module(
            "TxnFinalized(state_root, tx_final, nullifiers, created) = AND(\n Equal(0, 0)\n)",
            "txn_finalized",
            params,
            &[],
        )
        .unwrap();
        let predicate = module.predicate_ref_by_name("TxnFinalized").unwrap();
        let mut builder = MainPodBuilder::new(params, &DEFAULT_VD_SET);
        let equality = builder.priv_op(Operation::eq(0, 0)).unwrap();
        let set = |values: &[i64]| {
            Value::from(Set::new(values.iter().copied().map(Value::from).collect()))
        };
        let arguments = vec![
            Value::from("state_root"),
            Value::from("tx_final"),
            set(&[1, 2, 3]),
            set(&[10, 11]),
        ];
        builder
            .op(
                true,
                arguments.iter().cloned().enumerate().collect(),
                Operation::custom(predicate.clone(), [equality]),
            )
            .unwrap();
        let statement = pod2::middleware::Statement::Custom(
            predicate,
            arguments.into_iter().map(Into::into).collect(),
        );
        (builder.prove(&Prover {}).unwrap(), statement.hash())
    }

    struct ShrinkMeasurement {
        times: Vec<Duration>,
        compressed_bytes: usize,
    }

    /// Shrinks and compresses `pod` `RUNS` times, checking each compressed proof verifies.
    fn measure<OuterC: GenericConfig<D, F = F>>(
        build: &ShrunkMainPodBuild<OuterC>,
        pod: &pod2::frontend::MainPod,
    ) -> ShrinkMeasurement {
        let expected_public_inputs = public_inputs(
            pod.pod.statements_root(),
            pod.pod.vd_set().root(),
            pod.pod.is_main(),
        );
        let mut times = Vec::with_capacity(RUNS);
        let mut compressed_bytes = 0;
        for _ in 0..RUNS {
            let start = Instant::now();
            let compressed = shrink_compress_pod(build, pod.clone()).unwrap();
            times.push(start.elapsed());

            let mut bytes = Vec::new();
            bytes.write_compressed_proof(&compressed).unwrap();
            compressed_bytes = bytes.len();

            let decompressed = CompressedProofWithPublicInputs {
                proof: compressed,
                public_inputs: expected_public_inputs.clone(),
            }
            .decompress(
                &build.circuit_data.verifier_only.circuit_digest,
                &build.circuit_data.common,
            )
            .unwrap();
            build.circuit_data.verify(decompressed).unwrap();
        }
        times.sort();
        ShrinkMeasurement {
            times,
            compressed_bytes,
        }
    }

    #[test]
    #[ignore = "proves MainPods and shrinks them several times; takes minutes"]
    fn compares_shrink_configs() {
        let params = Params::default();
        let (pod, _) = main_pod(&params);
        let setup = ShrunkMainPodSetup::new(&params);

        let poseidon = setup.build().unwrap();
        let keccak = setup
            .build_with::<KeccakConfig>(keccak_shrink_config())
            .unwrap();
        let rows = [
            (
                "Poseidon, rate 1/8, PoW 16, 28 queries",
                poseidon.circuit_data.common.degree_bits(),
                measure(&poseidon, &pod),
            ),
            (
                "Keccak, rate 1/64, PoW 22, 13 queries",
                keccak.circuit_data.common.degree_bits(),
                measure(&keccak, &pod),
            ),
        ];

        println!(
            "| shrinker | degree bits | shrink time, median (min..max) of {RUNS} | compressed proof |"
        );
        println!("|---|---|---|---|");
        for (name, degree_bits, measurement) in rows {
            let times = &measurement.times;
            println!(
                "| {name} | {degree_bits} | {:.2?} ({:.2?}..{:.2?}) | {} bytes |",
                times[RUNS / 2],
                times[0],
                times[RUNS - 1],
                measurement.compressed_bytes
            );
        }
    }

    /// Writes into `$SHRINK_FIXTURES_DIR/<config>/` what a verifier of a compressed shrunk
    /// proof needs: `verifier.bin` (verifier data, pod2 gate serializer), `proof.bin` (the
    /// compressed proof with its public inputs), and `statement_hash.bin` and `vds_root.bin`
    /// (four little-endian u64 limbs each).
    fn write_fixture<OuterC: GenericConfig<D, F = F>>(
        directory: &std::path::Path,
        build: &ShrunkMainPodBuild<OuterC>,
        pod: &pod2::frontend::MainPod,
        statement_hash: pod2::middleware::Hash,
    ) {
        use plonky2::field::types::PrimeField64;
        use pod2::backends::plonky2::serialization::Pod2GateSerializer;
        let limbs = |hash: pod2::middleware::Hash| {
            hash.0
                .iter()
                .flat_map(|limb| limb.to_canonical_u64().to_le_bytes())
                .collect::<Vec<u8>>()
        };
        let public_inputs = public_inputs(
            pod.pod.statements_root(),
            pod.pod.vd_set().root(),
            pod.pod.is_main(),
        );
        let compressed = shrink_compress_pod(build, pod.clone()).unwrap();
        let proof = CompressedProofWithPublicInputs {
            proof: compressed,
            public_inputs,
        };
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(
            directory.join("verifier.bin"),
            build
                .circuit_data
                .verifier_data()
                .to_bytes(&Pod2GateSerializer)
                .unwrap(),
        )
        .unwrap();
        std::fs::write(directory.join("proof.bin"), proof.to_bytes()).unwrap();
        std::fs::write(directory.join("statement_hash.bin"), limbs(statement_hash)).unwrap();
        std::fs::write(
            directory.join("vds_root.bin"),
            limbs(pod.pod.vd_set().root()),
        )
        .unwrap();
    }

    #[test]
    #[ignore = "writes fixtures into SHRINK_FIXTURES_DIR"]
    fn writes_shrink_fixtures() {
        let directory = std::path::PathBuf::from(
            std::env::var("SHRINK_FIXTURES_DIR").expect("SHRINK_FIXTURES_DIR is unset"),
        );
        let params = Params::default();
        let (pod, statement_hash) = main_pod(&params);
        let setup = ShrunkMainPodSetup::new(&params);
        write_fixture(
            &directory.join("poseidon"),
            &setup.build().unwrap(),
            &pod,
            statement_hash,
        );
        write_fixture(
            &directory.join("small-keccak"),
            &setup
                .build_with::<KeccakConfig>(keccak_shrink_config())
                .unwrap(),
            &pod,
            statement_hash,
        );
    }
}
