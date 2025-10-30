/// An example of how merkle trees can be utilised in `arkworks` circuits without any merkle tree specific gadgets.
/// How this example works:
/// - A (very crude) merkle tree is constructed
///     - In this case, each node further up the tree can be calculated as the sum two sibling nodes below it.
///     - "Hashes" are simply calculated by adding the leaf values to each other. Not really much more to it.
/// - The circuit is set up and the required inputs are put into the circuit
/// - The circuit is then used to prove the merkle tree is correct and can be verified
/// - The proof can then be used to quickly verify merkle tree membership on-chain through a Rust smart contract, or using
///   similar software if the smart contract program is not in Rust.
///
/// SAFETY:
/// DO NOT use this example anywhere near production! This example contains a very crude pseudo-hashing function for the purpose of understanding
/// how this example works. In real production scenarios, you would typically use something like a Poseidon hash function.
use ark_bls12_377::{Bls12_377, Fr};
use ark_ff::PrimeField;
use ark_groth16::Groth16;
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::select::CondSelectGadget;
use ark_r1cs_std::{fields::fp::FpVar, prelude::Boolean};
use ark_relations::r1cs::{ConstraintSynthesizer, SynthesisError};
use ark_snark::SNARK;
use rand::thread_rng;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = thread_rng();

    let empty_circuit = BasicMerkleCircuit {
        leaf: None,
        path: None,
        directions: None,
        root: None,
        depth: 2,
    };

    let (pk, vk) = Groth16::<Bls12_377>::circuit_specific_setup(empty_circuit, &mut rng)?;

    let leaf0 = Fr::from(100);
    let leaf1 = Fr::from(200);
    let leaf2 = Fr::from(300);
    let leaf3 = Fr::from(400);

    let h01 = leaf0 + leaf1;
    let h23 = leaf2 + leaf3;
    let root = h01 + h23;

    let proving_circuit = BasicMerkleCircuit {
        leaf: Some(leaf1),
        path: Some(vec![leaf0, h23]),
        directions: Some(vec![false, true]),
        root: Some(root),
        depth: 2,
    };

    let proof = Groth16::<Bls12_377>::prove(&pk, proving_circuit, &mut rng)?;

    let is_valid = Groth16::<Bls12_377>::verify(&vk, &[root], &proof)?;
    println!("Merkle proof valid: {is_valid}");

    Ok(())
}

/// Creates a (theoretical) random hash.
/// Not to be used outside of example purposes. This obviously does not constitute what a realistic hashing function would look like.
fn conditional_hash<F>(
    a: &FpVar<F>,
    b: &FpVar<F>,
    is_a_left: &Boolean<F>,
) -> Result<FpVar<F>, SynthesisError>
where
    F: PrimeField,
{
    let left = FpVar::conditionally_select(is_a_left, a, b)?;
    let right = FpVar::conditionally_select(is_a_left, b, a)?;

    let hash = &left + &right;

    Ok(hash)
}

struct BasicMerkleCircuit<F>
where
    F: PrimeField,
{
    /// The current leaf value (that we want to verify).
    leaf: Option<F>,
    /// The path to be taken. This starts by visiting the sibling node, then travelling up the tree.
    path: Option<Vec<F>>,
    /// Whether or not the path should go left or right (using boolean).
    directions: Option<Vec<bool>>,
    /// The root. This would typically be provided as a public variable, since the tree root needs to be stored *somewhere*.
    root: Option<F>,
    /// How deep the tree is.
    depth: usize,
}

impl<F> ConstraintSynthesizer<F> for BasicMerkleCircuit<F>
where
    F: PrimeField,
{
    fn generate_constraints(
        self,
        cs: ark_relations::r1cs::ConstraintSystemRef<F>,
    ) -> ark_relations::r1cs::Result<()> {
        let mut current = FpVar::new_witness(cs.clone(), || {
            self.leaf.ok_or(SynthesisError::AssignmentMissing)
        })?;

        let path = self.path.unwrap_or_else(|| vec![F::zero(); self.depth]);
        let directions = self.directions.unwrap_or_else(|| vec![false; self.depth]);

        for i in 0..self.depth {
            let sibling = FpVar::new_witness(cs.clone(), || Ok(path[i]))?;
            let is_left = Boolean::new_witness(cs.clone(), || Ok(directions[i]))?;

            current = conditional_hash(&current, &sibling, &is_left)?;
        }

        let root = FpVar::new_input(cs.clone(), || {
            self.root.ok_or(SynthesisError::AssignmentMissing)
        })?;

        current.enforce_equal(&root)?;

        Ok(())
    }
}
