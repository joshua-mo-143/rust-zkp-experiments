//! This example shows how you can set up a circuit that checks two inputs add together equals the provided expected output.
//! The UInt8 type automatically does bit decomposition under the hood, so it is unnecessary for us to do it manually.
//! Additionally
//! The `fn main` uses the BLS12_377 curve, for which the primary feature is that both the scalar field and the base field are highly 2-adic.
//!
//!
//! This example also uses the Groth16 proving system.
use std::marker::PhantomData;

use ark_bls12_377::{Bls12_377, Fr};
use ark_ff::PrimeField;
use ark_groth16::Groth16;
use ark_r1cs_std::uint8::UInt8;
use ark_r1cs_std::{alloc::AllocVar, eq::EqGadget, fields::fp::FpVar};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_snark::SNARK;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = rand::thread_rng();
    let empty_circuit = SimpleCircuit::<Fr> {
        input1: None,
        input2: None,
        expected: None,
        _ty: PhantomData,
    };

    let (pk, vk) = Groth16::<Bls12_377>::circuit_specific_setup(empty_circuit, &mut rng)?;

    let circuit = SimpleCircuit::<Fr> {
        input1: Some(5),
        input2: Some(7),
        expected: Some(Fr::from(12u32)),
        _ty: PhantomData,
    };

    test_circuit(5, 7, 13u32.into());

    let proof = Groth16::<Bls12_377>::prove(&pk, circuit, &mut rng)?;
    let public_inputs = vec![Fr::from(12u32)];
    let is_valid = Groth16::<Bls12_377>::verify(&vk, &public_inputs, &proof)?;

    println!("Proof valid: {}", is_valid);

    Ok(())
}
fn test_circuit(input1: u8, input2: u8, expected: Fr) {
    let circuit = SimpleCircuit::<Fr> {
        input1: Some(input1),
        input2: Some(input2),
        expected: Some(expected),
        _ty: PhantomData,
    };

    let cs = ConstraintSystem::<Fr>::new_ref();

    if let Err(e) = circuit.generate_constraints(cs.clone()) {
        println!("❌ Constraint generation failed: {}", e);
        return;
    }

    match cs.is_satisfied() {
        Ok(true) => {
            println!("✅ Constraints satisfied");
            println!("   Number of constraints: {}", cs.num_constraints());
        }
        Ok(false) => {
            println!("❌ Constraints NOT satisfied");
            println!("   Number of constraints: {}", cs.num_constraints());

            // This tells you which constraint failed
            match cs.which_is_unsatisfied().unwrap() {
                Some(name) => println!("   Failed constraint: {}", name),
                None => println!("   (Unable to determine which constraint failed)"),
            }
        }
        Err(e) => println!("❌ Error checking satisfaction: {}", e),
    }
}

struct SimpleCircuit<F>
where
    F: PrimeField,
{
    input1: Option<u8>,
    input2: Option<u8>,
    expected: Option<F>,
    _ty: PhantomData<F>,
}

impl<F> ConstraintSynthesizer<F> for SimpleCircuit<F>
where
    F: PrimeField,
{
    fn generate_constraints(
        self,
        cs: ark_relations::r1cs::ConstraintSystemRef<F>,
    ) -> ark_relations::r1cs::Result<()> {
        let input1_var = UInt8::new_witness(cs.clone(), || {
            self.input1
                .ok_or(ark_relations::r1cs::SynthesisError::AssignmentMissing)
        })?
        .to_fp()?;

        let input2_var = UInt8::new_witness(cs.clone(), || {
            self.input2
                .ok_or(ark_relations::r1cs::SynthesisError::AssignmentMissing)
        })?
        .to_fp()?;

        let expected_var = FpVar::new_input(ark_relations::ns!(cs, "expected"), || {
            self.expected
                .ok_or(ark_relations::r1cs::SynthesisError::AssignmentMissing)
        })?;

        let sum = input1_var + input2_var;
        expected_var.enforce_equal(&sum)?;

        Ok(())
    }
}
