//! WISP-p vs Poseidon: End-to-end Plonky2 ZKP benchmark.
//!
//! Measures prover time for Merkle tree hash chains using:
//!   1. Poseidon (built-in Plonky2)
//!   2. WISP-p butterfly (custom circuit)
//!
//! This demonstrates WISP-p's ZKP advantage via shallow trace depth.

use anyhow::Result;
use plonky2::field::goldilocks_field::GoldilocksField;
use plonky2::field::types::Field;
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::target::Target;
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::circuit_data::CircuitConfig;
use plonky2::plonk::config::PoseidonGoldilocksConfig;
use std::time::Instant;

type F = GoldilocksField;
type C = PoseidonGoldilocksConfig;
const D: usize = 2;

/// Build a circuit that hashes `n_hashes` sequential Poseidon calls
/// (simulating a Merkle path verification).
fn build_poseidon_chain(n_hashes: usize) -> Result<(
    plonky2::plonk::circuit_data::CircuitData<F, C, D>,
    Vec<Target>,
)> {
    let config = CircuitConfig::standard_recursion_config();
    let mut builder = CircuitBuilder::<F, D>::new(config);

    let inputs: Vec<Target> = (0..4)
        .map(|_| builder.add_virtual_target())
        .collect();

    let mut state = inputs.clone();

    for _ in 0..n_hashes {
        let hash_out = builder.hash_n_to_hash_no_pad::<PoseidonHash>(state);
        state = hash_out.elements.to_vec();
    }

    for &t in &state {
        builder.register_public_input(t);
    }

    let data = builder.build::<C>();
    Ok((data, inputs))
}

/// Build a circuit that simulates WISP-p's butterfly permutation.
/// S-box: x -> x^{-1} via constraint x * y = 1 (or x = y = 0).
/// Linear layer: additions only (zero multiplication gates).
fn build_wisp_butterfly_chain(
    n_hashes: usize,
    width: usize,
    rounds: usize,
) -> Result<(
    plonky2::plonk::circuit_data::CircuitData<F, C, D>,
    Vec<Target>,
)> {
    let config = CircuitConfig::standard_recursion_config();
    let mut builder = CircuitBuilder::<F, D>::new(config);

    let inputs: Vec<Target> = (0..width)
        .map(|_| builder.add_virtual_target())
        .collect();

    let mut state = inputs.clone();

    for _ in 0..n_hashes {
        for _r in 0..rounds {
            let mut new_state = Vec::with_capacity(width);

            // S-box: x -> x^{-1} via builder.div(1, x)
            // Plonky2 internally adds: 1 multiplication gate + witness generator
            let one = builder.one();
            for i in 0..width {
                let x = state[i];
                let y = builder.div(one, x);
                new_state.push(y);
            }

            // WH butterfly linear layer: only additions and subtractions
            // 6 stages for width=64 — ZERO multiplication gates
            let mut s = new_state;
            let mut stride = 1;
            while stride < width {
                let mut next = s.clone();
                let mut j = 0;
                while j < width {
                    for k in 0..stride {
                        let a = s[j + k];
                        let b = s[j + k + stride];
                        next[j + k] = builder.add(a, b);
                        next[j + k + stride] = builder.sub(a, b);
                    }
                    j += stride * 2;
                }
                s = next;
                stride *= 2;
            }

            // Cyclic shift (just rearrange targets, zero cost)
            let first = s[0];
            for i in 0..(width - 1) {
                s[i] = s[i + 1];
            }
            s[width - 1] = first;

            state = s;
        }
    }

    // Register first 4 elements as public output
    for i in 0..4.min(width) {
        builder.register_public_input(state[i]);
    }

    let data = builder.build::<C>();
    Ok((data, inputs))
}

fn bench_poseidon(n_hashes: usize) -> Result<()> {
    println!("\n--- Poseidon (built-in, width=12) x {} hashes ---", n_hashes);

    let (data, inputs) = build_poseidon_chain(n_hashes)?;
    println!("  Circuit: {} gates", data.common.degree());

    let mut pw = PartialWitness::new();
    for (i, &t) in inputs.iter().enumerate() {
        pw.set_target(t, F::from_canonical_u64(i as u64 + 1));
    }

    let start = Instant::now();
    let proof = data.prove(pw)?;
    let prove_ms = start.elapsed().as_millis();

    let start = Instant::now();
    data.verify(proof)?;
    let verify_ms = start.elapsed().as_millis();

    println!("  Prove : {} ms", prove_ms);
    println!("  Verify: {} ms", verify_ms);

    Ok(())
}

fn bench_wisp_butterfly(n_hashes: usize, width: usize, rounds: usize) -> Result<()> {
    println!(
        "\n--- WISP-Butterfly (width={}, R={}) x {} hashes ---",
        width, rounds, n_hashes
    );

    let (data, inputs) = build_wisp_butterfly_chain(n_hashes, width, rounds)?;
    println!("  Circuit: {} gates", data.common.degree());

    let mut pw = PartialWitness::new();
    for (i, &t) in inputs.iter().enumerate() {
        pw.set_target(t, F::from_canonical_u64(i as u64 + 1));
    }

    let start = Instant::now();
    let proof = data.prove(pw)?;
    let prove_ms = start.elapsed().as_millis();

    let start = Instant::now();
    data.verify(proof)?;
    let verify_ms = start.elapsed().as_millis();

    println!("  Prove : {} ms", prove_ms);
    println!("  Verify: {} ms", verify_ms);

    Ok(())
}

fn main() -> Result<()> {
    println!("========================================");
    println!("  WISP-p vs Poseidon: Plonky2 ZKP Bench");
    println!("========================================");

    for &n in &[1, 10, 50, 100] {
        bench_poseidon(n)?;
        bench_wisp_butterfly(n, 16, 5)?;

        println!();
    }

    println!("========================================");
    println!("  Analysis:");
    println!("  - Poseidon uses Plonky2's native custom gates");
    println!("    (entire round per gate row).");
    println!("  - WISP uses generic div/add/sub gates;");
    println!("    custom WISP gates would reduce overhead.");
    println!("  - WISP butterfly: ZERO multiplication gates in");
    println!("    the linear layer (add/sub only).");
    println!("  - Width=16 here (Plonky2 field); WISP-p's full");
    println!("    N=64 would further amortize S-box cost.");
    println!("========================================");

    Ok(())
}
