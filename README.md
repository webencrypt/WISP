# WISP: Wide-State & Inherently Shallow Permutation

Reference implementation and analytical scripts for **WISP Hash**, an arithmetization-friendly hash function designed for Zero-Knowledge Proofs (ZKPs) and MPC-in-the-Head (MPCitH) post-quantum signatures.

## Variants

| Variant | Field | State | S-box | Linear Layer | Rounds |
|---------|-------|-------|-------|--------------|--------|
| **WISP-p** | $\mathbb{F}_{2130706433}$ (31-bit NTT-friendly prime) | $N=64$ | $x^3$ | Walsh-Hadamard butterfly | $R=5$ |
| **WISP-8** | $\mathrm{GF}(256)$ | $N=64$ bytes | AES S-box (Half-State) | Walsh-Hadamard butterfly | $R=4$ |

## Directory Structure

```text
.
├── CMakeLists.txt              # Build configuration
├── README.md
├── figures/
│   └── wisp_round.pdf          # Round structure figure (referenced by paper)
├── include/                    # Header files
│   ├── config.h                # Parameter sets (A/B/C: R=7/6/5)
│   ├── wisp_p.h                # WISP-p core API
│   ├── wisp_p_arith.h          # Permutation, sponge, butterfly API
│   ├── ntt.h                   # Montgomery arithmetic, cube S-box, NTT
│   ├── mds_matrix.h            # Cauchy MDS (ablation baseline) + round constants
│   ├── aes_core.h              # AES-NI key infrastructure
│   ├── aes_hash.h              # AES-NI sponge hash
│   ├── aes_prg.h               # AES-128 CTR PRG
│   ├── ggm.h                   # GGM tree expansion
│   └── wisp_8.h                # WISP-8 Half-State SPN API
├── src/                        # Core library source
│   ├── wisp_p.c                # WISP-p evaluation
│   ├── wisp_p_arith.c          # WH butterfly, cube-map S-box, sponge
│   ├── ntt.c                   # AVX2 Montgomery arithmetic, batch cubing
│   ├── aes_core.c              # AES key expansion
│   ├── aes_hash.c              # AES-NI sponge hash
│   ├── aes_prg.c               # AES-128 CTR PRG
│   ├── ggm.c                   # 8-way parallel GGM tree
│   └── wisp_8.c                # WISP-8 Half-State + Full SPN
├── bench/                      # Performance benchmarks
│   ├── bench_sign.c            # WISP-p latency and sponge throughput
│   ├── bench_compare.c         # Multi-design comparison
│   ├── bench_gf256.c           # WISP-8 Half-State benchmark
│   ├── bench_merkle.c          # Merkle tree throughput
│   └── test_vectors.c          # Sponge known-answer test (KAT)
├── tests/                      # Correctness tests
│   ├── test_functional.c       # End-to-end verification
│   └── test_avalanche.c        # Statistical avalanche effect
├── scripts/                    # Security analysis scripts
│   ├── algebraic_bounds.py     # 4-model Gröbner basis analysis
│   ├── gf256_bounds.py         # GF(256) algebraic and statistical bounds
│   ├── milp_halfstate_sbox.py  # MILP active S-box proof (Half-State)
│   ├── wisp8_active_sboxes.py  # Full SPN wide-trail analysis
│   ├── wisp8_halfstate_sboxes.py # Half-State greedy model
│   ├── competitor_comparison.py  # AFH design comparison table
│   ├── proof_size_estimate.py  # STARK/FRI proof size estimation
│   ├── arithmetization_costs.py # ZKP constraint cost comparison
│   ├── mpc_eval.py             # MPCitH signature size comparison
│   ├── generate_mds.py         # Cauchy MDS matrix generation
│   ├── generate_mds_header.py  # Generate mds_matrix.h with SHAKE256 constants
│   ├── generate_diagrams.py    # Paper figures
│   └── semiregularity_experiment.sage # Gröbner basis semi-regularity validation
└── plonky2_bench/              # Plonky2 circuit constraint cost benchmark (Rust)
    ├── Cargo.toml
    ├── Cargo.lock
    └── src/main.rs
```

## Prerequisites

- CPU with **AVX2** and **AES-NI** support (Intel Skylake+, AMD Ryzen+)
- **Linux** or **WSL2**
- **CMake** >= 3.10
- **GCC** or **Clang** (with `-mavx2 -maes`)
- **Python 3** with `pulp`: `pip3 install pulp`
- **matplotlib** (optional): `pip3 install matplotlib`
- **SageMath** (optional): for `semiregularity_experiment.sage`
- **Rust/Cargo** (optional): for `plonky2_bench/`

## Building

```bash
mkdir build && cd build
cmake ..
make -j$(nproc)
```

Parameter set selection:
```bash
cmake .. -DSET=A   # Conservative (R=7)
cmake .. -DSET=B   # Recommended  (R=6)
cmake .. -DSET=C   # Performance  (R=5, default)
```

## Reproducing Paper Results

### Performance Benchmarks
```bash
cd build
./wisp_compare       # Multi-design latency comparison (Table 3)
./wisp_bench         # WISP-p core latency and sponge throughput
./wisp_gf256         # WISP-8 Half-State benchmark
./wisp_merkle        # Merkle tree construction throughput
```

### Correctness Tests
```bash
./wisp_test          # Functional verification + KAT
./test_vectors       # Sponge test vector (Appendix D)
./wisp_avalanche     # Statistical avalanche effect
```

### Security Analysis
```bash
python3 scripts/algebraic_bounds.py        # 4-model Gröbner basis analysis
python3 scripts/gf256_bounds.py            # GF(256) algebraic bounds
python3 scripts/milp_halfstate_sbox.py     # MILP active S-box proof
python3 scripts/wisp8_active_sboxes.py     # Full SPN wide-trail analysis
python3 scripts/wisp8_halfstate_sboxes.py  # Half-State greedy model
python3 scripts/competitor_comparison.py   # AFH design comparison table
python3 scripts/proof_size_estimate.py     # STARK/FRI proof size estimation
```

### Plonky2 Constraint Benchmark (Optional)
```bash
cd plonky2_bench
cargo run --release
```

## License

This artifact is provided for peer review and open-source cryptographic research.
