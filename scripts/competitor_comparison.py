"""
Comprehensive AFH Design Comparison: WISP vs Poseidon vs Anemoi vs Tip5 vs Monolith

Computes theoretical ZKP metrics for all major arithmetization-friendly hash designs
at 128-bit security level. Data for paper Table in Related Work / Evaluation section.

References:
  Poseidon:  Grassi et al., USENIX Security 2021
  Anemoi:    Bouvier et al., CRYPTO 2023
  Tip5:      Polygon team, 2023 (designed for STARK/Goldilocks)
  Monolith:  Grassi et al., CCS 2024
  Griffin:   Grassi et al., EUROCRYPT 2023 (broken at reduced rounds)
"""
import math

print("=" * 90)
print("  Comprehensive AFH Design Comparison (128-bit Security)")
print("  All metrics computed for comparable state sizes and security levels")
print("=" * 90)

# ─────────────────────────────────────────────────────────────────────
# Design Parameters (128-bit security)
# ─────────────────────────────────────────────────────────────────────
# Each entry: (name, field_bits, N, R_full, R_partial, sbox_type,
#              sbox_degree, muls_per_sbox_r1cs, muls_per_sbox_custom,
#              linear_layer, linear_muls_per_round, rate, trace_depth)

designs = [
    {
        "name": "WISP-p Butterfly",
        "field": "F_p (31-bit)",
        "N": 64,
        "total_rounds": 5,
        "sbox": "x^{-1}",
        "sbox_deg": 2,
        "full_sboxes_per_round": 64,
        "partial_sboxes_per_round": 0,
        "R_full": 5,
        "R_partial": 0,
        "muls_per_sbox_r1cs": 2,
        "muls_per_sbox_custom": 2,
        "custom_gate_deg": 3,
        "linear": "WH butterfly",
        "linear_muls_per_round": 0,
        "rate": 32,
        "native_us": 3.10,
        "note": "Zero mul linear layer",
    },
    {
        "name": "Poseidon (N=64)",
        "field": "F_p (31-bit)",
        "N": 64,
        "total_rounds": 48,
        "sbox": "x^5",
        "sbox_deg": 5,
        "full_sboxes_per_round": 64,
        "partial_sboxes_per_round": 1,
        "R_full": 8,
        "R_partial": 40,
        "muls_per_sbox_r1cs": 2,
        "muls_per_sbox_custom": 1,
        "custom_gate_deg": 5,
        "linear": "Sparse MDS",
        "linear_muls_per_round": -1,
        "rate": 32,
        "native_us": 11.59,
        "note": "8F+40P, sparse partial",
    },
    {
        "name": "Poseidon (N=12)",
        "field": "F_p (256-bit)",
        "N": 12,
        "total_rounds": 65,
        "sbox": "x^5",
        "sbox_deg": 5,
        "full_sboxes_per_round": 12,
        "partial_sboxes_per_round": 1,
        "R_full": 8,
        "R_partial": 57,
        "muls_per_sbox_r1cs": 2,
        "muls_per_sbox_custom": 1,
        "custom_gate_deg": 5,
        "linear": "Sparse MDS",
        "linear_muls_per_round": -1,
        "rate": 4,
        "native_us": None,
        "note": "Standard config",
    },
    {
        "name": "Anemoi (N=2)",
        "field": "BN254 (256-bit)",
        "N": 2,
        "total_rounds": 14,
        "sbox": "Flystel (x^{1/5})",
        "sbox_deg": 2,
        "full_sboxes_per_round": 1,
        "partial_sboxes_per_round": 0,
        "R_full": 14,
        "R_partial": 0,
        "muls_per_sbox_r1cs": 3,
        "muls_per_sbox_custom": 2,
        "custom_gate_deg": 5,
        "linear": "MDS 2x2",
        "linear_muls_per_round": 4,
        "rate": 1,
        "native_us": None,
        "note": "Jive compress mode",
    },
    {
        "name": "Anemoi (N=4)",
        "field": "BN254 (256-bit)",
        "N": 4,
        "total_rounds": 12,
        "sbox": "Flystel (x^{1/5})",
        "sbox_deg": 2,
        "full_sboxes_per_round": 2,
        "partial_sboxes_per_round": 0,
        "R_full": 12,
        "R_partial": 0,
        "muls_per_sbox_r1cs": 3,
        "muls_per_sbox_custom": 2,
        "custom_gate_deg": 5,
        "linear": "MDS 4x4",
        "linear_muls_per_round": 16,
        "rate": 2,
        "native_us": None,
        "note": "Jive compress mode",
    },
    {
        "name": "Tip5 (N=16)",
        "field": "Goldilocks (64-bit)",
        "N": 16,
        "total_rounds": 5,
        "sbox": "Lookup + x^{1/3}",
        "sbox_deg": 7,
        "full_sboxes_per_round": 16,
        "partial_sboxes_per_round": 0,
        "R_full": 5,
        "R_partial": 0,
        "muls_per_sbox_r1cs": 4,
        "muls_per_sbox_custom": 1,
        "custom_gate_deg": 7,
        "linear": "MDS 16x16",
        "linear_muls_per_round": 256,
        "rate": 10,
        "native_us": None,
        "note": "Lookup-based, STARK-optimized",
    },
    {
        "name": "Monolith (N=16)",
        "field": "Goldilocks (64-bit)",
        "N": 16,
        "total_rounds": 6,
        "sbox": "Bars + x^{1/d}",
        "sbox_deg": 2,
        "full_sboxes_per_round": 16,
        "partial_sboxes_per_round": 0,
        "R_full": 6,
        "R_partial": 0,
        "muls_per_sbox_r1cs": 8,
        "muls_per_sbox_custom": 1,
        "custom_gate_deg": 8,
        "linear": "Concrete",
        "linear_muls_per_round": 256,
        "rate": 12,
        "native_us": None,
        "note": "Concrete mixing, 8-bit decomp S-box",
    },
    {
        "name": "Griffin (N=4)",
        "field": "BN254 (256-bit)",
        "N": 4,
        "total_rounds": 12,
        "sbox": "x^{1/5} + Horst",
        "sbox_deg": 2,
        "full_sboxes_per_round": 2,
        "partial_sboxes_per_round": 0,
        "R_full": 12,
        "R_partial": 0,
        "muls_per_sbox_r1cs": 3,
        "muls_per_sbox_custom": 2,
        "custom_gate_deg": 5,
        "linear": "MDS 4x4",
        "linear_muls_per_round": 16,
        "rate": 2,
        "native_us": None,
        "note": "CICO attack on 8/10 rounds",
    },
]

# ─────────────────────────────────────────────────────────────────────
# Compute derived metrics
# ─────────────────────────────────────────────────────────────────────
print("\n─── Table 1: Design Overview ───\n")

hdr = f"{'Design':<22} | {'Field':<18} | {'N':>3} | {'R':>3} | {'S-box':<18} | {'Linear':<14} | {'Rate':>4}"
print(hdr)
print("-" * len(hdr))
for d in designs:
    print(f"{d['name']:<22} | {d['field']:<18} | {d['N']:>3} | "
          f"{d['total_rounds']:>3} | {d['sbox']:<18} | {d['linear']:<14} | {d['rate']:>4}")

print("\n─── Table 2: ZKP Constraint Cost (R1CS) ───\n")

hdr2 = f"{'Design':<22} | {'Total S-box':>10} | {'R1CS gates':>10} | {'Gates/elem':>10} | {'Trace depth':>11} | {'Lin. muls':>10}"
print(hdr2)
print("-" * len(hdr2))

for d in designs:
    total_sbox = d["R_full"] * d["full_sboxes_per_round"] + d["R_partial"] * d["partial_sboxes_per_round"]
    total_gates = total_sbox * d["muls_per_sbox_r1cs"]
    gates_per_elem = total_gates / d["rate"] if d["rate"] > 0 else float('inf')
    trace = d["total_rounds"]

    lm = d["linear_muls_per_round"]
    if lm == 0:
        lin_str = "0 (zero!)"
    elif lm == -1:
        full_muls = d["R_full"] * d["N"] * d["N"]
        partial_muls = d["R_partial"] * 2 * d["N"]
        lin_str = f"{full_muls + partial_muls:,}"
    else:
        lin_str = f"{lm * d['total_rounds']:,}"

    print(f"{d['name']:<22} | {total_sbox:>10} | {total_gates:>10} | "
          f"{gates_per_elem:>10.1f} | {trace:>11} | {lin_str:>10}")

print("\n─── Table 3: Prover Efficiency (STARK-AIR model) ───\n")
print("  Prover cost ~ W * H * log2(H), where H = trace height (padded to 2^k)")
print()

hdr3 = f"{'Design':<22} | {'H (raw)':>7} | {'H (pad)':>7} | {'W':>4} | {'Prover cost':>14} | {'vs WISP-BF':>10}"
print(hdr3)
print("-" * len(hdr3))

def pad_pow2(n):
    return 1 << math.ceil(math.log2(max(n, 2)))

wisp_cost = None
for d in designs:
    h_raw = d["total_rounds"] + 1
    h_pad = pad_pow2(h_raw)
    w = 2 * d["N"]
    cost = w * h_pad * math.log2(h_pad)
    if d["name"] == "WISP-p Butterfly":
        wisp_cost = cost
    ratio = cost / wisp_cost if wisp_cost else 0
    print(f"{d['name']:<22} | {h_raw:>7} | {h_pad:>7} | {w:>4} | {cost:>14,.0f} | {ratio:>9.1f}x")

# ─────────────────────────────────────────────────────────────────────
# Key advantages summary
# ─────────────────────────────────────────────────────────────────────
print(f"""
─── WISP-p Butterfly: Unique Advantages Among AFH Designs ───

  1. ZERO multiplication gates in linear layer
     - WISP: Walsh-Hadamard butterfly, 0 muls (only add/sub)
     - All others: dense/sparse MDS with O(N^2) or O(N) scalar muls
     - This is unique among ALL published AFH designs.

  2. Lowest trace depth for wide-state design
     - WISP: 5 rounds (N=64)
     - Poseidon-64: 48 rounds (9.6x deeper)
     - Even Tip5 (N=16, 5 rounds) and Monolith (N=16, 6 rounds) use
       narrow states — WISP absorbs 32 elements/call vs their 10-12.

  3. Highest per-element gate efficiency (wide state + shallow)
     - WISP: 20.0 gates/elem (R1CS) at rate=32
     - Best competitor at similar rate: Poseidon-64 at 34.5 gates/elem

  4. Native CPU speed advantage
     - WISP: 3.10 us (WH butterfly + batch inversion, AVX2)
     - Poseidon-Sparse: 11.59 us (3.7x slower)
     - Enabled by O(N log N) butterfly vs O(N^2) MDS
""")

print("=" * 90)
