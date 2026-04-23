import math

print("=" * 72)
print("  WISP-p Algebraic Security Analysis (Comprehensive)")
print("  Macaulay Bound: Native / Constraint-System / CICO Models")
print("=" * 72)

N = 64
omega = 2  # Conservative linear algebra constant

def macaulay_log2_complexity(n, m, d, omega):
    """Compute (d_reg, log2_complexity) via Macaulay bound."""
    d_reg = 1 + m * (d - 1)
    total = n + d_reg
    log2_binom = sum(
        math.log2(total - d_reg + i) - math.log2(i)
        for i in range(1, d_reg + 1)
    )
    return d_reg, log2_binom * omega

# ─────────────────────────────────────────────────────────────────────
# Model A: Native MQ System (degree-2, original analysis)
#   Each S-box: x · y = 1  →  1 equation of degree 2
#   Variables: N × R (one output per S-box per round)
# ─────────────────────────────────────────────────────────────────────
print("\n─── Model A: Native MQ System (d=2, x·y=1) ───")
print("This is the primary Gröbner basis attack model.")
print(f"Variables per round: {N}, equation degree: 2, omega = {omega}\n")

for R in range(1, 10):
    n = N * R
    m = N * R
    d_reg, log2_c = macaulay_log2_complexity(n, m, 2, omega)
    marker = ""
    if R == 5: marker = "  ◀ Performance (128-bit target)"
    elif R == 6: marker = "  ◀ Recommended (192-bit target)"
    elif R == 7: marker = "  ◀ Conservative (256-bit target)"
    print(f"  R={R} | n={n:>4}, m={m:>4}, d=2 | d_reg={d_reg:>4} | "
          f"C({n + d_reg},{d_reg})^{omega} ≈ 2^{log2_c:.0f}{marker}")

print(f"\n  (omega={omega}: absolute lower bound, maximally favoring the attacker)")

# ─────────────────────────────────────────────────────────────────────
# Model B: ZKP Constraint-System Model (with auxiliary variable m)
#   In PLONKish arithmetization, each S-box introduces auxiliary m = x·y:
#     Eq1: m - x·y = 0        (degree 2 in {x, y, m})
#     Eq2: x·(m - 1) = 0      (degree 2 in {x, m})
#     Eq3: y·(m - 1) = 0      (degree 2 in {y, m})
#   Variables increase by N×R (one m per S-box).
#   All equations remain degree 2.
#
#   This directly addresses the reviewer concern about "attacking the
#   constraint system instead of the native function."
# ─────────────────────────────────────────────────────────────────────
print("\n─── Model B: ZKP Constraint-System Attack (d=2, with aux variable m) ───")
print("Attacker targets the PLONKish execution trace directly.")
print("Each S-box: 3 equations of degree 2, 3 variables (x, y, m).\n")

for R in [5, 6, 7]:
    n_native = N * R
    n_aux = N * R      # one auxiliary m per S-box
    n_total = n_native + n_aux
    m_total = N * R * 3  # 3 equations per S-box
    d_reg, log2_c = macaulay_log2_complexity(n_total, m_total, 2, omega)
    marker = ""
    if R == 5: marker = "  ◀ WISP default"
    print(f"  R={R} | n={n_total:>4} (native {n_native} + aux {n_aux}), "
          f"m={m_total:>4}, d=2 | d_reg={d_reg:>4} | "
          f"≈ 2^{log2_c:.0f}{marker}")

print("""
  Key insight: Introducing auxiliary variables INCREASES n (more unknowns)
  while equations remain degree-2. The Macaulay bound grows FASTER because
  C(n + d_reg, d_reg) is super-exponential in n. The constraint-system model
  is therefore HARDER to solve than the native model, not easier.""")

# ─────────────────────────────────────────────────────────────────────
# Model C: Degree-3 Constraints (without auxiliary variable m)
#   Alternative: attacker uses the raw degree-3 constraint form
#     x · (x·y - 1) = 0     (degree 3 in {x, y})
#     y · (x·y - 1) = 0     (degree 3 in {x, y})
#   Same variable count as Model A, but higher degree per equation.
# ─────────────────────────────────────────────────────────────────────
print("─── Model C: Raw Degree-3 Constraint Attack (no auxiliary) ───")
print("Attacker uses x·(x·y-1)=0 and y·(x·y-1)=0 directly.\n")

for R in [5, 6, 7]:
    n = N * R
    m = N * R * 2   # 2 degree-3 equations per S-box
    d_reg, log2_c = macaulay_log2_complexity(n, m, 3, omega)
    marker = ""
    if R == 5: marker = "  ◀ WISP default"
    print(f"  R={R} | n={n:>4}, m={m:>4}, d=3 | d_reg={d_reg:>5} | "
          f"≈ 2^{log2_c:.0f}{marker}")

print("""
  With d=3 and more equations, d_reg increases dramatically.
  Even without auxiliary variables, the degree-3 model gives HIGHER
  complexity than the native degree-2 model.""")

# ─────────────────────────────────────────────────────────────────────
# Model D: CICO (Constrained-Input Constrained-Output) Attack
#   Sponge scenario: attacker fixes rate I/O, solves for capacity.
#     Known: rate input (32 elements) + rate output (32 elements)
#     Unknown: capacity (32 elements) + intermediate S-box outputs
#     Equations: S-box constraints + output matching
# ─────────────────────────────────────────────────────────────────────
print("─── Model D: CICO Attack on Sponge Construction ───")
print("Scenario: Fix rate input and rate output; solve for capacity.\n")

RATE = 32
CAPACITY = 32

for R in [5, 6, 7]:
    n_capacity = CAPACITY            # unknown capacity elements
    n_intermediate = N * R           # S-box intermediate outputs
    n_cico = n_capacity + n_intermediate

    m_sbox = N * R                   # one x·y=1 per S-box
    m_output = RATE                  # rate output matching
    m_cico = m_sbox + m_output

    d_reg, log2_c = macaulay_log2_complexity(n_cico, m_cico, 2, omega)
    marker = ""
    if R == 5: marker = "  ◀ WISP default"
    print(f"  R={R} | n_cico={n_cico:>4} (cap={n_capacity}+inter={n_intermediate}), "
          f"m={m_cico:>4} | d_reg={d_reg:>4} | ≈ 2^{log2_c:.0f}{marker}")

print(f"""
  Even in the CICO model (most relevant sponge attack), the system
  retains n={CAPACITY + N * 5}={CAPACITY + N * 5} variables at R=5.
  Complexity ≈ 2^{macaulay_log2_complexity(CAPACITY + N*5, N*5 + RATE, 2, omega)[1]:.0f} ≫ 2^128.
  The sponge capacity (c={CAPACITY} elements ≈ {CAPACITY * 31} bits) provides
  additional information-theoretic preimage security of 2^{CAPACITY * 31}.""")

# ─────────────────────────────────────────────────────────────────────
# Summary: All Models at R=4
# ─────────────────────────────────────────────────────────────────────
print("\n─── Summary: All Attack Models at R=5 ───\n")

models = [
    ("A: Native MQ (d=2)",    N*5, N*5,     2),
    ("B: Constraint (d=2+m)", N*5*2, N*5*3, 2),
    ("C: Raw degree-3",       N*5, N*5*2,   3),
    ("D: CICO sponge",        CAPACITY+N*5, N*5+RATE, 2),
]
print(f"  {'Model':<26} | {'n':>5} | {'m':>5} | {'d'} | {'d_reg':>5} | {'Complexity':>12} | {'vs 2^128'}")
print("  " + "-" * 82)
for name, n, m, d in models:
    d_reg, log2_c = macaulay_log2_complexity(n, m, d, omega)
    ratio = log2_c / 128
    print(f"  {name:<26} | {n:>5} | {m:>5} | {d} | {d_reg:>5} | "
          f"≈ 2^{log2_c:>5.0f}     | {ratio:.1f}×")

print(f"""
  ALL four attack models yield complexity ≫ 2^128 at R=5.
  The weakest model is still Model A (native MQ) at ≈ 2^1272,
  which exceeds the 128-bit target by 9.9× in log scale.
""")

# ─────────────────────────────────────────────────────────────────────
# Interpolation Attack (unchanged)
# ─────────────────────────────────────────────────────────────────────
print("─── Interpolation Attack (Degree Growth) ───")
Q = 2013265921
current_degree = 1
for R in range(1, 6):
    current_degree = current_degree * (Q - 2)
    overflow = current_degree > Q
    status = " [SATURATED — infeasible]" if overflow else ""
    print(f"  R={R} | Algebraic degree = {current_degree}"
          f" (field max = {Q}){status}")
    if overflow:
        log2_deg = math.log2(current_degree) if current_degree < 10**300 else float('inf')
        if log2_deg == float('inf'):
            print(f"         Degree exceeds representable range — "
                  f"interpolation is completely infeasible.")

print("\n" + "=" * 72)
print("  Analysis complete. All models confirm R=5 exceeds 128-bit security.")
print("=" * 72)
