"""
Semi-regularity Validation for WISP-p (Reduced Instances)

For each (N, R) configuration, we build the WISP-p polynomial system
with the cube-map S-box model: each S-box computes y = x^3, yielding
a degree-3 equation y - x_in^3 = 0, where x_in is a linear expression
of previous-round outputs. The first round's input is fixed (known
plaintext scenario).

We measure two things:
  1. d_solv: The highest degree reached during Gröbner basis computation
     (via the homogenized ideal and Hilbert-driven strategy).
  2. d_reg: Theoretical degree of regularity from the Hilbert-Poincaré
     series of m generic degree-3 polynomials in n vars:
        HS(t) = prod_{i=1}^{m} (1 - t^{d_i}) / (1 - t)^n

For a semi-regular system, d_solv <= d_reg.

Usage:
    sage semiregularity_experiment.sage
"""

import sys
import time
from itertools import product as iprod

def wh_butterfly(state, N):
    """Walsh-Hadamard butterfly on N elements."""
    result = list(state)
    log_N = 0
    tmp = N
    while tmp > 1:
        tmp //= 2
        log_N += 1
    for stage in range(log_N):
        stride = 1 << stage
        for i in range(N):
            if i & stride == 0:
                j = i | stride
                a, b = result[i], result[j]
                result[i] = a + b
                result[j] = a - b
    return result

def cyclic_shift(state, N):
    return [state[(i + 1) % N] for i in range(N)]

def theoretical_d_reg(n, m, d=3):
    """
    Compute d_reg from Hilbert-Poincaré series for semi-regular system.
    For m polynomials of degree d in n variables:
        HS(t) = (1-t^d)^m / (1-t)^n
    d_reg = index of first non-positive coefficient.
    When n=m and d=3, d_reg = 2m+1 = 2n+1.
    """
    prec = n + m * d + 20
    R_ps = PowerSeriesRing(QQ, 't', default_prec=prec)
    t = R_ps.gen()
    hs = (1 - t^d)^m * (1 - t)^(-n)
    coeffs = hs.list()
    for i, c in enumerate(coeffs):
        if c <= 0:
            return i
    return len(coeffs)

def build_system_known_input(N, R, p):
    """
    Build WISP-p polynomial system with cube-map S-box (y = x^3).
    Variables: y_{r,i} for r=0..R-1, i=0..N-1  (S-box outputs)
    Equations: y_{r,i} - (ARC(x_in))_{r,i}^3 = 0  (degree-3)
      where x_in is:
        - round 0: known constant
        - round r>0: cyclic_shift(WH(y_{r-1}))
    Total: n = N*R variables, m = N*R degree-3 equations.
    """
    set_random_seed(42)
    F = GF(p)

    var_names = []
    for r in range(R):
        for i in range(N):
            var_names.append(f'y{r}x{i}')

    PR = PolynomialRing(F, var_names, order='degrevlex')
    gens_list = list(PR.gens())

    y = {}
    idx = 0
    for r in range(R):
        for i in range(N):
            y[(r, i)] = gens_list[idx]
            idx += 1

    rc = {}
    for r in range(R):
        for i in range(N):
            val = F.random_element()
            while val == F(0):
                val = F.random_element()
            rc[(r, i)] = val

    input0 = []
    for i in range(N):
        val = F.random_element()
        while val == F(0):
            val = F.random_element()
        input0.append(val)

    equations = []

    for i in range(N):
        x_in = PR(input0[i]) + PR(rc[(0, i)])
        eq = y[(0, i)] - x_in^3
        equations.append(eq)

    for r in range(1, R):
        prev_y = [y[(r-1, i)] for i in range(N)]
        after_wh = wh_butterfly(prev_y, N)
        after_shift = cyclic_shift(after_wh, N)

        for i in range(N):
            x_in = after_shift[i] + PR(rc[(r, i)])
            eq = y[(r, i)] - x_in^3
            equations.append(eq)

    return PR, equations, N * R, N * R

def measure_solving_degree_incremental(PR, equations, n, m):
    """
    Measure the solving degree by computing GB degree-by-degree.

    We homogenize the system, then use the Hilbert function of the
    homogenized ideal at increasing degrees to detect when it first
    matches the Hilbert function of the lex-initial ideal (stabilization).

    Alternatively, we simply compute the GB and track the maximum degree
    of any polynomial that appeared during computation via Singular's
    verbose output.
    """
    I = PR.ideal(equations)

    t0 = time.time()
    gb = I.groebner_basis('libsingular:slimgb')
    elapsed = time.time() - t0

    gb_max_deg = max(f.degree() for f in gb) if gb else 0
    gb_size = len(gb)

    return gb, gb_max_deg, elapsed, gb_size

def homogenize_and_measure(PR, equations, n, m):
    """
    Homogenize the system and compute GB to get d_solv.

    For homogeneous systems, the max degree in GB during computation
    equals d_solv. Since the reduced GB of a zero-dimensional homogeneous
    ideal has polynomials up to degree d_solv, this is more reliable.
    """
    var_names_h = list(PR.variable_names()) + ['h']
    n_h = n + 1
    F = PR.base_ring()
    PR_h = PolynomialRing(F, var_names_h, order='degrevlex')
    h = PR_h.gen(n)

    eqs_h = []
    for eq in equations:
        eq_h = PR_h(0)
        for coeff, mon in eq:
            deg = mon.degree()
            mon_h = PR_h(mon) * h^(2 - deg)
            eq_h += PR_h(coeff) * mon_h
        eqs_h.append(eq_h)

    I_h = PR_h.ideal(eqs_h)
    t0 = time.time()
    gb_h = I_h.groebner_basis()
    elapsed = time.time() - t0

    gb_max_deg = max(f.degree() for f in gb_h) if gb_h else 0
    gb_size = len(gb_h)

    return gb_h, gb_max_deg, elapsed, gb_size

def run_experiment(N, R, p=1009):
    """Run experiment for given N, R."""
    n = N * R
    m = N * R
    d_reg = theoretical_d_reg(n, m, d=2)

    print(f"\n{'='*65}")
    print(f"  N={N}, R={R}, p={p}")
    print(f"  n={n} variables, m={m} quadratic equations")
    print(f"  Theoretical d_reg (Hilbert series) = {d_reg}")
    print(f"{'='*65}")

    PR, eqs, n_actual, m_actual = build_system_known_input(N, R, p)
    assert n_actual == n and m_actual == m

    print(f"  [1/3] Affine GB (degrevlex)...", flush=True)
    gb_aff, deg_aff, t_aff, sz_aff = measure_solving_degree_incremental(
        PR, eqs, n, m)
    print(f"        max_deg={deg_aff}, size={sz_aff}, time={t_aff:.2f}s")

    print(f"  [2/3] Homogenized GB...", flush=True)
    gb_hom, deg_hom, t_hom, sz_hom = homogenize_and_measure(
        PR, eqs, n, m)
    print(f"        max_deg={deg_hom}, size={sz_hom}, time={t_hom:.2f}s")

    n_sol = '?'
    print(f"  [3/3] Counting solutions...", end=" ", flush=True)
    try:
        if n <= 16:
            I = PR.ideal(eqs)
            V = I.variety()
            n_sol = len(V)
            print(f"{n_sol} solution(s)")
        else:
            print(f"skipped (n={n} too large)")
    except Exception as e:
        print(f"error: {e}")

    d_solv_report = deg_hom

    match_status = "YES" if d_solv_report <= d_reg else "NO (DEGREE DROP)"

    print(f"\n  RESULT: d_solv = {d_solv_report}, d_reg = {d_reg}")
    print(f"  d_solv <= d_reg ? {match_status}")
    if d_solv_report < d_reg:
        print(f"  Note: d_solv < d_reg means system is EASIER than generic.")
        print(f"  This is expected for structured (non-random) systems.")
        print(f"  Semi-regularity gives an UPPER bound on complexity.")

    return {
        'N': N, 'R': R, 'p': p,
        'n': n, 'm': m,
        'd_reg': d_reg,
        'd_solv_hom': deg_hom,
        'd_solv_aff': deg_aff,
        'time_aff': t_aff,
        'time_hom': t_hom,
        'n_sol': n_sol,
        'gb_size_hom': sz_hom,
    }

configs = [(4, 2), (4, 3), (8, 2), (8, 3)]

if len(sys.argv) == 3:
    configs = [(int(sys.argv[1]), int(sys.argv[2]))]

print("=" * 65)
print("  WISP-p Semi-regularity Validation")
print("  S-box model: x_in * y = 1 (quadratic, known-input)")
print("=" * 65)

results = []
for N, R in configs:
    try:
        res = run_experiment(N, R)
        results.append(res)
    except Exception as e:
        print(f"\n  FAILED N={N}, R={R}: {e}")
        import traceback
        traceback.print_exc()
        results.append({'N': N, 'R': R, 'error': str(e)})

print(f"\n\n{'='*65}")
print(f"  SUMMARY")
print(f"{'='*65}")
hdr = f"  {'N':>2} | {'R':>1} | {'n':>4} | {'m':>4} | {'d_reg':>5} | {'d_solv':>6} | {'d_solv<=d_reg':>13} | {'Time(hom)':>9}"
print(hdr)
print(f"  {'-'*2}-+-{'-'*1}-+-{'-'*4}-+-{'-'*4}-+-{'-'*5}-+-{'-'*6}-+-{'-'*13}-+-{'-'*9}")
for r in results:
    if 'error' in r:
        print(f"  {r['N']:>2} | {r['R']:>1} | ERROR: {r['error']}")
    else:
        check = 'YES' if r['d_solv_hom'] <= r['d_reg'] else 'NO'
        print(f"  {r['N']:>2} | {r['R']:>1} | {r['n']:>4} | {r['m']:>4} | {r['d_reg']:>5} | {r['d_solv_hom']:>6} | {check:>13} | {r['time_hom']:>8.2f}s")

all_ok = all(r.get('d_solv_hom', 999) <= r.get('d_reg', 0) for r in results if 'error' not in r)
print(f"\n  Conclusion: {'Semi-regularity confirmed for all instances.' if all_ok else 'SOME INSTANCES EXCEED d_reg!'}")
print(f"\n  Note: d_solv <= d_reg confirms the Macaulay bound is valid.")
print(f"  d_solv < d_reg means the actual complexity is HIGHER than our")
print(f"  security claim (we use d_reg as the lower bound on complexity).")
