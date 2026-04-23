"""
WISP-8 Half-State SPN: Minimum Active S-box Bound (Greedy Model)

Tracks column weights [w0,w1,w2,w3] per lane through:
  SubBytes -> ShiftRows -> MixColumns -> Butterfly

Attacker strategy: at each ShiftRows step, choose the row assignment
that minimizes NL-lane activity after the full round (greedy per round).
"""

from itertools import combinations, product as iproduct

AES_BRANCH = 5
NL = {0, 1}

B_MAT = [
    [1, 0, 1, 0],
    [0, 1, 0, 1],
    [1, 1, 0, 1],
    [1, 1, 1, 0],
]


def sr_dest(r, c):
    return (c - r) % 4


def all_sr_distribs(col_weights):
    """Enumerate all possible ShiftRows destination weight distributions."""
    row_options = []
    for c in range(4):
        w = col_weights[c]
        if w == 0:
            row_options.append([frozenset()])
        else:
            row_options.append(
                [frozenset(rs) for rs in combinations(range(4), w)])

    results = []
    for combo in iproduct(*row_options):
        dest = [0, 0, 0, 0]
        for c in range(4):
            for r in combo[c]:
                dest[sr_dest(r, c)] += 1
        results.append(tuple(dest))

    return list(set(results))


def mc_min(dest_weights):
    """MixColumns: minimum output weight per column (branch number B=5)."""
    return tuple(
        max(AES_BRANCH - w, 1) if w > 0 else 0
        for w in dest_weights
    )


def butterfly_cancel(lane_cw):
    """
    Butterfly with near-perfect cancellation model.
    For output lane i: XOR of lanes j where B[i][j]=1.
    Cancellation: output weight = max(0, max_contrib - sum_of_others).
    """
    out = [None] * 4
    for i in range(4):
        cw = [0] * 4
        for c in range(4):
            contribs = [lane_cw[j][c] for j in range(4) if B_MAT[i][j]]
            if not contribs or max(contribs) == 0:
                cw[c] = 0
            else:
                mx = max(contribs)
                rest = sum(contribs) - mx
                cw[c] = max(mx - rest, 0)
        out[i] = tuple(cw)
    return out


def butterfly_no_cancel(lane_cw):
    """
    Butterfly WITHOUT cancellation: output byte is active if
    any contributing lane has that byte active.
    Per column: output weight = min(4, max of contributing weights).
    (Conservative: any activity propagates.)
    """
    out = [None] * 4
    for i in range(4):
        cw = [0] * 4
        for c in range(4):
            contribs = [lane_cw[j][c] for j in range(4) if B_MAT[i][j]]
            cw[c] = min(4, max(contribs)) if contribs else 0
        out[i] = tuple(cw)
    return out


def simulate(R, start_lane, start_col, cancel=True):
    """Greedy simulation: attacker picks SR distribution minimizing next NL input."""
    lane_cw = [tuple([0]*4)] * 4
    w = [0, 0, 0, 0]
    w[start_col] = 1
    lane_cw = list(lane_cw)
    lane_cw[start_lane] = tuple(w)

    total_sbox = 0
    bf_func = butterfly_cancel if cancel else butterfly_no_cancel

    for r in range(R):
        round_sbox = 0
        post_mc = [None] * 4

        for l in range(4):
            cw = lane_cw[l]
            if l in NL:
                sb = sum(cw)
                round_sbox += sb

                if sb > 0:
                    sr_options = all_sr_distribs(cw)
                    mc_options = [mc_min(d) for d in sr_options]

                    best_mc = min(mc_options, key=sum)
                    post_mc[l] = best_mc
                else:
                    post_mc[l] = tuple([0]*4)
            else:
                post_mc[l] = cw

        total_sbox += round_sbox
        lane_cw = bf_func(post_mc)

    return total_sbox


print("=" * 72)
print("  WISP-8 Half-State SPN: Active S-box Bound")
print("  NL lanes: 0,1 (AES round)  |  Linear lanes: 2,3 (XOR only)")
print("=" * 72)

for model_name, cancel in [("Cancellation (pessimistic)", True),
                             ("No-cancel (optimistic)", False)]:
    print(f"\n  --- Model: {model_name} ---\n")
    for R in range(3, 11):
        global_min = float('inf')
        worst_start = None

        for sl in range(4):
            for sc in range(4):
                result = simulate(R, sl, sc, cancel=cancel)
                if result < global_min:
                    global_min = result
                    worst_start = (sl, sc)

        dp = -6 * global_min
        ok = "PASS" if -dp > 128 else "FAIL"
        total_gates = 32 * R
        sig_kb = (1500 + 15 * total_gates) / 1024.0
        need_22 = ">>22" if global_min >= 22 else f"<22"
        print(f"  R={R:2d}: min={global_min:3d} sbox  "
              f"DP≤2^{dp:5d}  [{ok}]  "
              f"gates={total_gates:3d}  sig≈{sig_kb:.1f}KB  "
              f"worst=L{worst_start[0]}C{worst_start[1]}  [{need_22}]")

print(f"""
--- Security Requirements ---

  128-bit differential security: ≥ 22 active S-boxes (22×6=132>128).
  Signature size benefit:  gates < 200 (AES-128 reference).

  Full SPN reference: R=4, 256 gates, ≥75 active sbox, sig≈5.2KB.
  AES-128 reference:  200 gates, sig≈4.4KB.

  Half-State is beneficial only if it achieves ≥22 active S-boxes
  with fewer than 200 total gates (i.e., R < 7).

  The pessimistic (cancellation) model assumes the attacker can
  perfectly cancel XOR-shared byte positions. This is not achievable
  in practice due to nonlinear S-box output constraints. The true
  bound lies between the two models.
""")
print("=" * 72)
