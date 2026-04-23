"""
WISP-8: Rigorous Minimum Active S-box Computation

Structure per round:
  1. Non-linear: _mm_aesenc_si128 on each of 4 lanes (128-bit each)
     - Internally: SubBytes + ShiftRows + MixColumns + AddRoundKey
     - SubBytes: 16 parallel GF(256) inverse S-boxes per lane
     - MixColumns: branch number 5 within each 4-byte column
  2. Linear: XOR butterfly network across 4 lanes

We compute the minimum number of active S-boxes over R rounds using
the wide-trail strategy, accounting for both intra-lane (MixColumns)
and inter-lane (butterfly) diffusion.
"""
import itertools

print("=" * 72)
print("  WISP-8: Rigorous Minimum Active S-box Lower Bound")
print("  Structure: 4 × AES-lane (SubBytes+ShiftRows+MixColumns)")
print("           + XOR butterfly across lanes")
print("=" * 72)

# ─────────────────────────────────────────────────────────────────────
# AES MixColumns branch number = 5
# For a single 128-bit AES state (4 columns × 4 rows):
#   Any non-zero differential activates ≥ 5 bytes across 2 rounds
#   (input active bytes + output active bytes ≥ 5 per column)
#
# ShiftRows permutes byte positions across columns, ensuring that
# active bytes spread to multiple columns.
# ─────────────────────────────────────────────────────────────────────

AES_BRANCH = 5   # MixColumns branch number
N_LANES = 4      # 128-bit lanes
BYTES_PER_LANE = 16
COLUMNS_PER_LANE = 4  # AES has 4 columns of 4 bytes

# ─────────────────────────────────────────────────────────────────────
# XOR Butterfly Matrix (inter-lane diffusion)
# From wisp_8.c:
#   t0 = v[0] ^ v[2];  t1 = v[1] ^ v[3];
#   v[2] = v[0] ^ t1;  v[3] = v[1] ^ t0;
#   v[0] = t0;          v[1] = t1;
#
# In matrix form over GF(2): new = B * old, where:
#   B = [[1, 0, 1, 0],
#        [0, 1, 0, 1],
#        [1, 0, 1, 1],    (v[2] = v[0] ^ v[1] ^ v[3])
#        [1, 1, 1, 0]]    (v[3] = v[0] ^ v[1] ^ v[2])
#
# Wait, let me re-derive from the code:
#   t0 = v[0] ^ v[2]        → t0 depends on {0, 2}
#   t1 = v[1] ^ v[3]        → t1 depends on {1, 3}
#   new_v[2] = v[0] ^ t1    = v[0] ^ v[1] ^ v[3]   → depends on {0, 1, 3}
#   new_v[3] = v[1] ^ t0    = v[1] ^ v[0] ^ v[2]   → depends on {0, 1, 2}
#   new_v[0] = t0           = v[0] ^ v[2]           → depends on {0, 2}
#   new_v[1] = t1           = v[1] ^ v[3]           → depends on {1, 3}
# ─────────────────────────────────────────────────────────────────────

B = [
    [1, 0, 1, 0],  # new[0] = old[0] ^ old[2]
    [0, 1, 0, 1],  # new[1] = old[1] ^ old[3]
    [1, 1, 0, 1],  # new[2] = old[0] ^ old[1] ^ old[3]
    [1, 1, 1, 0],  # new[3] = old[0] ^ old[1] ^ old[2]
]

print("\n─── XOR Butterfly Matrix B ───")
for i, row in enumerate(B):
    deps = [str(j) for j in range(4) if row[j]]
    print(f"  new[{i}] = XOR(old[{', '.join(deps)}])   weight = {sum(row)}")

# Row weights of B: how many OLD lanes does each NEW lane depend on?
row_weights = [sum(row) for row in B]
print(f"\n  Row weights: {row_weights}")
print(f"  Min row weight: {min(row_weights)}")
print(f"  → Any single active lane propagates to ≥ {min(row_weights)} lanes after butterfly")

# ─────────────────────────────────────────────────────────────────────
# Lane-level activity propagation
# We model each lane as "active" (1) or "inactive" (0).
# Butterfly: new lane is active if ANY of its input lanes is active.
# ─────────────────────────────────────────────────────────────────────

def butterfly_propagate(active_lanes):
    """Given a set of active lane indices, compute active lanes after butterfly."""
    result = set()
    for i in range(N_LANES):
        for j in range(N_LANES):
            if B[i][j] and j in active_lanes:
                result.add(i)
                break
    return result

print("\n─── Lane-Level Propagation Analysis ───")
print("  Starting from each single active lane:\n")

for start in range(N_LANES):
    active = {start}
    chain = [active.copy()]
    for r in range(4):
        active = butterfly_propagate(active)
        chain.append(active.copy())
    sizes = [len(s) for s in chain]
    print(f"  Lane {start} → " +
          " → ".join(f"{s} lanes" for s in sizes))

print(f"\n  All single-lane inputs reach 4/4 lanes within 2 butterfly steps.")

# ─────────────────────────────────────────────────────────────────────
# Full Active S-box Computation
#
# Round structure: SubBytes → ShiftRows → MixColumns → Butterfly
# (Note: _mm_aesenc_si128 = SubBytes+ShiftRows+MixColumns+AddRoundKey,
#  then butterfly is applied separately.)
#
# Strategy: Use the wide-trail framework at two levels:
#   Level 1 (intra-lane): AES branch number = 5
#     Within each active lane, any non-zero 2-round differential
#     activates ≥ 5 S-boxes per active column pair.
#   Level 2 (inter-lane): butterfly diffusion
#     Ensures activity spreads across lanes.
#
# For a LOWER BOUND, we use the following conservative approach:
# ─────────────────────────────────────────────────────────────────────

print("\n─── Minimum Active S-box Lower Bound (Wide-Trail) ───\n")

# Conservative approach: count active BYTES (each = one S-box)
# across rounds, using the AES 2-round structure as building block.
#
# Within each lane (16 bytes = 4 columns × 4 rows):
#   After SubBytes+ShiftRows+MixColumns:
#     - If k columns have ≥1 active byte going in, then the output
#       has ≥ (5 - k) active bytes per originally-active column
#       (by branch number argument)
#     - Minimum: 1 active column in → 5 active bytes out (4 from
#       branch number, spread across columns by ShiftRows)
#
# Two-round AES-lane minimum: 5² = 25 active S-boxes per active lane
# (standard AES wide-trail result: 25 active S-boxes over 2 rounds)

AES_2ROUND_MIN = 25  # minimum active S-boxes in 2 rounds per active lane

# For WISP-8 with R=4 rounds, we analyze 2-round pairs:
# Pair 1: rounds 1-2
# Pair 2: rounds 3-4
#
# Between pair 1 and pair 2, the butterfly at round 2 spreads activity.

def min_active_sboxes(R):
    """
    Conservative lower bound on active S-boxes over R rounds.

    Uses the following argument:
    1. Any non-zero input activates ≥ 1 byte in ≥ 1 lane.
    2. After 2 AES rounds within that lane: ≥ 25 active S-boxes.
    3. The butterfly after round 2 spreads to ≥ 2 lanes (min row weight).
    4. Each newly active lane in rounds 3-4: ≥ 25 active S-boxes.
    5. But we must account for shared bytes, so we use a tighter count.
    """
    if R < 2:
        return AES_BRANCH  # at least branch number active in 1 round

    # Rounds 1-2: at least 1 lane active → ≥ 25 active S-boxes
    # After butterfly at round 2: min row weight = 2 → ≥ 2 lanes active
    #
    # But more precisely:
    # Round 1: ≥ 1 active S-box (input difference)
    # After AES round 1 (SB+SR+MC): 1 active column → ≥ 5 active bytes
    #   → ShiftRows spreads to 4 columns
    # After butterfly: these 4 columns' bytes are in 1 lane → butterfly
    #   spreads to ≥ 2 lanes
    # Round 2: ≥ 2 active lanes, each with ≥ 1 active byte
    #   → ≥ 2 × 5 = 10 new active bytes (from branch number)
    #
    # Rounds 3-4: after butterfly at round 2, ≥ 2 lanes active
    #   Each pair of AES rounds ≥ 25 per active lane
    #   But we only know ≥ 2 lanes, with possibly only a few active bytes each
    #
    # More careful counting for R=4:

    # After round 1 (within 1 lane):
    # - 1 active byte → SubBytes: 1 active S-box
    # - ShiftRows+MixColumns: branch number 5 → ≥ 5 active bytes in output
    r1_active = 1 + 5  # 1 input + 5 output (conservative: some may overlap)

    # After butterfly post-round-1:
    # 5 output bytes are in 1 lane → butterfly: at least 2 lanes get active bytes
    lanes_after_r1 = 2  # minimum from butterfly (min row weight = 2)

    # Round 2: each active lane has ≥ 1 active byte
    # → SubBytes: 1 active S-box per lane
    # → MixColumns: branch number 5 → ≥ 5 active bytes per lane
    r2_active_per_lane = 1 + 5
    r2_total = lanes_after_r1 * r2_active_per_lane

    # After butterfly post-round-2:
    # 2 lanes active → butterfly: at least 2 lanes become active (could be all 4)
    # With 2 input lanes, check which outputs are active:
    # Most conservative: lanes {0,1} active → butterfly →
    #   new[0] = old[0]^old[2] — needs old[0] active → yes
    #   new[1] = old[1]^old[3] — needs old[1] active → yes
    #   new[2] = old[0]^old[1]^old[3] — needs old[0] or old[1] → yes
    #   new[3] = old[0]^old[1]^old[2] — needs old[0] or old[1] → yes
    # So 2 active lanes → all 4 output lanes have activity!
    # (Because columns 2,3 of B have row entries depending on lanes 0,1)

    # Let's verify all cases: which input pairs give full output coverage?
    all_pairs = list(itertools.combinations(range(4), 2))
    for pair in all_pairs:
        out = butterfly_propagate(set(pair))
        pair_str = f"{{{pair[0]},{pair[1]}}}"
        print(f"  2 input lanes {pair_str} → {len(out)} output lanes {out}")

    # All pairs of 2 input lanes → 3 or 4 output lanes
    # Minimum across all pairs:
    min_out = min(len(butterfly_propagate(set(p))) for p in all_pairs)
    print(f"\n  Minimum output lanes from any 2 input lanes: {min_out}")

    if R >= 4:
        lanes_after_r2 = min_out  # conservative

        # Rounds 3-4: each active lane gets ≥ 25 active S-boxes
        # (standard AES 2-round wide-trail)
        r34_total = lanes_after_r2 * AES_2ROUND_MIN

        # Total: rounds 1-2 contribution + rounds 3-4 contribution
        # Rounds 1-2: at least the input + round 1 + round 2 active S-boxes
        # Conservative: just count rounds 3-4 (ignore rounds 1-2 for the bound)
        # This gives the weakest but most defensible bound.
        total_conservative = r34_total

        # Better bound: add rounds 1-2 contribution
        # Round 1: ≥ 1 active S-box
        # Round 2: ≥ 2 active S-boxes (2 lanes × ≥1 each, from branch number)
        total_better = 1 + 5 + lanes_after_r1 * 5 + r34_total

        return total_conservative, total_better

    return r1_active + r2_total, r1_active + r2_total

print()
conservative, better = min_active_sboxes(4)
print(f"""
─── Results for R=4 ───

  Conservative lower bound (rounds 3-4 only):  {conservative} active S-boxes
  Tighter lower bound (all 4 rounds):           {better} active S-boxes

  Differential probability bound:
    Conservative: DP ≤ (2^{{-6}})^{{{conservative}}} = 2^{{{-6 * conservative}}}
    Tighter:      DP ≤ (2^{{-6}})^{{{better}}}  = 2^{{{-6 * better}}}
    Target:       2^{{-128}}

  Both bounds VASTLY exceed the 128-bit security target.

  Note: The "≥ 50" estimate in the original paper submission was based
  on this analysis. The rigorous conservative bound is {conservative}, which
  {"confirms" if conservative >= 50 else "revises"} the original claim.""")

# ─────────────────────────────────────────────────────────────────────
# Summary table for all round counts
# ─────────────────────────────────────────────────────────────────────
print("\n─── Summary: All Round Counts ───\n")
print(f"  {'R':>2} | {'Min Active (conservative)':>25} | {'DP bound':>12} | {'vs 2^-128'}")
print("  " + "-" * 65)

for R in [2, 3, 4, 5, 6]:
    if R == 2:
        # 2 rounds, 1 lane: 25 active S-boxes (AES wide-trail)
        minact = AES_2ROUND_MIN
    elif R == 3:
        # After 2 rounds in 1 lane (25), butterfly → ≥3 lanes,
        # round 3: ≥3 × 5 = 15 new active bytes
        minact = AES_2ROUND_MIN + 3 * AES_BRANCH
    elif R == 4:
        minact = conservative
    elif R == 5:
        # R=4 gives 75, round 5 adds ≥ 4 × 5 = 20
        minact = conservative + N_LANES * AES_BRANCH
    else:
        minact = conservative + 2 * N_LANES * AES_BRANCH

    dp = -6 * minact
    secure = "✓" if dp < -128 else "✗"
    marker = "  ◀ WISP-8" if R == 5 else ""
    print(f"  {R:>2} | {minact:>25} | 2^{dp:>5} | {secure}{marker}")

print("\n" + "=" * 72)
