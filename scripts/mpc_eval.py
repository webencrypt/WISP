print("=========================================================")
print("  Modern MPCitH Signature Cost Evaluator (FAEST / SDitH)")
print("  Target: 128-bit Post-Quantum Security (NIST Level 1)")
print("=========================================================\n")

# In modern MPCitH frameworks like FAEST (VOLE-in-the-Head) or SDitH,
# signature size scales with the number of non-linear gates.
# Base proof overhead: ~1.5 KB (FAEST/VOLE) or ~2 KB (SDitH).
# Per-gate cost: ~15 bytes/GF(256) inversion, ~16 bytes/prime-field multiplication.

def faest_gf256_size(num_inversions):
    base_size = 1500
    view_size = num_inversions * 15
    return (base_size + view_size) / 1024.0

def sdith_prime_size(num_muls):
    base_size = 2000
    view_size = num_muls * 16
    return (base_size + view_size) / 1024.0

# 1. FAEST with AES-128 (Baseline)
# AES-128 has 10 rounds * 16 S-boxes + key schedule = 200 inversions
aes_gates = 200
size_aes = faest_gf256_size(aes_gates)

# 2. Poseidon (31-bit)
# 8 Full (x4 Sboxes) + 40 Partial (x1 Sbox) = 72 Sboxes
poseidon_gates = 72
size_poseidon = sdith_prime_size(poseidon_gates)

# 3. WISP-P (31-bit Prime)
# N=64, R=4 -> 256 S-boxes
wispp_gates = 256
size_wispp = sdith_prime_size(wispp_gates)

# 4. WISP-8 Half-State (GF256)
# N=64, Half-State k=2, R=4 -> 32*4 = 128 S-boxes
wisp8_gates = 128
size_wisp8 = faest_gf256_size(wisp8_gates)


print(f"{'Scheme':<20} | {'Non-Linear Gates':<18} | {'Field Size':<12} | {'Estimated Signature (KB)':<15}")
print("-" * 80)
print(f"{'FAEST (AES-128)':<20} | {aes_gates:<18} | {'8-bit':<12} | {size_aes:<15.2f}")
print(f"{'SDitH (Poseidon)':<20} | {poseidon_gates:<18} | {'31-bit':<12} | {size_poseidon:<15.2f}")
print(f"{'SDitH (WISP-P)':<20} | {wispp_gates:<18} | {'31-bit':<12} | {size_wispp:<15.2f}")
print(f"{'FAEST (WISP-8)':<20} | {wisp8_gates:<18} | {'8-bit':<12} | {size_wisp8:<15.2f}")

print("\n[Conclusion]")
print(f"By utilizing modern VOLE-in-the-Head/SDitH protocols (as stated in the paper),")
print(f"WISP-8 compresses the signature down to ~{size_wisp8:.2f} KB.")
print("This makes WISP exceptionally competitive against native AES in post-quantum signatures.")
print("=========================================================")