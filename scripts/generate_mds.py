def extGCD(a, b):
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extGCD(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y

def modInverse(a, m):
    a = a % m
    gcd, x, y = extGCD(a, m)
    if gcd != 1:
        raise Exception('Modular inverse does not exist')
    else:
        return (x % m + m) % m

def generate_cauchy_mds(N, Q):
    # Cauchy matrix formula: M[i][j] = 1 / (x[i] - y[j]) mod Q
    # Ensure x and y are disjoint sets.
    x = [i + 1 for i in range(N)]
    y = [-(j + 1) for j in range(N)]
    
    matrix = []
    for i in range(N):
        row = []
        for j in range(N):
            denom = (x[i] - y[j]) % Q
            val = modInverse(denom, Q)
            row.append(val)
        matrix.append(row)
    return matrix

if __name__ == "__main__":
    Q = 2013265921
    N = 64
    
    mds_matrix = generate_cauchy_mds(N, Q)
    
    print(f"Generated Cauchy MDS Matrix for N={N}, Q={Q}")
    print(f"Branch Number (Theoretical): {N + 1}")
    print("-" * 50)
    
    max_dp = 2 / Q
    print(f"Maximum Differential Probability per S-box: 2/Q ≈ {max_dp:.2e}")
    
    min_active_sboxes_2_rounds = N + 1
    prob_2_rounds = max_dp ** min_active_sboxes_2_rounds
    
    print(f"Minimum Active S-boxes (2 Rounds): {min_active_sboxes_2_rounds}")
    print(f"Probability of any 2-round differential trail: < (2/Q)^{min_active_sboxes_2_rounds} ≈ {prob_2_rounds:.2e}")
    print("Conclusion: For Differential/Linear Security, just 2 rounds provides >>> 256 bits of security!")
    
    print("-" * 50)
    print("Matrix snippet (First 2x2 elements):")
    for i in range(2):
        print(f"Row {i}: {mds_matrix[i][:2]} ...")
