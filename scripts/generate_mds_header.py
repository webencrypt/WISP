import sys
import hashlib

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

def to_montgomery(val, Q):
    R = (1 << 32) % Q
    return (val * R) % Q

def generate_cauchy_mds(N, Q):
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

def generate_round_constants(N, Q, num_rounds):
    hasher = hashlib.shake_256(b"WISPHash")
    bytes_needed = N * num_rounds * 4
    prng_bytes = hasher.digest(bytes_needed)
    
    constants = []
    for r in range(num_rounds):
        round_consts = []
        for i in range(N):
            idx = (r * N + i) * 4
            # Extract 4 bytes, treat as little-endian 32-bit uint
            val = int.from_bytes(prng_bytes[idx:idx+4], byteorder='little')
            # Ensure it's less than Q
            val = val % Q
            round_consts.append(val)
        constants.append(round_consts)
    return constants

if __name__ == "__main__":
    Q = 2130706433
    N = 64
    MAX_ROUNDS = 10 # Generate enough for all parameter sets
    
    matrix = generate_cauchy_mds(N, Q)
    
    # Store in column-major order and convert to Montgomery form
    col_major_mont = []
    for j in range(N):
        for i in range(N):
            val = matrix[i][j]
            mont_val = to_montgomery(val, Q)
            col_major_mont.append(mont_val)
            
    round_constants = generate_round_constants(N, Q, MAX_ROUNDS)
            
    # Generate C header
    header_content = f"""#ifndef MDS_MATRIX_H
#define MDS_MATRIX_H

#include <stdint.h>
#include "config.h"

// 64x64 Cauchy MDS Matrix
// Stored in COLUMN-MAJOR order for optimized AVX2 broadcast multiplication
// Elements are pre-converted to Montgomery form (x * R mod Q)
__attribute__((aligned(32))) static const int32_t MDS_MATRIX_COL_MAJOR[{N*N}] = {{
"""
    
    for idx, val in enumerate(col_major_mont):
        if idx % 8 == 0:
            header_content += "    "
        header_content += f"{val}L, "
        if idx % 8 == 7:
            header_content += "\n"
            
    header_content += f"""}};

// Pseudo-random Round Constants generated via SHAKE256("WISPHash")
// Pre-converted to Montgomery form for maximum performance
__attribute__((aligned(32))) static const int32_t ROUND_CONSTANTS[{MAX_ROUNDS}][{N}] = {{
"""
    
    for r in range(MAX_ROUNDS):
        header_content += "    {\n"
        for idx, val in enumerate(round_constants[r]):
            mont_val = to_montgomery(val, Q)
            if idx % 8 == 0:
                header_content += "        "
            header_content += f"{mont_val}L, "
            if idx % 8 == 7:
                header_content += "\n"
        header_content += "    },\n"
    
    header_content += """};

#endif // MDS_MATRIX_H
"""

    with open("include/mds_matrix.h", "w") as f:
        f.write(header_content)
    
    print("Successfully generated include/mds_matrix.h with Pseudo-Random Round Constants")
