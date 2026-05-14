def calculate_elgamal_signature(p, alpha, d, x, k_e):
    # 1. Calculate r = alpha^k_e mod p
    r = pow(alpha, k_e, p)
    
    # 2. Calculate the modular inverse of k_e modulo (p-1)
    # We use p-1 because s is calculated in the exponent group
    try:
        k_inv = pow(k_e, -1, p - 1)
    except ValueError:
        return "Error: k_e and p-1 are not coprime (no inverse exists)"
    
    # 3. Calculate s = (x - d*r) * k_inv mod (p-1)
    # Python's % operator handles negative results correctly for crypto
    s = ((x - d * r) * k_inv) % (p - 1)
    
    return r, s

# Parameters from your exercise
p = 997
alpha = 6
d = 25
x = 20260
k_e = 127

r, s = calculate_elgamal_signature(p, alpha, d, x, k_e)

print(f"--- ElGamal Signature Calculation ---")
print(f"Message (x): {x}")
print(f"r = alpha^k_e mod p: {r}")
print(f"s = (x - d*r) * k_e^-1 mod (p-1): {s}")
print(f"Final Signature (r, s): ({r}, {s})")