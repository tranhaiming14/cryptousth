def mod_inverse(a, m):
    # Extended Euclidean Algorithm to find the modular inverse
    m0, x0, x1 = m, 0, 1
    if m == 1:
        return 0
    while a > 1:
        q = a // m
        m, a = a % m, m
        x0, x1 = x1 - q * x0, x0
    if x1 < 0:
        x1 += m0
    return x1

def calculate_elgamal_encryption(p, r, s, d):
    s_inv = mod_inverse(s, p - 1)
    v = (p, s, s_inv * d * r)
    return v

# Given parameters
p = 997
r = 6**127 % 997  # From the signature calculation
d = 25
x = 20260
k_e = 127

# Let's assume s was calculated correctly as shown in the previous code snippet
s = (x - d * r) * pow(k_e, -1, p - 1) % (p - 1)

# Calculate ciphertext C
v = calculate_elgamal_encryption(p, r, s, d)
print(f"Ciphertext (v): {v}")
