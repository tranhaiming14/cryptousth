def verify_elgamal_signature(p, alpha, beta, x, r, s):
    # The Verification Formula: alpha^x % p == (beta^r * r^s) % p
    
    # Calculate Left Side (LS)
    ls = pow(alpha, x, p)
    
    # Calculate Right Side (RS)
    # Note: we do (A * B) % p
    term1 = pow(beta, r, p)
    term2 = pow(r, s, p)
    rs = (term1 * term2) % p
    
    return ls, rs, ls == rs

# Common Parameters
p = 593
alpha = 2
beta = 435  # Calculated as pow(2, 127, 863)

# Test Case 1
x1, r1, s1 = 10112, 227, 529
ls1, rs1, valid1 = verify_elgamal_signature(p, alpha, beta, x1, r1, s1)
print(f"Message 1: LS={ls1}, RS={rs1}, Valid={valid1}")

# Test Case 2
x2, r2, s2 = 10111, 227, 158
ls2, rs2, valid2 = verify_elgamal_signature(p, alpha, beta, x2, r2, s2)
print(f"Message 2: LS={ls2}, RS={rs2}, Valid={valid2}")