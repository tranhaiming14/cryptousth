"""
================================================================================
  EXERCISE 2 — COMPLETE SOLUTION
  Topic: Public Key Infrastructure (PKI) for secure email between A and B
================================================================================

This file solves all three parts of Exercise 2:

  Part 1 — RSA Key Generation for user A
           (choose a valid public exponent and compute the private key)

  Part 2 — Certification Authority issues a certificate for A,
           and user B verifies it

  Part 3 — A and B exchange an encrypted message using the certified keypair
           (RSA encryption and decryption)

Setup recap:
  - User A wants to receive encrypted email from B
  - A generates an RSA keypair
  - A asks a CA to issue a certificate binding A's identity + public key
  - B verifies the certificate, then uses A's public key to encrypt
  - A decrypts using their private key
================================================================================
"""

from math import gcd


# ==============================================================================
# REUSABLE ELGAMAL FUNCTIONS (for the CA's signature)
# ==============================================================================

def elgamal_sign(x, kE, p, alpha, d):
    """
    Sign message x with the ElGamal signature scheme.
      r = alpha^kE mod p
      s = (x - d*r) * kE^(-1) mod (p-1)
    Returns the signature pair (r, s).
    """
    if gcd(kE, p - 1) != 1:
        raise ValueError(f"kE={kE} not coprime with p-1={p-1}")
    r = pow(alpha, kE, p)
    kE_inv = pow(kE, -1, p - 1)
    s = ((x - d * r) * kE_inv) % (p - 1)
    return r, s


def elgamal_verify(x, r, s, p, alpha, beta):
    """
    Verify (r, s) on message x using public key beta.
      Check: beta^r * r^s ≡ alpha^x  (mod p)
    Returns (is_valid, LHS, RHS).
    """
    lhs = (pow(beta, r, p) * pow(r, s, p)) % p
    rhs = pow(alpha, x, p)
    return lhs == rhs, lhs, rhs


# ==============================================================================
# PART 1 — RSA KEY GENERATION FOR USER A
# ==============================================================================
# RSA setup:
#   Pick two primes p and q.
#   Compute n = p*q  (modulus, public)
#   Compute phi(n) = (p-1)(q-1)  (used to derive keys, kept secret)
#   Pick public exponent e such that gcd(e, phi(n)) = 1
#   Compute private exponent d = e^(-1) mod phi(n)
#
# Public key:  (n, e)
# Private key: (d)
# ==============================================================================

print("=" * 70)
print("PART 1 — RSA KEY GENERATION FOR USER A")
print("=" * 70)

p = 139
q = 227
n = p * q
phi_n = (p - 1) * (q - 1)

print(f"  Primes: p = {p}, q = {q}")
print(f"  n = p * q = {n}                       (RSA modulus — public)")
print(f"  phi(n) = (p-1)*(q-1) = {phi_n}        (kept secret)")
print()

# Test each candidate exponent from the set {122, 123, 124, 125}
# Rule: gcd(e, phi(n)) must equal 1 for e to be valid (so d exists)
candidates = [122, 123, 124, 125]
print(f"  Test each candidate e from {set(candidates)}:")
print(f"  {'e':<8}{'gcd(e, phi(n))':<20}{'Valid?'}")
print(f"  {'-'*8}{'-'*20}{'-'*30}")

valid_e = None
for e in candidates:
    g = gcd(e, phi_n)
    if g == 1:
        valid_e = e
        print(f"  {e:<8}{g:<20}✓ YES (coprime with phi(n))")
    else:
        print(f"  {e:<8}{g:<20}✗ NO (shares factor {g} with phi(n))")

# Compute private key d = e^(-1) mod phi(n)
e = valid_e
d = pow(e, -1, phi_n)

print()
print(f"  → Selected public exponent: e = {e}")
print(f"  → Private exponent: d = e^(-1) mod phi(n) = {d}")
print(f"  → Verify: e * d mod phi(n) = {(e * d) % phi_n} (must be 1)")
print()
print(f"  ★ User A's PUBLIC key:  k_pubA = (N_A, e_A) = ({n}, {e})")
print(f"  ★ User A's PRIVATE key: k_priA = (d_A)      = ({d})")

# Save A's keypair for the next parts
N_A = n
e_A = e
d_A = d


# ==============================================================================
# PART 2 — CA ISSUES & B VERIFIES A's CERTIFICATE
# ==============================================================================
# The CA uses ElGamal signatures to certify A's public key.
#
# CA's parameters: p_CA = 997, alpha = 6, d_CA = 25
# Certificate input formula: x_A = x + e_A
#   where x is the number from Exercise 1 (= 277 mod 64 = 21)
#   and e_A is the RSA public exponent computed in Part 1
# CA's ephemeral key for this signature: k_E = 185
# ==============================================================================

print()
print("=" * 70)
print("PART 2 — CA CERTIFIES A's PUBLIC KEY, B VERIFIES IT")
print("=" * 70)

# CA's keypair
p_CA = 997
alpha = 6
d_CA = 25
beta_CA = pow(alpha, d_CA, p_CA)

print(f"  CA's parameters: p_CA = {p_CA}, alpha = {alpha}, d_CA = {d_CA}")
print(f"  CA's public key beta_CA = alpha^d_CA mod p_CA = 6^25 mod 997 = {beta_CA}")
print()

# Number from Exercise 1
x_exercise1 = 21   # = 277 mod 64

# Certificate input: x_A = x + e_A (binds A's ID-related value and public key)
x_A = x_exercise1 + e_A

print(f"  From Exercise 1: x = 277 mod 64 = {x_exercise1}")
print(f"  From Part 1:    e_A = {e_A}")
print(f"  x_A = x + e_A = {x_exercise1} + {e_A} = {x_A}")
print()

# CA signs x_A with ephemeral key kE = 185
kE = 185
r_A, s_A = elgamal_sign(x_A, kE, p_CA, alpha, d_CA)

print(f"  CA signs x_A using ephemeral key kE = {kE}:")
print(f"    r_A = alpha^kE mod p_CA = 6^{kE} mod {p_CA} = {r_A}")
print(f"    s_A = (x_A - d_CA*r_A) * kE^(-1) mod (p_CA - 1) = {s_A}")
print()
print(f"  ★ CERTIFICATE OF USER A: Cert_A = (x_A, r_A, s_A) = ({x_A}, {r_A}, {s_A})")
print()

# Now user B verifies it
print(f"  --- USER B VERIFIES Cert_A ---")
print(f"  B has the CA's public key (p_CA={p_CA}, alpha={alpha}, beta_CA={beta_CA})")

valid, lhs, rhs = elgamal_verify(x_A, r_A, s_A, p_CA, alpha, beta_CA)
print(f"    LHS = beta_CA^r_A * r_A^s_A mod p_CA = {lhs}")
print(f"    RHS = alpha^x_A mod p_CA             = {rhs}")
print(f"    {'✓ VALID' if valid else '✗ INVALID'}: LHS {'=' if valid else '≠'} RHS")
print()

# B extracts A's public key from the verified certificate
extracted_e_A = x_A - x_exercise1
print(f"  B extracts A's public exponent: e_A = x_A - x = {x_A} - {x_exercise1} = {extracted_e_A}")
print(f"  B now trusts A's public key: (N_A, e_A) = ({N_A}, {extracted_e_A})")


# ==============================================================================
# PART 3 — ENCRYPTION AND DECRYPTION
# ==============================================================================
# Now that B has authenticated A's public key (N_A, e_A), B can encrypt a
# message and send it to A. A then decrypts using A's private key d_A.
#
# Message: M = 20260
#
# RSA Encryption (by B):   C = M^e_A mod N_A
# RSA Decryption (by A):   M = C^d_A mod N_A
#
# IMPORTANT: The message must satisfy M < N_A, otherwise it has to be split
# into blocks. Here M = 20260 < 31553 = N_A, so we can encrypt directly.
# ==============================================================================

print()
print("=" * 70)
print("PART 3 — RSA ENCRYPTION (BY B) AND DECRYPTION (BY A)")
print("=" * 70)

M = 20260

print(f"  Message to send: M = {M}")
print(f"  Check: M < N_A?  {M} < {N_A}?  {M < N_A} → can encrypt in one block ✓")
print()

# --- Encryption by B ---
print(f"  --- ENCRYPTION (performed by user B) ---")
print(f"  B uses A's PUBLIC key (N_A={N_A}, e_A={e_A})")
print(f"  Compute ciphertext: C = M^e_A mod N_A")

C = pow(M, e_A, N_A)
print(f"                       C = {M}^{e_A} mod {N_A}")
print(f"                       C = {C}")
print()
print(f"  ★ Ciphertext sent from B to A: C = {C}")
print()

# --- Decryption by A ---
print(f"  --- DECRYPTION (performed by user A) ---")
print(f"  A uses their PRIVATE key d_A = {d_A}")
print(f"  Compute plaintext: M' = C^d_A mod N_A")

M_recovered = pow(C, d_A, N_A)
print(f"                      M' = {C}^{d_A} mod {N_A}")
print(f"                      M' = {M_recovered}")
print()

# Verify the round-trip
print(f"  Verification: original M = {M}, recovered M' = {M_recovered}")
if M == M_recovered:
    print(f"  ✓ SUCCESS — A correctly recovered the original message")
else:
    print(f"  ✗ FAILURE — something went wrong")


# ==============================================================================
# SUMMARY TABLE
# ==============================================================================
print()
print("=" * 70)
print("FINAL ANSWERS SUMMARY")
print("=" * 70)
print(f"  PART 1 — RSA Key Generation")
print(f"    n = {N_A},  phi(n) = {phi_n}")
print(f"    Selected e = {e_A} (only candidate coprime with phi(n))")
print(f"    d = {d_A}")
print(f"    Public key  k_pubA = ({N_A}, {e_A})")
print(f"    Private key k_priA = ({d_A})")
print()
print(f"  PART 2 — Certificate of A")
print(f"    beta_CA = {beta_CA}")
print(f"    x_A = {x_A}")
print(f"    Cert_A = (x_A, r_A, s_A) = ({x_A}, {r_A}, {s_A})")
print(f"    Verification: LHS = RHS = {lhs} → VALID ✓")
print()
print(f"  PART 3 — Encryption/Decryption of M = {M}")
print(f"    Ciphertext (B → A): C = {C}")
print(f"    Decryption (A):     M' = {M_recovered}")
print(f"    Round trip: {'SUCCESS ✓' if M == M_recovered else 'FAILED ✗'}")