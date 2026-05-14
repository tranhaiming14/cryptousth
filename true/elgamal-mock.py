"""
================================================================================
  ELGAMAL SIGNATURE SCHEME — COMPLETE SOLUTION
================================================================================

This script solves the 3-part ElGamal exercise:
  Part 1: Sign a message
  Part 2: Verify two received signatures
  Part 3: Generate and verify two certificates issued by a CA

The same building blocks (sign + verify) are reused across all parts —
once you understand the two helper functions below, you understand everything.
================================================================================
"""

from math import gcd


# ==============================================================================
# GIVEN PARAMETERS (from the exam question)
# ==============================================================================
# These are the public parameters of the ElGamal system.
# - p:    a prime number (defines the modulus we work in)
# - alpha: the generator (a base number whose powers cover everything mod p)
# - d:    the PRIVATE key of the signer (kept secret, only the signer knows it)
# - beta: the PUBLIC key = alpha^d mod p (anyone can know it, used to verify)

p = 593       # prime modulus
alpha = 2     # generator
d = 127       # private key (Bob's, AND the CA's in Part 3)


# Compute the public key beta = alpha^d mod p
# pow(base, exp, mod) does fast modular exponentiation — equivalent to
# computing base**exp % mod, but FAR faster for huge numbers.
beta = pow(alpha, d, p)

print("=" * 70)
print("PUBLIC PARAMETERS")
print("=" * 70)
print(f"  p     = {p}    (prime modulus)")
print(f"  alpha = {alpha}      (generator)")
print(f"  d     = {d}    (private key — kept secret)")
print(f"  beta  = {beta}    (public key = alpha^d mod p)")
print()


# ==============================================================================
# CORE HELPER FUNCTIONS
# ==============================================================================
# These two functions implement the entire ElGamal signature scheme.
# Every part of the question is just a different call to these.
# ==============================================================================

def elgamal_sign(x, kE, p, alpha, d):
    """
    Sign a message x using ElGamal signature scheme.

    INPUTS:
      x     = the message (a number) to sign
      kE    = the EPHEMERAL key (a fresh random number for THIS signature only)
      p     = the prime modulus
      alpha = the generator
      d     = the signer's private key

    OUTPUTS:
      (r, s) = the signature pair

    HOW IT WORKS:
      Step 1: r = alpha^kE mod p           (computed mod p)
      Step 2: s = (x - d*r) * kE^(-1) mod (p-1)   (computed mod p-1)

    IMPORTANT: kE must be coprime with (p-1), otherwise kE^(-1) doesn't exist.
               That is, gcd(kE, p-1) must equal 1.
    """
    # Safety check: make sure kE has a modular inverse mod (p-1)
    if gcd(kE, p - 1) != 1:
        raise ValueError(f"kE={kE} is not coprime with p-1={p-1}. Pick another kE.")

    # Step 1: Compute r — uses modulus p
    r = pow(alpha, kE, p)

    # Step 2: Compute s — uses modulus (p-1)
    # pow(kE, -1, p-1) computes kE^(-1) mod (p-1) using the extended Euclidean algorithm
    kE_inv = pow(kE, -1, p - 1)
    s = ((x - d * r) * kE_inv) % (p - 1)

    return r, s


def elgamal_verify(x, r, s, p, alpha, beta):
    """
    Verify a signature (r, s) on message x using the signer's PUBLIC key beta.

    INPUTS:
      x     = the message that was supposedly signed
      r, s  = the signature pair
      p     = the prime modulus
      alpha = the generator
      beta  = the signer's PUBLIC key

    OUTPUT:
      True if the signature is valid, False otherwise

    HOW IT WORKS:
      The verifier computes both sides of this equation:
          LHS = beta^r * r^s   mod p
          RHS = alpha^x        mod p
      If they are equal, the signature is valid.

      Why? Because if r and s were honestly computed by someone with private key d:
          beta^r * r^s  =  alpha^(d*r) * alpha^(kE*s)
                        =  alpha^(d*r + kE*s)
                        =  alpha^x    (by construction of s)
      So only the holder of d can produce values (r, s) that make this work.
    """
    lhs = (pow(beta, r, p) * pow(r, s, p)) % p
    rhs = pow(alpha, x, p)
    return lhs == rhs, lhs, rhs


# ==============================================================================
# PART 1: SIGN A MESSAGE
# ==============================================================================
# Problem: Bob signs message x = 30 using ephemeral key kE = 215.
# Find the resulting signature (r, s).
# ==============================================================================

print("=" * 70)
print("PART 1: Sign message x = 30 with ephemeral key kE = 215")
print("=" * 70)

x_msg = 30
kE_msg = 215

# Just call the sign function — that's it!
r1, s1 = elgamal_sign(x_msg, kE_msg, p, alpha, d)

print(f"  Message x      = {x_msg}")
print(f"  Ephemeral key  = {kE_msg}")
print(f"  → r = alpha^kE mod p = 2^{kE_msg} mod {p}     = {r1}")
print(f"  → s = (x - d*r) * kE^(-1) mod (p-1)        = {s1}")
print(f"  ★ SIGNATURE (r, s) = ({r1}, {s1})")
print()


# ==============================================================================
# PART 2: VERIFY TWO RECEIVED MESSAGES
# ==============================================================================
# Problem: Two (message, signature) pairs are received, supposedly from Bob.
# Verify each one to check whether it really originated from Bob.
# ==============================================================================

print("=" * 70)
print("PART 2: Verify two received message-signature pairs")
print("=" * 70)

# Each tuple is (x, r, s) — the message and its claimed signature.
received_messages = [
    (42, 306, 64),
    (50, 306, 465),
]

for i, (x, r, s) in enumerate(received_messages, start=1):
    # Call the verify function — that's it!
    valid, lhs, rhs = elgamal_verify(x, r, s, p, alpha, beta)

    print(f"  Message {i}: (x, r, s) = ({x}, {r}, {s})")
    print(f"    LHS = beta^r * r^s mod p = {lhs}")
    print(f"    RHS = alpha^x mod p      = {rhs}")
    if valid:
        print(f"    ✓ VALID — this message really came from Bob")
    else:
        print(f"    ✗ INVALID — this message did NOT come from Bob (forgery)")
    print()


# ==============================================================================
# PART 3: GENERATE AND VERIFY CERTIFICATES
# ==============================================================================
# Problem: A Certification Authority (CA) issues certificates for Alice and Bob.
#   - The CA uses the SAME ElGamal scheme to sign certificates.
#   - The "message" being signed for user i is:  x_i = 4 * k_i + ID(i)
#     where k_i is the user's Diffie-Hellman public key (from Q2) and
#     ID(i) is the user's identity number.
#   - The CA uses ephemeral key kE_A = 213 for Alice, kE_B = 211 for Bob.
#
# In other words: Part 3 is just Part 1 done twice, with new x and kE values.
# ==============================================================================

print("=" * 70)
print("PART 3: CA generates and verifies certificates for Alice and Bob")
print("=" * 70)

# From Question 2 (Diffie-Hellman), we already computed:
k_A_dh = 473   # Alice's DH public key
k_B_dh = 353   # Bob's DH public key

# Each user has an identity number assigned by the CA
ID_A = 1
ID_B = 2

# Ephemeral keys the CA uses to sign each certificate
kE_A = 213     # ephemeral key used to sign Alice's certificate
kE_B = 211     # ephemeral key used to sign Bob's certificate

# A list of users to certify — clean way to handle both at once
users = [
    {"name": "Alice", "ID": ID_A, "k_dh": k_A_dh, "kE": kE_A},
    {"name": "Bob",   "ID": ID_B, "k_dh": k_B_dh, "kE": kE_B},
]

for user in users:
    name = user["name"]
    ID   = user["ID"]
    k    = user["k_dh"]
    kE   = user["kE"]

    # Step 1: Compute the "message" the CA will sign.
    # This bundles the user's DH public key + their ID into one number.
    x_cert = 4 * k + ID

    # Step 2: Sign x_cert using the CA's private key d (same sign function as Part 1).
    r_cert, s_cert = elgamal_sign(x_cert, kE, p, alpha, d)

    # Step 3: Verify the certificate (same verify function as Part 2).
    valid, lhs, rhs = elgamal_verify(x_cert, r_cert, s_cert, p, alpha, beta)
    valid, lhs, rhs = elgamal_verify(10112, 227, 529, 593, 2, 435)
    print(f"  --- Certificate for {name} ---")
    print(f"    DH public key k = {k}, ID = {ID}, kE = {kE}")
    print(f"    x = 4 * k + ID = 4 * {k} + {ID} = {x_cert}")
    print(f"    r = alpha^kE mod p = 2^{kE} mod {p} = {r_cert}")
    print(f"    s = (x - d*r) * kE^(-1) mod (p-1) = {s_cert}")
    print(f"    ★ Cert_{name[0]} = (x={x_cert}, r={r_cert}, s={s_cert})")
    print(f"    Verification: LHS={lhs}, RHS={rhs}  →  {'✓ VALID' if valid else '✗ INVALID'}")
    print()


# ==============================================================================
# BONUS: How to extract user info from a certificate
# ==============================================================================
# Since x = 4*k + ID, anyone with a valid certificate can recover:
#   - ID = x mod 4
#   - k  = x // 4   (integer division)
# This is the whole point of certificates: they bind a public key to an identity,
# and the CA's signature proves that binding is genuine.

print("=" * 70)
print("BONUS: Extracting user info from a verified certificate")
print("=" * 70)

# Example: someone receives Alice's certificate and wants to extract her info
x_received = 1893
extracted_ID = x_received % 4
extracted_k  = x_received // 4
print(f"  Received x = {x_received}")
print(f"  → Extracted ID = x mod 4   = {extracted_ID}")
print(f"  → Extracted k  = x // 4    = {extracted_k}")
print(f"  Now the receiver knows: user with ID={extracted_ID} has public key k={extracted_k},")
print(f"  and the CA's signature on this proves it's genuine.")