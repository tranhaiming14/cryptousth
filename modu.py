'''
============================================================
   DIFFIE-HELLMAN KEY EXCHANGE (DHKE) - EXAM CHEAT SHEET
============================================================

1. THE PARAMETERS (GIVEN)
------------------------------------------------------------
* Prime Modulus (p): 863
* Generator (alpha): 2
* Alice's Private Key (a): 2023
* Bob's Private Key (b): 2024

2. CALCULATING PUBLIC KEYS
------------------------------------------------------------
Formula: k = (alpha^private_key) mod p

A. ALICE'S PUBLIC KEY (kA):
   - Rule: Use Fermat's Little Theorem to simplify the exponent.
   - Exponent reduction: 2023 mod (p-1) -> 2023 mod 862 = 301.
   - Equation: kA = 2^301 mod 863
   - Result: kA = 184

B. BOB'S PUBLIC KEY (kB):
   - Exponent reduction: 2024 mod 862 = 300.
   - Equation: kB = 2^300 mod 863
   - Result: kB = 92

   *Logic Check: Since 2^301 is just (2^300 * 2), 
    then 184 should be (92 * 2). 184 = 184. Correct.*

3. CALCULATING THE SHARED SECRET (K)
------------------------------------------------------------
Formula: K = (Other_Public_Key^Your_Private_Key) mod p

- Using Bob's Public Key (92) and Alice's Private Key (2023):
  1. Equation: K = 92^2023 mod 863
  2. Simplify Exponent: 2023 mod 862 = 301
  3. Final Calculation: 92^301 mod 863
  4. Shared Secret: K = 37

- Verification (Alice's Public Key ^ Bob's Private Key):
  1. Equation: K = 184^2024 mod 863
  2. Simplify Exponent: 2024 mod 862 = 300
  3. Final Calculation: 184^300 mod 863
  4. Shared Secret: K = 37

============================================================
   SUMMARY TABLE
============================================================
Parameter             | Symbol | Value
----------------------|--------|-------
Prime Modulus         | p      | 863
Generator             | alpha  | 2
Alice's Public Key    | kA     | 184
Bob's Public Key      | kB     | 92
Shared Secret (Key)   | K      | 37
============================================================

EXAM TIPS:
1. Always subtract 1 from the prime (p-1) to reduce large exponents.
2. The Shared Secret MUST be identical for both Alice and Bob.
3. If the Generator (alpha) is 2, look for doubling patterns to 
   save time on calculations.


   














   ============================================================
           ELGAMAL DIGITAL SIGNATURE SOLUTION
============================================================

PART 1: SIGNATURE GENERATION (r, s)
------------------------------------------------------------
Inputs: p=863, alpha=2, d=127, x=30, kE=215

1. Calculate r:
   r = alpha^kE mod p
   r = 2^215 mod 863 = 502

2. Calculate s:
   s = (x - d*r) * kE^-1 mod (p-1)
   kE^-1 mod 862 = 197
   s = (30 - 127*502) * 197 mod 862
   s = 540

Result: Signature is (502, 540)

PART 2: VERIFICATION
------------------------------------------------------------
Verification Formula: alpha^x == (beta^r * r^s) mod p
Public Key (beta): 2^127 mod 863 = 595

Message 1 (40, 306, 64):
- alpha^40 mod 863 = 412
- beta^306 * 306^64 mod 863 = 412
- VERDICT: VALID (Originated from Bob)

Message 2 (55, 306, 465):
- alpha^55 mod 863 = 661
- beta^306 * 306^465 mod 863 = 519
- VERDICT: INVALID (Did not originate from Bob)
============================================================
'''