# ==============================================================================
#  DES — Structure and Key Features
# ==============================================================================
#
#  Type: Symmetric-key block cipher, 16-round Feistel network.
#
#  KEY NUMBERS:
#    - Input block length  : 64 bits
#    - Output block length : 64 bits
#    - Key length          : 64 bits nominal (56 effective; 8 are parity bits)
#    - Number of rounds    : 16
#    - Subkey length       : 48 bits per round
#
#  STRUCTURE (in order):
#    1. Initial Permutation (IP) on the 64-bit plaintext.
#    2. 16 Feistel rounds: split into L (32 bits) and R (32 bits), then
#         L_i = R_{i-1}
#         R_i = L_{i-1} XOR f(R_{i-1}, K_i)
#       where K_i is the round's 48-bit subkey.
#    3. Final swap + inverse permutation (IP^-1) → 64-bit ciphertext.
#
#  ROUND FUNCTION f(R, K):
#    Expansion (32→48) → XOR with subkey → 8 S-boxes (48→32) → Permutation.
#    (S-boxes are the only non-linear part — they provide security.)
#
#  KEY SCHEDULE:
#    56-bit key → 16 round subkeys of 48 bits each via shifts + permutations.
#
#  DECRYPTION:
#    Same algorithm, subkeys applied in REVERSE order (K_16, ..., K_1).
# ==============================================================================