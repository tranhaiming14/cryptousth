import math

def rsa_keypair_from_e(p, q, e):
    n = p * q
    phi = (p - 1) * (q - 1)

    if math.gcd(e, phi) != 1:
        raise ValueError("e and phi(n) are not coprime")

    d = pow(e, -1, phi)
    return (n, e), (n, d)


def rsa_keypair_from_d(p, q, d):
    n = p * q
    phi = (p - 1) * (q - 1)

    if math.gcd(d, phi) != 1:
        raise ValueError("d and phi(n) are not coprime")

    e = pow(d, -1, phi)
    return (n, e), (n, d)


def rsa_encrypt(M, public_key):
    n, e = public_key
    return pow(M, e, n)


def rsa_decrypt(C, private_key):
    n, d = private_key
    return pow(C, d, n)


# ===============================
# CASE 1
# p = 251, q = 191, e = 65537, M = 26729
# ===============================

print("===== CASE 1 =====")

p1 = 251
q1 = 191
e1 = 65537
M1 = 26729

public1, private1 = rsa_keypair_from_e(p1, q1, e1)

C1 = rsa_encrypt(M1, public1)
decrypted1 = rsa_decrypt(C1, private1)

print("Public Key:", public1)
print("Private Key:", private1)
print("Ciphertext:", C1)
print("Decrypted Message:", decrypted1)


# ===============================
# CASE 2
# p = 233, q = 151, d = 9473, C = 29600
# ===============================

print("\n===== CASE 2 =====")

p2 = 233
q2 = 151
d2 = 9473
C2 = 29600

public2, private2 = rsa_keypair_from_d(p2, q2, d2)

M2 = rsa_decrypt(C2, private2)
re_encrypted2 = rsa_encrypt(M2, public2)

print("Public Key:", public2)
print("Private Key:", private2)
print("Decrypted Message:", M2)
print("Re-encrypted Ciphertext:", re_encrypted2)