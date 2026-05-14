def diffie_hellman(p, alpha, a, b):
    # Public keys
    k_A = pow(alpha, a, p)
    k_B = pow(alpha, b, p)

    # Shared secret
    k_AB_from_A = pow(k_B, a, p)
    k_AB_from_B = pow(k_A, b, p)

    return k_A, k_B, k_AB_from_A, k_AB_from_B


# Given parameters
p = 863
alpha = 2
a = 2023
b = 2024

k_A, k_B, shared_A, shared_B = diffie_hellman(p, alpha, a, b)

print("Public key of Alice (k_A):", k_A)
print("Public key of Bob (k_B):", k_B)
print("Shared key computed by Alice:", shared_A)
print("Shared key computed by Bob:", shared_B)