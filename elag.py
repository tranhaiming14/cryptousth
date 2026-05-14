
import math

def egamal_verify(x, r, s, p, alpha, beta):
    # Calculate v1
    v1 = (pow(beta, s, p) * pow(r, -x, p)) % p

    # Calculate v2
    v2 = pow(alpha, r, p)

    # Check if v1 == v2
    return v1 == v2

# Bob's public key
p = 863
alpha = 2
beta = 0

# Message 1 and its signature
x1 = 40
r1 = 306
s1 = 64

# Message 2 and its signature
x2 = 55
r2 = 306
s2 = 465

# Verify message 1
if egamal_verify(x1, r1, s1, p, alpha, beta):
    print("Message 1 is verified from Bob")
else:
    print("Message 1 is not verified from Bob")

# Verify message 2
if egamal_verify(x2, r2, s2, p, alpha, beta):
    print("Message 2 is verified from Bob")
else:
    print("Message 2 is not verified from Bob")
