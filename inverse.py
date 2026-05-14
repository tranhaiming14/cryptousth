def extended_gcd(a, b):
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y

def modular_inverse(a, m):
    gcd, x, _ = extended_gcd(a, m)
    if gcd != 1:
        raise ValueError(f"No modular inverse for {a} mod {m} as they are not coprime.")
    else:
        return x % m

# Example usage:
a = 125
m = 31188
try:
    result = modular_inverse(a, m)
    print(f"The modular inverse of {a} mod {m} is {result}")
except ValueError as e:
    print(e)