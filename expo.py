def modular_exponentiation(base, exponent, modulus):
    if modulus == 0:
        raise ValueError("Modulus cannot be zero.")
    return pow(base, exponent, modulus)

# Example usage:
base = 2
exponent = 127
modulus = 593
result = modular_exponentiation(base, exponent, modulus)
print(f"{base}^{exponent} mod {modulus} = {result}")