key_x = [1, 1, 1, 1, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1]
key_y = [1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1]
key_z = [1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0]
output_key = []
for i in range(10):
    xor = key_x[18] ^ key_y[21] ^ key_z[22]
    output_key.append(xor)
    if i == 9:
        break
    decision_bit = 1 if key_x[8] + key_y[10] + key_z[10] > 1 else 0
    if key_x[8] == decision_bit:
        temp = key_x[13] ^ key_x[16] ^ key_x[17] ^ key_x[18]
        key_x.pop()
        key_x.insert(0, temp)
    if key_y[10] == decision_bit:
        temp = key_y[20] ^ key_y[21]
        key_y.pop()
        key_y.insert(0, temp)
    if key_z[10] == decision_bit:
        temp = key_z[7] ^ key_z[20] ^ key_z[21] ^ key_z[22]
        key_z.pop()
        key_z.insert(0, temp)
print(output_key)
