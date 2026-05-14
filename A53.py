class A51:
    def __init__(self, R1, R2, R3):
        self.R1 = R1[:]  # 19 bits
        self.R2 = R2[:]  # 22 bits
        self.R3 = R3[:]  # 23 bits

    def majority(self, x, y, z):
        return (x & y) ^ (x & z) ^ (y & z)

    def clock_register(self, reg, taps):
        feedback = 0
        for t in taps:
            feedback ^= reg[t]
        reg.pop()            # remove last bit
        reg.insert(0, feedback)  # insert at front

    def clock(self):
        # Clock bits
        c1 = self.R1[8]
        c2 = self.R2[10]
        c3 = self.R3[10]

        m = self.majority(c1, c2, c3)

        if c1 == m:
            self.clock_register(self.R1, [13,16,17,18])

        if c2 == m:
            self.clock_register(self.R2, [20,21])

        if c3 == m:
            self.clock_register(self.R3, [7,20,21,22])

    def get_keystream_bit(self):
        return self.R1[18] ^ self.R2[21] ^ self.R3[22]

    def generate_keystream(self, length):
        keystream = []
        for _ in range(length):
            self.clock()
            keystream.append(self.get_keystream_bit())
        return keystream


# Example initial state (educational)
R1 = [1,0,0,1,0,0,1,0,0,1,0,0,1,0,0,1,0,0,1]
R2 = [1,1,0,0,1,1,0,0,1,1,0,0,1,1,0,0,1,1,0,0,1,1]
R3 = [1,1,1,0,0,0,1,1,1,0,0,0,1,1,1,0,0,0,1,1,1,0,0]

cipher = A51(R1, R2, R3)
keystream = cipher.generate_keystream(20)

print("Generated keystream:")
print(keystream)