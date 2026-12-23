// benign: XOR-decode embedded strings then print (string obfuscation lookalike)
#include <windows.h>
#include <stdio.h>
static void xor_buf(unsigned char *b, size_t n, unsigned char key) {
    for (size_t i = 0; i < n; i++) b[i] ^= key;
}
int main(void) {
    unsigned char secret[] = {0x2c, 0x28, 0x3e, 0x35, 0x3f, 0x39}; // "benign"
    xor_buf(secret, sizeof(secret), 0x5A ^ 0x06);
    printf("decoded=%.*s\n", (int)sizeof(secret), secret);
    return 0;
}
