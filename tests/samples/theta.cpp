#include <iostream>
#include <string>

struct Point {
    int x;
    int y;
    int manhattan() {
        int dx = x < 0 ? -x : x;
        int dy = y < 0 ? -y : y;
        return dx + dy;
    }
};

int day_name_len(int day) {
    switch (day) {
        case 0: return 6;
        case 1: return 6;
        case 2: return 7;
        case 3: return 9;
        case 4: return 8;
        case 5: return 6;
        case 6: return 8;
        default: return -1;
    }
}

long gcd(long a, long b) {
    while (b != 0) {
        long t = b;
        b = a % b;
        a = t;
    }
    return a;
}

int count_set_bits(unsigned int n) {
    int count = 0;
    while (n) {
        count += n & 1;
        n >>= 1;
    }
    return count;
}

int string_len(const char* s) {
    int len = 0;
    while (s[len] != '\0') {
        len++;
    }
    return len;
}

int main() {
    Point p{-3, 4};
    std::cout << "manhattan=" << p.manhattan() << std::endl;
    std::cout << "day_name_len(3)=" << day_name_len(3) << std::endl;
    std::cout << "gcd(48,18)=" << gcd(48, 18) << std::endl;
    std::cout << "bits(0b10110)=" << count_set_bits(0b10110) << std::endl;
    std::cout << "strlen=" << string_len("hello world") << std::endl;
    return 0;
}
