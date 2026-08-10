#include <iostream>

// nested loops + 2D-ish indexing
int matrix_trace(int* m, int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            if (i == j) {
                total += m[i * n + j];
            }
        }
    }
    return total;
}

// do-while + early return
int find_first(int* arr, int len, int needle) {
    int i = 0;
    do {
        if (arr[i] == needle) {
            return i;
        }
        i++;
    } while (i < len);
    return -1;
}

// more than 6 args -> stack-passed arguments
int many(int a, int b, int c, int d, int e, int f, int g, int h) {
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8;
}

// floating point
double average(double* xs, int n) {
    double sum = 0.0;
    for (int i = 0; i < n; i++) {
        sum += xs[i];
    }
    return sum / (double)n;
}

// unsigned comparison + modulo
unsigned int hash_str(const char* s) {
    unsigned int h = 2166136261u;
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 16777619u;
    }
    return h % 1000003u;
}

// nested conditionals with && / ||
int in_range(int x, int lo, int hi) {
    if (x >= lo && x <= hi) {
        return 1;
    } else if (x < lo || x > hi + 100) {
        return -1;
    }
    return 0;
}

int main() {
    int m[9] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
    std::cout << "trace=" << matrix_trace(m, 3) << std::endl;

    int arr[5] = {10, 20, 30, 40, 50};
    std::cout << "find=" << find_first(arr, 5, 30) << std::endl;
    std::cout << "many=" << many(1, 2, 3, 4, 5, 6, 7, 8) << std::endl;

    double xs[4] = {1.5, 2.5, 3.5, 4.5};
    std::cout << "avg=" << average(xs, 4) << std::endl;
    std::cout << "hash=" << hash_str("hello") << std::endl;
    std::cout << "range=" << in_range(5, 1, 10) << std::endl;
    return 0;
}
