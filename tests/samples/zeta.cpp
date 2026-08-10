#include <iostream>

int add(int a, int b) {
    return a + b;
}

int factorial(int n) {
    int result = 1;
    for (int i = 2; i <= n; i++) {
        result *= i;
    }
    return result;
}

int fib(int n) {
    if (n <= 1) {
        return n;
    }
    return fib(n - 1) + fib(n - 2);
}

int sum_array(int* arr, int len) {
    int total = 0;
    for (int i = 0; i < len; i++) {
        total += arr[i];
    }
    return total;
}

int classify(int x) {
    if (x < 0) {
        return -1;
    } else if (x == 0) {
        return 0;
    } else {
        return 1;
    }
}

int main() {
    int a = 5, b = 7;
    int s = add(a, b);
    int f = factorial(6);
    int fb = fib(10);

    int arr[5] = {1, 2, 3, 4, 5};
    int total = sum_array(arr, 5);

    std::cout << "sum=" << s << " fact=" << f << " fib=" << fb << " total=" << total << std::endl;
    std::cout << "classify(-3)=" << classify(-3) << std::endl;
    return 0;
}
