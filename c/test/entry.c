#include <stdio.h>
#include "cutest/cutest.h"

CuSuite* TestUtilityCryptoSuite();
CuSuite* TestCodecSuite();
CuSuite* TestNaion448Suite();

static int RunAllTests(void) {
    CuString *output = CuStringNew();
    CuSuite* suite = CuSuiteNew();

    CuSuiteAddSuite(suite, TestUtilityCryptoSuite());
    CuSuiteAddSuite(suite, TestCodecSuite());
    CuSuiteAddSuite(suite, TestNaion448Suite());

    CuSuiteRun(suite);
    CuSuiteSummary(suite, output);
    CuSuiteDetails(suite, output);
    printf("%s\n", output->buffer);
    return suite->failCount;
}

int main(void) {
    return RunAllTests();
}