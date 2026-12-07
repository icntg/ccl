/* Compile-only check (plan05 appendix C, problem 1): naion448.h must build
 * on its own in a translation unit that defines nothing but
 * NAION448_IMPLEMENTATION - the header comments promise exactly that.  The
 * file is compiled twice (see c/CMakeLists.txt): once with the default
 * configuration and once with NAION_LAYER_CSM=0, both with warnings treated
 * as errors. */
#define NAION448_IMPLEMENTATION
#include "../naion/naion448.h"

/* Nothing else: a reference keeps the object file meaningful. */
const unsigned char naion448_standalone_probe = (unsigned char) naion448_SEEDBYTES;
