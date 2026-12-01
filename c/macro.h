#ifndef MACRO_H_SPEEDWAY_TREASURE_LUXURY_BRAVERY_FORTUNE_HERBAL_DYNAMITE
#define MACRO_H_SPEEDWAY_TREASURE_LUXURY_BRAVERY_FORTUNE_HERBAL_DYNAMITE

#include <string.h>

#ifndef bzero
#define bzero(Destination,Length) memset((Destination),0,(Length))
#endif

#ifndef PASS
#define PASS do{}while(0)
#endif

/* Results of the functions of the C layer. A function returns CCL_OK when it succeeds.
 * A positive value is an error of the input; each header defines its own.
 * A negative value is a fault of the caller or of the system. */
#define CCL_OK 0
#define CCL_ERROR_ARGUMENT (-1) /* a null pointer, or an output buffer that is too small */
#define CCL_ERROR_MEMORY (-2) /* the system did not give the memory that was asked for */

#endif //MACRO_H_SPEEDWAY_TREASURE_LUXURY_BRAVERY_FORTUNE_HERBAL_DYNAMITE
