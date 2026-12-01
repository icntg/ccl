#ifndef BUFFER_PKWVGMMCNC3FPZFHNFCH6HOX_H
#define BUFFER_PKWVGMMCNC3FPZFHNFCH6HOX_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "macro.h"

#ifdef __cplusplus
extern "C" {
#endif

#define STRING_BUFFER_DEFAULT_LENGTH 256u
#define NULLCHAR '\0'

// A byte buffer that grows on its own: length is the number of bytes in use, capacity is the number
// of bytes that it holds.
typedef struct buffer_byte_t {
    size_t capacity;
    size_t length;
    uint8_t *buffer;
} BUFFER_BYTE;

// Creates an empty buffer. Buffer$$$Free releases it.
int32_t Buffer$$$Alloc(BUFFER_BYTE **out);

// Releases a buffer that Buffer$$$Alloc created. in may be NULL.
int32_t Buffer$$$Free(BUFFER_BYTE *in);

// Makes sure that the buffer holds at least inCapacity bytes. The bytes that it held do not change.
int32_t Buffer$$$RequestCapacity(BUFFER_BYTE *inOut, size_t inCapacity);

int32_t Buffer$$$AppendByte(BUFFER_BYTE *inOut, uint8_t in);

int32_t Buffer$$$AppendBytes(BUFFER_BYTE *inOut, const void *in, size_t inSize);

// Inserts one byte, or inSize bytes, at inPos, which must not be past the end of the buffer.
int32_t Buffer$$$InsertByte(BUFFER_BYTE *inOut, size_t inPos, uint8_t in);

int32_t Buffer$$$InsertBytes(BUFFER_BYTE *inOut, size_t inPos, const void *in, size_t inSize);

// Replaces the content of the buffer with inSize bytes of in.
int32_t Buffer$$$Load(BUFFER_BYTE *inOut, const void *in, size_t inSize);

// Copies the content of the buffer to a new block of memory: in->length bytes and a terminating '\0'.
// The caller owns the block and releases it with free().
int32_t Buffer$$$Export(uint8_t **out, const BUFFER_BYTE *in);

// Prints the content of the buffer to stdout: as text, or as hex digits when inHex is not zero.
// As text, the buffer gets its terminating '\0' first.
int32_t Buffer$$$Print(BUFFER_BYTE *inOut, int32_t inHex);

#ifdef __cplusplus
}
#endif

#if defined(CCL_IMPLEMENTATION)

/**
 * from https://gist.github.com/meipp/a9022ac4d9b31a788ebcbdeb28a20ff0
 */

int32_t Buffer$$$Alloc(BUFFER_BYTE **out) {
    if (NULL == out) {
        return CCL_ERROR_ARGUMENT;
    }
    int32_t retCode = CCL_OK;
    *out = (BUFFER_BYTE *) malloc(sizeof(BUFFER_BYTE));
    if (NULL == *out) {
        retCode = CCL_ERROR_MEMORY;
        goto __ERROR__;
    }
    (*out)->capacity = STRING_BUFFER_DEFAULT_LENGTH;
    (*out)->length = 0;
    (*out)->buffer = (uint8_t *) malloc((*out)->capacity * sizeof(uint8_t));
    if (NULL == (*out)->buffer) {
        retCode = CCL_ERROR_MEMORY;
        goto __ERROR__;
    }
    goto __FREE__;
__ERROR__:
    PASS;
__FREE__:
    // A buffer without bytes is of no use.
    if (NULL != *out && NULL == (*out)->buffer) {
        free(*out);
        *out = NULL;
    }
    return retCode;
}

int32_t Buffer$$$Free(BUFFER_BYTE *in) {
    if (NULL != in) {
        free(in->buffer);
        memset(in, 0, sizeof(BUFFER_BYTE));
        free(in);
    }
    return CCL_OK;
}

// Ensures that a given buffer has capacity of at least the size requested.
// Capacity is doubled until it suffices the requested size.
int32_t Buffer$$$RequestCapacity(BUFFER_BYTE *inOut, const size_t inCapacity) {
    if (NULL == inOut || NULL == inOut->buffer) {
        return CCL_ERROR_ARGUMENT;
    }
    if (inOut->capacity >= inCapacity) {
        return CCL_OK;
    }
    size_t capacity = inOut->capacity;
    while (capacity < inCapacity) {
        capacity *= 2;
    }
    uint8_t *bytes = (uint8_t *) malloc(capacity * sizeof(uint8_t));
    if (NULL == bytes) {
        return CCL_ERROR_MEMORY;
    }
    memcpy(bytes, inOut->buffer, inOut->length);
    free(inOut->buffer);
    inOut->buffer = bytes;
    inOut->capacity = capacity;
    return CCL_OK;
}

//Appends single byte to buffer.
int32_t Buffer$$$AppendByte(BUFFER_BYTE *inOut, const uint8_t in) {
    int32_t retCode = Buffer$$$RequestCapacity(inOut, inOut->length + 1);
    if (CCL_OK != retCode) {
        return retCode;
    }
    inOut->buffer[inOut->length++] = in;
    return CCL_OK;
}

//Appends bytes of a given length to buffer.
int32_t Buffer$$$AppendBytes(BUFFER_BYTE *inOut, const void *in, const size_t inSize) {
    int32_t retCode = Buffer$$$RequestCapacity(inOut, inOut->length + inSize);
    if (CCL_OK != retCode) {
        return retCode;
    }
    memcpy(inOut->buffer + inOut->length, in, inSize * sizeof(uint8_t));
    inOut->length += inSize;
    return CCL_OK;
}

//Inserts byte at given position.
int32_t Buffer$$$InsertByte(BUFFER_BYTE *inOut, const size_t inPos, const uint8_t in) {
    if (NULL == inOut || inPos > inOut->length) {
        return CCL_ERROR_ARGUMENT;
    }
    int32_t retCode = Buffer$$$RequestCapacity(inOut, inOut->length + 1);
    if (CCL_OK != retCode) {
        return retCode;
    }
    memmove(inOut->buffer + inPos + 1, inOut->buffer + inPos, (inOut->length - inPos) * sizeof(uint8_t));
    inOut->buffer[inPos] = in;
    inOut->length++;
    return CCL_OK;
}

//Inserts bytes of a given length at given position.
int32_t Buffer$$$InsertBytes(BUFFER_BYTE *inOut, const size_t inPos, const void *in, const size_t inSize) {
    if (NULL == inOut || NULL == in || inPos > inOut->length) {
        return CCL_ERROR_ARGUMENT;
    }
    int32_t retCode = Buffer$$$RequestCapacity(inOut, inOut->length + inSize);
    if (CCL_OK != retCode) {
        return retCode;
    }
    memmove(inOut->buffer + inPos + inSize, inOut->buffer + inPos, (inOut->length - inPos) * sizeof(uint8_t));
    memcpy(inOut->buffer + inPos, in, inSize * sizeof(uint8_t));
    inOut->length += inSize;
    return CCL_OK;
}

//Loads given bytes into buffer.
int32_t Buffer$$$Load(BUFFER_BYTE *inOut, const void *in, const size_t inSize) {
    int32_t retCode = Buffer$$$RequestCapacity(inOut, inSize);
    if (CCL_OK != retCode) {
        return retCode;
    }
    inOut->length = inSize;
    memcpy(inOut->buffer, in, inSize * sizeof(uint8_t));
    return CCL_OK;
}

//Stores buffer content in and returns newly allocated block.
//The exported bytes will be null terminated.
int32_t Buffer$$$Export(uint8_t **out, const BUFFER_BYTE *in) {
    if (NULL == out || NULL == in) {
        return CCL_ERROR_ARGUMENT;
    }
    uint8_t *bytes = (uint8_t *) malloc((in->length + 1) * sizeof(uint8_t));
    if (NULL == bytes) {
        return CCL_ERROR_MEMORY;
    }
    memset(bytes, 0, in->length + 1);
    memcpy(bytes, in->buffer, in->length * sizeof(uint8_t));
    bytes[in->length] = NULLCHAR;
    *out = bytes;
    return CCL_OK;
}

//Prints buffer content to stdout.
//Only defined for char_t = char.
int32_t Buffer$$$Print(BUFFER_BYTE *inOut, const int32_t inHex) {
    if (NULL == inOut) {
        return CCL_ERROR_ARGUMENT;
    }
    if (!inHex) {
        int32_t retCode = Buffer$$$RequestCapacity(inOut, inOut->length + 1);
        if (CCL_OK != retCode) {
            return retCode;
        }
        inOut->buffer[inOut->length] = NULLCHAR;
        printf("%s", (const char *) inOut->buffer);
    } else {
        for (size_t i = 0; i < inOut->length; i++) {
            printf("%02x", inOut->buffer[i]);
        }
        printf("\n");
    }
    return CCL_OK;
}

#endif //defined(CCL_IMPLEMENTATION)

#endif //BUFFER_PKWVGMMCNC3FPZFHNFCH6HOX_H
