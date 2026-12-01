#ifdef __cplusplus
extern "C" {
#endif

#ifndef GALAXY_BASE64_SM73KBJEBYOQH6NIJC7OIWPF_H
#define GALAXY_BASE64_SM73KBJEBYOQH6NIJC7OIWPF_H

#include <stddef.h>
#include <stdint.h>

#define BASE64_ENC_TABLE "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
#define HEX_CHARS "0123456789abcdef"

/* Base64: the alphabet and the padding of the text, as flags of the codec functions. */
#define CODEC_BASE64_URL     0x01u /* '-' and '_' instead of '+' and '/' */
#define CODEC_BASE64_NO_PAD  0x02u /* no '=' padding */
#define CODEC_BASE64_STRICT  0x04u /* decoding accepts the canonical text of a byte string only */

/* Results of the codec functions. A function returns 0 when it succeeds, a positive value when the
 * input text is not a valid text of its form, and a negative value when the caller made a mistake. */
#define CODEC_ERROR_LENGTH    1   /* a length, or a padding, that no encoded text of the form has */
#define CODEC_ERROR_CHARACTER 2   /* a character outside the alphabet */
#define CODEC_ERROR_CANONICAL 3   /* text that is not the canonical text of a byte string */
#define CODEC_ERROR_ARGUMENT  (-1) /* a null pointer, or an output buffer that is too small */

// Writes the number of characters of the base64 text of len bytes to outSize, without the terminator.
int32_t Codec$$$Base64EncodedSize(size_t *outSize, size_t len, uint32_t flags);

// Encodes len bytes of in into out, which must hold the size that Codec$$$Base64EncodedSize gives,
// plus one character: the terminating '\0'.
int32_t Codec$$$Base64Encode(char *out, const void *in, size_t len, uint32_t flags);

// Decodes the inSize characters of in into out, which must hold at least inSize / 4 * 3 bytes, and
// writes the number of bytes to outSize. errorPos receives the index of the character at fault, or
// inSize when there is none; it may be NULL.
int32_t Codec$$$Base64Decode(void *out, size_t *outSize, size_t *errorPos,
                             const char *in, size_t inSize, size_t outCapacity, uint32_t flags);

// The base64 of the C layer: the url alphabet with '=' padding. out must hold
// 4 * ((len + 2) / 3) + 1 characters.
int32_t Codec$$$UrlSafeBase64Encode(char *out, const void *in, size_t len);

// Decodes the strlen(in) characters of in. out must hold strlen(in) / 4 * 3 bytes. While the
// decoding fails, *endPtr receives the position where it stopped; it is NULL after a success.
int32_t Codec$$$UrlSafeBase64Decode(void *out, size_t *outSize, char **endPtr, const char *in);

// hex: 2 * len characters and a terminating '\0'. out must hold 2 * len + 1 characters.
int32_t Codec$$$Base16Encode(char *out, const void *in, size_t len);

// As Codec$$$Base16Encode, with the digits A-F when upper is not zero.
int32_t Codec$$$HexEncode(char *out, const void *in, size_t len, int32_t upper);

// Decodes the 2 * n characters of in into n bytes of out. Both cases of the letters are accepted.
// errorPos receives the index of the character that is not a hex digit; it may be NULL.
int32_t Codec$$$HexDecode(void *out, size_t *errorPos, const char *in, size_t len);

#endif //GALAXY_BASE64_H

#ifdef __cplusplus
}
#endif
