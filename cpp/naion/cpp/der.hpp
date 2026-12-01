/*
 * der.hpp
 * DER, the distinguished encoding rules of ASN.1: reading and writing one TLV
 * (tag, length, value) at a time. Header-only, platform independent, C++11.
 *
 * The reader accepts exactly what DER allows:
 *   - one identifier octet, i.e. a tag number up to 30;
 *   - the short form of the length, or the long form with one to four octets that together
 *     encode at least 128 (a longer form for a shorter value is over-long);
 *   - no indefinite form, no reserved length octet 0xFF, no truncated element.
 * The writer always produces the shortest form, so writing what was read reproduces the
 * input byte for byte.
 *
 * The time functions convert between Unix seconds and the two forms of an X.509 Time that
 * RFC 5280 allows: UTCTime "YYMMDDHHMMSSZ" (YY >= 50 means 19YY, else 20YY) for the years
 * 1950 to 2049 and GeneralizedTime "YYYYMMDDHHMMSSZ" otherwise. No fractions, no offset,
 * no leap second.
 *
 * The module never opens a file and calls no platform API. Reading fails with DerError;
 * the writing functions cannot fail and return the octets they built.
 */

#ifndef CPL_DER_HPP_PLANET_LANTERN_MEADOW_PICNIC_HARBOR_CANYON
#define CPL_DER_HPP_PLANET_LANTERN_MEADOW_PICNIC_HARBOR_CANYON

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../../base.hpp"

namespace cpl {
    namespace der {
        // The error of the reader: the input is not valid DER.
        enum : int64_t {
            DerError = 0x40000001,
        };

        // Identifier octets of the elements this library reads and writes. Only tag numbers
        // up to 30 fit into one octet; the high tag number form is rejected.
        enum : uint8_t {
            TagBoolean          = 0x01,
            TagInteger          = 0x02,
            TagBitString        = 0x03,
            TagOctetString      = 0x04,
            TagNull             = 0x05,
            TagObjectId         = 0x06,
            TagUtf8String       = 0x0C,
            TagPrintableString  = 0x13,
            TagUtcTime          = 0x17,
            TagGeneralizedTime  = 0x18,
            TagSequence         = 0x30,
            TagSet              = 0x31,
            TagVersion          = 0xA0,  // [0] EXPLICIT version of a tbsCertificate
            TagAttributes       = 0xA0,  // [0] IMPLICIT SET OF attributes of a request
            TagIssuerUniqueId   = 0x81,  // [1] IMPLICIT issuerUniqueID
            TagSubjectUniqueId  = 0x82,  // [2] IMPLICIT subjectUniqueID
            TagExtensions       = 0xA3,  // [3] EXPLICIT extensions
        };

        // Nesting levels accepted when the content of a constructed element is checked.
        enum : int {
            DerMaxDepth = 16,
        };

        // One decoded TLV: the identifier octet and the location of the other octets. The
        // pointers refer to the buffer the element was read from.
        struct Element {
            uint8_t tag = 0;          // identifier octet
            const uint8_t *start = nullptr;
            const uint8_t *content = nullptr;
            size_t contentSize = 0;
            size_t totalSize = 0;     // identifier + length + content
        };

        namespace impl {
            inline cpl::Err Error(const char *defect) {
                return MakeErr(DerError, std::string("[X] der: ") + defect + " " CPL_FILE_AND_LINE);
            }

            // Reads the identifier and the length octets at the start of [data, data + size).
            // Returns nullptr when the header is well-formed and fills element; otherwise it
            // returns a phrase that names the defect.
            inline const char *ReadHeaderDefect(const uint8_t *data, const size_t size, Element &element) {
                if (size == 0) {
                    return "element is truncated";
                }
                const uint8_t tag = data[0];
                if ((tag & 0x1F) == 0x1F) {
                    return "tag uses the high tag number form";
                }
                if (size == 1) {
                    return "element is truncated";
                }
                const uint8_t first = data[1];
                uint64_t length = 0;
                size_t headerSize = 2;
                if (first < 0x80) {
                    // Short form.
                    length = first;
                } else {
                    if (first == 0x80) {
                        return "length uses the indefinite form";
                    }
                    if (first == 0xFF) {
                        return "length octet is reserved";
                    }
                    const size_t count = first & 0x7F;
                    if (count > 4) {
                        return "length is longer than four octets";
                    }
                    if (size < 2 + count) {
                        return "element is truncated";
                    }
                    if (data[2] == 0) {
                        return "length is over-long";
                    }
                    for (size_t i = 0; i < count; i++) {
                        length = (length << 8) | data[2 + i];
                    }
                    if (length < 0x80) {
                        return "length is over-long";
                    }
                    headerSize = 2 + count;
                }
                if (length > static_cast<uint64_t>(size - headerSize)) {
                    return "element is truncated";
                }
                element.tag = tag;
                element.start = data;
                element.content = data + headerSize;
                element.contentSize = static_cast<size_t>(length);
                element.totalSize = headerSize + element.contentSize;
                return nullptr;
            }

            inline bool IsLeapYear(const int64_t year) {
                return (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            }

            inline int DaysInMonth(const int64_t year, const int month) {
                static const int days[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
                return month == 2 && IsLeapYear(year) ? 29 : days[month - 1];
            }

            // Days from 1970-01-01 to the civil date, proleptic Gregorian calendar.
            inline int64_t DaysFromCivil(int64_t year, const int month, const int day) {
                year -= month <= 2 ? 1 : 0;
                const int64_t era = (year >= 0 ? year : year - 399) / 400;
                const int64_t yearOfEra = year - era * 400;                    // [0, 399]
                const int64_t shiftedMonth = (month + 9) % 12;                 // March is month 0
                const int64_t dayOfYear = (153 * shiftedMonth + 2) / 5 + day - 1;
                const int64_t dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear;
                return era * 146097 + dayOfEra - 719468;
            }

            // A civil date with a time of day, the inverse of the two functions above.
            struct Civil {
                int64_t year;
                int month;
                int day;
                int hour;
                int minute;
                int second;
            };

            // The floor of a / b for b > 0, without an overflow at INT64_MIN.
            inline int64_t FloorDiv(const int64_t a, const int64_t b) {
                int64_t quotient = a / b;
                const int64_t rest = a % b;
                if (rest != 0 && rest < 0) {
                    quotient--;
                }
                return quotient;
            }

            // The civil date and the time of day of a moment in Unix seconds.
            inline Civil CivilFromUnix(const int64_t unixSeconds) {
                const int64_t days = FloorDiv(unixSeconds, 86400);
                const int64_t secondOfDay = unixSeconds - days * 86400;
                int64_t z = days + 719468;
                const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
                const int64_t dayOfEra = z - era * 146097;                    // [0, 146096]
                const int64_t yearOfEra = (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524
                                           - dayOfEra / 146096) / 365;         // [0, 399]
                const int64_t year = yearOfEra + era * 400;
                const int64_t dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
                const int64_t shiftedMonth = (5 * dayOfYear + 2) / 153;        // [0, 11]
                const int64_t day = dayOfYear - (153 * shiftedMonth + 2) / 5 + 1;
                const int64_t month = shiftedMonth < 10 ? shiftedMonth + 3 : shiftedMonth - 9;
                Civil out{};
                out.year = year + (month <= 2 ? 1 : 0);
                out.month = static_cast<int>(month);
                out.day = static_cast<int>(day);
                out.hour = static_cast<int>(secondOfDay / 3600);
                out.minute = static_cast<int>((secondOfDay % 3600) / 60);
                out.second = static_cast<int>(secondOfDay % 60);
                return out;
            }

            // Reads count decimal digits; the caller has checked that they are digits.
            inline int ReadDigits(const uint8_t *text, const size_t count) {
                int value = 0;
                for (size_t i = 0; i < count; i++) {
                    value = value * 10 + static_cast<int>(text[i] - '0');
                }
                return value;
            }

            // Appends value as digits zero-padded to the given width.
            inline void AppendDecimal(Stream &out, int64_t value, const int digits) {
                char text[8];
                for (int i = digits - 1; i >= 0; i--) {
                    text[i] = static_cast<char>('0' + value % 10);
                    value /= 10;
                }
                out.insert(out.end(), text, text + digits);
            }

            // The characters of PrintableString that RFC 5280 allows.
            inline bool IsPrintableCharacter(const unsigned char c) {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                       || c == ' ' || c == '\'' || c == '(' || c == ')' || c == '+' || c == ','
                       || c == '-' || c == '.' || c == '/' || c == ':' || c == '=' || c == '?';
            }
        }

        // Reads the identifier and the length octets at the start of [data, data + size).
        // The content is not looked at; use Split or IsWellFormed for that.
        inline Result<Element> ReadHeader(const uint8_t *data, const size_t size) {
            Element element{};
            const char *defect = impl::ReadHeaderDefect(data, size, element);
            if (defect != nullptr) {
                return impl::Error(defect);
            }
            return element;
        }

        // Splits the content octets of a constructed value into its elements. The elements
        // must cover the content completely, so a nested element can neither be truncated
        // nor reach into a sibling.
        inline Result<std::vector<Element> > Split(const uint8_t *content, const size_t size) {
            std::vector<Element> items{};
            size_t offset = 0;
            while (offset < size) {
                Element element{};
                const char *defect = impl::ReadHeaderDefect(content + offset, size - offset, element);
                if (defect != nullptr) {
                    return impl::Error(defect);
                }
                items.push_back(element);
                offset += element.totalSize;
            }
            return items;
        }

        // Checks that [data, data + size) is a run of well-formed elements. The content of
        // constructed elements is checked recursively, at most depth levels deep.
        inline bool IsWellFormed(const uint8_t *data, const size_t size, const int depth) {
            size_t offset = 0;
            while (offset < size) {
                Element element{};
                if (impl::ReadHeaderDefect(data + offset, size - offset, element) != nullptr) {
                    return false;
                }
                if ((element.tag & 0x20) != 0) {
                    if (depth <= 0 || !IsWellFormed(element.content, element.contentSize, depth - 1)) {
                        return false;
                    }
                }
                offset += element.totalSize;
            }
            return true;
        }

        // Converts an X.509 Time into Unix seconds (UTC). Accepted are only the two forms
        // of RFC 5280; see the comment of this file.
        inline bool ReadX509Time(const Element &element, int64_t *outUnix) {
            const size_t size = element.contentSize;
            int64_t year = 0;
            size_t yearDigits = 0;
            if (element.tag == TagUtcTime && size == 13) {
                yearDigits = 2;
            } else if (element.tag == TagGeneralizedTime && size == 15) {
                yearDigits = 4;
            } else {
                return false;
            }
            const uint8_t *text = element.content;
            for (size_t i = 0; i + 1 < size; i++) {
                if (text[i] < '0' || text[i] > '9') {
                    return false;
                }
            }
            if (text[size - 1] != 'Z') {
                return false;
            }
            const int twoDigitYear = impl::ReadDigits(text, 2);
            if (yearDigits == 2) {
                year = twoDigitYear >= 50 ? 1900 + twoDigitYear : 2000 + twoDigitYear;
            } else {
                year = twoDigitYear * 100 + impl::ReadDigits(text + 2, 2);
            }
            const uint8_t *rest = text + yearDigits;
            const int month = impl::ReadDigits(rest, 2);
            const int day = impl::ReadDigits(rest + 2, 2);
            const int hour = impl::ReadDigits(rest + 4, 2);
            const int minute = impl::ReadDigits(rest + 6, 2);
            const int second = impl::ReadDigits(rest + 8, 2);
            if (month < 1 || month > 12 || day < 1 || day > impl::DaysInMonth(year, month)) {
                return false;
            }
            if (hour > 23 || minute > 59 || second > 59) {
                return false;
            }
            *outUnix = impl::DaysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;
            return true;
        }

        // ── Writer ─────────────────────────────────────────────────────────────────────

        // One element from its identifier octet and its content octets, with the shortest
        // form of the length.
        inline Stream Tlv(const uint8_t tag, const Stream &content) {
            Stream out{};
            out.push_back(tag);
            if (content.size() < 0x80) {
                out.push_back(static_cast<uint8_t>(content.size()));
            } else if (content.size() < 0x100) {
                out.push_back(0x81);
                out.push_back(static_cast<uint8_t>(content.size()));
            } else if (content.size() < 0x10000) {
                out.push_back(0x82);
                out.push_back(static_cast<uint8_t>(content.size() >> 8));
                out.push_back(static_cast<uint8_t>(content.size()));
            } else {
                out.push_back(0x83);
                out.push_back(static_cast<uint8_t>(content.size() >> 16));
                out.push_back(static_cast<uint8_t>(content.size() >> 8));
                out.push_back(static_cast<uint8_t>(content.size()));
            }
            out.insert(out.end(), content.begin(), content.end());
            return out;
        }

        inline Stream Sequence(const std::vector<Stream> &items) {
            Stream content{};
            for (size_t i = 0; i < items.size(); i++) {
                content.insert(content.end(), items[i].begin(), items[i].end());
            }
            return Tlv(TagSequence, content);
        }

        inline Stream Set(const std::vector<Stream> &items) {
            Stream content{};
            for (size_t i = 0; i < items.size(); i++) {
                content.insert(content.end(), items[i].begin(), items[i].end());
            }
            return Tlv(TagSet, content);
        }

        // An INTEGER in the shortest two's complement form.
        inline Stream Integer(const int64_t value) {
            uint8_t octets[8];
            const uint64_t bits = static_cast<uint64_t>(value);
            for (int i = 7; i >= 0; i--) {
                octets[i] = static_cast<uint8_t>((bits >> (8 * (7 - i))) & 0xFF);
            }
            size_t first = 0;
            while (first < 7) {
                const uint8_t lead = octets[first];
                const uint8_t next = octets[first + 1];
                const bool redundantZero = lead == 0x00 && (next & 0x80) == 0;
                const bool redundantFF = lead == 0xFF && (next & 0x80) != 0;
                if (!redundantZero && !redundantFF) {
                    break;
                }
                first++;
            }
            const Stream content(octets + first, octets + 8);
            return Tlv(TagInteger, content);
        }

        // BOOLEAN: DER writes true as FF.
        inline Stream Boolean(const bool value) {
            Stream content{};
            content.push_back(value ? 0xFF : 0x00);
            return Tlv(0x01, content);
        }

        // A BIT STRING whose value occupies a whole number of octets.
        inline Stream BitString(const Stream &octets) {
            Stream content{};
            content.push_back(0x00);
            content.insert(content.end(), octets.begin(), octets.end());
            return Tlv(TagBitString, content);
        }

        inline Stream OctetString(const Stream &octets) {
            return Tlv(TagOctetString, octets);
        }

        // A string of an X.509 DirectoryString: PrintableString when every character is
        // printable, UTF8String otherwise. This is what Go writes for a common name.
        inline Stream DirectoryString(const std::string &text) {
            bool printable = true;
            for (size_t i = 0; i < text.size(); i++) {
                if (!impl::IsPrintableCharacter(static_cast<unsigned char>(text[i]))) {
                    printable = false;
                    break;
                }
            }
            const Stream content(text.begin(), text.end());
            return Tlv(printable ? TagPrintableString : TagUtf8String, content);
        }

        // An OBJECT IDENTIFIER from its content octets, for example {0x2B, 0x65, 0x70} for
        // 1.3.101.112. The caller names the arcs; no arc is decoded.
        inline Stream Oid(const std::vector<uint8_t> &contentOctets) {
            const Stream content(contentOctets.begin(), contentOctets.end());
            return Tlv(TagObjectId, content);
        }

        namespace impl {
            inline Stream TimeText(const uint8_t tag, const int64_t unixSeconds, const int yearDigits) {
                const Civil civil = CivilFromUnix(unixSeconds);
                Stream content{};
                AppendDecimal(content, yearDigits == 2 ? civil.year % 100 : civil.year, yearDigits);
                AppendDecimal(content, civil.month, 2);
                AppendDecimal(content, civil.day, 2);
                AppendDecimal(content, civil.hour, 2);
                AppendDecimal(content, civil.minute, 2);
                AppendDecimal(content, civil.second, 2);
                content.push_back('Z');
                return Tlv(tag, content);
            }
        }

        // UTCTime, the form of the years 1950 to 2049. A year outside that range produces
        // the two digits of year % 100; X509Time is the function that chooses.
        inline Stream UtcTime(const int64_t unixSeconds) {
            return impl::TimeText(TagUtcTime, unixSeconds, 2);
        }

        // GeneralizedTime with four year digits. A year beyond 9999 loses its higher digits;
        // X509Time is the function that chooses, and Issue checks the round trip.
        inline Stream GeneralizedTime(const int64_t unixSeconds) {
            return impl::TimeText(TagGeneralizedTime, unixSeconds, 4);
        }

        // The X.509 Time of a moment: UTCTime for the years 1950 to 2049, GeneralizedTime
        // otherwise, as RFC 5280 demands.
        inline Stream X509Time(const int64_t unixSeconds) {
            const int64_t year = impl::CivilFromUnix(unixSeconds).year;
            return year >= 1950 && year <= 2049 ? UtcTime(unixSeconds) : GeneralizedTime(unixSeconds);
        }
    }
}

#endif // CPL_DER_HPP_PLANET_LANTERN_MEADOW_PICNIC_HARBOR_CANYON
