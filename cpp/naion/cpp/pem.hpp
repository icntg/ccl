/*
 * pem.hpp
 * PEM: DER as text between labelled marker lines. Header-only, platform independent,
 * C++11.
 *
 * A block looks like:
 *     -----BEGIN CERTIFICATE-----
 *     <base64 of the DER, wrapped at 64 characters>
 *     -----END CERTIFICATE-----
 * Encode writes this form with '\n' line ends. Decode also accepts '\r\n', text before
 * the first block and text after the last block ("openssl x509 -text" output), but the
 * body itself must be canonical standard base64: any other character, padding in the
 * middle or redundant bits after the last octet is an error. A block whose label is not
 * the label the caller asked for is an error that names the label it found.
 *
 * EncodeAll and DecodeAll handle several blocks of one label in a row, the form a
 * certificate chain is stored in.
 *
 * The module never opens a file. Encode takes the DER and returns text; Decode takes text
 * and returns DER. Reading and writing files is the caller's business.
 */

#ifndef CPL_PEM_HPP_ORBIT_TEXTBOOK_PICNIC_SEASON_GLACIER_CREDIT
#define CPL_PEM_HPP_ORBIT_TEXTBOOK_PICNIC_SEASON_GLACIER_CREDIT

#include <cstddef>
#include <string>
#include <vector>

#include "../../base.hpp"
#include "base64.hpp"

namespace cpl {
    namespace pem {
        // The error of this module: the text is not PEM of the expected label, or a body
        // is not canonical base64.
        enum : int64_t {
            PemError = 0x40000002,
        };

        namespace impl {
            inline cpl::Err Error(const std::string &what) {
                return MakeErr(PemError, std::string("[X] pem: ") + what + " " CPL_FILE_AND_LINE);
            }

            struct Block {
                std::string label;
                Stream bytes;
            };

            // Extracts the next line starting at position. A trailing '\r' belongs to the
            // line end and is dropped; the last line may end without '\n'.
            inline std::string NextLine(const std::string &text, size_t &position) {
                const size_t end = text.find('\n', position);
                std::string line = text.substr(position, end == std::string::npos
                                                        ? std::string::npos : end - position);
                if (!line.empty() && line[line.size() - 1] == '\r') {
                    line.erase(line.size() - 1);
                }
                position = end == std::string::npos ? text.size() : end + 1;
                return line;
            }

            // Parses every block of the text, in order. Text between blocks is ignored.
            inline Result<std::vector<Block> > ParseBlocks(const std::string &text) {
                std::vector<Block> blocks{};
                size_t position = 0;
                while (position < text.size()) {
                    const std::string beginLine = NextLine(text, position);
                    if (beginLine.compare(0, 11, "-----BEGIN ") != 0) {
                        continue;  // prose before a block
                    }
                    if (beginLine.size() < 16
                            || beginLine.compare(beginLine.size() - 5, 5, "-----") != 0) {
                        return Error("a begin line is malformed: " + beginLine);
                    }
                    Block block{};
                    block.label = beginLine.substr(11, beginLine.size() - 16);
                    std::string body{};
                    bool ended = false;
                    while (position <= text.size() && !ended) {
                        const bool lastLine = position >= text.size();
                        std::string line = lastLine ? std::string() : NextLine(text, position);
                        if (!line.empty() && line[0] == '-') {
                            const std::string expected = "-----END " + block.label + "-----";
                            if (line != expected) {
                                return Error("the end line does not close the block that began with "
                                             + block.label + ": " + line);
                            }
                            ended = true;
                            break;
                        }
                        if (lastLine) {
                            break;
                        }
                        body += line;
                    }
                    if (!ended) {
                        return Error("the block of " + block.label + " has no end line");
                    }
                    if (body.empty()) {
                        return Error("the block of " + block.label + " has an empty body");
                    }
                    const auto bytes = base64::Decode(body);
                    if (!bytes) {
                        return Error("the body of " + block.label + " is not canonical base64");
                    }
                    block.bytes = bytes.value();
                    blocks.push_back(block);
                }
                return blocks;
            }
        }

        // One block: the marker lines, the base64 of der wrapped at 64 characters per line,
        // and a final newline.
        inline std::string Encode(const char *label, const Stream &der) {
            const std::string body = base64::Encode(der);
            std::string out = std::string("-----BEGIN ") + label + "-----\n";
            for (size_t i = 0; i < body.size(); i += 64) {
                out += body.substr(i, 64);
                out += '\n';
            }
            out += std::string("-----END ") + label + "-----\n";
            return out;
        }

        // The DER of the first block. Every block in the text must carry the label.
        inline Result<Stream> Decode(const std::string &text, const char *label) {
            const auto blocks = impl::ParseBlocks(text);
            if (!blocks) {
                return cpl::Err(blocks.error());
            }
            for (size_t i = 0; i < blocks->size(); i++) {
                if ((*blocks)[i].label != label) {
                    return impl::Error(std::string("expected a ") + label + " block, found "
                                       + (*blocks)[i].label);
                }
            }
            if (blocks->empty()) {
                return impl::Error(std::string("the text holds no ") + label + " block");
            }
            return (*blocks)[0].bytes;
        }

        // Every block, in the order of the text.
        inline std::string EncodeAll(const char *label, const std::vector<Stream> &ders) {
            std::string out{};
            for (size_t i = 0; i < ders.size(); i++) {
                out += Encode(label, ders[i]);
            }
            return out;
        }

        inline Result<std::vector<Stream> > DecodeAll(const std::string &text, const char *label) {
            const auto blocks = impl::ParseBlocks(text);
            if (!blocks) {
                return cpl::Err(blocks.error());
            }
            for (size_t i = 0; i < blocks->size(); i++) {
                if ((*blocks)[i].label != label) {
                    return impl::Error(std::string("expected a ") + label + " block, found "
                                       + (*blocks)[i].label);
                }
            }
            if (blocks->empty()) {
                return impl::Error(std::string("the text holds no ") + label + " block");
            }
            std::vector<Stream> out{};
            for (size_t i = 0; i < blocks->size(); i++) {
                out.push_back((*blocks)[i].bytes);
            }
            return out;
        }
    }
}

#endif // CPL_PEM_HPP_ORBIT_TEXTBOOK_PICNIC_SEASON_GLACIER_CREDIT
