// identity_peer.cpp - the C++ side of the cross-language test of identity (cpl/identity/test/cross_test.py).
//
// The program prints the lines that the test compares with its own results and with the lines of the
// Go peer (cgl/identity/test/go_peer/main.go). cross_test.py describes the format.
// The program is not part of cpl_test. cross_test.py builds it with the entry of the C layer, or
// you build it yourself:
//   cc -std=gnu11 -I<ccl>/c -c <ccl>/c/ccl.c -o ccl.o
//   c++ -std=c++11 -I<ccl>/cpp -I<ccl> identity_peer.cpp ccl.o -o identity_peer
#include "../strings.hpp"
#include "../utility/identity.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {
    using cpl::Result;
    using cpl::Stream;

    std::string HexOf(const Stream &in) {
        // Lower case hex, as Python and Go print it.
        static const char kDigits[] = "0123456789abcdef";
        std::string out{};
        out.reserve(in.size() * 2);
        for (const uint8_t byte : in) {
            out.push_back(kDigits[byte >> 4]);
            out.push_back(kDigits[byte & 0x0f]);
        }
        return out;
    }

    // A deterministic test input: byte[i] = (i * factor + add) & 0xff, with n bytes.
    Stream Sample(const size_t n, const uint32_t factor, const uint32_t add) {
        Stream out(n);
        for (size_t i = 0; i < n; i++) {
            out[i] = static_cast<uint8_t>((i * factor + add) & 0xff);
        }
        return out;
    }

    // The inputs of the "b32" lines: A (32 inputs), B (16), zeros (8) and 0xff (8).
    std::vector<Stream> TestInputs() {
        std::vector<Stream> inputs{};
        for (size_t n = 1; n <= 32; n++) {
            inputs.push_back(Sample(n, 31, 11));
        }
        for (size_t n = 1; n <= 16; n++) {
            inputs.push_back(Sample(n, 131, 7));
        }
        for (size_t n = 1; n <= 8; n++) {
            inputs.push_back(Stream(n, 0x00));
        }
        for (size_t n = 1; n <= 8; n++) {
            inputs.push_back(Stream(n, 0xff));
        }
        return inputs;
    }

    // The inputs of the "bad" lines: the result of decoding each of them. The inputs are bytes,
    // the same in the three implementations; cross_test.py holds the list with comments.
    // A byte above 127 is appended on its own: in a string literal a hex escape takes in every
    // hex digit that follows it, so "\xff0" is not the byte 0xff and the digit 0.
    const std::vector<std::string> &BadInputs() {
        static const std::vector<std::string> *inputs = [] {
            std::vector<std::string> *out = new std::vector<std::string>();
            out->push_back("");
            out->push_back("I");
            out->push_back("0I0");
            out->push_back("I0ZW0ZW0");
            out->push_back("zw");
            out->push_back("1C");
            out->push_back(std::string(1, '\xff'));
            out->push_back("1CL1CL");
            out->push_back("02SA");
            out->push_back("L0B");
            out->push_back("1cl");
            out->push_back(std::string("1CN0") + '\xff' + "T1C");
            out->push_back("I0");
            out->push_back("z0ZW0ZW0");
            out->push_back(std::string(1, '\xff') + "0ZW0ZW0");
            out->push_back(std::string(1, '\xc3') + '\xa9' + "0ZW0ZW0");
            out->push_back("1CN4JT47");
            out->push_back("1CN4JT47MRL");
            return out;
        }();
        return *inputs;
    }

    // Names the result of a decode by the code of its error.
    std::string Kind(const int64_t code) {
        if (code == cpl::identity::Errors::Base32xInvalidCharacter) {
            return "character";
        }
        if (code == cpl::identity::Errors::Base32xPaddingMismatch) {
            return "padding";
        }
        if (code == cpl::Error::NoData) {
            return "nodata";
        }
        return "other";
    }
} // namespace

int main() {
    using namespace cpl;
    (void)cpl::naion::Init();

    // The MAC list of this machine, sorted, and the host fingerprint that the ids carry.
    std::vector<std::string> macs = cpl::identity::impl::CollectMacAddresses();
    sort(macs.begin(), macs.end());
    std::cout << "macs " << cpl::strings::Join(macs, ",") << "\n";

    const Result<Stream> id = cpl::identity::ObjectId::Generate();
    if (!id) {
        std::cerr << "[X] ObjectId::Generate failed" << std::endl;
        return 1;
    }
    std::cout << "machine " << HexOf(Stream(id.value().begin() + 4, id.value().begin() + 7)) << "\n";
    std::cout << "pid " << cpl::identity::impl::CurrentPid() << "\n";
    std::cout << "gen " << HexOf(id.value()) << "\n";
    std::cout << "genenc " << cpl::identity::Base32x::EncodeForId(id.value()).value() << "\n";

    const std::vector<Stream> inputs = TestInputs();
    for (size_t index = 0; index < inputs.size(); index++) {
        const Stream &in = inputs[index];
        std::cout << "b32 " << index << " " << cpl::identity::Base32x::Encode(in).value() << " "
                  << cpl::identity::Base32x::Encode(in, false).value() << " "
                  << cpl::identity::Base32x::EncodeForId(in).value() << " "
                  << cpl::identity::Base32x::EncodeForId(in, true).value() << "\n";
    }
    for (size_t index = 0; index < BadInputs().size(); index++) {
        const Result<Stream> out = cpl::identity::Base32x::Decode(BadInputs()[index]);
        std::cout << "bad " << index << " " << (out ? "ok" : Kind(out.error().Code.i64));
        if (out) {
            std::cout << " " << HexOf(out.value());
        }
        std::cout << "\n";
    }
    return 0;
}
