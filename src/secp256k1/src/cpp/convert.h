#ifndef SECP_PRIMITIVES_CONVERT_H
#define SECP_PRIMITIVES_CONVERT_H

// Number base conversions for the string forms of GroupElementT, on
// big-endian byte buffers of any length.

#include "../../../compat_layer.h"

#include <cstdint>
#include <cstring>
#include <sstream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace secp_primitives {

template<class Value, class Iter, std::size_t Len>
static int _convertBase(
    Iter begin,
    Iter end,
    int from,
    Value(&dst)[Len],
    int to)
{
    memset(dst, 0, sizeof(Value) * Len);

    int resLen = 0;
    for (auto iter = begin; iter != end; iter++) {
        int carry = *iter;

        for (int i = 0; i < resLen || carry != 0; i++) {
            if (i == resLen) {
                resLen++;
            }

            if (cmp::greater(resLen, Len)) {
                throw std::overflow_error("GroupElement::GroupElement: invalid count");
            }

            int sum = carry + from * dst[i];
            dst[i] = sum % to;
            carry = sum / to;
        }
    }

    for (int i = 0; cmp::less(i, Len / 2); i++) {
        unsigned char tmp = dst[i];
        dst[i] = dst[Len - i - 1];
        dst[Len - i - 1] = tmp;
    }

    return resLen;
}

template<int Len>
static void _negate (uint8_t(&num) [Len])
{
    for (uint8_t& v : num) {
        v ^= 0xFF;
    }

    int carry = 1;
    for (int i = Len - 1; i >= 0 && carry > 0; i--) {
        auto sum = carry + num[i];
        num[i] = sum % 256;
        carry = sum / 256;
    }

    if (carry != 0) {
        throw std::overflow_error("GroupElement::GroupElement: overflow while negate");
    }
}

// Parses a number in base 10 or 16 into big-endian bytes, a negative one in
// two's complement.
template<std::size_t Len>
static void _convertToBytes(uint8_t (&buffer)[Len], const char* str, int base) {
    auto negative = *str == '-';
    if (negative) {
        str++;
    }

    auto strLen = strlen(str);
    std::vector<uint8_t> src(strLen, 0);

    for (int i = 0; cmp::less(i, strLen); i++) {
        char ch = str[i];

        switch (base) {
        case 10:
            if (ch >= '0' && ch <= '9') {
                src[i] = ch - '0';
            } else {
                throw std::invalid_argument("invalid number base 10");
            }
            break;

        case 16:
            if (ch >= '0' && ch <= '9') {
                src[i] = ch - '0';
            } else if (ch >= 'a' && ch <= 'f') {
                src[i] = 10 + ch - 'a';
            } else if (ch >= 'A' && ch <= 'F') {
                src[i] = 10 + ch - 'A';
            } else {
                throw std::invalid_argument("invalid number base 16");
            }
            break;

        default:
            break;
        }
    }

    _convertBase(src.begin(), src.end(), base, buffer, 256);
    if (negative) {
        _negate(buffer);
    }
}

template<std::size_t Len>
static std::string _convertToString(const unsigned char(&buffer) [Len], int base) {
    uint8_t val[Len];
    memcpy(val, buffer, sizeof(val));

    std::stringstream str;
    auto negative = base == 10 && (buffer[0] & 0x80);
    if (negative) {
        _negate(val);
        str << '-';
    }

    unsigned char dst[128];
    int strLen = _convertBase(val, &val[std::extent<decltype(val)>::value], 256, dst, base);

    int startAt = 0;
    while (dst[startAt] == 0) {
        startAt++;
    }

    for (int i = 0; i < strLen; i++) {
        unsigned char v = dst[startAt + i];
        char ch{};
        switch (base) {
        case 10:
            ch = '0' + v;
            break;
        case 16:
            if (v <= 9) {
                ch = '0' + v;
            } else {
                ch = 'a' + v - 10;
            }
            break;
        default:
            break;
        }

        str << ch;
    }

    return str.str();
}

} // namespace secp_primitives

#endif // SECP_PRIMITIVES_CONVERT_H
