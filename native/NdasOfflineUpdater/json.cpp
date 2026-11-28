#include "json.h"

#include <cstdio>
#include <cstdlib>
#include <utility>

namespace {

constexpr int kMaxDepth = 64;

void AppendUtf8(std::string& out, uint32_t codePoint) {
    if (codePoint <= 0x7F) {
        out.push_back(static_cast<char>(codePoint));
    } else if (codePoint <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (codePoint >> 6)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    } else if (codePoint <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (codePoint >> 12)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (codePoint >> 18)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    }
}

class Parser {
public:
    explicit Parser(const std::string& input)
        : begin_(input.data()), p_(input.data()), end_(input.data() + input.size()) {}

    bool Parse(JsonValue& out) {
        SkipWhitespace();
        if (!ParseValue(out)) {
            return false;
        }
        SkipWhitespace();
        if (p_ != end_) {
            return Fail("unexpected trailing characters");
        }
        return true;
    }

    std::string error;

private:
    const char* begin_;
    const char* p_;
    const char* end_;
    int depth_ = 0;

    bool Fail(const char* what) {
        if (error.empty()) {
            char buffer[160];
            std::snprintf(buffer, sizeof(buffer), "%s (offset %d)", what,
                          static_cast<int>(p_ - begin_));
            error = buffer;
        }
        return false;
    }

    void SkipWhitespace() {
        while (p_ < end_ && (*p_ == ' ' || *p_ == '\t' || *p_ == '\r' || *p_ == '\n')) {
            ++p_;
        }
    }

    bool Consume(char expected) {
        if (p_ < end_ && *p_ == expected) {
            ++p_;
            return true;
        }
        return Fail("unexpected character");
    }

    bool ParseValue(JsonValue& out) {
        if (p_ >= end_) {
            return Fail("unexpected end of input");
        }
        switch (*p_) {
        case '{':
            return ParseObject(out);
        case '[':
            return ParseArray(out);
        case '"':
            out.type = JsonValue::Type::String;
            return ParseString(out.text);
        case 't':
            if (end_ - p_ >= 4 && std::string(p_, p_ + 4) == "true") {
                p_ += 4;
                out.type = JsonValue::Type::Bool;
                out.boolean = true;
                return true;
            }
            return Fail("invalid literal");
        case 'f':
            if (end_ - p_ >= 5 && std::string(p_, p_ + 5) == "false") {
                p_ += 5;
                out.type = JsonValue::Type::Bool;
                out.boolean = false;
                return true;
            }
            return Fail("invalid literal");
        case 'n':
            if (end_ - p_ >= 4 && std::string(p_, p_ + 4) == "null") {
                p_ += 4;
                out.type = JsonValue::Type::Null;
                return true;
            }
            return Fail("invalid literal");
        default:
            if (*p_ == '-' || (*p_ >= '0' && *p_ <= '9')) {
                return ParseNumber(out);
            }
            return Fail("unexpected value");
        }
    }

    bool ParseNumber(JsonValue& out) {
        const char* start = p_;
        if (p_ < end_ && *p_ == '-') {
            ++p_;
        }
        while (p_ < end_ && *p_ >= '0' && *p_ <= '9') {
            ++p_;
        }
        if (p_ < end_ && *p_ == '.') {
            ++p_;
            while (p_ < end_ && *p_ >= '0' && *p_ <= '9') {
                ++p_;
            }
        }
        if (p_ < end_ && (*p_ == 'e' || *p_ == 'E')) {
            ++p_;
            if (p_ < end_ && (*p_ == '+' || *p_ == '-')) {
                ++p_;
            }
            while (p_ < end_ && *p_ >= '0' && *p_ <= '9') {
                ++p_;
            }
        }
        if (p_ == start) {
            return Fail("invalid number");
        }
        std::string literal(start, p_);
        char* parsedEnd = nullptr;
        out.number = std::strtod(literal.c_str(), &parsedEnd);
        if (parsedEnd == literal.c_str()) {
            return Fail("invalid number");
        }
        out.type = JsonValue::Type::Number;
        return true;
    }

    bool ReadHex4(uint32_t& value) {
        if (end_ - p_ < 4) {
            return false;
        }
        value = 0;
        for (int i = 0; i < 4; ++i) {
            char c = *p_++;
            uint32_t digit;
            if (c >= '0' && c <= '9') {
                digit = static_cast<uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                digit = static_cast<uint32_t>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                digit = static_cast<uint32_t>(c - 'A' + 10);
            } else {
                return false;
            }
            value = (value << 4) | digit;
        }
        return true;
    }

    bool ParseString(std::string& out) {
        if (!Consume('"')) {
            return false;
        }
        out.clear();
        while (p_ < end_) {
            unsigned char c = static_cast<unsigned char>(*p_++);
            if (c == '"') {
                return true;
            }
            if (c == '\\') {
                if (p_ >= end_) {
                    break;
                }
                char escaped = *p_++;
                switch (escaped) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t first = 0;
                    if (!ReadHex4(first)) {
                        return Fail("invalid unicode escape");
                    }
                    uint32_t codePoint = first;
                    if (first >= 0xD800 && first <= 0xDBFF && end_ - p_ >= 6 &&
                        p_[0] == '\\' && p_[1] == 'u') {
                        p_ += 2;
                        uint32_t second = 0;
                        if (!ReadHex4(second)) {
                            return Fail("invalid unicode escape");
                        }
                        if (second >= 0xDC00 && second <= 0xDFFF) {
                            codePoint = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                        } else {
                            AppendUtf8(out, first);
                            codePoint = second;
                        }
                    }
                    AppendUtf8(out, codePoint);
                    break;
                }
                default:
                    return Fail("invalid escape sequence");
                }
            } else if (c < 0x20) {
                return Fail("control character in string");
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
        return Fail("unterminated string");
    }

    bool ParseObject(JsonValue& out) {
        if (++depth_ > kMaxDepth) {
            return Fail("nesting too deep");
        }
        out.type = JsonValue::Type::Object;
        if (!Consume('{')) {
            return false;
        }
        SkipWhitespace();
        if (p_ < end_ && *p_ == '}') {
            ++p_;
            --depth_;
            return true;
        }
        while (true) {
            SkipWhitespace();
            std::string key;
            if (!ParseString(key)) {
                return false;
            }
            SkipWhitespace();
            if (!Consume(':')) {
                return false;
            }
            SkipWhitespace();
            JsonValue value;
            if (!ParseValue(value)) {
                return false;
            }
            out.object[std::move(key)] = std::move(value);
            SkipWhitespace();
            if (p_ < end_ && *p_ == ',') {
                ++p_;
                continue;
            }
            if (Consume('}')) {
                --depth_;
                return true;
            }
            return Fail("expected ',' or '}'");
        }
    }

    bool ParseArray(JsonValue& out) {
        if (++depth_ > kMaxDepth) {
            return Fail("nesting too deep");
        }
        out.type = JsonValue::Type::Array;
        if (!Consume('[')) {
            return false;
        }
        SkipWhitespace();
        if (p_ < end_ && *p_ == ']') {
            ++p_;
            --depth_;
            return true;
        }
        while (true) {
            SkipWhitespace();
            JsonValue value;
            if (!ParseValue(value)) {
                return false;
            }
            out.array.push_back(std::move(value));
            SkipWhitespace();
            if (p_ < end_ && *p_ == ',') {
                ++p_;
                continue;
            }
            if (Consume(']')) {
                --depth_;
                return true;
            }
            return Fail("expected ',' or ']'");
        }
    }
};

}  // namespace

bool ParseJson(const std::string& input, JsonValue& out, std::string& error) {
    Parser parser(input);
    out = JsonValue{};
    if (!parser.Parse(out)) {
        error = parser.error.empty() ? "invalid JSON" : parser.error;
        return false;
    }
    return true;
}
