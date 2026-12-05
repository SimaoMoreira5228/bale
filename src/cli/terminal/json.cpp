#include "cli/terminal/json.hpp"

#include <cstddef>
#include <print>

namespace bale::cli {

namespace {

constexpr char hexDigits[] = "0123456789abcdef";

std::size_t utf8SequenceLength(std::string_view text, std::size_t at) {
    auto byte = [&](std::size_t index) {
        return static_cast<unsigned char>(text[index]);
    };
    auto continuation = [&](std::size_t index) {
        return index < text.size() && (byte(index) & 0xC0) == 0x80;
    };

    const unsigned char first = byte(at);
    if (first >= 0xC2 && first <= 0xDF) {
        return continuation(at + 1) ? 2 : 0;
    }
    if (first >= 0xE0 && first <= 0xEF) {
        if (!continuation(at + 1) || !continuation(at + 2)) {
            return 0;
        }
        const unsigned char second = byte(at + 1);
        if (first == 0xE0 && second < 0xA0) {
            return 0;
        }
        if (first == 0xED && second > 0x9F) {
            return 0;
        }
        return 3;
    }
    if (first >= 0xF0 && first <= 0xF4) {
        if (!continuation(at + 1) || !continuation(at + 2) || !continuation(at + 3)) {
            return 0;
        }
        const unsigned char second = byte(at + 1);
        if (first == 0xF0 && second < 0x90) {
            return 0;
        }
        if (first == 0xF4 && second > 0x8F) {
            return 0;
        }
        return 4;
    }
    return 0;
}

}

void JsonWriter::separate() {
    if (afterKey_) {
        afterKey_ = false;
        return;
    }
    if (first_.empty()) {
        return;
    }
    if (!first_.back()) {
        writeRaw(",");
    }
    first_.back() = false;
}

void JsonWriter::writeRaw(std::string_view text) {
    if (!text.empty()) {
        std::fwrite(text.data(), 1, text.size(), out_);
    }
}

void JsonWriter::writeString(std::string_view value) {
    writeRaw("\"");
    std::size_t index = 0;
    while (index < value.size()) {
        const auto byte = static_cast<unsigned char>(value[index]);
        switch (byte) {
        case '"':
            writeRaw("\\\"");
            ++index;
            continue;
        case '\\':
            writeRaw("\\\\");
            ++index;
            continue;
        case '\b':
            writeRaw("\\b");
            ++index;
            continue;
        case '\f':
            writeRaw("\\f");
            ++index;
            continue;
        case '\n':
            writeRaw("\\n");
            ++index;
            continue;
        case '\r':
            writeRaw("\\r");
            ++index;
            continue;
        case '\t':
            writeRaw("\\t");
            ++index;
            continue;
        default:
            break;
        }

        if (byte < 0x20) {
            const char escape[] = {
                '\\',
                'u',
                '0',
                '0',
                hexDigits[byte >> 4],
                hexDigits[byte & 0xF],
            };
            writeRaw(std::string_view(escape, sizeof(escape)));
            ++index;
            continue;
        }
        if (byte < 0x80) {
            writeRaw(value.substr(index, 1));
            ++index;
            continue;
        }

        const std::size_t length = utf8SequenceLength(value, index);
        if (length == 0) {
            writeRaw("\xEF\xBF\xBD");
            ++index;
            continue;
        }
        writeRaw(value.substr(index, length));
        index += length;
    }
    writeRaw("\"");
}

void JsonWriter::beginObject() {
    separate();
    writeRaw("{");
    first_.push_back(true);
}

void JsonWriter::endObject() {
    first_.pop_back();
    writeRaw("}");
}

void JsonWriter::beginArray() {
    separate();
    writeRaw("[");
    first_.push_back(true);
}

void JsonWriter::endArray() {
    first_.pop_back();
    writeRaw("]");
}

void JsonWriter::key(std::string_view name) {
    separate();
    writeString(name);
    writeRaw(":");
    afterKey_ = true;
}

void JsonWriter::string(std::string_view value) {
    separate();
    writeString(value);
}

void JsonWriter::number(std::uint64_t value) {
    separate();
    std::print(out_, "{}", value);
}

void JsonWriter::number(std::int64_t value) {
    separate();
    std::print(out_, "{}", value);
}

void JsonWriter::boolean(bool value) {
    separate();
    writeRaw(value ? "true" : "false");
}

void JsonWriter::null() {
    separate();
    writeRaw("null");
}

}
