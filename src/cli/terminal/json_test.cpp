#include "cli/terminal/json.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <doctest/doctest.h>
#include <string>
#include <string_view>

namespace {

std::string drain(std::FILE* stream) {
    REQUIRE(std::fflush(stream) == 0);
    REQUIRE(std::fseek(stream, 0, SEEK_SET) == 0);

    std::string text;
    std::array<char, 256> buffer{};
    while (true) {
        const auto count = std::fread(buffer.data(), 1, buffer.size(), stream);
        if (count == 0) {
            break;
        }
        text.append(buffer.data(), count);
    }
    return text;
}

}

TEST_CASE("JSON writer escapes hostile strings and nests values") {
    std::FILE* stream = std::tmpfile();
    REQUIRE(stream != nullptr);

    bale::cli::JsonWriter json(stream);
    json.beginObject();
    json.key("name");
    json.string("quote\" backslash\\ newline\n tab\t");
    json.key("control");
    json.string(std::string_view("\x01", 1));
    json.key("invalid");
    json.string(std::string_view("\xFF", 1));
    json.key("items");
    json.beginArray();
    json.number(std::uint64_t{7});
    json.boolean(true);
    json.null();
    json.endArray();
    json.endObject();

    const std::string expected = "{\"name\":\"quote\\\" backslash\\\\ newline\\n tab\\t\","
                                 "\"control\":\"\\u0001\","
                                 "\"invalid\":\"\xEF\xBF\xBD\","
                                 "\"items\":[7,true,null]}";
    CHECK(drain(stream) == expected);
    std::fclose(stream);
}

TEST_CASE("JSON writer emits top-level arrays and signed numbers") {
    std::FILE* stream = std::tmpfile();
    REQUIRE(stream != nullptr);

    bale::cli::JsonWriter json(stream);
    json.beginArray();
    json.number(std::int64_t{-5});
    json.string("ok");
    json.endArray();

    CHECK(drain(stream) == "[-5,\"ok\"]");
    std::fclose(stream);
}
