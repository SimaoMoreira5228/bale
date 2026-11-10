#pragma once

#include <cstdint>
#include <cstdio>
#include <string_view>
#include <vector>

namespace bale::cli {

class JsonWriter {
  public:
    explicit JsonWriter(std::FILE* out) : out_(out) {
    }

    void beginObject();
    void endObject();
    void beginArray();
    void endArray();
    void key(std::string_view name);
    void string(std::string_view value);
    void number(std::uint64_t value);
    void number(std::int64_t value);
    void boolean(bool value);
    void null();

  private:
    void separate();
    void writeRaw(std::string_view text);
    void writeString(std::string_view value);

    std::FILE* out_;
    std::vector<bool> first_;
    bool afterKey_ = false;
};

}
