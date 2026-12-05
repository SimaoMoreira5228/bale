#include "transfer/pack/pack.hpp"
#include "transfer/receive/cpio_receive.hpp"
#include "transfer/receive/zip_receive.hpp"

#include "formats/cpio/writer.hpp"
#include "formats/zip/writer.hpp"
#include "io/temp_file.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace bale;
using namespace bale::transfer;

namespace fs = std::filesystem;

namespace {

std::string contentsOf(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

std::string mixedData() {
    std::string out(std::size_t{600} << 10, 'a');
    std::uint32_t value = 2463534242;
    for (std::size_t at = 0; at < out.size() / 2; ++at) {
        value ^= value << 13;
        value ^= value >> 17;
        value ^= value << 5;
        out[at] = static_cast<char>(value & 0xFF);
    }
    return out;
}

void makeTree(const fs::path& root) {
    fs::create_directories(root / "sub");
    std::ofstream(root / "data.bin", std::ios::binary) << mixedData();
    std::ofstream(root / "sub" / "empty", std::ios::binary);
}

void checkTree(const fs::path& root) {
    CHECK(contentsOf(root / "data.bin") == mixedData());
    CHECK(fs::is_regular_file(root / "sub" / "empty"));
}

std::size_t countFiles(const fs::path& root) {
    std::size_t count = 0;
    for (const auto& item : fs::recursive_directory_iterator(root)) {
        count += item.is_directory() ? 0U : 1U;
    }
    return count;
}

std::string packCpio(const fs::path& tree, PackCompression compression) {
    std::string stream;
    std::vector<SourceInput> inputs{{tree, "tree"}};
    auto pack = Pack::cpio(inputs, compression, [&stream](std::span<const std::byte> data) {
        stream.append(reinterpret_cast<const char*>(data.data()), data.size());
        return 0;
    });
    REQUIRE(pack);
    while (true) {
        auto done = pack->step();
        REQUIRE(done);
        if (*done) {
            return stream;
        }
    }
}

std::string plainCpio(std::string_view name, std::string_view data) {
    std::string out;
    auto sink = [&out](std::span<const std::byte> chunk) -> Result<void> {
        out.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return {};
    };
    cpio::Writer writer(cpio::airdropOptions);
    REQUIRE(writer.add({.path = ".", .kind = cpio::EntryKind::Directory}, sink));
    REQUIRE(writer.add({.path = name, .size = data.size(), .mode = 0644}, sink));
    REQUIRE(writer.write(std::as_bytes(std::span(data)), sink));
    REQUIRE(writer.finish(sink));
    return out;
}

Result<void> push(CpioReceive& receive, std::string_view stream, std::size_t piece) {
    auto bytes = std::as_bytes(std::span(stream));
    while (!bytes.empty()) {
        auto chunk = bytes.first(std::min(piece, bytes.size()));
        auto written = receive.write(chunk);
        if (!written) {
            return written;
        }
        bytes = bytes.subspan(chunk.size());
    }
    return {};
}

}

TEST_CASE("a pushed cpio upload extracts from every wrapping in any piece size") {
    test::TempPath temp;
    makeTree(temp.path() / "tree");
    const std::string streams[] = {
        packCpio(temp.path() / "tree", PackCompression::Gzip),
        packCpio(temp.path() / "tree", PackCompression::Dvzip),
    };

    int round = 0;
    for (const auto& stream : streams) {
        for (std::size_t piece : {std::size_t{1}, std::size_t{4093}, stream.size()}) {
            auto out = temp.path() / ("out" + std::to_string(round++));
            auto receive = CpioReceive::open(out, {});
            REQUIRE(receive);
            REQUIRE(push(*receive, stream, piece));
            REQUIRE(receive->finish());
            checkTree(out / "tree");
        }
    }

    auto receive = CpioReceive::open(temp.path() / "plain", {});
    REQUIRE(receive);
    REQUIRE(push(*receive, plainCpio("a.txt", "hello"), 7));
    REQUIRE(receive->finish());
    CHECK(contentsOf(temp.path() / "plain" / "a.txt") == "hello");
}

TEST_CASE("a cut or hostile upload fails without leaving partial files") {
    test::TempPath temp;
    makeTree(temp.path() / "tree");

    for (auto compression : {PackCompression::Gzip, PackCompression::Dvzip}) {
        auto stream = packCpio(temp.path() / "tree", compression);
        auto out = temp.path() / (compression == PackCompression::Gzip ? "gzip" : "dvzip");
        auto receive = CpioReceive::open(out, {});
        REQUIRE(receive);
        REQUIRE(push(*receive, std::string_view(stream).substr(0, 100'000), 4096));
        auto finished = receive->finish();
        REQUIRE_FALSE(finished);
        CHECK(finished.error().kind == ErrorKind::Truncated);
        CHECK(countFiles(out) == 0);
    }

    ExtractPolicy small;
    small.limits.maxTotalBytes = 4;
    auto limited = CpioReceive::open(temp.path() / "limited", small);
    REQUIRE(limited);
    auto pushed = push(*limited, plainCpio("a.txt", "hello"), 4096);
    REQUIRE_FALSE(pushed);
    CHECK(pushed.error().kind == ErrorKind::LimitExceeded);

    auto traversal = plainCpio("ab/escape", "x");
    traversal.replace(traversal.find("ab/escape"), 2, "..");
    auto hostile = CpioReceive::open(temp.path() / "hostile", {});
    REQUIRE(hostile);
    auto refused = push(*hostile, traversal, 4096);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().kind == ErrorKind::UnsafePath);
    CHECK_FALSE(fs::exists(temp.path() / "escape"));
}

TEST_CASE("a received ZIP announces its totals and extracts in steps") {
    test::TempPath temp;
    makeTree(temp.path() / "tree");
    std::vector<SourceInput> inputs{{temp.path() / "tree", ""}};
    auto archive = temp.path() / "in.zip";
    auto pack = Pack::zip(inputs, archive);
    REQUIRE(pack);
    while (!pack->step().value()) {
    }

    Limits tight;
    tight.maxTotalBytes = 1000;
    auto refused = ZipReceive::open(archive, tight);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().kind == ErrorKind::LimitExceeded);

    auto receive = ZipReceive::open(archive);
    REQUIRE(receive);
    CHECK(receive->totals().entries == 3);
    CHECK(receive->totals().files == 2);
    CHECK(receive->totals().bytes == mixedData().size());

    REQUIRE(receive->start(temp.path() / "out", {}));
    while (true) {
        auto done = receive->step();
        REQUIRE(done);
        if (*done) {
            break;
        }
    }
    checkTree(temp.path() / "out");
    CHECK(receive->progress().bytes == mixedData().size());
}

TEST_CASE("a ZIP with a traversal name is refused before anything is written") {
    test::TempPath temp;
    fs::create_directories(temp.path());
    auto archive = temp.path() / "evil.zip";
    {
        auto file = File::createNew(archive);
        REQUIRE(file);
        auto writer = zip::Writer::create(std::move(*file));
        REQUIRE(writer);
        REQUIRE(writer->add({.path = "ab/escape"}));
        REQUIRE(writer->finish());
    }
    auto bytes = contentsOf(archive);
    for (auto at = bytes.find("ab/"); at != std::string::npos; at = bytes.find("ab/")) {
        bytes.replace(at, 2, "..");
    }
    std::ofstream(archive, std::ios::binary) << bytes;

    auto receive = ZipReceive::open(archive);
    REQUIRE_FALSE(receive);
    CHECK(receive.error().kind == ErrorKind::UnsafePath);
}

TEST_CASE("a repeated upload keeps identical files and never replaces different ones") {
    test::TempPath temp;
    const auto out = temp.path() / "out";
    auto upload = [&out](std::string_view data) {
        auto receive = CpioReceive::open(out, {});
        REQUIRE(receive);
        auto pushed = push(*receive, plainCpio("a.txt", data), 3);
        if (pushed) {
            pushed = receive->finish();
        }
        return std::pair(pushed, receive->progress().unchanged);
    };

    REQUIRE(upload("hello").first);
    const auto again = upload("hello");
    CHECK(again.first);
    CHECK(again.second == 1);

    for (std::string_view other : {"jello", "hell", "hello!"}) {
        CAPTURE(other);
        const auto refused = upload(other);
        REQUIRE_FALSE(refused.first);
        CHECK(refused.first.error().kind == ErrorKind::AlreadyExists);
        CHECK(contentsOf(out / "a.txt") == "hello");
        CHECK(countFiles(out) == 1);
    }
}

#ifndef _WIN32
TEST_CASE("names only Windows refuses are received unless the policy asks for portable names") {
    test::TempPath temp;
    auto receive = [&temp](const ExtractPolicy& policy) {
        auto opened = CpioReceive::open(temp.path() / "out", policy);
        REQUIRE(opened);
        auto pushed = push(*opened, plainCpio("a:what?", "x"), 4096);
        return pushed ? opened->finish() : pushed;
    };

    ExtractPolicy portableNames;
    portableNames.windowsNames = true;
    CHECK_FALSE(receive(portableNames));
    CHECK(receive({}));
    CHECK(contentsOf(temp.path() / "out" / "a:what?") == "x");
}

TEST_CASE("a packed ZIP copies contained links and reports the others") {
    test::TempPath temp;
    auto tree = temp.path() / "tree";
    fs::create_directories(tree);
    std::ofstream(tree / "real") << "content";
    std::ofstream(temp.path() / "secret") << "outside";
    fs::create_symlink("real", tree / "inside");
    fs::create_symlink("../secret", tree / "outside");

    std::vector<SourceInput> inputs{{tree, ""}};
    auto pack = Pack::zip(inputs, temp.path() / "out.zip");
    REQUIRE(pack);
    while (!pack->step().value()) {
    }
    REQUIRE(pack->skipped().size() == 1);
    CHECK(pack->skipped()[0].path == "outside");

    auto receive = ZipReceive::open(temp.path() / "out.zip");
    REQUIRE(receive);
    REQUIRE(receive->start(temp.path() / "out", {}));
    while (!receive->step().value()) {
    }
    CHECK(contentsOf(temp.path() / "out" / "inside") == "content");
    CHECK_FALSE(fs::is_symlink(temp.path() / "out" / "inside"));
    CHECK_FALSE(fs::exists(temp.path() / "out" / "outside"));
}
#endif
