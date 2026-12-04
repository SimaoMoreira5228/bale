#include "transfer/receiver.hpp"

#include "io/temp_file.hpp"
#include "transfer/chunk_source.hpp"
#include "transfer/source_scan.hpp"
#include "transfer/stream_receiver.hpp"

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

using Message = std::vector<std::byte>;

std::string noise(std::size_t length, std::uint32_t seed = 2463534242) {
    std::string out(length, '\0');
    std::uint32_t value = seed;
    for (char& byte : out) {
        value ^= value << 13;
        value ^= value >> 17;
        value ^= value << 5;
        byte = static_cast<char>(value & 0xFF);
    }
    return out;
}

void put(const fs::path& path, const std::string& contents) {
    std::ofstream(path, std::ios::binary) << contents;
}

std::string contentsOf(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

Message messageOf(const PackedChunk& chunk) {
    Message message;
    REQUIRE(encodeChunkHeader(chunk, message));
    message.insert(message.end(), chunk.bytes.begin(), chunk.bytes.end());
    return message;
}

Manifest copyOf(const Manifest& manifest) {
    auto encoded = manifest.encoded();
    auto copy = Manifest::decode({encoded.begin(), encoded.end()});
    REQUIRE(copy);
    return std::move(*copy);
}

struct Fixture {
    bale::test::TempPath temp;
    fs::path tree = temp.path() / "tree";
    fs::path state = temp.path() / "state";
    fs::path destination = temp.path() / "out";
    std::string big = noise(5 * 4096 + 100);
    std::string text = std::string(10'000, 'a') + noise(100, 7);

    Fixture() {
        fs::create_directories(tree / "sub");
        put(tree / "big", big);
        put(tree / "copy", big);
        put(tree / "empty", "");
        put(tree / "sub" / "text", text);
    }

    ChunkSource source() const {
        SourceOptions options;
        options.chunking.chunkSize = 4096;
        const std::vector<SourceInput> inputs{{.path = tree, .name = "data"}};
        auto opened = ChunkSource::open(inputs, options);
        REQUIRE(opened);
        return std::move(*opened);
    }

    Receiver receiver(const ChunkSource& from) const {
        auto opened = Receiver::open(state, copyOf(from.manifest()));
        REQUIRE(opened);
        while (true) {
            auto resumed = opened->resume();
            REQUIRE(resumed);
            if (*resumed) {
                return std::move(*opened);
            }
        }
    }

    fs::path stateFile() const {
        return fs::directory_iterator(state)->path();
    }

    void checkDestination() const {
        CHECK(contentsOf(destination / "data" / "big") == big);
        CHECK(contentsOf(destination / "data" / "copy") == big);
        CHECK(contentsOf(destination / "data" / "empty").empty());
        CHECK(contentsOf(destination / "data" / "sub" / "text") == text);
    }
};

std::vector<ChunkKey> wanted(const Receiver& receiver) {
    auto encoded = receiver.want();
    REQUIRE(encoded);
    auto keys = decodeWant(*encoded, receiver.manifest());
    REQUIRE(keys);
    return std::move(*keys);
}

void send(ChunkSource& source, Receiver& receiver, std::size_t count) {
    auto keys = wanted(receiver);
    for (std::size_t index = 0; index < std::min(count, keys.size()); ++index) {
        auto chunk = source.read(keys[index]);
        REQUIRE(chunk);
        auto outcome = receiver.accept(messageOf(*chunk));
        REQUIRE(outcome);
        CHECK(*outcome == ChunkOutcome::Stored);
    }
}

Result<void> commit(Receiver& receiver, const fs::path& destination, const ExtractPolicy& policy) {
    auto begun = receiver.beginCommit(destination, policy);
    if (!begun) {
        return begun;
    }
    while (true) {
        auto finished = receiver.commitStep();
        if (!finished) {
            return tl::unexpected<Error>(finished.error());
        }
        if (*finished) {
            return {};
        }
    }
}

}

TEST_CASE("an interrupted receive resumes, fetches only missing chunks and commits") {
    Fixture fixture;
    auto source = fixture.source();
    const std::uint64_t total = fixture.big.size() * 2 + fixture.text.size();

    std::size_t chunks = 0;
    {
        auto receiver = fixture.receiver(source);
        auto progress = receiver.progress();
        CHECK(progress.totalBytes == total);
        CHECK(progress.chunkBytes < total - fixture.big.size() + 1);
        CHECK(progress.missingBytes == progress.chunkBytes);
        chunks = wanted(receiver).size();
        CHECK(chunks == progress.chunks);

        send(source, receiver, 3);
        CHECK_FALSE(fs::exists(fixture.destination));
        auto early = receiver.beginCommit(fixture.destination);
        REQUIRE_FALSE(early);
        CHECK(early.error().kind == ErrorKind::Truncated);
    }

    auto receiver = fixture.receiver(source);
    CHECK(wanted(receiver).size() == chunks - 3);
    CHECK(receiver.progress().missingBytes == receiver.progress().chunkBytes - 3 * 4096);

    send(source, receiver, chunks);
    CHECK(receiver.progress().missingBytes == 0);
    REQUIRE(commit(receiver, fixture.destination, {}));

    fixture.checkDestination();
    CHECK(receiver.commitProgress().bytes == total);
    CHECK(fs::is_empty(fixture.state));
    CHECK_FALSE(receiver.want());
}

TEST_CASE("corrupted and torn stored chunks are wanted again") {
    Fixture fixture;
    auto source = fixture.source();
    std::size_t chunks = 0;
    {
        auto receiver = fixture.receiver(source);
        chunks = wanted(receiver).size();
        send(source, receiver, 4);
    }
    const auto intact = contentsOf(fixture.stateFile());

    auto missingAfter = [&](const std::string& damaged) {
        put(fixture.stateFile(), damaged);
        return wanted(fixture.receiver(source)).size();
    };

    auto flippedBody = intact;
    flippedBody[intact.size() / 4 + 100] ^= 1;
    CHECK(missingAfter(flippedBody) == chunks - 3);

    CHECK(missingAfter(intact.substr(0, intact.size() - 1)) == chunks - 3);

    auto flippedHeader = intact;
    flippedHeader[40] ^= 1;
    CHECK(missingAfter(flippedHeader) == chunks);

    CHECK(missingAfter(intact + std::string(200, '\0')) == chunks - 4);
    CHECK(missingAfter("not a partial store") == chunks);

    auto receiver = fixture.receiver(source);
    send(source, receiver, chunks);
    REQUIRE(commit(receiver, fixture.destination, {}));
    fixture.checkDestination();
}

TEST_CASE("a receiver stores only verified chunks of its manifest") {
    Fixture fixture;
    auto source = fixture.source();
    auto receiver = fixture.receiver(source);
    auto keys = wanted(receiver);

    auto chunk = source.read(keys[0]);
    REQUIRE(chunk);
    auto message = messageOf(*chunk);
    message.back() ^= std::byte{1};
    auto forged = receiver.accept(message);
    REQUIRE_FALSE(forged);

    const std::string other = "not in the manifest";
    auto bytes = std::as_bytes(std::span(other));
    auto unknown =
        receiver.accept(messageOf(PackedChunk{.key = archive::chunkKeyOf(bytes), .bytes = bytes}));
    REQUIRE_FALSE(unknown);
    CHECK(unknown.error().kind == ErrorKind::Malformed);
    CHECK(wanted(receiver).size() == keys.size());

    auto good = source.read(keys[0]);
    REQUIRE(good);
    const auto genuine = messageOf(*good);
    CHECK(receiver.accept(genuine) == ChunkOutcome::Stored);
    CHECK(receiver.accept(genuine) == ChunkOutcome::AlreadyHeld);
}

TEST_CASE("one state is used by one receiver at a time") {
    Fixture fixture;
    auto source = fixture.source();
    {
        auto first = fixture.receiver(source);
        auto second = Receiver::open(fixture.state, copyOf(source.manifest()));
        REQUIRE_FALSE(second);
        CHECK(second.error().kind == ErrorKind::AlreadyExists);
    }
    auto again = fixture.receiver(source);
    REQUIRE(again.discard());
    CHECK(fs::is_empty(fixture.state));
}

TEST_CASE("a state file planted as a hard link is not truncated") {
    Fixture fixture;
    auto source = fixture.source();
    fs::path name;
    {
        auto receiver = fixture.receiver(source);
        name = fixture.stateFile();
    }
    fs::remove(name);
    put(fixture.temp.path() / "victim", "precious");
    fs::create_hard_link(fixture.temp.path() / "victim", name);

    auto opened = Receiver::open(fixture.state, copyOf(source.manifest()));
    REQUIRE_FALSE(opened);
    CHECK(opened.error().kind == ErrorKind::UnsafePath);
    CHECK(contentsOf(fixture.temp.path() / "victim") == "precious");
}

TEST_CASE("a failed commit keeps the received chunks for another attempt") {
    Fixture fixture;
    auto source = fixture.source();
    auto receiver = fixture.receiver(source);
    send(source, receiver, 100);

    fs::create_directories(fixture.destination / "data");
    put(fixture.destination / "data" / "copy", "mine");
    auto refused = commit(receiver, fixture.destination, {});
    REQUIRE_FALSE(refused);
    CHECK(refused.error().kind == ErrorKind::AlreadyExists);
    CHECK(contentsOf(fixture.destination / "data" / "copy") == "mine");
    CHECK(receiver.progress().missingChunks == 0);

    ExtractPolicy replace;
    replace.overwrite = OverwritePolicy::Replace;
    REQUIRE(commit(receiver, fixture.destination, replace));
    fixture.checkDestination();
}

TEST_CASE("a want message is bound to its manifest and bounded by it") {
    Fixture fixture;
    auto source = fixture.source();
    const Manifest& manifest = source.manifest();
    const std::size_t unique = ChunkCatalog(manifest).keys().size();

    std::vector<bool> sparse(unique);
    sparse[1] = true;
    sparse[2] = true;
    sparse[unique - 1] = true;
    auto encoded = encodeWant(manifest.digest(), sparse);
    auto keys = decodeWant(encoded, manifest);
    REQUIRE(keys);
    CHECK(keys->size() == 3);
    CHECK(keys->back() == ChunkCatalog(manifest).keys()[unique - 1]);

    auto foreign = encoded;
    foreign[1] ^= std::byte{1};
    CHECK_FALSE(decodeWant(foreign, manifest));

    auto cut = encoded;
    cut.pop_back();
    CHECK_FALSE(decodeWant(cut, manifest));

    auto past = encoded;
    past.push_back(std::byte{0});
    past.push_back(std::byte{0});
    CHECK_FALSE(decodeWant(past, manifest));

    auto huge = encodeWant(manifest.digest(), std::vector<bool>(unique, true));
    huge.back() = std::byte{0x7F};
    CHECK_FALSE(decodeWant(huge, manifest));
}

TEST_CASE("a hostile symlink cannot make a commit escape the destination") {
    bale::test::TempPath temp;
    const std::vector<ManifestEntry> entries{
        {.path = "link", .target = "../outside", .kind = EntryKind::Symlink},
    };
    auto encoded = encodeManifest({}, entries, {});
    REQUIRE(encoded);
    auto manifest = Manifest::decode(std::move(*encoded));
    REQUIRE(manifest);
    auto receiver = Receiver::open(temp.path() / "state", std::move(*manifest));
    REQUIRE(receiver);

    ExtractPolicy policy;
    policy.symlinks = SymlinkPolicy::AllowContained;
    auto result = commit(*receiver, temp.path() / "out", policy);
    REQUIRE_FALSE(result);
    CHECK(result.error().kind == ErrorKind::UnsafePath);
    CHECK_FALSE(fs::exists(fs::symlink_status(temp.path() / "out" / "link")));
}

TEST_CASE("a stream is received into the destination and refuses unannounced data") {
    bale::test::TempPath temp;
    const std::string data = noise(10'000);
    StreamOptions options;
    options.chunking.chunkSize = 4096;
    auto writer = StreamWriter::create(options);
    REQUIRE(writer);
    auto receiver = StreamReceiver::open(temp.path() / "out");
    REQUIRE(receiver);

    auto deliver = [&](const Result<std::optional<StreamedChunk>>& chunk) {
        REQUIRE(chunk);
        if (*chunk) {
            REQUIRE(receiver->accept((*chunk)->record));
            CHECK(receiver->awaitingChunk());
            REQUIRE(receiver->acceptChunk(messageOf((*chunk)->chunk)));
        }
    };
    auto apply = [&](const Result<std::span<const std::byte>>& record) {
        REQUIRE(record);
        REQUIRE(receiver->accept(*record));
    };

    apply(writer->start());
    apply(writer->addEntry(ManifestEntry{.path = "file"}));
    auto rest = std::as_bytes(std::span(data));
    while (!rest.empty()) {
        deliver(writer->write(rest));
    }
    deliver(writer->flush());
    apply(writer->endFile());
    apply(writer->finish());
    CHECK(receiver->finished());
    CHECK(contentsOf(temp.path() / "out" / "file") == data);

    auto other = StreamReceiver::open(temp.path() / "other");
    REQUIRE(other);
    const auto stray = std::as_bytes(std::span(data)).first(4);
    auto refused = other->acceptChunk(
        messageOf(PackedChunk{.key = archive::chunkKeyOf(stray), .bytes = stray})
    );
    REQUIRE_FALSE(refused);
    CHECK_FALSE(other->finished());
}

TEST_CASE("a source scan advances in bounded steps and matches a blocking open") {
    bale::test::TempPath temp;
    fs::create_directories(temp.path());
    put(temp.path() / "large", noise(20 * 1024 * 1024));
    const std::vector<SourceInput> inputs{{.path = temp.path() / "large", .name = "large"}};

    for (auto policy : {archive::ChunkPolicy::Fixed, archive::ChunkPolicy::Cdc}) {
        SourceOptions options;
        options.chunking.policy = policy;
        options.workers = 1;
        auto scan = SourceScan::start(inputs, options);
        REQUIRE(scan);
        CHECK_FALSE(scan->progress().listed);
        REQUIRE(scan->step());
        CHECK(scan->progress().listed);
        CHECK(scan->progress().hashedBytes == 0);

        auto first = scan->step();
        REQUIRE(first);
        CHECK_FALSE(*first);
        CHECK(scan->progress().hashedBytes > 0);
        CHECK(scan->progress().hashedBytes <= 8 * 1024 * 1024);

        while (true) {
            auto finished = scan->step();
            REQUIRE(finished);
            if (*finished) {
                break;
            }
        }
        CHECK(scan->progress().hashedBytes == scan->progress().totalBytes);

        auto stepped = std::move(*scan).finish();
        auto direct = ChunkSource::open(inputs, options);
        REQUIRE(stepped);
        REQUIRE(direct);
        CHECK(stepped->manifest().digest() == direct->manifest().digest());
    }
}

namespace {

void seed(Receiver& receiver, const std::vector<fs::path>& sources) {
    REQUIRE(receiver.beginSeed(sources));
    while (true) {
        auto finished = receiver.seedStep();
        REQUIRE(finished);
        if (*finished) {
            return;
        }
    }
}

}

TEST_CASE("a changed tree re-sent over its previous copy moves only new chunks") {
    for (auto policy : {archive::ChunkPolicy::Fixed, archive::ChunkPolicy::Cdc}) {
        bale::test::TempPath temp;
        const fs::path tree = temp.path() / "tree";
        const fs::path out = temp.path() / "out";
        fs::create_directories(tree);
        put(tree / "a", noise(3 << 20));
        put(tree / "b", noise(100'000, 5));

        SourceOptions options;
        options.chunking.policy = policy;
        options.chunking.chunkSize = 64 << 10;
        options.chunking.cdc = {.min = 16 << 10, .target = 64 << 10, .max = 256 << 10};
        const std::vector<SourceInput> inputs{{.path = tree, .name = "data"}};
        auto transferred = [&]() {
            auto source = ChunkSource::open(inputs, options);
            REQUIRE(source);
            auto receiver = Receiver::open(temp.path() / "state", copyOf(source->manifest()));
            REQUIRE(receiver);
            REQUIRE(receiver->resume());
            seed(*receiver, {out});
            const std::size_t count = wanted(*receiver).size();
            send(*source, *receiver, count);

            ExtractPolicy replace;
            replace.overwrite = OverwritePolicy::Replace;
            REQUIRE(commit(*receiver, out, replace));
            CHECK(contentsOf(out / "data" / "a") == contentsOf(tree / "a"));
            CHECK(contentsOf(out / "data" / "b") == contentsOf(tree / "b"));
            return std::pair<std::size_t, std::size_t>(count, receiver->progress().chunks);
        };

        const auto first = transferred();
        CHECK(first.first == first.second);

        // The files swap places, so the commit overwrites the very files the chunks came from.
        put(tree / "a", contentsOf(tree / "a") + noise(100, 9));
        fs::rename(tree / "a", tree / "swap");
        fs::rename(tree / "b", tree / "a");
        fs::rename(tree / "swap", tree / "b");

        const auto second = transferred();
        CHECK(second.first <= 2);
        CHECK(second.second > 2);
    }
}

TEST_CASE("seeding reads neither through symlinks nor from missing sources") {
    Fixture fixture;
    auto source = fixture.source();
    auto receiver = fixture.receiver(source);
    const std::size_t all = wanted(receiver).size();

    const fs::path seeds = fixture.temp.path() / "seeds";
    fs::create_directories(seeds);
    std::error_code unsupported;
    fs::create_directory_symlink(fixture.tree, seeds / "directory", unsupported);
    if (!unsupported) {
        fs::create_symlink(fixture.tree / "big", seeds / "file");
        seed(receiver, {seeds, seeds / "directory", seeds / "file", seeds / "absent"});
        CHECK(wanted(receiver).size() == all);
        CHECK(receiver.seedProgress().files == 0);
        CHECK_FALSE(File::openRegularBeneath(seeds, fs::path("directory") / "big"));
    }
    CHECK_FALSE(File::openRegularBeneath(seeds, fs::path("..") / "tree" / "big"));

    seed(receiver, {fixture.tree / "big"});
    CHECK(receiver.seedProgress().reusedChunks == 6);
    CHECK(wanted(receiver).size() == all - 6);
}

TEST_CASE("a commit can be retried without overwriting anything it did not write") {
    Fixture fixture;
    auto source = fixture.source();
    auto receiver = fixture.receiver(source);
    send(source, receiver, 100);

    const fs::path blocker = fixture.destination / "data" / "sub" / "text";
    fs::create_directories(blocker.parent_path());
    auto other = fixture.text;
    other.back() ^= 1;
    put(blocker, other);
    auto refused = commit(receiver, fixture.destination, {});
    REQUIRE_FALSE(refused);
    CHECK(refused.error().kind == ErrorKind::AlreadyExists);
    CHECK(contentsOf(blocker) == other);

    fs::remove(blocker);
    REQUIRE(commit(receiver, fixture.destination, {}));
    fixture.checkDestination();
    CHECK(receiver.commitProgress().unchanged == 3);
    CHECK(receiver.commitProgress().bytes == fixture.text.size());
}

TEST_CASE("pruning removes old partial states but never one in use") {
    Fixture fixture;
    auto source = fixture.source();
    CHECK(listPartialStates(fixture.state)->empty());
    {
        auto receiver = fixture.receiver(source);
        send(source, receiver, 1);
        auto busy = prunePartialStates(fixture.state, std::chrono::seconds(0));
        REQUIRE(busy);
        CHECK(busy->states == 0);
    }
    put(fixture.state / "unrelated", "kept");
    auto listed = listPartialStates(fixture.state);
    REQUIRE(listed);
    REQUIRE(listed->size() == 1);
    const std::uint64_t size = listed->front().size;
    CHECK(size > 4096);

    CHECK(prunePartialStates(fixture.state, std::chrono::hours(1))->states == 0);
    const fs::path file = fixture.state / listed->front().name;
    fs::last_write_time(file, fs::last_write_time(file) - std::chrono::hours(2));
    auto pruned = prunePartialStates(fixture.state, std::chrono::hours(1));
    REQUIRE(pruned);
    CHECK(pruned->states == 1);
    CHECK(pruned->bytes == size);
    CHECK_FALSE(fs::exists(file));
    CHECK(fs::exists(fixture.state / "unrelated"));
}

TEST_CASE("a repeated commit keeps a matching symlink and refuses a different one") {
    bale::test::TempPath temp;
    ExtractPolicy policy;
    policy.symlinks = SymlinkPolicy::AllowContained;
    auto send = [&](std::string_view target) {
        const std::vector<ManifestEntry> entries{
            {.path = "link", .target = target, .kind = EntryKind::Symlink},
        };
        auto encoded = encodeManifest({}, entries, {});
        REQUIRE(encoded);
        auto manifest = Manifest::decode(std::move(*encoded));
        REQUIRE(manifest);
        auto receiver = Receiver::open(temp.path() / "state", std::move(*manifest));
        REQUIRE(receiver);
        REQUIRE(receiver->resume());
        auto result = commit(*receiver, temp.path() / "out", policy);
        return std::pair(result, receiver->commitProgress().unchanged);
    };

    // MinGW cannot read links back, and Windows may refuse to create them at all.
    std::error_code unreadable;
    const bool created = send("here").first.has_value();
    static_cast<void>(fs::read_symlink(temp.path() / "out" / "link", unreadable));
    if (!created || unreadable) {
        return;
    }
    const auto again = send("./here");
    CHECK(again.first);
    CHECK(again.second == 1);

    const auto other = send("there");
    REQUIRE_FALSE(other.first);
    CHECK(other.first.error().kind == ErrorKind::AlreadyExists);
    CHECK(fs::read_symlink(temp.path() / "out" / "link") == "here");
}
