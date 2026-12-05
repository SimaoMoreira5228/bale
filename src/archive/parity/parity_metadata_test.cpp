#include "archive/parity/parity_fixture.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <cstdint>

using namespace bale;
using namespace bale::archive;
using namespace bale::test::parity;

namespace {

void damageFirstRunWithinBudget(
    const Archive& subject,
    const Generation& generation,
    RunKind kind
) {
    std::uint64_t budgetBytes = std::uint64_t{subject.shape.parityShards} * shardBytes;
    for (const Run& run : generation.runs) {
        if (run.kind != kind) {
            continue;
        }
        std::uint64_t offsetInShard = run.streamStart % shardBytes;
        std::uint64_t length = std::min(run.region.length, budgetBytes - offsetInShard);
        damageStreamRange(subject.path, generation, run.streamStart, length);
        return;
    }
    FAIL("no record of the requested kind");
}

}

TEST_CASE("a damaged index, manifest or commit record is rebuilt from parity") {
    for (Shape shape : shapes) {
        for (RunKind kind : {RunKind::Index, RunKind::Manifest, RunKind::Commit}) {
            CAPTURE(shape.dataShards);
            CAPTURE(shape.parityShards);
            CAPTURE(static_cast<int>(kind));
            bale::test::TempPath temp;
            auto subject = writeFirstGeneration(temp, shape);
            auto pristine = readAll(subject.path);
            auto generation = firstGenerationOf(subject);

            damageFirstRunWithinBudget(subject, generation, kind);
            REQUIRE_FALSE(fileEquals(subject.path, pristine));

            repairFile(subject);
            CHECK(fileEquals(subject.path, pristine));
            checkContentVerifies(subject);
        }
    }
}

TEST_CASE("encrypted archives repair damage at the start of every stripe") {
    for (Shape shape : {Shape{4, 2}, Shape{10, 4}}) {
        CAPTURE(shape.dataShards);
        CAPTURE(shape.parityShards);
        bale::test::TempPath temp;
        auto subject = writeFirstGeneration(temp, shape, true);
        auto pristine = readAll(subject.path);
        auto generation = firstGenerationOf(subject);

        for (std::uint64_t stripe = 0; stripe < generation.fullDataStripes(shape); ++stripe) {
            damageStripe(subject.path, generation, shape, stripe, {0});
        }
        REQUIRE_FALSE(fileEquals(subject.path, pristine));

        auto outcome = repairFile(subject);
        REQUIRE(outcome.generations.size() == 1);
        CHECK(outcome.generations[0].repaired);
        CHECK(fileEquals(subject.path, pristine));
        checkContentVerifies(subject);
    }
}

TEST_CASE("encrypted archives repair a damaged parity shard in every stripe") {
    for (Shape shape : {Shape{4, 2}, Shape{10, 4}}) {
        CAPTURE(shape.dataShards);
        CAPTURE(shape.parityShards);
        bale::test::TempPath temp;
        auto subject = writeFirstGeneration(temp, shape, true);
        auto pristine = readAll(subject.path);
        auto generation = firstGenerationOf(subject);

        for (std::uint64_t stripe = 0; stripe < generation.fullDataStripes(shape); ++stripe) {
            damageStripe(subject.path, generation, shape, stripe, {shape.dataShards});
        }
        REQUIRE_FALSE(fileEquals(subject.path, pristine));

        auto outcome = repairFile(subject);
        REQUIRE(outcome.generations.size() == 1);
        CHECK(outcome.generations[0].repaired);
        CHECK(fileEquals(subject.path, pristine));
        checkContentVerifies(subject);
    }
}

TEST_CASE("random damage anywhere in the stream within the budget recovers for many seeds") {
    for (bool encrypted : {false, true}) {
        for (Shape shape : shapes) {
            for (std::uint32_t seed = 1; seed <= 8; ++seed) {
                CAPTURE(encrypted);
                CAPTURE(shape.dataShards);
                CAPTURE(shape.parityShards);
                CAPTURE(seed);
                bale::test::TempPath temp;
                auto subject = writeFirstGeneration(temp, shape, encrypted);
                auto pristine = readAll(subject.path);
                auto generation = firstGenerationOf(subject);

                Lcg random(seed);
                damageAllStripes(subject.path, generation, shape, random, shape.parityShards);

                auto outcome = repairFile(subject);
                REQUIRE(outcome.generations.size() == 1);
                CAPTURE(outcome.generations[0].note);
                CHECK(fileEquals(subject.path, pristine));
                checkContentVerifies(subject);
            }
        }
    }
}

TEST_CASE("the full budget in every stripe of the whole stream recovers byte for byte") {
    for (bool encrypted : {false, true}) {
        for (Shape shape : shapes) {
            CAPTURE(encrypted);
            CAPTURE(shape.dataShards);
            CAPTURE(shape.parityShards);
            bale::test::TempPath temp;
            auto subject = writeFirstGeneration(temp, shape, encrypted);
            auto pristine = readAll(subject.path);
            auto generation = firstGenerationOf(subject);

            for (std::uint64_t stripe = 0; stripe < generation.stripeCount(shape); ++stripe) {
                Lcg random(static_cast<std::uint32_t>(stripe) + 40);
                auto positions =
                    pickLivePositions(random, generation, shape, stripe, shape.parityShards);
                damageStripe(subject.path, generation, shape, stripe, positions);
            }
            REQUIRE_FALSE(fileEquals(subject.path, pristine));

            auto outcome = repairFile(subject);
            REQUIRE(outcome.generations.size() == 1);
            CAPTURE(outcome.generations[0].note);
            CHECK(outcome.generations[0].repaired);
            CHECK(fileEquals(subject.path, pristine));
            checkContentVerifies(subject);
        }
    }
}

TEST_CASE("a damaged keyslot, index, manifest or commit of an encrypted archive is rebuilt") {
    for (Shape shape : {Shape{4, 2}, Shape{10, 4}}) {
        for (RunKind kind :
             {RunKind::Keyslot, RunKind::Index, RunKind::Manifest, RunKind::Commit}) {
            CAPTURE(shape.dataShards);
            CAPTURE(shape.parityShards);
            CAPTURE(static_cast<int>(kind));
            bale::test::TempPath temp;
            auto subject = writeFirstGeneration(temp, shape, true);
            auto pristine = readAll(subject.path);
            auto generation = firstGenerationOf(subject);

            damageFirstRunWithinBudget(subject, generation, kind);
            REQUIRE_FALSE(fileEquals(subject.path, pristine));

            auto outcome = repairFile(subject);
            REQUIRE(outcome.generations.size() == 1);
            CAPTURE(outcome.generations[0].note);
            CHECK(outcome.generations[0].repaired);
            CHECK(fileEquals(subject.path, pristine));
            checkContentVerifies(subject);
        }
    }
}

TEST_CASE("metadata damaged in two generations at once still recovers") {
    constexpr std::array<RunKind, 3> kinds{RunKind::Index, RunKind::Manifest, RunKind::Commit};
    for (Shape shape : shapes) {
        for (std::size_t rotation = 0; rotation < kinds.size(); ++rotation) {
            CAPTURE(shape.dataShards);
            CAPTURE(shape.parityShards);
            CAPTURE(rotation);
            bale::test::TempPath temp;
            auto subject = writeFirstGeneration(temp, shape);
            auto firstSize = fileSizeOf(subject.path);
            appendSecondGeneration(subject);
            auto pristine = readAll(subject.path);

            auto first = describeGeneration(subject.path, superblockSize, firstSize, shape);
            auto second =
                describeGeneration(subject.path, firstSize, fileSizeOf(subject.path), shape);
            damageFirstRunWithinBudget(subject, first, kinds[rotation]);
            damageFirstRunWithinBudget(subject, second, kinds[(rotation + 1) % kinds.size()]);
            REQUIRE_FALSE(fileEquals(subject.path, pristine));

            auto outcome = repairFile(subject);
            REQUIRE(outcome.generations.size() == 2);
            CAPTURE(generationOf(outcome, 1).note);
            CAPTURE(generationOf(outcome, 2).note);
            CHECK(generationOf(outcome, 1).repaired);
            CHECK(generationOf(outcome, 2).repaired);
            CHECK(fileEquals(subject.path, pristine));
            checkContentVerifies(subject);
        }
    }
}

TEST_CASE("a metadata stripe damaged past its budget refuses and leaves the file alone") {
    for (bool encrypted : {false, true}) {
        for (RunKind kind : {RunKind::Index, RunKind::Manifest, RunKind::Commit}) {
            Shape shape{4, 2};
            CAPTURE(encrypted);
            CAPTURE(static_cast<int>(kind));
            bale::test::TempPath temp;
            auto subject = writeFirstGeneration(temp, shape, encrypted);
            auto generation = firstGenerationOf(subject);

            std::uint64_t at = 0;
            for (const Run& run : generation.runs) {
                if (run.kind == kind) {
                    at = run.streamStart;
                }
            }
            std::uint64_t stripe = at / shape.stripeBytes();
            std::vector<std::uint32_t> positions;
            positions.reserve(shape.parityShards + 1);
            for (std::uint32_t live = 0; live < generation.liveDataShards(shape, stripe); ++live) {
                positions.push_back(live);
            }
            for (std::uint32_t parity = 0; positions.size() < shape.parityShards + 1; ++parity) {
                positions.push_back(shape.dataShards + parity);
            }
            damageStripe(subject.path, generation, shape, stripe, positions);
            auto damaged = readAll(subject.path);

            auto outcome = repairFile(subject);
            REQUIRE(outcome.generations.size() == 1);
            CAPTURE(outcome.generations[0].note);
            CHECK_FALSE(outcome.generations[0].repaired);
            CHECK(outcome.generations[0].repairedBytes == 0);
            CHECK(fileEquals(subject.path, damaged));
        }
    }
}
