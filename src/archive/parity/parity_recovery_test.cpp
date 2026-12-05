#include "archive/parity/parity_fixture.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <cstdint>
#include <span>

using namespace bale;
using namespace bale::archive;
using namespace bale::test::parity;

TEST_CASE("every stripe losing its full budget of data shards recovers byte for byte") {
    for (Shape shape : shapes) {
        CAPTURE(shape.dataShards);
        CAPTURE(shape.parityShards);
        bale::test::TempPath temp;
        auto subject = writeFirstGeneration(temp, shape);
        auto pristine = readAll(subject.path);
        auto generation = firstGenerationOf(subject);
        REQUIRE(generation.fullDataStripes(shape) == fullStripesPerGeneration);

        Lcg random(7);
        std::uint64_t damagedBytes = 0;
        for (std::uint64_t stripe = 0; stripe < generation.fullDataStripes(shape); ++stripe) {
            auto positions = pickPositions(random, shape.dataShards, shape.parityShards);
            damageStripe(subject.path, generation, shape, stripe, positions);
            damagedBytes += positions.size() * shardBytes;
        }
        REQUIRE_FALSE(fileEquals(subject.path, pristine));
        CHECK(
            damagedBytes * shape.dataShards >= generation.dataLength * shape.parityShards * 9 / 10
        );

        auto outcome = repairFile(subject);
        REQUIRE(outcome.generations.size() == 1);
        CAPTURE(outcome.generations[0].note);
        CHECK(outcome.generations[0].repaired);
        CHECK(fileEquals(subject.path, pristine));
        checkContentVerifies(subject);
    }
}

TEST_CASE("random data and parity damage within the budget recovers for many seeds") {
    for (Shape shape : shapes) {
        for (std::uint32_t seed = 1; seed <= 12; ++seed) {
            CAPTURE(shape.dataShards);
            CAPTURE(shape.parityShards);
            CAPTURE(seed);
            bale::test::TempPath temp;
            auto subject = writeFirstGeneration(temp, shape);
            auto pristine = readAll(subject.path);
            auto generation = firstGenerationOf(subject);

            Lcg random(seed);
            for (std::uint64_t stripe = 0; stripe < generation.fullDataStripes(shape); ++stripe) {
                std::uint32_t count = random.next(shape.parityShards + 1);
                auto positions = pickPositions(random, shape.totalShards(), count);
                damageStripe(subject.path, generation, shape, stripe, positions);
            }

            auto outcome = repairFile(subject);
            REQUIRE(outcome.generations.size() == 1);
            CHECK(fileEquals(subject.path, pristine));
        }
    }
}

TEST_CASE("one shard past the budget in a single stripe refuses and leaves the file alone") {
    for (Shape shape : shapes) {
        for (bool extraIsParity : {false, true}) {
            CAPTURE(shape.dataShards);
            CAPTURE(shape.parityShards);
            CAPTURE(extraIsParity);
            bale::test::TempPath temp;
            auto subject = writeFirstGeneration(temp, shape);
            auto generation = firstGenerationOf(subject);

            Lcg random(3);
            std::uint64_t unlucky = generation.fullDataStripes(shape) / 2;
            for (std::uint64_t stripe = 0; stripe < generation.fullDataStripes(shape); ++stripe) {
                auto positions = pickPositions(random, shape.dataShards, shape.parityShards);
                if (stripe == unlucky && extraIsParity) {
                    positions.push_back(shape.dataShards + random.next(shape.parityShards));
                } else if (stripe == unlucky) {
                    positions = pickPositions(random, shape.dataShards, shape.parityShards + 1);
                }
                damageStripe(subject.path, generation, shape, stripe, positions);
            }
            auto damaged = readAll(subject.path);

            auto outcome = repairFile(subject);
            REQUIRE(outcome.generations.size() == 1);
            const GenerationRepair& repair = outcome.generations[0];
            CHECK_FALSE(repair.repaired);
            CHECK_FALSE(repair.note.empty());
            CHECK(repair.repairedBytes == 0);
            CHECK(repair.repairedRecords == 0);
            CHECK(fileEquals(subject.path, damaged));
        }
    }
}

TEST_CASE("two generations each damaged to their budget both recover") {
    for (Shape shape : shapes) {
        CAPTURE(shape.dataShards);
        CAPTURE(shape.parityShards);
        bale::test::TempPath temp;
        auto subject = writeFirstGeneration(temp, shape);
        auto firstSize = fileSizeOf(subject.path);
        appendSecondGeneration(subject);
        auto pristine = readAll(subject.path);

        auto first = describeGeneration(subject.path, superblockSize, firstSize, shape);
        auto second = describeGeneration(subject.path, firstSize, fileSizeOf(subject.path), shape);

        Lcg random(11);
        damageEveryStripe(subject.path, first, shape, random);
        damageEveryStripe(subject.path, second, shape, random);
        REQUIRE_FALSE(fileEquals(subject.path, pristine));

        auto outcome = repairFile(subject);
        REQUIRE(outcome.generations.size() == 2);
        CHECK(generationOf(outcome, 1).repaired);
        CHECK(generationOf(outcome, 2).repaired);
        CHECK(fileEquals(subject.path, pristine));
        checkContentVerifies(subject);
    }
}

TEST_CASE("an unrecoverable newest generation does not stop the older one from repairing") {
    Shape shape{4, 2};
    bale::test::TempPath temp;
    auto subject = writeFirstGeneration(temp, shape);
    auto firstSize = fileSizeOf(subject.path);
    appendSecondGeneration(subject);
    auto pristine = readAll(subject.path);

    auto first = describeGeneration(subject.path, superblockSize, firstSize, shape);
    auto second = describeGeneration(subject.path, firstSize, fileSizeOf(subject.path), shape);

    Lcg random(21);
    damageEveryStripe(subject.path, first, shape, random);
    auto tooMany = pickPositions(random, shape.dataShards, shape.parityShards + 1);
    damageStripe(subject.path, second, shape, 1, tooMany);
    auto damaged = readAll(subject.path);

    auto outcome = repairFile(subject);
    REQUIRE(outcome.generations.size() == 2);
    CHECK(generationOf(outcome, 1).repaired);
    CHECK_FALSE(generationOf(outcome, 2).repaired);

    auto after = readAll(subject.path);
    CHECK(
        std::ranges::equal(std::span(after).first(firstSize), std::span(pristine).first(firstSize))
    );
    CHECK(
        std::ranges::equal(
            std::span(after).subspan(firstSize),
            std::span(damaged).subspan(firstSize)
        )
    );
}
