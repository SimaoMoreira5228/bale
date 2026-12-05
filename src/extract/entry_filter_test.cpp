#include "extract/entry_filter.hpp"

#include <doctest/doctest.h>

#include <string>

using bale::EntryFilter;

TEST_CASE("entry filter matches a literal path and its subtree") {
    EntryFilter filter({"docs"}, {});
    CHECK(filter.selected("docs"));
    CHECK(filter.selected("docs/notes.txt"));
    CHECK(filter.selected("docs/deep/file"));
    CHECK(!filter.selected("docs2"));
    CHECK(!filter.selected("other"));
}

TEST_CASE("entry filter globs stop at directory separators unless doubled") {
    EntryFilter shallow({"docs/*.txt"}, {});
    CHECK(shallow.selected("docs/a.txt"));
    CHECK(!shallow.selected("docs/deep/a.txt"));

    EntryFilter deep({"docs/**"}, {});
    CHECK(deep.selected("docs/deep/a.txt"));
    CHECK(deep.selected("docs/a/b/c.txt"));
    CHECK(!deep.selected("docs"));
    CHECK(!deep.selected("other/docs/a.txt"));

    EntryFilter question({"a?c"}, {});
    CHECK(question.selected("abc"));
    CHECK(!question.selected("a/c"));
}

TEST_CASE("entry filter excludes win over includes") {
    EntryFilter filter({"docs/**"}, {"docs/secret/**"});
    CHECK(filter.selected("docs/a.txt"));
    CHECK(filter.selected("docs/deep/a.txt"));
    CHECK(!filter.selected("docs/secret/a.txt"));
    CHECK(!filter.selected("other/a.txt"));

    EntryFilter all({}, {"*.tmp"});
    CHECK(all.selected("a.txt"));
    CHECK(!all.selected("a.tmp"));
}

TEST_CASE("entry filter normalizes separators in patterns") {
    const std::string windowsPattern = "win\\file";
    EntryFilter filter({"./docs/", windowsPattern}, {});
    CHECK(filter.selected("docs/a.txt"));
    CHECK(filter.selected("win/file"));

    const std::string windowsDirectory = "dir\\";
    EntryFilter directory({windowsDirectory}, {});
    CHECK(directory.selected("dir/a.txt"));
}
