#include <gtest/gtest.h>

#include <cstring>
#include <string>

#include "Replacer.h"

namespace {

Replacer::Refusal feed(Replacer& replacer, const char* line) { return replacer.addLine(line, strlen(line)); }

void feedAll(Replacer& replacer, std::initializer_list<const char*> lines) {
  for (const char* line : lines) feed(replacer, line);
}

std::string replaced(const Replacer& replacer, const std::string& text) {
  const Replacer::Rule* rule = replacer.match(text.data(), text.size());
  if (!rule) return text;
  return text.substr(0, text.size() - rule->fromLen) + std::string(rule->to, rule->toLen);
}

}  // namespace

TEST(Replacer, ReadsTheRowsBelowTheSeparator) {
  Replacer replacer;
  feedAll(replacer, {
                        "# Remplacements",
                        "",
                        "Free text | with a pipe is not a row.",
                        "| Tapé | Remplacé par | Note |",
                        "|------|:------------:|------|",
                        "| --   | —            | tiret |",
                        "| ...  | …            |",
                        "",
                        "After the table.",
                    });
  EXPECT_EQ(replacer.count(), 2u);
  EXPECT_EQ(replaced(replacer, "a--"), "a—");
  EXPECT_EQ(replaced(replacer, "a..."), "a…");
  EXPECT_EQ(replaced(replacer, "Tapé"), "Tapé");
}

TEST(Replacer, LongestSequenceWins) {
  Replacer replacer;
  feedAll(replacer, {"| a | b |", "|---|---|", "| oeuf | œuf |", "| boeuf | bœuf |"});
  EXPECT_EQ(replaced(replacer, "un boeuf"), "un bœuf");
  EXPECT_EQ(replaced(replacer, "un oeuf"), "un œuf");
  EXPECT_EQ(replacer.match("oeu", 3), nullptr);
}

TEST(Replacer, BackticksAndEscapedPipesKeepTheCellAsWritten) {
  Replacer replacer;
  feedAll(replacer,
          {"| a | b |", "|---|---|", "| ` ;` | \xE2\x80\xAF; |", "| `--` | \\| |", "| \\|\\| | ‖ |", "| windows\r"});
  EXPECT_EQ(replacer.count(), 3u);
  EXPECT_EQ(replaced(replacer, "mot ;"), "mot\xE2\x80\xAF;");
  EXPECT_EQ(replaced(replacer, "x--"), "x|");
  EXPECT_EQ(replaced(replacer, "x||"), "x‖");
}

TEST(Replacer, RefusesInvalidRules) {
  Replacer replacer;
  feedAll(replacer, {"| a | b |", "|---|---|"});
  EXPECT_EQ(feed(replacer, "|  | x |"), Replacer::Refusal::Empty);
  EXPECT_EQ(feed(replacer, "| x |  |"), Replacer::Refusal::Empty);
  EXPECT_EQ(feed(replacer, "| x |"), Replacer::Refusal::Empty);
  EXPECT_EQ(feed(replacer, "| 12345678901234567 | x |"), Replacer::Refusal::TooLong);
  EXPECT_EQ(feed(replacer, "| x | 12345678901234567 |"), Replacer::Refusal::TooLong);
  EXPECT_EQ(feed(replacer, "| 1234567890123456 | ok |"), Replacer::Refusal::None);
  EXPECT_EQ(feed(replacer, "| 1234567890123456 | again |"), Replacer::Refusal::Duplicate);
  EXPECT_EQ(replacer.count(), 1u);
}

TEST(Replacer, KeepsAtMostMaxRules) {
  Replacer replacer;
  feedAll(replacer, {"| a | b |", "|---|---|"});
  for (size_t i = 0; i < Replacer::MAX_RULES; ++i) {
    const std::string row = "| k" + std::to_string(i) + " | v |";
    EXPECT_EQ(feed(replacer, row.c_str()), Replacer::Refusal::None);
  }
  EXPECT_EQ(feed(replacer, "| extra | v |"), Replacer::Refusal::TooMany);
  EXPECT_EQ(replacer.count(), Replacer::MAX_RULES);
}

TEST(Replacer, ANewTableNeedsItsOwnSeparator) {
  Replacer replacer;
  feedAll(replacer, {"| a | b |", "|---|---|", "| x | y |", "", "| header | row |", "| z | w |"});
  EXPECT_EQ(replacer.count(), 1u);
  EXPECT_EQ(replacer.match("z", 1), nullptr);
  replacer.clear();
  EXPECT_EQ(replacer.count(), 0u);
  EXPECT_EQ(feed(replacer, "| x | y |"), Replacer::Refusal::None);
  EXPECT_EQ(replacer.count(), 0u);
}

TEST(Replacer, DefaultsKeepRunsOfDashesAsTyped) {
  Replacer replacer;
  replacer.useDefaults();
  EXPECT_EQ(replacer.count(), 4u);
  // Typing dash after dash, each step on the previous result.
  std::string text = "-";
  text = replaced(replacer, text + "-");
  EXPECT_EQ(text, "—");
  text = replaced(replacer, text + "-");
  EXPECT_EQ(text, "---");
  text = replaced(replacer, text + "-");
  EXPECT_EQ(text, "----");
  text = replaced(replacer, text + "-");
  EXPECT_EQ(text, "-----");
  EXPECT_EQ(replaced(replacer, "Et..."), "Et…");
  // The defaults leave no table open behind them.
  EXPECT_EQ(feed(replacer, "| x | y |"), Replacer::Refusal::None);
  EXPECT_EQ(replacer.count(), 4u);
}

TEST(Replacer, RefusesCellsThatAreNotUtf8) {
  Replacer replacer;
  feedAll(replacer, {"| a | b |", "|---|---|"});
  EXPECT_EQ(feed(replacer, "| oe | \x9C |"), Replacer::Refusal::NotUtf8);           // CP1252 œ
  EXPECT_EQ(feed(replacer, "| \xC3 | x |"), Replacer::Refusal::NotUtf8);            // cut sequence
  EXPECT_EQ(feed(replacer, "| \xC0\xAF | x |"), Replacer::Refusal::NotUtf8);        // overlong
  EXPECT_EQ(feed(replacer, "| oe | \xC5\x93 |"), Replacer::Refusal::None);          // œ
  EXPECT_EQ(feed(replacer, "| ok | \xF0\x9F\x98\x80 |"), Replacer::Refusal::None);  // four bytes
  EXPECT_EQ(replacer.count(), 2u);
}
