#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "LineBreaker.h"

namespace {

// Every character is 10 px wide, whatever its byte length.
int measureChars(void*, const char* text, const size_t len) {
  int width = 0;
  for (size_t i = 0; i < len; ++i) {
    if ((static_cast<unsigned char>(text[i]) & 0xC0) != 0x80) width += 10;
  }
  return width;
}

std::vector<std::string> lines(const std::string& para, const int maxWidth) {
  std::vector<std::string> out;
  size_t start = 0;
  while (start < para.size()) {
    const size_t end = breakLine(para.data(), para.size(), start, maxWidth, measureChars, nullptr);
    out.push_back(para.substr(start, end - start));
    start = end;
  }
  return out;
}

}  // namespace

TEST(LineBreaker, ShortParagraphIsOneLine) {
  EXPECT_EQ(lines("hello world", 200), (std::vector<std::string>{"hello world"}));
}

TEST(LineBreaker, BreaksAfterTheLastWordThatFits) {
  // 10 characters per line.
  EXPECT_EQ(lines("the quick brown fox jumps", 100), (std::vector<std::string>{"the quick ", "brown fox ", "jumps"}));
}

TEST(LineBreaker, TrailingSpacesHangOnTheLine) {
  EXPECT_EQ(lines("abcd    efgh", 50), (std::vector<std::string>{"abcd    ", "efgh"}));
}

TEST(LineBreaker, CutsAWordLongerThanTheLine) {
  EXPECT_EQ(lines("abcdefghijkl xy", 50), (std::vector<std::string>{"abcde", "fghij", "kl xy"}));
}

TEST(LineBreaker, NeverSplitsAUtf8Character) {
  const std::string e = "\xC3\xA9";
  const std::string word = e + e + e + e;  // four characters, eight bytes
  EXPECT_EQ(lines(word, 30), (std::vector<std::string>{e + e + e, e}));
}

TEST(LineBreaker, AlwaysTakesOneCharacter) { EXPECT_EQ(lines("ab", 5), (std::vector<std::string>{"a", "b"})); }

TEST(LineBreaker, LongParagraphSkipsTheWholeRestCheck) {
  std::string para;
  for (int i = 0; i < 100; ++i) para += "word ";
  const auto out = lines(para, 100);
  ASSERT_EQ(out.size(), 50u);
  EXPECT_EQ(out.front(), "word word ");
}
