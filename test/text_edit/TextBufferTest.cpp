#include <gtest/gtest.h>

#include <string>

#include "TextBuffer.h"

namespace {

std::string text(const TextBuffer& buf) {
  std::string out(buf.size(), '\0');
  buf.copy(0, buf.size(), out.data());
  return out;
}

std::string spansText(const TextBuffer& buf) {
  const char* first;
  const char* second;
  size_t firstLen;
  size_t secondLen;
  buf.spans(first, firstLen, second, secondLen);
  return std::string(first, firstLen) + std::string(second, secondLen);
}

// "é" is two bytes in UTF-8.
const std::string kEAcute = "\xC3\xA9";

}  // namespace

TEST(TextBuffer, AssignAndRead) {
  TextBuffer buf(1024);
  ASSERT_TRUE(buf.assign("hello", 5));
  EXPECT_EQ(buf.size(), 5u);
  EXPECT_EQ(text(buf), "hello");
  EXPECT_EQ(buf.at(1), 'e');
}

TEST(TextBuffer, AssignOverLimitKeepsOldText) {
  TextBuffer buf(4);
  ASSERT_TRUE(buf.assign("abc", 3));
  EXPECT_FALSE(buf.assign("abcde", 5));
  EXPECT_EQ(text(buf), "abc");
}

TEST(TextBuffer, InsertAndEraseAnywhere) {
  TextBuffer buf(1024);
  ASSERT_TRUE(buf.assign("hello world", 11));
  ASSERT_TRUE(buf.insert(5, ",", 1));
  EXPECT_EQ(text(buf), "hello, world");
  ASSERT_TRUE(buf.insert(0, ">", 1));
  ASSERT_TRUE(buf.insert(buf.size(), "!", 1));
  EXPECT_EQ(text(buf), ">hello, world!");
  buf.erase(0, 1);
  buf.erase(5, 2);
  EXPECT_EQ(text(buf), "helloworld!");
  EXPECT_EQ(spansText(buf), "helloworld!");
}

TEST(TextBuffer, EraseIsClampedToTheText) {
  TextBuffer buf(1024);
  ASSERT_TRUE(buf.assign("abc", 3));
  buf.erase(1, 100);
  EXPECT_EQ(text(buf), "a");
  buf.erase(5, 1);
  EXPECT_EQ(text(buf), "a");
}

TEST(TextBuffer, InsertRefusedPastTheLimit) {
  TextBuffer buf(6);
  ASSERT_TRUE(buf.assign("abcd", 4));
  EXPECT_TRUE(buf.insert(4, "ef", 2));
  EXPECT_FALSE(buf.insert(6, "g", 1));
  EXPECT_EQ(text(buf), "abcdef");
}

TEST(TextBuffer, GrowsPastTheFirstGap) {
  TextBuffer buf(1024 * 1024);
  ASSERT_TRUE(buf.assign("", 0));
  std::string expected;
  for (int i = 0; i < 40000; ++i) {
    const char c = static_cast<char>('a' + i % 26);
    ASSERT_TRUE(buf.insert(buf.size() / 2, &c, 1));
    expected.insert(expected.size() / 2, 1, c);
  }
  EXPECT_EQ(text(buf), expected);
  EXPECT_EQ(spansText(buf), expected);
}

TEST(TextBuffer, ContiguousMovesTheGapOutOfTheRange) {
  TextBuffer buf(1024);
  ASSERT_TRUE(buf.assign("abcdef", 6));
  ASSERT_TRUE(buf.insert(3, "X", 1));  // gap now after "abcX"
  const char* run = buf.contiguous(1, 5);
  EXPECT_EQ(std::string(run, 5), "bcXde");
  EXPECT_EQ(text(buf), "abcXdef");
}

TEST(TextBuffer, Utf8CharacterSteps) {
  TextBuffer buf(1024);
  const std::string s = "a" + kEAcute + "b";
  ASSERT_TRUE(buf.assign(s.data(), s.size()));
  EXPECT_EQ(buf.nextChar(0), 1u);
  EXPECT_EQ(buf.nextChar(1), 3u);
  EXPECT_EQ(buf.prevChar(3), 1u);
  EXPECT_EQ(buf.prevChar(1), 0u);
  EXPECT_EQ(buf.prevChar(0), 0u);
  EXPECT_EQ(buf.nextChar(4), 4u);
}

TEST(TextBuffer, LineBounds) {
  TextBuffer buf(1024);
  ASSERT_TRUE(buf.assign("one\ntwo\n\nend", 12));
  EXPECT_EQ(buf.lineStart(5), 4u);
  EXPECT_EQ(buf.lineEnd(5), 7u);
  EXPECT_EQ(buf.lineStart(8), 8u);
  EXPECT_EQ(buf.lineEnd(8), 8u);
  EXPECT_EQ(buf.lineEnd(9), 12u);
  EXPECT_EQ(buf.lineStart(0), 0u);
  EXPECT_EQ(buf.lineEnd(40), 12u);
}

TEST(TextBuffer, PositionsPastTheTextAreClamped) {
  // A layout taken before an erase can ask about positions past the new end.
  TextBuffer buf(1024);
  ASSERT_TRUE(buf.assign("abc\n", 4));
  buf.erase(3, 1);
  EXPECT_EQ(buf.lineEnd(4), 3u);
  EXPECT_EQ(std::string(buf.contiguous(0, 3), 3), "abc");
  buf.contiguous(0, 4);
  ASSERT_TRUE(buf.insert(3, "x", 1));
  char out[8] = {};
  EXPECT_EQ(buf.copy(0, sizeof(out), out), 4u);
  EXPECT_EQ(std::string(out, 4), "abcx");
}

TEST(TextBuffer, WordJumpsKeepAccentedWordsWhole) {
  TextBuffer buf(1024);
  const std::string s = "le caf" + kEAcute + ", ici";
  ASSERT_TRUE(buf.assign(s.data(), s.size()));
  const size_t afterCafe = 3 + 3 + kEAcute.size();  // "le " + "caf" + é
  EXPECT_EQ(buf.nextWord(2), afterCafe);
  EXPECT_EQ(buf.prevWord(afterCafe), 3u);
  EXPECT_EQ(buf.prevWord(afterCafe + 2), 3u);
  EXPECT_EQ(buf.nextWord(afterCafe), s.size());
  EXPECT_EQ(buf.prevWord(3), 0u);
}
