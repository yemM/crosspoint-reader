#include <gtest/gtest.h>

#include <initializer_list>
#include <utility>

#include "KeyLayout.h"

namespace {
constexpr uint8_t USAGE_A = 0x04;
constexpr uint8_t USAGE_Z = 0x1D;
constexpr uint8_t USAGE_1 = 0x1E;
constexpr uint8_t USAGE_SPACE = 0x2C;
constexpr uint8_t USAGE_QUOTE = 0x34;
constexpr uint8_t USAGE_SLASH = 0x38;
constexpr uint8_t USAGE_CAPS = 0x39;
constexpr uint8_t USAGE_LEFT = 0x50;
constexpr uint8_t USAGE_F1 = 0x3A;
}  // namespace

TEST(KeyLayout, LettersAndShift) {
  KeyLayout layout;
  auto a = layout.decode(USAGE_A, 0);
  EXPECT_EQ(a.key, EditKey::Char);
  EXPECT_EQ(a.codepoint, static_cast<uint32_t>('a'));
  EXPECT_EQ(layout.decode(USAGE_Z, hidmod::LEFT_SHIFT).codepoint, static_cast<uint32_t>('Z'));
  EXPECT_EQ(layout.decode(USAGE_1, hidmod::RIGHT_SHIFT).codepoint, static_cast<uint32_t>('!'));
  EXPECT_EQ(layout.decode(0x33, 0).codepoint, static_cast<uint32_t>(';'));
  EXPECT_EQ(layout.decode(0x31, hidmod::LEFT_SHIFT).codepoint, static_cast<uint32_t>('|'));
  EXPECT_EQ(layout.decode(USAGE_SLASH, hidmod::LEFT_SHIFT).codepoint, static_cast<uint32_t>('?'));
  EXPECT_EQ(layout.decode(USAGE_SPACE, 0).codepoint, static_cast<uint32_t>(' '));
}

TEST(KeyLayout, CapsLockShiftsLettersOnly) {
  KeyLayout layout;
  EXPECT_EQ(layout.decode(USAGE_CAPS, 0).key, EditKey::None);
  EXPECT_EQ(layout.decode(USAGE_A, 0).codepoint, static_cast<uint32_t>('A'));
  EXPECT_EQ(layout.decode(USAGE_A, hidmod::LEFT_SHIFT).codepoint, static_cast<uint32_t>('a'));
  EXPECT_EQ(layout.decode(USAGE_1, 0).codepoint, static_cast<uint32_t>('1'));
  layout.decode(USAGE_CAPS, 0);
  EXPECT_EQ(layout.decode(USAGE_A, 0).codepoint, static_cast<uint32_t>('a'));
}

TEST(KeyLayout, CommandIsCtrlOrGui) {
  KeyLayout layout;
  EXPECT_TRUE(layout.decode(USAGE_A, hidmod::LEFT_CTRL).command);
  EXPECT_TRUE(layout.decode(USAGE_A, hidmod::RIGHT_GUI).command);
  EXPECT_FALSE(layout.decode(USAGE_A, hidmod::LEFT_ALT).command);
  EXPECT_TRUE(layout.decode(USAGE_A, hidmod::LEFT_ALT).alt);
}

TEST(KeyLayout, SpecialKeys) {
  KeyLayout layout;
  EXPECT_EQ(layout.decode(USAGE_LEFT, 0).key, EditKey::Left);
  EXPECT_EQ(layout.decode(0x28, 0).key, EditKey::Enter);
  EXPECT_EQ(layout.decode(0x58, 0).key, EditKey::Enter);
  EXPECT_EQ(layout.decode(0x2A, 0).key, EditKey::Backspace);
  EXPECT_EQ(layout.decode(0x4C, 0).key, EditKey::Delete);
  EXPECT_EQ(layout.decode(USAGE_F1, 0).key, EditKey::None);
  EXPECT_EQ(layout.decode(0x32, 0).key, EditKey::None);
}

namespace {
constexpr uint8_t USAGE_C = 0x06;
constexpr uint8_t USAGE_D = 0x07;
constexpr uint8_t USAGE_E = 0x08;
constexpr uint8_t USAGE_N = 0x11;
constexpr uint8_t USAGE_O = 0x12;
constexpr uint8_t USAGE_6 = 0x23;
constexpr uint8_t USAGE_5 = 0x22;
constexpr uint8_t USAGE_0 = 0x27;
constexpr uint8_t USAGE_LEFT_BRACKET = 0x2F;
constexpr uint8_t USAGE_RIGHT_BRACKET = 0x30;
constexpr uint8_t USAGE_COMMA = 0x36;
constexpr uint8_t USAGE_GRAVE = 0x35;
constexpr uint8_t USAGE_BACKSPACE = 0x2A;
constexpr uint8_t SHIFT = hidmod::LEFT_SHIFT;
constexpr uint8_t ALTGR = hidmod::RIGHT_ALT;

// Types the keys and returns what the last one produced.
KeyAction type(KeyLayout& layout, std::initializer_list<std::pair<uint8_t, uint8_t>> keys) {
  KeyAction last;
  for (const auto& [usage, mods] : keys) last = layout.decode(usage, mods);
  return last;
}
}  // namespace

TEST(KeyLayoutDeadKeys, AcuteGraveCircumflexDiaeresisTilde) {
  KeyLayout layout;
  EXPECT_EQ(type(layout, {{USAGE_QUOTE, 0}, {USAGE_E, 0}}).codepoint, 0x00E9u);                    // é
  EXPECT_EQ(type(layout, {{USAGE_GRAVE, 0}, {USAGE_A, 0}}).codepoint, 0x00E0u);                    // à
  EXPECT_EQ(type(layout, {{USAGE_6, SHIFT}, {USAGE_O, 0}}).codepoint, 0x00F4u);                    // ô
  EXPECT_EQ(type(layout, {{USAGE_QUOTE, SHIFT}, {USAGE_E, 0}}).codepoint, 0x00EBu);                // ë
  EXPECT_EQ(type(layout, {{USAGE_GRAVE, SHIFT}, {USAGE_N, 0}}).codepoint, 0x00F1u);                // ñ
  EXPECT_EQ(type(layout, {{USAGE_QUOTE, 0}, {USAGE_C, 0}}).codepoint, 0x00E7u);                    // ç
  EXPECT_EQ(type(layout, {{USAGE_QUOTE, 0}, {USAGE_E, SHIFT}}).codepoint, 0x00C9u);                // É
  EXPECT_EQ(type(layout, {{USAGE_6, SHIFT}, {USAGE_E, hidmod::RIGHT_SHIFT}}).codepoint, 0x00CAu);  // Ê
}

TEST(KeyLayoutDeadKeys, TheDeadKeyAloneWaits) {
  KeyLayout layout;
  EXPECT_EQ(layout.decode(USAGE_QUOTE, 0).key, EditKey::None);
  EXPECT_EQ(layout.pendingDeadKey(), static_cast<uint32_t>('\''));
  EXPECT_EQ(layout.decode(USAGE_E, 0).codepoint, 0x00E9u);
  EXPECT_EQ(layout.pendingDeadKey(), 0u);
}

TEST(KeyLayoutDeadKeys, SpaceGivesTheSignAlone) {
  KeyLayout layout;
  const auto apostrophe = type(layout, {{USAGE_QUOTE, 0}, {USAGE_SPACE, 0}});
  EXPECT_EQ(apostrophe.key, EditKey::Char);
  EXPECT_EQ(apostrophe.codepoint, static_cast<uint32_t>('\''));
  EXPECT_EQ(apostrophe.prefix, 0u);
  EXPECT_EQ(type(layout, {{USAGE_QUOTE, SHIFT}, {USAGE_SPACE, 0}}).codepoint, static_cast<uint32_t>('"'));
}

TEST(KeyLayoutDeadKeys, ALetterThatDoesNotCombineComesAfterTheSign) {
  KeyLayout layout;
  const auto out = type(layout, {{USAGE_QUOTE, 0}, {USAGE_D, 0}});  // 'd
  EXPECT_EQ(out.prefix, static_cast<uint32_t>('\''));
  EXPECT_EQ(out.codepoint, static_cast<uint32_t>('d'));
  const auto tilde = type(layout, {{USAGE_GRAVE, SHIFT}, {USAGE_E, 0}});  // no ẽ in the table
  EXPECT_EQ(tilde.prefix, static_cast<uint32_t>('~'));
  EXPECT_EQ(tilde.codepoint, static_cast<uint32_t>('e'));
}

TEST(KeyLayoutDeadKeys, ASecondDeadKeyTypesTheFirstAndWaits) {
  KeyLayout layout;
  const auto out = type(layout, {{USAGE_QUOTE, 0}, {USAGE_GRAVE, 0}});
  EXPECT_EQ(out.codepoint, static_cast<uint32_t>('\''));
  EXPECT_EQ(layout.pendingDeadKey(), static_cast<uint32_t>('`'));
  EXPECT_EQ(layout.decode(USAGE_E, 0).codepoint, 0x00E8u);  // è
}

TEST(KeyLayoutDeadKeys, ANonCharacterKeyDropsTheAccent) {
  KeyLayout layout;
  EXPECT_EQ(type(layout, {{USAGE_QUOTE, 0}, {USAGE_BACKSPACE, 0}}).key, EditKey::Backspace);
  EXPECT_EQ(layout.pendingDeadKey(), 0u);
  EXPECT_EQ(layout.decode(USAGE_E, 0).codepoint, static_cast<uint32_t>('e'));
}

TEST(KeyLayoutDeadKeys, CapsLockReachesComposedLetters) {
  KeyLayout layout;
  layout.decode(USAGE_CAPS, 0);
  EXPECT_EQ(type(layout, {{USAGE_GRAVE, 0}, {USAGE_A, 0}}).codepoint, 0x00C0u);  // À
}

TEST(KeyLayoutDeadKeys, ShortcutsTypeAPendingAccentFirst) {
  KeyLayout layout;
  const auto save = type(layout, {{USAGE_QUOTE, 0}, {0x16, hidmod::LEFT_GUI}});  // ' then Cmd+S
  EXPECT_TRUE(save.command);
  EXPECT_EQ(save.codepoint, static_cast<uint32_t>('s'));
  EXPECT_EQ(save.prefix, static_cast<uint32_t>('\''));
  EXPECT_EQ(layout.pendingDeadKey(), 0u);
}

TEST(KeyLayoutDeadKeys, EnterAndTabTypeAPendingAccentFirst) {
  KeyLayout layout;
  // `She said "hi"` then Enter keeps the closing quote.
  const auto enter = type(layout, {{USAGE_QUOTE, SHIFT}, {0x28, 0}});
  EXPECT_EQ(enter.key, EditKey::Enter);
  EXPECT_EQ(enter.prefix, static_cast<uint32_t>('"'));
  const auto tab = type(layout, {{USAGE_GRAVE, 0}, {0x2B, 0}});
  EXPECT_EQ(tab.key, EditKey::Tab);
  EXPECT_EQ(tab.prefix, static_cast<uint32_t>('`'));
  EXPECT_EQ(layout.pendingDeadKey(), 0u);
}

TEST(KeyLayoutAltGr, FrenchCharacters) {
  KeyLayout layout;
  EXPECT_EQ(layout.decode(USAGE_E, ALTGR).codepoint, 0x00E9u);              // é
  EXPECT_EQ(layout.decode(USAGE_E, ALTGR | SHIFT).codepoint, 0x00C9u);      // É
  EXPECT_EQ(layout.decode(USAGE_COMMA, ALTGR).codepoint, 0x00E7u);          // ç
  EXPECT_EQ(layout.decode(USAGE_LEFT_BRACKET, ALTGR).codepoint, 0x00ABu);   // «
  EXPECT_EQ(layout.decode(USAGE_RIGHT_BRACKET, ALTGR).codepoint, 0x00BBu);  // »
  EXPECT_EQ(layout.decode(USAGE_5, ALTGR).codepoint, 0x20ACu);              // €
  EXPECT_EQ(layout.decode(USAGE_0, ALTGR).codepoint, 0x2019u);              // ’
  EXPECT_EQ(layout.decode(USAGE_Z, ALTGR).codepoint, 0x00E6u);              // æ
}

TEST(KeyLayoutAltGr, LeftAltActsLikeOptionOnAMac) {
  KeyLayout layout;
  EXPECT_EQ(layout.decode(USAGE_E, hidmod::LEFT_ALT).codepoint, 0x00E9u);
  // With an arrow it stays a word move for the editor.
  const auto left = layout.decode(USAGE_LEFT, hidmod::LEFT_ALT);
  EXPECT_EQ(left.key, EditKey::Left);
  EXPECT_TRUE(left.alt);
}

TEST(KeyLayoutAltGr, KeysWithoutACharacterGiveNothing) {
  KeyLayout layout;
  EXPECT_EQ(layout.decode(0x09, ALTGR).key, EditKey::None);  // AltGr+f
  EXPECT_EQ(layout.decode(USAGE_GRAVE, ALTGR).key, EditKey::None);
}

TEST(KeyLayoutAltGr, CapsLockShiftsOnlyLetterPairs) {
  KeyLayout layout;
  layout.decode(USAGE_CAPS, 0);
  EXPECT_EQ(layout.decode(USAGE_E, ALTGR).codepoint, 0x00C9u);  // É
  EXPECT_EQ(layout.decode(USAGE_C, ALTGR).codepoint, 0x00A9u);  // © stays ©
}

TEST(KeyLayoutAltGr, APendingAccentIsTypedBeforeIt) {
  KeyLayout layout;
  const auto out = type(layout, {{USAGE_QUOTE, 0}, {USAGE_LEFT_BRACKET, ALTGR}});
  EXPECT_EQ(out.prefix, static_cast<uint32_t>('\''));
  EXPECT_EQ(out.codepoint, 0x00ABu);
}
