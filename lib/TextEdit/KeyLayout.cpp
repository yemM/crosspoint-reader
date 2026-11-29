#include "KeyLayout.h"

namespace {
// HID usages 0x04 (a) to 0x38 (/), unshifted and shifted, US QWERTY. 0 marks a non-printing key.
constexpr uint8_t FIRST_PRINTABLE = 0x04;
constexpr uint8_t LAST_PRINTABLE = 0x38;
constexpr char US_PLAIN[] =
    "abcdefghijklmnopqrstuvwxyz"
    "1234567890"
    "\0\0\0\0 "  // Enter, Escape, Backspace, Tab, Space
    "-=[]\\\0;'`,./";
constexpr char US_SHIFTED[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "!@#$%^&*()"
    "\0\0\0\0 "
    "_+{}|\0:\"~<>?";
static_assert(sizeof(US_PLAIN) - 1 == LAST_PRINTABLE - FIRST_PRINTABLE + 1);
static_assert(sizeof(US_SHIFTED) - 1 == LAST_PRINTABLE - FIRST_PRINTABLE + 1);

// AltGr layer of US-International for the same usages, unshifted and shifted. 0 marks no character.
constexpr uint16_t ALTGR_PLAIN[] = {
    // a-z
    0x00E1, 0, 0x00A9, 0x00F0, 0x00E9, 0, 0, 0, 0x00ED, 0, 0, 0x00F8, 0x00B5, 0x00F1, 0x00F3, 0x00F6, 0x00E4, 0x00AE,
    0x00DF, 0x00FE, 0x00FA, 0, 0x00E5, 0, 0x00FC, 0x00E6,
    // 1-0
    0x00A1, 0x00B2, 0x00B3, 0x00A4, 0x20AC, 0x00BC, 0x00BD, 0x00BE, 0x2018, 0x2019,
    // Enter, Escape, Backspace, Tab, Space
    0, 0, 0, 0, 0,
    // - = [ ] \ (non-US #) ; ' ` , . /
    0x00A5, 0x00D7, 0x00AB, 0x00BB, 0x00AC, 0, 0x00B6, 0x00B4, 0, 0x00E7, 0, 0x00BF};
constexpr uint16_t ALTGR_SHIFTED[] = {0x00C1, 0,      0x00A2, 0x00D0, 0x00C9, 0,      0,      0,      0x00CD, 0,      0,
                                      0x00D8, 0,      0x00D1, 0x00D3, 0x00D6, 0x00C4, 0,      0x00A7, 0x00DE, 0x00DA, 0,
                                      0x00C5, 0,      0x00DC, 0x00C6, 0x00B9, 0,      0,      0x00A3, 0,      0,      0,
                                      0,      0,      0,      0,      0,      0,      0,      0,      0,      0x00F7, 0,
                                      0,      0x00A6, 0,      0x00B0, 0x00A8, 0,      0x00C7, 0,      0};
static_assert(sizeof(ALTGR_PLAIN) / sizeof(ALTGR_PLAIN[0]) == LAST_PRINTABLE - FIRST_PRINTABLE + 1);
static_assert(sizeof(ALTGR_SHIFTED) / sizeof(ALTGR_SHIFTED[0]) == LAST_PRINTABLE - FIRST_PRINTABLE + 1);

// What a dead key makes of the next letter.
struct Compose {
  char dead;
  char base;
  uint16_t result;
};
constexpr Compose COMPOSE[] = {
    {'\'', 'a', 0x00E1}, {'\'', 'e', 0x00E9}, {'\'', 'i', 0x00ED}, {'\'', 'o', 0x00F3}, {'\'', 'u', 0x00FA},
    {'\'', 'y', 0x00FD}, {'\'', 'c', 0x00E7}, {'\'', 'A', 0x00C1}, {'\'', 'E', 0x00C9}, {'\'', 'I', 0x00CD},
    {'\'', 'O', 0x00D3}, {'\'', 'U', 0x00DA}, {'\'', 'Y', 0x00DD}, {'\'', 'C', 0x00C7}, {'"', 'a', 0x00E4},
    {'"', 'e', 0x00EB},  {'"', 'i', 0x00EF},  {'"', 'o', 0x00F6},  {'"', 'u', 0x00FC},  {'"', 'y', 0x00FF},
    {'"', 'A', 0x00C4},  {'"', 'E', 0x00CB},  {'"', 'I', 0x00CF},  {'"', 'O', 0x00D6},  {'"', 'U', 0x00DC},
    {'"', 'Y', 0x0178},  {'`', 'a', 0x00E0},  {'`', 'e', 0x00E8},  {'`', 'i', 0x00EC},  {'`', 'o', 0x00F2},
    {'`', 'u', 0x00F9},  {'`', 'A', 0x00C0},  {'`', 'E', 0x00C8},  {'`', 'I', 0x00CC},  {'`', 'O', 0x00D2},
    {'`', 'U', 0x00D9},  {'^', 'a', 0x00E2},  {'^', 'e', 0x00EA},  {'^', 'i', 0x00EE},  {'^', 'o', 0x00F4},
    {'^', 'u', 0x00FB},  {'^', 'A', 0x00C2},  {'^', 'E', 0x00CA},  {'^', 'I', 0x00CE},  {'^', 'O', 0x00D4},
    {'^', 'U', 0x00DB},  {'~', 'a', 0x00E3},  {'~', 'o', 0x00F5},  {'~', 'n', 0x00F1},  {'~', 'A', 0x00C3},
    {'~', 'O', 0x00D5},  {'~', 'N', 0x00D1},
};

bool isDeadKey(const char c) { return c == '\'' || c == '"' || c == '`' || c == '^' || c == '~'; }

uint32_t compose(const uint32_t dead, const char base) {
  for (const Compose& entry : COMPOSE) {
    if (static_cast<uint32_t>(entry.dead) == dead && entry.base == base) return entry.result;
  }
  return 0;
}

constexpr uint8_t LAST_LETTER = 0x1D;

constexpr uint8_t USAGE_ENTER = 0x28;
constexpr uint8_t USAGE_ESCAPE = 0x29;
constexpr uint8_t USAGE_BACKSPACE = 0x2A;
constexpr uint8_t USAGE_TAB = 0x2B;
constexpr uint8_t USAGE_CAPS_LOCK = 0x39;
constexpr uint8_t USAGE_HOME = 0x4A;
constexpr uint8_t USAGE_PAGE_UP = 0x4B;
constexpr uint8_t USAGE_DELETE = 0x4C;
constexpr uint8_t USAGE_END = 0x4D;
constexpr uint8_t USAGE_PAGE_DOWN = 0x4E;
constexpr uint8_t USAGE_RIGHT = 0x4F;
constexpr uint8_t USAGE_LEFT = 0x50;
constexpr uint8_t USAGE_DOWN = 0x51;
constexpr uint8_t USAGE_UP = 0x52;
constexpr uint8_t USAGE_KEYPAD_ENTER = 0x58;

EditKey specialKey(const uint8_t usage) {
  switch (usage) {
    case USAGE_ENTER:
    case USAGE_KEYPAD_ENTER:
      return EditKey::Enter;
    case USAGE_ESCAPE:
      return EditKey::Escape;
    case USAGE_BACKSPACE:
      return EditKey::Backspace;
    case USAGE_TAB:
      return EditKey::Tab;
    case USAGE_HOME:
      return EditKey::Home;
    case USAGE_PAGE_UP:
      return EditKey::PageUp;
    case USAGE_DELETE:
      return EditKey::Delete;
    case USAGE_END:
      return EditKey::End;
    case USAGE_PAGE_DOWN:
      return EditKey::PageDown;
    case USAGE_RIGHT:
      return EditKey::Right;
    case USAGE_LEFT:
      return EditKey::Left;
    case USAGE_DOWN:
      return EditKey::Down;
    case USAGE_UP:
      return EditKey::Up;
    default:
      return EditKey::None;
  }
}
}  // namespace

KeyAction KeyLayout::decode(const uint8_t usage, const uint8_t mods) {
  KeyAction action;
  action.shift = (mods & (hidmod::LEFT_SHIFT | hidmod::RIGHT_SHIFT)) != 0;
  action.alt = (mods & (hidmod::LEFT_ALT | hidmod::RIGHT_ALT)) != 0;
  action.command = (mods & (hidmod::LEFT_CTRL | hidmod::RIGHT_CTRL | hidmod::LEFT_GUI | hidmod::RIGHT_GUI)) != 0;

  if (usage == USAGE_CAPS_LOCK) {
    capsLock = !capsLock;
    return action;
  }
  action.key = specialKey(usage);
  if (action.key != EditKey::None || usage < FIRST_PRINTABLE || usage > LAST_PRINTABLE) {
    // Enter and Tab type a pending accent first; the other keys drop it.
    if (action.key == EditKey::Enter || action.key == EditKey::Tab) action.prefix = deadKey;
    if (action.key != EditKey::None) deadKey = 0;
    return action;
  }

  const int index = usage - FIRST_PRINTABLE;
  const bool letter = usage <= LAST_LETTER;
  // Caps Lock shifts letters only.
  const bool shifted = action.shift != (capsLock && letter);
  const char c = shifted ? US_SHIFTED[index] : US_PLAIN[index];

  // Shortcuts carry the plain US character and never combine; a pending accent is typed first.
  if (action.command) {
    action.prefix = deadKey;
    deadKey = 0;
    if (c == '\0') return action;
    action.key = EditKey::Char;
    action.codepoint = static_cast<unsigned char>(c);
    return action;
  }

  const uint32_t pending = deadKey;
  deadKey = 0;
  if (action.alt) {
    // Caps Lock reaches the AltGr letters only where both cases exist.
    const bool altShifted = action.shift != (capsLock && letter && ALTGR_PLAIN[index] != 0 &&
                                             ALTGR_SHIFTED[index] == ALTGR_PLAIN[index] - 0x20);
    const uint32_t cp = altShifted ? ALTGR_SHIFTED[index] : ALTGR_PLAIN[index];
    if (cp == 0 && pending == 0) return action;
    action.key = EditKey::Char;
    action.codepoint = cp != 0 ? cp : pending;
    action.prefix = cp != 0 ? pending : 0;
    return action;
  }
  if (c == '\0') return action;

  action.key = EditKey::Char;
  if (pending != 0) {
    if (c == ' ') {
      action.codepoint = pending;
      return action;
    }
    const uint32_t composed = compose(pending, c);
    if (composed != 0) {
      action.codepoint = composed;
      return action;
    }
    // The accent did not combine: type it, then this key, which may itself wait as a dead key.
    if (isDeadKey(c)) {
      deadKey = static_cast<unsigned char>(c);
      action.codepoint = pending;
      return action;
    }
    action.prefix = pending;
    action.codepoint = static_cast<unsigned char>(c);
    return action;
  }
  if (isDeadKey(c)) {
    deadKey = static_cast<unsigned char>(c);
    action.key = EditKey::None;
    return action;
  }
  action.codepoint = static_cast<unsigned char>(c);
  return action;
}
