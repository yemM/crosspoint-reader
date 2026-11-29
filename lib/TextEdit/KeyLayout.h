#pragma once

#include <cstdint>

// What one key press means to the editor.
enum class EditKey : uint8_t {
  None,
  Char,
  Enter,
  Backspace,
  Delete,
  Tab,
  Escape,
  Left,
  Right,
  Up,
  Down,
  Home,
  End,
  PageUp,
  PageDown,
};

struct KeyAction {
  EditKey key = EditKey::None;
  uint32_t codepoint = 0;  // for EditKey::Char
  // A pending dead key that did not combine with this key, typed before it (before the character,
  // the Enter or Tab, or the shortcut); 0 when none.
  uint32_t prefix = 0;
  bool shift = false;
  bool alt = false;
  // Ctrl or Cmd (GUI): a keyboard may send either for the same shortcut.
  bool command = false;
};

// HID modifier bits (USB HID 1.11, keyboard report byte 0).
namespace hidmod {
constexpr uint8_t LEFT_CTRL = 0x01;
constexpr uint8_t LEFT_SHIFT = 0x02;
constexpr uint8_t LEFT_ALT = 0x04;
constexpr uint8_t LEFT_GUI = 0x08;
constexpr uint8_t RIGHT_CTRL = 0x10;
constexpr uint8_t RIGHT_SHIFT = 0x20;
constexpr uint8_t RIGHT_ALT = 0x40;
constexpr uint8_t RIGHT_GUI = 0x80;
}  // namespace hidmod

// Turns HID keyboard usages (page 0x07) and modifiers into editor keys, for a keyboard whose host
// layout is "U.S. International - PC" (macOS) / "US-International" (Windows):
//   - dead keys ' " ` ^ ~ combine with the next letter (' + e = é, ^ + o = ô, ' + c = ç); followed
//     by a space they give the sign alone, by another character, Enter, Tab or a shortcut both, and
//     Backspace, Escape or a move drops them;
//   - Alt (Option on a Mac keyboard) with a printable key gives the AltGr character (Alt + e = é,
//     Alt + [ = «), while Alt with an arrow or Backspace stays a word move.
// Keeps the Caps Lock and pending dead-key state between presses.
class KeyLayout {
 public:
  KeyAction decode(uint8_t usage, uint8_t mods);
  // The dead key waiting for its letter, 0 when none.
  uint32_t pendingDeadKey() const { return deadKey; }

 private:
  bool capsLock = false;
  uint32_t deadKey = 0;
};
