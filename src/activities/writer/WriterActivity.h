#pragma once

#include <KeyLayout.h>
#include <Replacer.h>
#include <TextBuffer.h>

#include <cstdint>
#include <string>

#include "activities/Activity.h"

// Plain-text editor for one .md or .txt file, typed on a Bluetooth keyboard. The whole document
// lives in a TextBuffer; only the screen lines around the cursor are laid out.
class WriterActivity final : public Activity {
 public:
  // keyLayout belongs to the document list, so Caps Lock and a pending accent carry over.
  WriterActivity(GfxRenderer& renderer, MappedInputManager& mappedInput, std::string path, KeyLayout& keyLayout);

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool acceptsKeyboardInput() const override { return true; }
  bool preventAutoSleep() override;

 private:
  // What the status line says about the keyboard.
  enum class KeyboardNote : uint8_t { None, BluetoothOff, NoKeyboard, LowMemory, NotConnected };
  struct Line {
    size_t start;
    size_t end;
  };
  static constexpr int MAX_LINES = 64;
  static constexpr size_t SCRATCH_BYTES = 1024;
  static constexpr int MAX_KEYS_PER_PASS = 16;

  bool load();
  // Reads the replacement rules from their note; the defaults when it is missing or cannot be opened.
  void loadReplacements();
  bool save();
  // Writes the whole text to target, with the file's line ends.
  bool writeDocument(const std::string& target);
  static KeyboardNote currentKeyboardNote();
  // Restarts the settle and clean timers after a change that a fast refresh will show.
  void markShownChange(uint32_t now);
  // True when the key jumps to another screenful (a page, the document's start or end).
  bool applyKey(const KeyAction& key);
  void insertText(const char* text, size_t len);
  // After a typed character: replaces the sequence it ends, when a rule has one.
  void applyReplacement();
  // Cmd+Z right after a replacement: puts back what was typed.
  void undoReplacement();
  // Puts text in place of [start, cursor) and leaves the cursor after it. The text goes in before the
  // old bytes go out, so it needs room for both; false, with the buffer unchanged, when it lacks it.
  bool replaceBeforeCursor(size_t start, const char* text, size_t len);
  void eraseRange(size_t from, size_t to);
  void moveVertical(int lines);
  // Pages the view one screen less a line, the cursor keeping its row on screen.
  void pageView(int direction);

  // Layout over the buffer. Main loop, render lock held: contiguous() moves the gap.
  void updateGeometry();
  size_t visualLineEnd(size_t start);
  size_t visualLineStart(size_t pos);
  // SIZE_MAX when there is no line before/after.
  size_t prevVisualLine(size_t lineStart);
  // The start of the visual line `count` lines above lineStart, or the document's first line.
  size_t visualLinesBack(size_t lineStart, int count);
  size_t nextVisualLine(size_t lineStart);
  // The last cursor position of the screen line starting at lineStart.
  size_t visualLineLast(size_t lineStart);
  int widthOf(size_t from, size_t to);
  size_t positionAtX(size_t lineStart, size_t lineEnd, int x);
  void relayout();
  static int measureText(void* ctx, const char* text, size_t len);
  // Copies text into scratch with tabs expanded and null-terminates it; false when it does not fit.
  bool toScratch(const char* text, size_t len);
  void countWords();

  const std::string path;
  TextBuffer buffer;
  KeyLayout& keyLayout;
  Replacer replacer;
  // The replacement just made; valid until the next key or button. A stopgap until a general undo
  // stack replaces it.
  struct ReplacementUndo {
    size_t start = 0;
    uint8_t len = 0;
    uint8_t typedLen = 0;
    char typed[Replacer::MAX_BYTES] = {};
    bool valid = false;
  };
  ReplacementUndo replacementUndo;
  bool loaded = false;
  bool tooLarge = false;
  // The file used "\r\n" line ends: they are read as '\n' and written back as they were.
  bool crlf = false;

  size_t cursor = 0;
  size_t viewTop = 0;
  // Column kept across consecutive up/down moves; -1 when the next move takes the cursor's.
  int goalX = -1;

  // Screen state, written on the main loop under the render lock and read by render().
  Line lines[MAX_LINES];
  int lineCount = 0;
  int cursorRow = -1;
  int cursorX = 0;
  int cursorWidth = 1;
  int textLeft = 0;
  int textTop = 0;
  int textWidth = 0;
  int lineHeight = 1;
  int visibleLines = 1;
  int statusTop = 0;
  uint32_t wordCount = 0;
  bool dirty = false;
  bool saveFailed = false;
  // The last insert hit the size limit.
  bool documentFull = false;
  KeyboardNote keyboardNote = KeyboardNote::None;
  // The dead key waiting for its letter, shown in the status line; 0 when none.
  uint32_t pendingAccent = 0;

  uint32_t lastKeyMs = 0;
  // millis() of the last change a fast refresh showed (a key, a cursor move, a keyboard note); the
  // settle and clean timers count from it.
  uint32_t lastChangeMs = 0;
  uint32_t lastEditMs = 0;
  uint32_t lastSaveAttemptMs = 0;
  // millis() of a Back refused by a failed save, 0 when none.
  uint32_t leaveAskedMs = 0;
  bool saveRequested = false;
  // The pause after the last shown change already cleared the ghosting, or asked for the settle.
  bool idleCleaned = true;
  bool settleChecked = true;
  // Whole-screen and windowed fast refreshes since the last ghost-clearing one.
  int fastRefreshes = 0;
  int windowRefreshes = 0;
  bool cleanRefreshPending = false;
  // Screen rows [settleTop, settleBottom) fast-refreshed since the last settle or clean refresh, and
  // whether the next render settles them. Under the render lock.
  int settleTop = 0;
  int settleBottom = 0;
  bool settleRequested = false;
  // An edit since the last settle moved or erased text on screen, so the settle comes sooner.
  bool textShifted = false;
  // A key is applied but not yet on screen; under the render lock.
  bool keyWaiting = false;
  // What the panel shows, so a render refreshes only the rows that changed: a hash per text row
  // and one for the status line. Render task, under the render lock.
  uint32_t shownRows[MAX_LINES] = {};
  uint32_t drawnRows[MAX_LINES] = {};
  uint32_t shownStatus = 0;
  uint32_t shownAccent = 0;
  // The status line changed but waits for the typing pause.
  bool statusPending = false;
  bool shownValid = false;

  // Key presses decoded this pass, applied under the render lock.
  KeyAction pendingActions[MAX_KEYS_PER_PASS];
  // Measuring and drawing buffers, used under the render lock.
  char scratch[SCRATCH_BYTES];
  char lineBytes[SCRATCH_BYTES];
};
