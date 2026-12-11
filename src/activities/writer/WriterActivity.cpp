#include "WriterActivity.h"

#include <BlePageTurner.h>
#include <GfxRenderer.h>
#include <HalMemory.h>
#include <HalStorage.h>
#include <I18n.h>
#include <LineBreaker.h>
#include <Logging.h>
#include <Memory.h>
#include <Utf8.h>

#include <algorithm>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "CrossPointSettings.h"
#include "MappedInputManager.h"
#include "fontIds.h"

namespace {
#ifdef BOARD_HAS_PSRAM
// The buffer lives in PSRAM (allocations above 4 KB go there on the S3).
constexpr size_t MAX_DOCUMENT_BYTES = 1024 * 1024;
#else
// Load reads the file into a temporary copy, so internal RAM holds the document twice.
constexpr size_t MAX_DOCUMENT_BYTES = 48 * 1024;
#endif
constexpr int TEXT_FONT_ID = WRITER_FONT_ID;
constexpr int STATUS_FONT_ID = SMALL_FONT_ID;
constexpr int SIDE_PADDING = 24;
constexpr int TOP_PADDING = 16;
constexpr int CURSOR_HEIGHT = 2;
constexpr int TAB_SPACES = 4;
// The replacement rules: a note in the writer's root folder (WriterBrowserActivity), kept out of its
// document list by the leading dot.
constexpr char REPLACEMENTS_PATH[] = "/Ecriture/.config/replacements.md";
constexpr size_t MAX_REPLACEMENTS_BYTES = 16 * 1024;
constexpr uint32_t AUTOSAVE_DELAY_MS = 2000;
// While keys come in, or within this long of the last one, the device stays awake.
constexpr uint32_t TYPING_AWAKE_MS = 5000;
// A pause this long re-drives the rows refreshed since the last one, without a flash, to clear the
// ghosting the short typing waveform leaves. Longer than AUTOSAVE_DELAY_MS, so the status line the
// autosave changes settles in the same pass; a save that changes it after an earlier settle re-arms it.
constexpr uint32_t SETTLE_IDLE_MS = 2500;
// An edit that moves or erases text already on screen leaves heavy ghosting: its settle comes after
// this shorter pause, longer than the gap between keys in a burst.
constexpr uint32_t EDIT_SETTLE_IDLE_MS = 600;
// Pause after which accumulated fast-refresh ghosting is cleared, and the hard caps on fast refreshes.
constexpr uint32_t CLEAN_REFRESH_IDLE_MS = 10000;
constexpr int MAX_FAST_REFRESHES = 50;
constexpr int MAX_WINDOW_REFRESHES = 300;
// Rows of pixels added around a refreshed text window, for glyphs that overhang their line box.
constexpr int WINDOW_MARGIN = 2;
// Holding a side button this long jumps to the start or end of the document instead of paging.
constexpr unsigned long DOCUMENT_END_HOLD_MS = 700;
// A failed save is retried this long after the last attempt, not on every loop pass.
constexpr uint32_t SAVE_RETRY_MS = 10000;
// After a failed save, a second Back within this time leaves anyway.
constexpr uint32_t LEAVE_CONFIRM_MS = 5000;
// A save that failed this recently is not repeated on exit.
constexpr uint32_t RECENT_FAILURE_MS = 1000;

uint32_t hashBytes(const void* data, const size_t len, uint32_t hash = 2166136261u) {
  const auto* bytes = static_cast<const uint8_t*>(data);
  for (size_t i = 0; i < len; ++i) {
    hash ^= bytes[i];
    hash *= 16777619u;
  }
  return hash;
}

const char* refusalText(const Replacer::Refusal refusal) {
  switch (refusal) {
    case Replacer::Refusal::Empty:
      return "an empty cell";
    case Replacer::Refusal::TooLong:
      return "over 16 bytes";
    case Replacer::Refusal::NotUtf8:
      return "not UTF-8";
    case Replacer::Refusal::Duplicate:
      return "a sequence already listed";
    case Replacer::Refusal::TooMany:
      return "over 64 rules";
    case Replacer::Refusal::None:
      break;
  }
  return "";
}

bool sameLetter(const uint32_t codepoint, const char lower) {
  return codepoint == static_cast<uint32_t>(lower) || codepoint == static_cast<uint32_t>(lower - 'a' + 'A');
}
}  // namespace

WriterActivity::WriterActivity(GfxRenderer& renderer, MappedInputManager& mappedInput, std::string path,
                               KeyLayout& keyLayout)
    : Activity("Writer", renderer, mappedInput),
      path(std::move(path)),
      buffer(MAX_DOCUMENT_BYTES),
      keyLayout(keyLayout) {}

void WriterActivity::onEnter() {
  Activity::onEnter();
  loaded = load();
  if (loaded) loadReplacements();
  {
    RenderLock lock(*this);
    // Each key refreshes only its rows, with the panel's typing waveform where it has one.
    renderer.setTypingMode(true);
    // Landscape, for a keyboard in front of the device: the reading orientation when it is
    // landscape, clockwise otherwise.
    renderer.setOrientation(SETTINGS.orientation == CrossPointSettings::ORIENTATION::LANDSCAPE_CCW
                                ? GfxRenderer::Orientation::LandscapeCounterClockwise
                                : GfxRenderer::Orientation::LandscapeClockwise);
    updateGeometry();
    if (loaded) relayout();
  }
  const auto internal = HalMemory::getInternalHeap();
  const auto psram = HalMemory::getPsramHeap();
  LOG_INF("WRT", "Opened %s (%zu bytes): internal free %zu largest %zu, PSRAM free %zu", path.c_str(), buffer.size(),
          internal.freeBytes, internal.largestBlockBytes, psram.freeBytes);
  requestUpdate();
}

void WriterActivity::onExit() {
  // The last chance for the text: if the file cannot be replaced, keep a copy next to it. A save
  // that failed a moment ago (the forced Back) is not tried again.
  const bool justFailed = saveFailed && millis() - lastSaveAttemptMs < RECENT_FAILURE_MS;
  if (loaded && dirty && (justFailed || !save())) {
    const size_t dot = path.find_last_of('.');
    const std::string copy = path.substr(0, dot) + " (recovered " + std::to_string(millis()) + ")" + path.substr(dot);
    if (writeDocument(copy)) {
      LOG_ERR("WRT", "Unsaved text written to %s", copy.c_str());
    } else {
      // A partial copy would look like a whole document in the list.
      Storage.remove(copy.c_str());
      LOG_ERR("WRT", "Unsaved text of %s lost: card not writable", path.c_str());
    }
  }
  buffer.clear();
  renderer.setOrientation(GfxRenderer::Orientation::Portrait);
  renderer.setTypingMode(false);
  Activity::onExit();
}

bool WriterActivity::preventAutoSleep() { return dirty || (lastKeyMs != 0 && millis() - lastKeyMs < TYPING_AWAKE_MS); }

bool WriterActivity::load() {
  HalFile file;
  if (!Storage.openFileForRead("WRT", path, file)) return false;
  const size_t size = file.fileSize();
  if (size > MAX_DOCUMENT_BYTES) {
    LOG_ERR("WRT", "%s is %zu bytes, over the %zu-byte limit", path.c_str(), size, MAX_DOCUMENT_BYTES);
    tooLarge = true;
    return false;
  }
  auto bytes = makeUniqueNoThrow<char[]>(size + 1);
  if (!bytes) {
    LOG_ERR("WRT", "OOM: %zu bytes to read %s", size + 1, path.c_str());
    return false;
  }
  if (size > 0 && file.read(bytes.get(), size) != static_cast<int>(size)) {
    LOG_ERR("WRT", "Short read of %s", path.c_str());
    return false;
  }
  file.close();

  char* text = bytes.get();
  size_t len = size;
  // A UTF-8 byte order mark is dropped; the file is written back without it.
  if (len >= 3 && memcmp(text, "\xEF\xBB\xBF", 3) == 0) {
    text += 3;
    len -= 3;
  }
  crlf = false;
  for (size_t i = 0; i + 1 < len && !crlf; ++i) crlf = text[i] == '\r' && text[i + 1] == '\n';
  if (crlf) {
    size_t out = 0;
    for (size_t in = 0; in < len; ++in) {
      if (text[in] == '\r' && in + 1 < len && text[in + 1] == '\n') continue;
      text[out++] = text[in];
    }
    len = out;
  }
  if (!buffer.assign(text, len)) {
    LOG_ERR("WRT", "OOM: document buffer for %zu bytes", len);
    return false;
  }
  countWords();
  return true;
}

void WriterActivity::loadReplacements() {
  replacer.clear();
  HalFile file;
  if (!Storage.exists(REPLACEMENTS_PATH) || !Storage.openFileForRead("WRT", REPLACEMENTS_PATH, file)) {
    replacer.useDefaults();
    LOG_INF("WRT", "No replacement note, %zu default rules", replacer.count());
    return;
  }
  char chunk[128];
  // A longer line keeps its start, which holds a rule's two cells.
  char line[256];
  size_t lineLen = 0;
  int lineNumber = 0;
  auto addLine = [&]() {
    ++lineNumber;
    const Replacer::Refusal refusal = replacer.addLine(line, lineLen);
    if (refusal != Replacer::Refusal::None) {
      LOG_ERR("WRT", "Replacement on line %d ignored: %s", lineNumber, refusalText(refusal));
    }
    lineLen = 0;
  };
  size_t total = 0;
  int got;
  // A rules note is small; past this the rest is not read, so opening a document stays quick.
  while (total < MAX_REPLACEMENTS_BYTES && (got = file.read(chunk, sizeof(chunk))) > 0) {
    total += static_cast<size_t>(got);
    for (int i = 0; i < got; ++i) {
      if (chunk[i] == '\n') {
        addLine();
      } else if (lineLen < sizeof(line)) {
        line[lineLen++] = chunk[i];
      }
    }
  }
  // A line cut by the size cap could read as a shorter rule: it is dropped.
  if (total >= MAX_REPLACEMENTS_BYTES) {
    LOG_ERR("WRT", "Replacement note read up to %zu bytes only", total);
  } else if (lineLen > 0) {
    addLine();
  }
  file.close();
  LOG_INF("WRT", "%zu replacement rules", replacer.count());
}

bool WriterActivity::writeDocument(const std::string& target) {
  HalFile file;
  bool ok = Storage.openFileForWrite("WRT", target, file);
  const char* spans[2];
  size_t lengths[2];
  buffer.spans(spans[0], lengths[0], spans[1], lengths[1]);
  // CRLF files go out through a small buffer that turns each '\n' into "\r\n".
  char out[192];
  size_t used = 0;
  for (int i = 0; ok && i < 2; ++i) {
    if (!crlf) {
      ok = file.write(spans[i], lengths[i]) == lengths[i];
      continue;
    }
    for (size_t j = 0; ok && j < lengths[i]; ++j) {
      if (used + 2 > sizeof(out)) {
        ok = file.write(out, used) == used;
        used = 0;
      }
      if (spans[i][j] == '\n') out[used++] = '\r';
      out[used++] = spans[i][j];
    }
  }
  if (ok && used > 0) ok = file.write(out, used) == used;
  if (ok) {
    file.flush();
    ok = file.close();
  }
  return ok;
}

bool WriterActivity::save() {
  const uint32_t startMs = millis();
  const std::string tmpPath = path + ".tmp";
  lastSaveAttemptMs = startMs;
  // replaceFile removes the original before renaming the complete temp copy over it; a cut between
  // the two leaves only "X.md.tmp", which the document list renames back.
  if (!writeDocument(tmpPath) || !Storage.replaceFile(tmpPath.c_str(), path.c_str())) {
    LOG_ERR("WRT", "Could not save %s", path.c_str());
    saveFailed = true;
    return false;
  }
  dirty = false;
  saveFailed = false;
  countWords();
  const auto internal = HalMemory::getInternalHeap();
  LOG_INF("WRT", "Saved %zu bytes in %lu ms; internal free %zu largest %zu", buffer.size(),
          static_cast<unsigned long>(millis() - startMs), internal.freeBytes, internal.largestBlockBytes);
  return true;
}

void WriterActivity::countWords() {
  uint32_t words = 0;
  bool inWord = false;
  const size_t total = buffer.size();
  for (size_t i = 0; i < total; ++i) {
    const char c = buffer.at(i);
    const bool space = c == ' ' || c == '\n' || c == '\t' || c == '\r';
    if (!space && !inWord) ++words;
    inWord = !space;
  }
  wordCount = words;
}

void WriterActivity::updateGeometry() {
  int top = 0;
  int right = 0;
  int bottom = 0;
  int left = 0;
  renderer.getOrientedViewableTRBL(&top, &right, &bottom, &left);
  lineHeight = std::max(1, renderer.getLineHeight(TEXT_FONT_ID));
  const int statusHeight = renderer.getLineHeight(STATUS_FONT_ID) + TOP_PADDING / 2;
  textLeft = left + SIDE_PADDING;
  textTop = top + TOP_PADDING;
  textWidth = std::max(1, renderer.getScreenWidth() - left - right - 2 * SIDE_PADDING);
  statusTop = renderer.getScreenHeight() - bottom - statusHeight;
  visibleLines = std::clamp((statusTop - textTop) / lineHeight, 1, MAX_LINES);
}

bool WriterActivity::toScratch(const char* text, const size_t len) {
  size_t out = 0;
  for (size_t i = 0; i < len; ++i) {
    const int width = text[i] == '\t' ? TAB_SPACES : 1;
    if (out + width >= SCRATCH_BYTES) return false;
    if (text[i] == '\t') {
      memset(scratch + out, ' ', TAB_SPACES);
    } else {
      scratch[out] = text[i];
    }
    out += width;
  }
  scratch[out] = '\0';
  return true;
}

int WriterActivity::measureText(void* ctx, const char* text, const size_t len) {
  auto* self = static_cast<WriterActivity*>(ctx);
  // Too long to measure means too long for one line.
  if (!self->toScratch(text, len)) return INT_MAX / 2;
  return self->renderer.getTextAdvanceX(TEXT_FONT_ID, self->scratch, EpdFontFamily::REGULAR);
}

size_t WriterActivity::visualLineEnd(const size_t start) {
  const size_t paraStart = buffer.lineStart(start);
  const size_t paraEnd = buffer.lineEnd(start);
  const char* para = buffer.contiguous(paraStart, paraEnd - paraStart);
  return paraStart + breakLine(para, paraEnd - paraStart, start - paraStart, textWidth, measureText, this);
}

size_t WriterActivity::visualLineStart(const size_t pos) {
  const size_t paraStart = buffer.lineStart(pos);
  const size_t paraEnd = buffer.lineEnd(pos);
  const char* para = buffer.contiguous(paraStart, paraEnd - paraStart);
  size_t start = 0;
  while (true) {
    const size_t end = breakLine(para, paraEnd - paraStart, start, textWidth, measureText, this);
    // A position on a wrap point belongs to the line it starts.
    if (paraStart + end > pos || paraStart + end >= paraEnd) return paraStart + start;
    start = end;
  }
}

size_t WriterActivity::prevVisualLine(const size_t lineStart) {
  return lineStart == 0 ? SIZE_MAX : visualLineStart(lineStart - 1);
}

size_t WriterActivity::nextVisualLine(const size_t lineStart) {
  const size_t end = visualLineEnd(lineStart);
  const size_t paraEnd = buffer.lineEnd(lineStart);
  if (end < paraEnd) return end;
  return paraEnd < buffer.size() ? paraEnd + 1 : SIZE_MAX;
}

int WriterActivity::widthOf(const size_t from, const size_t to) {
  if (to <= from) return 0;
  return measureText(this, buffer.contiguous(from, to - from), to - from);
}

size_t WriterActivity::visualLineLast(const size_t lineStart) {
  const size_t end = visualLineEnd(lineStart);
  // On a wrapped line the end is the next line's start: stop one character before it.
  return end < buffer.lineEnd(lineStart) ? buffer.prevChar(end) : end;
}

size_t WriterActivity::positionAtX(const size_t lineStart, const size_t lineEnd, const int x) {
  const size_t last = lineEnd < buffer.lineEnd(lineStart) ? buffer.prevChar(lineEnd) : lineEnd;
  size_t best = lineStart;
  int bestDistance = x;
  for (size_t pos = buffer.nextChar(lineStart); pos <= last && pos > lineStart; pos = buffer.nextChar(pos)) {
    const int distance = std::abs(widthOf(lineStart, pos) - x);
    if (distance > bestDistance) break;
    best = pos;
    bestDistance = distance;
    if (pos == last) break;
  }
  return best;
}

void WriterActivity::relayout() {
  viewTop = visualLineStart(std::min(viewTop, buffer.size()));
  const size_t cursorLine = visualLineStart(cursor);
  if (cursorLine < viewTop) {
    // The cursor went above the screen: bring its line two thirds of the way down, so going on
    // upwards needs no scroll for a while. Each scroll redraws the whole screen.
    viewTop = visualLinesBack(cursorLine, visibleLines - 1 - visibleLines / 3);
  }
  for (int attempt = 0; attempt < 2; ++attempt) {
    lineCount = 0;
    cursorRow = -1;
    size_t start = viewTop;
    while (lineCount < visibleLines) {
      const size_t end = visualLineEnd(start);
      lines[lineCount] = Line{start, end};
      if (start == cursorLine) {
        cursorRow = lineCount;
        cursorX = std::min(widthOf(start, cursor), textWidth);
        // The underline cursor spans the character after it, or a letter's width at a line end.
        const int letterWidth = measureText(this, "n", 1);
        const int nextWidth = cursor < end ? widthOf(cursor, buffer.nextChar(cursor)) : 0;
        cursorWidth = nextWidth > 0 ? std::max(nextWidth, letterWidth / 2) : letterWidth;
      }
      ++lineCount;
      const size_t next = nextVisualLine(start);
      if (next == SIZE_MAX) break;
      start = next;
    }
    if (cursorRow >= 0) return;
    // The cursor went below the screen: bring its line to a third of the way down, so the
    // next screenful of typing needs no scroll.
    viewTop = visualLinesBack(cursorLine, visibleLines / 3);
  }
}

size_t WriterActivity::visualLinesBack(size_t lineStart, const int count) {
  for (int i = 0; i < count; ++i) {
    const size_t prev = prevVisualLine(lineStart);
    if (prev == SIZE_MAX) break;
    lineStart = prev;
  }
  return lineStart;
}

void WriterActivity::insertText(const char* text, const size_t len) {
  if (!buffer.insert(cursor, text, len)) {
    LOG_ERR("WRT", "Insert refused at %zu bytes (limit %zu)", buffer.size(), buffer.limit());
    documentFull = true;
    return;
  }
  cursor += len;
  // Text after the insert moved: along its line, or down a row for a line break.
  if (cursor < buffer.size() && (buffer.at(cursor) != '\n' || memchr(text, '\n', len) != nullptr)) {
    textShifted = true;
  }
  dirty = true;
  lastEditMs = millis();
}

bool WriterActivity::replaceBeforeCursor(const size_t start, const char* text, const size_t len) {
  // The new text goes in first: if the buffer cannot take it, nothing typed is lost.
  if (buffer.size() + len > buffer.limit() || !buffer.insert(start, text, len)) return false;
  buffer.erase(start + len, cursor - start);
  cursor = start + len;
  documentFull = false;
  textShifted = true;
  dirty = true;
  lastEditMs = millis();
  return true;
}

void WriterActivity::applyReplacement() {
  if (replacer.count() == 0) return;
  char tail[Replacer::MAX_BYTES];
  const size_t tailStart = cursor > sizeof(tail) ? cursor - sizeof(tail) : 0;
  const size_t tailLen = buffer.copy(tailStart, cursor - tailStart, tail);
  const Replacer::Rule* rule = replacer.match(tail, tailLen);
  // No rule, or one that keeps the text as typed (----).
  if (rule == nullptr || (rule->toLen == rule->fromLen && memcmp(rule->to, rule->from, rule->fromLen) == 0)) return;
  const size_t start = cursor - rule->fromLen;
  if (!replaceBeforeCursor(start, rule->to, rule->toLen)) return;
  replacementUndo.start = start;
  replacementUndo.len = rule->toLen;
  replacementUndo.typedLen = rule->fromLen;
  memcpy(replacementUndo.typed, rule->from, rule->fromLen);
  replacementUndo.valid = true;
}

void WriterActivity::undoReplacement() {
  const ReplacementUndo& undo = replacementUndo;
  if (cursor == undo.start + undo.len) replaceBeforeCursor(undo.start, undo.typed, undo.typedLen);
}

void WriterActivity::eraseRange(const size_t from, const size_t to) {
  if (to <= from) return;
  buffer.erase(from, to - from);
  documentFull = false;
  cursor = from;
  textShifted = true;
  dirty = true;
  lastEditMs = millis();
}

void WriterActivity::moveVertical(const int count) {
  size_t line = visualLineStart(cursor);
  if (goalX < 0) goalX = widthOf(line, cursor);
  for (int i = 0; i < std::abs(count); ++i) {
    const size_t next = count < 0 ? prevVisualLine(line) : nextVisualLine(line);
    if (next == SIZE_MAX) {
      cursor = count < 0 ? 0 : buffer.size();
      return;
    }
    line = next;
  }
  cursor = positionAtX(line, visualLineEnd(line), goalX);
}

void WriterActivity::pageView(const int direction) {
  // An earlier key of the same pass may have changed the text or the cursor since the last layout.
  relayout();
  // With that end of the document already on screen, only the cursor moves, to the end itself.
  const bool endShown =
      direction < 0 ? viewTop == 0 : lineCount > 0 && nextVisualLine(lines[lineCount - 1].start) == SIZE_MAX;
  if (endShown) {
    cursor = direction < 0 ? 0 : buffer.size();
    return;
  }
  const int row = std::max(0, cursorRow);
  moveVertical(direction * std::max(1, visibleLines - 1));
  // The view moves as far as the cursor did, so the cursor keeps its row and relayout() keeps the view.
  size_t top = visualLineStart(cursor);
  for (int i = 0; i < row; ++i) {
    const size_t prev = prevVisualLine(top);
    if (prev == SIZE_MAX) break;
    top = prev;
  }
  viewTop = top;
}

bool WriterActivity::applyKey(const KeyAction& key) {
  // Only the key right after a replacement can undo it.
  const bool undoable = replacementUndo.valid;
  replacementUndo.valid = false;
  // A dead key that did not combine goes in before whatever this key does.
  if (key.prefix != 0) {
    char utf8[4];
    insertText(utf8, static_cast<size_t>(utf8AppendCodepoint(utf8, key.prefix) - utf8));
  }
  bool vertical = false;
  bool screenJump = false;
  switch (key.key) {
    case EditKey::Char:
      if (key.command) {
        if (sameLetter(key.codepoint, 's')) {
          saveRequested = true;
        } else if (sameLetter(key.codepoint, 'r')) {
          cleanRefreshPending = true;
        } else if (sameLetter(key.codepoint, 'z') && !key.shift && undoable) {
          undoReplacement();
        }
        break;
      }
      {
        char utf8[4];
        const size_t before = cursor;
        insertText(utf8, static_cast<size_t>(utf8AppendCodepoint(utf8, key.codepoint) - utf8));
        // Only a character that went in can end a sequence.
        if (cursor != before) applyReplacement();
      }
      break;
    case EditKey::Enter:
      insertText("\n", 1);
      break;
    case EditKey::Tab:
      insertText("\t", 1);
      break;
    case EditKey::Backspace:
      eraseRange(key.command ? buffer.lineStart(cursor)
                 : key.alt   ? buffer.prevWord(cursor)
                             : buffer.prevChar(cursor),
                 cursor);
      break;
    case EditKey::Delete:
      eraseRange(cursor, key.alt ? buffer.nextWord(cursor) : buffer.nextChar(cursor));
      break;
    case EditKey::Left:
      cursor = key.command ? visualLineStart(cursor) : key.alt ? buffer.prevWord(cursor) : buffer.prevChar(cursor);
      break;
    case EditKey::Right:
      cursor = key.command ? visualLineLast(visualLineStart(cursor))
               : key.alt   ? buffer.nextWord(cursor)
                           : buffer.nextChar(cursor);
      break;
    case EditKey::Home:
      cursor = visualLineStart(cursor);
      break;
    case EditKey::End:
      cursor = visualLineLast(visualLineStart(cursor));
      break;
    case EditKey::Up:
    case EditKey::Down:
      if (key.command) {
        cursor = key.key == EditKey::Up ? 0 : buffer.size();
        screenJump = true;
      } else {
        moveVertical(key.key == EditKey::Up ? -1 : 1);
        vertical = true;
      }
      break;
    case EditKey::PageUp:
    case EditKey::PageDown:
      pageView(key.key == EditKey::PageUp ? -1 : 1);
      vertical = true;
      screenJump = true;
      break;
    case EditKey::Escape:
    case EditKey::None:
      break;
  }
  if (!vertical) goalX = -1;
  return screenJump;
}

WriterActivity::KeyboardNote WriterActivity::currentKeyboardNote() {
  const auto status = bleturner::status();
  if (status.connected) return KeyboardNote::None;
  switch (bleturner::why()) {
    case bleturner::Why::Off:
      return KeyboardNote::BluetoothOff;
    case bleturner::Why::NoBond:
      return KeyboardNote::NoKeyboard;
    default:
      return status.readerDeferred ? KeyboardNote::LowMemory : KeyboardNote::NotConnected;
  }
}

void WriterActivity::markShownChange(const uint32_t now) {
  lastChangeMs = now;
  idleCleaned = false;
  settleChecked = false;
}

void WriterActivity::loop() {
  const uint32_t now = millis();
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
    // Leave only with the text on the card, or on a second Back after a failed save.
    if (loaded && dirty && !save() && (leaveAskedMs == 0 || now - leaveAskedMs > LEAVE_CONFIRM_MS)) {
      leaveAskedMs = now;
      markShownChange(now);
      requestUpdate();
      return;
    }
    finish();
    return;
  }
  if (!loaded) return;

  int actionCount = 0;
  bleturner::KeyboardKey key;
  bool keyArrived = false;
  // One slot stays free for the side buttons' action.
  while (actionCount < MAX_KEYS_PER_PASS - 1 && bleturner::popKeyboardKey(key)) {
    keyArrived = true;
    const KeyAction action = keyLayout.decode(key.usage, key.mods);
    if (action.key != EditKey::None) pendingActions[actionCount++] = action;
  }
  const uint32_t accent = keyLayout.pendingDeadKey();
  // Side buttons: a press pages one screen, a hold jumps to the start or end of the document and
  // suppresses the release that follows. Back is the button that turns back a page in a book: the
  // reader's orientation rule and its next/previous layout swap them; the one-way layouts keep the default.
  const bool swapped =
      mappedInput.areSidePageButtonsSwapped() != (SETTINGS.sideButtonLayout == CrossPointSettings::NEXT_PREV);
  const auto backButton = swapped ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  const auto forwardButton = swapped ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  int endJump = 0;
  if (mappedInput.wasLongPressed(forwardButton, DOCUMENT_END_HOLD_MS)) {
    endJump = 1;
  } else if (mappedInput.wasLongPressed(backButton, DOCUMENT_END_HOLD_MS)) {
    endJump = -1;
  }
  int pageMove = 0;
  if (mappedInput.wasReleased(forwardButton)) pageMove = 1;
  if (mappedInput.wasReleased(backButton)) pageMove = -1;
  // A swipe pages too: up shows what follows.
  const auto swipe = mappedInput.wasSwipe();
  if (swipe == MappedInputManager::SwipeDir::Up) pageMove = 1;
  if (swipe == MappedInputManager::SwipeDir::Down) pageMove = -1;
  // They act as the keyboard's Cmd+Up/Down and PgUp/PgDn, through the same code.
  KeyAction buttonAction;
  if (endJump != 0) {
    buttonAction.key = endJump < 0 ? EditKey::Up : EditKey::Down;
    buttonAction.command = true;
  } else if (pageMove != 0) {
    buttonAction.key = pageMove < 0 ? EditKey::PageUp : EditKey::PageDown;
  }
  const bool buttonMoved = buttonAction.key != EditKey::None;
  if (buttonMoved) pendingActions[actionCount++] = buttonAction;
  const bool cleanAsked = mappedInput.wasReleased(MappedInputManager::Button::Confirm);
  const KeyboardNote note = currentKeyboardNote();

  // What a fast refresh will show; cleanAsked brings its own clean refresh.
  bool shownChange = keyArrived || buttonMoved || note != keyboardNote || accent != pendingAccent;
  bool changed = shownChange || cleanAsked;
  if (keyArrived) lastKeyMs = now;
  if (changed) {
    RenderLock lock(*this);
    // Set under the lock: the next render to start is the first to show these keys.
    if (keyArrived) keyWaiting = true;
    const size_t shownTop = viewTop;
    bool screenJump = false;
    for (int i = 0; i < actionCount; ++i) screenJump |= applyKey(pendingActions[i]);
    pendingAccent = accent;
    keyboardNote = note;
    relayout();
    // A page or document jump that brings a new screenful gets the clean refresh: the short typing
    // waveform leaves it unreadable.
    if (cleanAsked || (screenJump && viewTop != shownTop)) cleanRefreshPending = true;
    // Confirm comes between a replacement and Cmd+Z like any key would.
    if (cleanAsked) replacementUndo.valid = false;
  }

  // Saving reads the buffer only, on this task, so it runs outside the render lock.
  // After a failure, autosave waits SAVE_RETRY_MS from the last attempt rather than retrying every pass.
  const bool autosaveDue =
      dirty && now - lastEditMs >= AUTOSAVE_DELAY_MS && (!saveFailed || now - lastSaveAttemptMs >= SAVE_RETRY_MS);
  if (autosaveDue || saveRequested) {
    saveRequested = false;
    const bool wasDirty = dirty;
    const bool wasFailed = saveFailed;
    save();
    // A save-state change refreshes the status line; it waits for the clean, but not the settle,
    // which the autosave precedes.
    if (dirty != wasDirty || saveFailed != wasFailed) {
      idleCleaned = false;
      settleChecked = false;
      changed = true;
    }
  }
  if (shownChange) markShownChange(now);
  if (!idleCleaned && lastChangeMs != 0 && now - lastChangeMs >= CLEAN_REFRESH_IDLE_MS) {
    idleCleaned = true;
    RenderLock lock(*this);
    if ((fastRefreshes > 0 || windowRefreshes > 0) && !cleanRefreshPending) {
      cleanRefreshPending = true;
      changed = true;
    }
  }
  const uint32_t settleIdleMs = textShifted ? EDIT_SETTLE_IDLE_MS : SETTLE_IDLE_MS;
  if (!settleChecked && lastChangeMs != 0 && now - lastChangeMs >= settleIdleMs) {
    settleChecked = true;
    textShifted = false;
    RenderLock lock(*this);
    if (settleBottom > settleTop && !cleanRefreshPending) {
      settleRequested = true;
      changed = true;
    }
    if (statusPending) changed = true;
  }
  if (changed) requestUpdate();
}

void WriterActivity::render(RenderLock&&) {
  if (!loaded) {
    renderer.clearScreen();
    renderer.drawCenteredText(UI_12_FONT_ID, renderer.getScreenHeight() / 2,
                              tooLarge ? tr(STR_WRITER_TOO_LARGE) : tr(STR_WRITER_OPEN_FAILED));
    renderer.displayBuffer(HalDisplay::HALF_REFRESH);
    return;
  }

  const bool clean = !shownValid || cleanRefreshPending || fastRefreshes >= MAX_FAST_REFRESHES ||
                     windowRefreshes >= MAX_WINDOW_REFRESHES;

  // A clean refresh redraws the whole screen; otherwise only the rows that changed are cleared
  // and drawn again, the rest of the framebuffer still holding what the panel shows.
  const int screenWidth = renderer.getScreenWidth();
  const int screenHeight = renderer.getScreenHeight();
  if (clean) renderer.clearScreen();
  bool textChanged = false;
  for (int row = 0; row < visibleLines; ++row) {
    size_t len = 0;
    uint32_t hash = 0;
    if (row < lineCount) {
      const Line& line = lines[row];
      len = buffer.copy(line.start, std::min(line.end - line.start, sizeof(lineBytes)), lineBytes);
      hash = hashBytes(lineBytes, len);
      if (row == cursorRow) {
        const int cursorBox[2] = {cursorX + 1, cursorWidth};
        hash = hashBytes(cursorBox, sizeof(cursorBox), hash);
      }
    }
    drawnRows[row] = hash;
    if (!clean && hash == shownRows[row]) continue;
    textChanged = true;
    const int rowTop = textTop + row * lineHeight;
    if (!clean) renderer.fillRect(0, rowTop, screenWidth, lineHeight, false);
    if (len > 0 && toScratch(lineBytes, len)) {
      renderer.drawText(TEXT_FONT_ID, textLeft, rowTop, scratch);
      if (row == cursorRow) {
        // The line being edited is gray (every other pixel cleared): half the ink, half the ghosting
        // a shift of its letters leaves.
        const int grayWidth = std::min(renderer.getTextWidth(TEXT_FONT_ID, scratch) + 2, textWidth);
        for (int y = rowTop; y < rowTop + lineHeight; ++y) {
          for (int x = textLeft + ((textLeft + y) & 1); x < textLeft + grayWidth; x += 2) {
            renderer.drawPixel(x, y, false);
          }
        }
      }
    }
    if (row == cursorRow) {
      renderer.fillRect(textLeft + cursorX, rowTop + lineHeight - CURSOR_HEIGHT, cursorWidth, CURSOR_HEIGHT);
    }
  }

  // Status line: file name on the left; words, save state and keyboard state on the right.
  const size_t slash = path.find_last_of('/');
  const char* name = path.c_str() + (slash == std::string::npos ? 0 : slash + 1);
  const int statusY = statusTop + TOP_PADDING / 4;
  char status[160];
  int used = 0;
  if (pendingAccent != 0) {
    // The accent waiting for its letter, as a Mac shows it.
    char accent[5];
    *utf8AppendCodepoint(accent, pendingAccent) = '\0';
    used = snprintf(status, sizeof(status), "%s  |  ", accent);
  }
  used += snprintf(status + used, sizeof(status) - used, tr(STR_WRITER_WORDS), static_cast<unsigned>(wordCount));
  const char* note = nullptr;
  if (leaveAskedMs != 0 && millis() - leaveAskedMs <= LEAVE_CONFIRM_MS && dirty) {
    note = tr(STR_WRITER_BACK_AGAIN);
  } else if (saveFailed) {
    note = tr(STR_WRITER_SAVE_FAILED);
  } else if (documentFull) {
    note = tr(STR_WRITER_DOCUMENT_FULL);
  } else {
    switch (keyboardNote) {
      case KeyboardNote::BluetoothOff:
        note = tr(STR_WRITER_BT_OFF);
        break;
      case KeyboardNote::NoKeyboard:
        note = tr(STR_WRITER_NO_KEYBOARD);
        break;
      case KeyboardNote::LowMemory:
        note = tr(STR_BT_LOW_MEMORY);
        break;
      case KeyboardNote::NotConnected:
        note = tr(STR_WRITER_KEYBOARD_OFF);
        break;
      case KeyboardNote::None:
        note = dirty ? tr(STR_WRITER_UNSAVED) : nullptr;
        break;
    }
  }
  if (note && used > 0 && used < static_cast<int>(sizeof(status))) {
    snprintf(status + used, sizeof(status) - used, "  |  %s", note);
  }
  const int statusWidth = renderer.getTextWidth(STATUS_FONT_ID, status);
  const std::string shownName = renderer.truncatedText(STATUS_FONT_ID, name, textWidth - statusWidth - SIDE_PADDING);
  const uint32_t statusHash = hashBytes(shownName.data(), shownName.size(), hashBytes(status, strlen(status)));
  // While text changes, the status line waits for the typing pause: one window over a text row and
  // the status line would span most of the screen. A pending accent shows at once.
  const bool statusChanged = statusHash != shownStatus;
  const bool showStatus = clean || (statusChanged && (!textChanged || pendingAccent != shownAccent));
  statusPending = statusChanged && !showStatus;
  if (showStatus) {
    if (!clean) renderer.fillRect(0, statusTop, screenWidth, screenHeight - statusTop, false);
    renderer.drawLine(textLeft, statusTop, textLeft + textWidth, statusTop);
    renderer.drawText(STATUS_FONT_ID, textLeft + textWidth - statusWidth, statusY, status);
    renderer.drawText(STATUS_FONT_ID, textLeft, statusY, shownName.c_str());
  }

  if (clean) {
    renderer.displayBuffer(HalDisplay::HALF_REFRESH);
    cleanRefreshPending = false;
    fastRefreshes = 0;
    windowRefreshes = 0;
    settleTop = 0;
    settleBottom = 0;
  } else {
    int firstChanged = -1;
    int lastChanged = -1;
    for (int row = 0; row < visibleLines; ++row) {
      if (drawnRows[row] == shownRows[row]) continue;
      if (firstChanged < 0) firstChanged = row;
      lastChanged = row;
    }
    const int changedRows = firstChanged < 0 ? 0 : lastChanged - firstChanged + 1;
    if (changedRows > visibleLines / 2) {
      // Most of the screen moved, as in a scroll: the short typing waveform would leave the old
      // text under the new, so use the settle pass where the panel has one.
      if (renderer.settleWindow(0, 0, screenWidth, screenHeight)) {
        ++windowRefreshes;
        settleTop = 0;
        settleBottom = 0;
      } else {
        renderer.displayBuffer(HalDisplay::FAST_REFRESH);
        ++fastRefreshes;
        settleTop = 0;
        settleBottom = screenHeight;
      }
    } else {
      // Typing paused (no key waiting, so its latency is kept): re-drive what the typing touched.
      // A status-only change goes with it, one waveform instead of two.
      bool statusInWindow = showStatus;
      if (settleRequested && !keyWaiting && changedRows == 0 && settleBottom > settleTop) {
        const int bottom = showStatus ? screenHeight : settleBottom;
        if (renderer.settleWindow(0, settleTop, screenWidth, bottom - settleTop)) {
          statusInWindow = false;
          ++windowRefreshes;
        }
        settleTop = 0;
        settleBottom = 0;
      }
      // One window over the changed text rows and the status line, when both changed.
      int y0 = statusInWindow ? statusTop : screenHeight;
      int y1 = statusInWindow ? screenHeight : 0;
      if (changedRows > 0) {
        y0 = std::min(y0, std::max(0, textTop + firstChanged * lineHeight - WINDOW_MARGIN));
        y1 = std::max(y1, std::min(screenHeight, textTop + (lastChanged + 1) * lineHeight + WINDOW_MARGIN));
      }
      if (y1 > y0) {
        renderer.displayWindow(0, y0, screenWidth, y1 - y0);
        ++windowRefreshes;
        settleTop = settleBottom > settleTop ? std::min(settleTop, y0) : y0;
        settleBottom = std::max(settleBottom, y1);
      }
    }
  }
  settleRequested = false;
  memcpy(shownRows, drawnRows, sizeof(shownRows));
  if (showStatus) {
    shownStatus = statusHash;
    shownAccent = pendingAccent;
  }
  shownValid = true;

  keyWaiting = false;
}
