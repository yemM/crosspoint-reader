#pragma once

#include <cstddef>
#include <memory>

// One UTF-8 document held in a gap buffer: edits at the cursor move at most the bytes between
// the old and the new edit point. Positions are byte offsets into the text, gap excluded.
class TextBuffer {
 public:
  explicit TextBuffer(size_t maxBytes) : maxBytes(maxBytes) {}

  // Replaces the whole text. False when it is over maxBytes or the allocation failed; the
  // previous text is then kept.
  bool assign(const char* text, size_t len);
  void clear();

  size_t size() const { return capacity - (gapEnd - gapStart); }
  size_t limit() const { return maxBytes; }
  char at(size_t pos) const { return pos < gapStart ? data[pos] : data[pos + (gapEnd - gapStart)]; }

  // False when the text would pass maxBytes or the buffer could not grow; nothing changes then.
  bool insert(size_t pos, const char* text, size_t len);
  void erase(size_t pos, size_t len);

  // [pos, pos + len) as one run of bytes, moving the gap out of the way. Valid until the next edit.
  const char* contiguous(size_t pos, size_t len);
  // Copies up to len bytes from pos; returns the count copied.
  size_t copy(size_t pos, size_t len, char* out) const;
  // The text as the run before the gap and the run after it, for writing it out.
  void spans(const char*& first, size_t& firstLen, const char*& second, size_t& secondLen) const;

  // UTF-8 character boundaries around pos.
  size_t prevChar(size_t pos) const;
  size_t nextChar(size_t pos) const;
  // Start of the line holding pos, and its end (the '\n' or the end of the text).
  size_t lineStart(size_t pos) const;
  size_t lineEnd(size_t pos) const;
  // Word jumps: back to the start of the word before pos, forward to the end of the word after it.
  size_t prevWord(size_t pos) const;
  size_t nextWord(size_t pos) const;

 private:
  bool grow(size_t needed);
  void moveGap(size_t pos);
  bool isWordByte(size_t pos) const;

  const size_t maxBytes;
  std::unique_ptr<char[]> data;
  size_t capacity = 0;
  size_t gapStart = 0;
  size_t gapEnd = 0;
};
