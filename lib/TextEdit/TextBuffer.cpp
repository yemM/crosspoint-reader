#include "TextBuffer.h"

#include <Memory.h>

#include <algorithm>
#include <cstring>

namespace {
// Room kept free after a load or a growth, so typing does not reallocate every few keys.
constexpr size_t MIN_GAP = 16 * 1024;

bool isContinuationByte(const char c) { return (static_cast<unsigned char>(c) & 0xC0) == 0x80; }
}  // namespace

bool TextBuffer::assign(const char* text, const size_t len) {
  if (len > maxBytes) return false;
  const size_t newCapacity = std::min(len + MIN_GAP, maxBytes);
  auto fresh = makeUniqueNoThrow<char[]>(newCapacity);
  if (!fresh) return false;
  // The gap sits at the start: the cursor opens there.
  if (len > 0) memcpy(fresh.get() + (newCapacity - len), text, len);
  data = std::move(fresh);
  capacity = newCapacity;
  gapStart = 0;
  gapEnd = capacity - len;
  return true;
}

void TextBuffer::clear() {
  data.reset();
  capacity = gapStart = gapEnd = 0;
}

bool TextBuffer::grow(const size_t needed) {
  const size_t len = size();
  if (len + needed > maxBytes) return false;
  if (gapEnd - gapStart >= needed) return true;
  const size_t newCapacity = std::min(len + needed + std::max(MIN_GAP, len / 4), maxBytes);
  auto fresh = makeUniqueNoThrow<char[]>(newCapacity);
  if (!fresh) return false;
  const size_t tail = capacity - gapEnd;
  if (gapStart > 0) memcpy(fresh.get(), data.get(), gapStart);
  if (tail > 0) memcpy(fresh.get() + newCapacity - tail, data.get() + gapEnd, tail);
  data = std::move(fresh);
  gapEnd = newCapacity - tail;
  capacity = newCapacity;
  return true;
}

void TextBuffer::moveGap(size_t pos) {
  // A position past the text would move bytes from beyond the allocation into the gap.
  pos = std::min(pos, size());
  if (pos < gapStart) {
    const size_t count = gapStart - pos;
    memmove(data.get() + gapEnd - count, data.get() + pos, count);
    gapStart -= count;
    gapEnd -= count;
  } else if (pos > gapStart) {
    const size_t count = pos - gapStart;
    memmove(data.get() + gapStart, data.get() + gapEnd, count);
    gapStart += count;
    gapEnd += count;
  }
}

bool TextBuffer::insert(const size_t pos, const char* text, const size_t len) {
  if (len == 0) return true;
  if (pos > size() || !grow(len)) return false;
  moveGap(pos);
  memcpy(data.get() + gapStart, text, len);
  gapStart += len;
  return true;
}

void TextBuffer::erase(const size_t pos, size_t len) {
  const size_t total = size();
  if (pos >= total || len == 0) return;
  len = std::min(len, total - pos);
  moveGap(pos);
  gapEnd += len;
}

const char* TextBuffer::contiguous(const size_t pos, const size_t len) {
  if (!data) return "";
  // Move the gap to whichever end of the range is nearer, so a range around the cursor costs
  // only the bytes between the cursor and that end.
  if (pos < gapStart && pos + len > gapStart) {
    moveGap(gapStart - pos < pos + len - gapStart ? pos : pos + len);
  }
  return pos < gapStart ? data.get() + pos : data.get() + pos + (gapEnd - gapStart);
}

size_t TextBuffer::copy(const size_t pos, size_t len, char* out) const {
  const size_t total = size();
  if (pos >= total) return 0;
  len = std::min(len, total - pos);
  size_t done = 0;
  if (pos < gapStart) {
    done = std::min(len, gapStart - pos);
    memcpy(out, data.get() + pos, done);
  }
  if (done < len) memcpy(out + done, data.get() + (pos + done) + (gapEnd - gapStart), len - done);
  return len;
}

void TextBuffer::spans(const char*& first, size_t& firstLen, const char*& second, size_t& secondLen) const {
  first = data.get();
  firstLen = gapStart;
  second = data ? data.get() + gapEnd : nullptr;
  secondLen = capacity - gapEnd;
}

size_t TextBuffer::prevChar(size_t pos) const {
  if (pos == 0) return 0;
  --pos;
  while (pos > 0 && isContinuationByte(at(pos))) --pos;
  return pos;
}

size_t TextBuffer::nextChar(size_t pos) const {
  const size_t total = size();
  if (pos >= total) return total;
  ++pos;
  while (pos < total && isContinuationByte(at(pos))) ++pos;
  return pos;
}

size_t TextBuffer::lineStart(size_t pos) const {
  pos = std::min(pos, size());
  while (pos > 0 && at(pos - 1) != '\n') --pos;
  return pos;
}

size_t TextBuffer::lineEnd(size_t pos) const {
  const size_t total = size();
  pos = std::min(pos, total);
  while (pos < total && at(pos) != '\n') ++pos;
  return pos;
}

bool TextBuffer::isWordByte(const size_t pos) const {
  const auto c = static_cast<unsigned char>(at(pos));
  // Bytes of multi-byte characters count as letters: accented words stay whole.
  return c >= 0x80 || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

size_t TextBuffer::prevWord(size_t pos) const {
  pos = std::min(pos, size());
  while (pos > 0 && !isWordByte(pos - 1)) --pos;
  while (pos > 0 && isWordByte(pos - 1)) --pos;
  return pos;
}

size_t TextBuffer::nextWord(size_t pos) const {
  const size_t total = size();
  while (pos < total && !isWordByte(pos)) ++pos;
  while (pos < total && isWordByte(pos)) ++pos;
  return pos;
}
