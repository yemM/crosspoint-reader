#include "LineBreaker.h"

namespace {
// A rest longer than this cannot fit on one line, so it is not measured whole.
constexpr size_t WHOLE_REST_CHECK_BYTES = 256;

bool isContinuationByte(const char c) { return (static_cast<unsigned char>(c) & 0xC0) == 0x80; }

size_t nextChar(const char* text, const size_t len, size_t pos) {
  ++pos;
  while (pos < len && isContinuationByte(text[pos])) ++pos;
  return pos;
}
}  // namespace

size_t breakLine(const char* para, const size_t paraLen, const size_t start, const int maxWidth,
                 const MeasureTextFn measure, void* ctx) {
  if (start >= paraLen) return paraLen;
  if (paraLen - start <= WHOLE_REST_CHECK_BYTES && measure(ctx, para + start, paraLen - start) <= maxWidth) {
    return paraLen;
  }

  size_t lastBreak = start;
  size_t pos = start;
  while (pos < paraLen) {
    size_t wordEnd = pos;
    while (wordEnd < paraLen && para[wordEnd] == ' ') ++wordEnd;
    while (wordEnd < paraLen && para[wordEnd] != ' ') ++wordEnd;
    // Spaces at the end of a line may hang past the margin; the word itself must fit.
    if (measure(ctx, para + start, wordEnd - start) > maxWidth) break;
    while (wordEnd < paraLen && para[wordEnd] == ' ') ++wordEnd;
    lastBreak = wordEnd;
    pos = wordEnd;
  }
  if (lastBreak > start) return lastBreak;

  // The first word alone is wider than the line: cut it at the last character that fits.
  size_t end = nextChar(para, paraLen, start);
  while (end < paraLen) {
    const size_t next = nextChar(para, paraLen, end);
    if (measure(ctx, para + start, next - start) > maxWidth) break;
    end = next;
  }
  return end;
}
