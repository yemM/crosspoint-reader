#include "Replacer.h"

#include <cstring>

namespace {

bool isBlank(const char c) { return c == ' ' || c == '\t'; }

// One cell of a table row: [begin, end) in the line, with "\|" kept as written.
struct Cell {
  const char* begin;
  const char* end;
};

// Splits a row into at most maxCells cells. False when the line is not a table row (no leading '|').
bool splitRow(const char* line, size_t len, Cell* cells, size_t maxCells, size_t& cellCount) {
  const char* p = line;
  const char* end = line + len;
  while (p < end && isBlank(*p)) ++p;
  while (end > p && (isBlank(end[-1]) || end[-1] == '\r')) --end;
  if (p == end || *p != '|') return false;
  ++p;
  cellCount = 0;
  const char* cellStart = p;
  for (; p < end; ++p) {
    if (*p == '\\' && p + 1 < end && p[1] == '|') {
      ++p;
      continue;
    }
    if (*p != '|') continue;
    if (cellCount < maxCells) cells[cellCount++] = Cell{cellStart, p};
    cellStart = p + 1;
  }
  // The text after the last '|' is a cell only when the row does not end with one.
  if (cellStart < end && cellCount < maxCells) cells[cellCount++] = Cell{cellStart, end};
  return true;
}

void trim(Cell& cell) {
  while (cell.begin < cell.end && isBlank(*cell.begin)) ++cell.begin;
  while (cell.end > cell.begin && isBlank(cell.end[-1])) --cell.end;
}

// Well-formed sequences only: a lead byte followed by its continuation bytes, none cut at the end.
bool validUtf8(const char* text, const size_t len) {
  for (size_t i = 0; i < len;) {
    const auto lead = static_cast<uint8_t>(text[i]);
    size_t extra = 0;
    if (lead >= 0xF0 && lead <= 0xF4) {
      extra = 3;
    } else if (lead >= 0xE0) {
      if (lead > 0xEF) return false;
      extra = 2;
    } else if (lead >= 0xC2) {
      extra = 1;
    } else if (lead >= 0x80) {
      return false;  // a continuation byte, or an overlong two-byte lead
    }
    if (i + extra >= len && extra > 0) return false;
    for (size_t k = 1; k <= extra; ++k) {
      if ((static_cast<uint8_t>(text[i + k]) & 0xC0) != 0x80) return false;
    }
    i += extra + 1;
  }
  return true;
}

bool isSeparator(const Cell* cells, const size_t count) {
  if (count == 0) return false;
  for (size_t i = 0; i < count; ++i) {
    bool dash = false;
    for (const char* p = cells[i].begin; p < cells[i].end; ++p) {
      if (*p == '-') {
        dash = true;
      } else if (*p != ':' && !isBlank(*p)) {
        return false;
      }
    }
    if (!dash) return false;
  }
  return true;
}

// Copies a trimmed cell, without the backticks around it (they keep spaces and Markdown characters
// as written) and with "\|" read as '|'. False when it does not fit.
bool readCell(Cell cell, char* out, uint8_t& outLen) {
  trim(cell);
  if (cell.end - cell.begin >= 2 && *cell.begin == '`' && cell.end[-1] == '`') {
    ++cell.begin;
    --cell.end;
  }
  size_t len = 0;
  for (const char* p = cell.begin; p < cell.end; ++p) {
    if (*p == '\\' && p + 1 < cell.end && p[1] == '|') ++p;
    if (len == Replacer::MAX_BYTES) return false;
    out[len++] = *p;
  }
  outLen = static_cast<uint8_t>(len);
  return true;
}

}  // namespace

void Replacer::clear() {
  ruleCount = 0;
  inTable = false;
}

void Replacer::useDefaults() {
  clear();
  // Backticks keep the dash-only cells from reading as a separator row. "----" stays as typed: being
  // the longest match, it outranks "--" for every further dash.
  static const char* const lines[] = {"|---|---|", "| `--` | — |", "| ... | … |", "| —- | `---` |",
                                      "| `----` | `----` |"};
  for (const char* line : lines) addLine(line, strlen(line));
  inTable = false;
}

Replacer::Refusal Replacer::addLine(const char* line, const size_t len) {
  Cell cells[2];
  size_t cellCount = 0;
  if (!splitRow(line, len, cells, 2, cellCount)) {
    inTable = false;
    return Refusal::None;
  }
  for (size_t i = 0; i < cellCount; ++i) trim(cells[i]);
  if (isSeparator(cells, cellCount)) {
    inTable = true;
    return Refusal::None;
  }
  if (!inTable) return Refusal::None;

  Rule rule;
  if (cellCount < 2) return Refusal::Empty;
  if (!readCell(cells[0], rule.from, rule.fromLen) || !readCell(cells[1], rule.to, rule.toLen)) {
    return Refusal::TooLong;
  }
  if (rule.fromLen == 0 || rule.toLen == 0) return Refusal::Empty;
  // A note saved in another encoding would put bytes in the document that are not text.
  if (!validUtf8(rule.from, rule.fromLen) || !validUtf8(rule.to, rule.toLen)) return Refusal::NotUtf8;
  for (size_t i = 0; i < ruleCount; ++i) {
    if (rules[i].fromLen == rule.fromLen && memcmp(rules[i].from, rule.from, rule.fromLen) == 0) {
      return Refusal::Duplicate;
    }
  }
  if (ruleCount == MAX_RULES) return Refusal::TooMany;
  rules[ruleCount++] = rule;
  return Refusal::None;
}

const Replacer::Rule* Replacer::match(const char* text, const size_t len) const {
  const Rule* best = nullptr;
  for (size_t i = 0; i < ruleCount; ++i) {
    const Rule& rule = rules[i];
    if (rule.fromLen > len || (best && rule.fromLen <= best->fromLen)) continue;
    if (memcmp(text + len - rule.fromLen, rule.from, rule.fromLen) == 0) best = &rule;
  }
  return best;
}
