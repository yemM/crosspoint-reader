#pragma once

#include <cstddef>
#include <cstdint>

// Automatic replacements (writer): rules come from a Markdown note, whose table rows give the typed
// sequence in the first column and its replacement in the second. Other columns and lines are free.
class Replacer {
 public:
  static constexpr size_t MAX_RULES = 64;
  // Longest typed sequence or replacement, in bytes.
  static constexpr size_t MAX_BYTES = 16;

  struct Rule {
    char from[MAX_BYTES] = {};
    char to[MAX_BYTES] = {};
    uint8_t fromLen = 0;
    uint8_t toLen = 0;
  };

  // Why a rule row was not kept.
  enum class Refusal : uint8_t { None, Empty, TooLong, NotUtf8, Duplicate, TooMany };

  void clear();
  // The rules used without a note: -- and ... , plus the two that keep longer runs of dashes (a
  // frontmatter fence, a table separator) as typed.
  void useDefaults();
  // Feeds the note one line at a time. The rows below a table's separator row are rules; the header
  // row above it is not. None for a kept rule and for a line that is not a rule row.
  Refusal addLine(const char* line, size_t len);
  // The longest rule whose typed sequence ends text, or nullptr.
  const Rule* match(const char* text, size_t len) const;
  size_t count() const { return ruleCount; }

 private:
  Rule rules[MAX_RULES];
  size_t ruleCount = 0;
  // After a separator row, until a line that is not a table row.
  bool inTable = false;
};
