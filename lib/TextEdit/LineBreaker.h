#pragma once

#include <cstddef>

// Pixel width of text[0, len). The text is not null-terminated.
using MeasureTextFn = int (*)(void* ctx, const char* text, size_t len);

// Breaks one paragraph (text without '\n') into screen lines. Returns the end (exclusive) of the
// line that starts at `start`: after the last word that fits, spaces after it included, or inside
// a word too long for a whole line. A line always takes at least one character.
size_t breakLine(const char* para, size_t paraLen, size_t start, int maxWidth, MeasureTextFn measure, void* ctx);
