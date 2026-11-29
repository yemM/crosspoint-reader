#pragma once

// The writer holds its document in PSRAM and keeps the keyboard linked between its screens only with
// the S3 radio profile, so boards without PSRAM do not offer it.
#ifdef BOARD_HAS_PSRAM
// For code the preprocessor keeps out of the other builds, such as the writer's font.
#define CROSSPOINT_HAS_WRITER 1
inline constexpr bool WRITER_AVAILABLE = true;
#else
inline constexpr bool WRITER_AVAILABLE = false;
#endif
