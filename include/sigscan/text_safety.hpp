#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace sigscan {

// Length of the valid UTF-8 sequence starting at text[i], or 0 if it is invalid.
[[nodiscard]] std::size_t utf8_sequence_length(std::string_view text, std::size_t i);

// Length of the character starting at text[i], or 0 if it must not be printed as it is: control
// characters, characters that reverse the text direction, and invalid UTF-8.
[[nodiscard]] std::size_t printable_length(std::string_view text, std::size_t i);

// Text that is safe to print in a terminal. File names and rule files are untrusted: a name with
// a newline or an ESC code in it could forge report lines or wipe the screen. Bytes that must not
// be printed come out as visible \xHH; everything else is unchanged.
[[nodiscard]] std::string terminal_safe(std::string_view text);

// Same idea for a source line with a caret under it: each unsafe byte becomes one '?', so the
// columns do not move. Tabs are kept.
[[nodiscard]] std::string terminal_safe_same_width(std::string_view text);

}  // namespace sigscan
