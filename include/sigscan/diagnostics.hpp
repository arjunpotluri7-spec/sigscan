#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace sigscan {

inline constexpr const char* kVersion = "0.1.0";
inline constexpr std::size_t kMaxSourceLine = 200;

struct SourceLocation {
  std::string file;
  std::uint32_t line = 0;    // 1-based
  std::uint32_t column = 0;  // 1-based, in bytes
};

enum class DiagLevel { Error, Warning };

struct Diagnostic {
  DiagLevel level = DiagLevel::Error;
  SourceLocation loc;
  std::string message;
  std::string source_line;       // the part of the offending line to show, may be empty
  std::size_t source_start = 0;  // bytes cut off before source_line when the line is long

  // Keeps the part of `line` around the column in `loc`. A line is only copied up to
  // kMaxSourceLine bytes: a rule file can be one 4 MB line with thousands of problems on it.
  void set_source(std::string_view line);

  // "file:line:col: error: message" followed by the source line and a caret line.
  [[nodiscard]] std::string format() const;
};

[[nodiscard]] bool has_errors(const std::vector<Diagnostic>& diagnostics);
[[nodiscard]] std::size_t count_level(const std::vector<Diagnostic>& diagnostics, DiagLevel level);

}  // namespace sigscan
