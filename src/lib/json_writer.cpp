#include "sigscan/json_writer.hpp"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <ostream>
#include <sstream>
#include <string>
#include <string_view>

#include "sigscan/text_safety.hpp"

namespace sigscan {

std::string json_quote(std::string_view text) {
  static constexpr const char* kHex = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() + 2);
  out += '"';
  for (std::size_t i = 0; i < text.size();) {
    const auto c = static_cast<unsigned char>(text[i]);
    if (c >= 0x80) {
      const std::size_t len = utf8_sequence_length(text, i);
      if (len == 0) {
        out += "\\ufffd";
        ++i;
      } else if (printable_length(text, i) == 0) {
        // Legal in JSON, but some terminals act on these (see text_safety.hpp), so escape them.
        // They are all two or three bytes long, so the code point fits in \uXXXX.
        std::uint32_t cp = len == 2 ? c & 0x1FU : c & 0x0FU;
        for (std::size_t k = 1; k < len; ++k) {
          cp = (cp << 6U) | (static_cast<unsigned char>(text[i + k]) & 0x3FU);
        }
        out += "\\u";
        for (const std::uint32_t shift : {12U, 8U, 4U, 0U}) {
          out += kHex[(cp >> shift) & 0x0FU];
        }
        i += len;
      } else {
        out.append(text.substr(i, len));
        i += len;
      }
      continue;
    }
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20 || c == 0x7F) {
          out += "\\u00";
          out += kHex[c >> 4U];
          out += kHex[c & 0x0FU];
        } else {
          out += static_cast<char>(c);
        }
        break;
    }
    ++i;
  }
  out += '"';
  return out;
}

JsonWriter::JsonWriter(std::ostream& out, int indent) : out_(out), indent_(indent) {}

void JsonWriter::newline() {
  if (indent_ <= 0) {
    return;
  }
  out_ << '\n';
  for (std::size_t i = 0; i < stack_.size() * static_cast<std::size_t>(indent_); ++i) {
    out_ << ' ';
  }
}

void JsonWriter::before_value() {
  if (after_key_) {
    after_key_ = false;
    return;
  }
  if (!stack_.empty()) {
    if (!stack_.back().empty) {
      out_ << ',';
    }
    stack_.back().empty = false;
    newline();
  }
}

void JsonWriter::begin_object() {
  before_value();
  out_ << '{';
  stack_.push_back(Frame{true, true});
}

void JsonWriter::end_object() {
  const bool empty = stack_.back().empty;
  stack_.pop_back();
  if (!empty) {
    newline();
  }
  out_ << '}';
  if (stack_.empty() && indent_ > 0) {
    out_ << '\n';
  }
}

void JsonWriter::begin_array() {
  before_value();
  out_ << '[';
  stack_.push_back(Frame{false, true});
}

void JsonWriter::end_array() {
  const bool empty = stack_.back().empty;
  stack_.pop_back();
  if (!empty) {
    newline();
  }
  out_ << ']';
  if (stack_.empty() && indent_ > 0) {
    out_ << '\n';
  }
}

void JsonWriter::key(std::string_view name) {
  before_value();
  out_ << json_quote(name) << (indent_ > 0 ? ": " : ":");
  after_key_ = true;
}

void JsonWriter::string(std::string_view text) {
  before_value();
  out_ << json_quote(text);
}

void JsonWriter::number(std::uint64_t value) {
  before_value();
  out_ << value;
}

void JsonWriter::number_signed(std::int64_t value) {
  before_value();
  out_ << value;
}

void JsonWriter::number_double(double value) {
  before_value();
  if (!std::isfinite(value)) {
    out_ << "null";
    return;
  }
  std::ostringstream tmp;
  tmp << std::setprecision(6) << value;
  out_ << tmp.str();
}

void JsonWriter::boolean(bool value) {
  before_value();
  out_ << (value ? "true" : "false");
}

void JsonWriter::null() {
  before_value();
  out_ << "null";
}

void JsonWriter::field(std::string_view name, std::string_view text) {
  key(name);
  string(text);
}

void JsonWriter::field_number(std::string_view name, std::uint64_t value) {
  key(name);
  number(value);
}

void JsonWriter::field_bool(std::string_view name, bool value) {
  key(name);
  boolean(value);
}

}  // namespace sigscan
