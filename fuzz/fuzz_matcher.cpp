// libFuzzer harness: differential test of the matching engine.
//
// The input describes up to six patterns (text or hex, with nocase/wide/wildcards) followed by
// a haystack. The harness checks that
//   1. the Aho-Corasick engine finds exactly the hits of the naive matcher, and
//   2. a chunked scan with a fuzzer-chosen chunk size reports the same per-string offsets and
//      the same snippets as a scan in one piece, and
//   3. with a small cap on stored offsets, counts stay exact and the first offsets are kept,
// and aborts on any difference.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <set>
#include <span>
#include <string>
#include <vector>

#include "sigscan/ruleset.hpp"
#include "sigscan/scanner.hpp"

namespace {

class Input {
 public:
  explicit Input(std::span<const std::uint8_t> data) : data_(data) {}
  std::uint8_t byte() { return pos_ < data_.size() ? data_[pos_++] : 0; }
  [[nodiscard]] std::span<const std::uint8_t> rest() const { return data_.subspan(pos_); }

 private:
  std::span<const std::uint8_t> data_;
  std::size_t pos_ = 0;
};

std::string hex2(std::uint8_t b) {
  static constexpr const char* kHex = "0123456789ABCDEF";
  return std::string{kHex[b >> 4U], kHex[b & 0x0FU]};
}

void check(bool ok) {
  if (!ok) {
    std::abort();
  }
}

using Offsets = std::map<std::string, std::set<std::uint64_t>>;

// Every string must have the exact count and the first `cap` offsets, in order.
void check_offsets(const sigscan::FileResult& result, const Offsets& expected, std::size_t cap) {
  std::size_t found = 0;
  for (const auto& match : result.matches) {
    for (const auto& s : match.strings) {
      ++found;
      const auto want = expected.find(s.id);
      check(want != expected.end());
      check(s.hits.count == want->second.size());
      check(s.hits.matches.size() == std::min(cap, want->second.size()));
      auto offset = want->second.begin();
      for (const auto& m : s.hits.matches) {
        check(m.offset == *offset++);
      }
    }
  }
  check(found == expected.size());
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size > 16 * 1024) {
    return 0;
  }
  Input in(std::span<const std::uint8_t>(data, size));
  const std::size_t chunk = 1 + (in.byte() % 64);
  const std::size_t count = 1 + (in.byte() % 6);

  std::string source = "rule fuzz {\n strings:\n";
  for (std::size_t i = 0; i < count; ++i) {
    const std::size_t len = 1 + (in.byte() % 8);
    const std::uint8_t flags = in.byte();
    const std::uint8_t wildcard_bits = in.byte();
    std::vector<std::uint8_t> bytes(len);
    for (auto& b : bytes) {
      // Small alphabet so that patterns actually occur in the haystack.
      b = static_cast<std::uint8_t>("aAbB\x00\xff"[in.byte() % 6]);
    }
    source += "  $s" + std::to_string(i) + " = ";
    if ((flags & 1U) != 0) {
      source += "{";
      bool literal = false;
      for (std::size_t k = 0; k < len; ++k) {
        const bool wild = k < 8 && ((wildcard_bits >> k) & 1U) != 0 && (literal || k + 1 < len);
        source += wild ? " ??" : " " + hex2(bytes[k]);
        literal = literal || !wild;
      }
      source += " }\n";
    } else {
      source += "\"";
      for (const std::uint8_t b : bytes) {
        source += "\\x" + hex2(b);
      }
      source += "\"";
      if ((flags & 2U) != 0) {
        source += " nocase";
      }
      if ((flags & 4U) != 0) {
        source += " wide";
      }
      if ((flags & 8U) != 0) {
        source += " ascii";
      }
      source += "\n";
    }
  }
  source += " condition:\n  any of them\n}\n";

  sigscan::RulesetBuilder builder;
  builder.add_source(source, "fuzz_matcher.sig");
  const sigscan::CompileResult compiled = builder.compile();
  check(compiled.ruleset != nullptr);
  const sigscan::Ruleset& rs = *compiled.ruleset;

  const std::span<const std::uint8_t> haystack = in.rest();
  const std::vector<sigscan::Hit> fast = rs.find_hits(haystack);
  const std::vector<sigscan::Hit> slow = sigscan::naive_find_all(rs.patterns(), haystack);
  check(fast == slow);

  Offsets expected;
  for (const sigscan::Hit& h : slow) {
    expected[rs.strings()[rs.patterns()[h.pattern_id].string_id].id].insert(h.offset);
  }

  sigscan::ScanOptions options;
  options.max_matches_per_string = 1U << 20U;
  const sigscan::FileResult whole =
      sigscan::Scanner(compiled.ruleset, options).scan_buffer(haystack);
  options.chunk_size = chunk;
  const sigscan::FileResult pieces =
      sigscan::Scanner(compiled.ruleset, options).scan_buffer(haystack);
  options.max_matches_per_string = 1 + (chunk % 7);
  const sigscan::FileResult capped =
      sigscan::Scanner(compiled.ruleset, options).scan_buffer(haystack);

  check_offsets(whole, expected, 1U << 20U);
  check_offsets(pieces, expected, 1U << 20U);
  check_offsets(capped, expected, options.max_matches_per_string);
  check(whole.size == haystack.size() && pieces.size == haystack.size());
  for (std::size_t r = 0; r < whole.matches.size(); ++r) {
    for (std::size_t s = 0; s < whole.matches[r].strings.size(); ++s) {
      const auto& a = whole.matches[r].strings[s].hits.matches;
      const auto& b = pieces.matches[r].strings[s].hits.matches;
      for (std::size_t i = 0; i < a.size(); ++i) {
        check(a[i].context == b[i].context && a[i].context_offset == b[i].context_offset);
      }
    }
  }
  return 0;
}
