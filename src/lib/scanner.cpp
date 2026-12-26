#include "sigscan/scanner.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "sigscan/file_io.hpp"

namespace sigscan {
namespace {

constexpr std::size_t kMaxSnippetMatchBytes = 24;

std::string too_large_message(std::uint64_t size, std::uint64_t limit) {
  return "file is " + format_size(size) + ", above the --max-filesize limit of " +
         format_size(limit);
}

}  // namespace

Scanner::Scanner(std::shared_ptr<const Ruleset> ruleset, ScanOptions options)
    : ruleset_(std::move(ruleset)), options_(options) {
  if (!ruleset_) {
    throw std::invalid_argument("Scanner needs a compiled ruleset");
  }
  options_.chunk_size = std::max<std::size_t>(options_.chunk_size, 1);
}

FileResult Scanner::scan_buffer(std::span<const std::uint8_t> data,
                                std::string display_name) const {
  std::size_t pos = 0;
  const ReadFn read = [&](std::span<std::uint8_t> out) -> std::size_t {
    const std::size_t n = std::min(out.size(), data.size() - pos);
    std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(pos), n, out.begin());
    pos += n;
    return n;
  };
  return scan_stream(read, std::move(display_name));
}

FileResult Scanner::scan_file(const std::filesystem::path& path, std::string display_name,
                              bool allow_symlink) const {
  InputFile file;
  if (auto err = file.open(path, allow_symlink || options_.follow_symlinks)) {
    FileResult result;
    result.path = std::move(display_name);
    result.status = FileStatus::Error;
    result.message = *err;
    return result;
  }
  if (file.size() > options_.max_filesize) {
    FileResult result;
    result.path = std::move(display_name);
    result.status = FileStatus::Skipped;
    result.size = file.size();
    result.message = too_large_message(file.size(), options_.max_filesize);
    return result;
  }
  const ReadFn read = [&](std::span<std::uint8_t> out) { return file.read(out); };
  try {
    return scan_stream(read, display_name);
  } catch (const std::runtime_error& e) {
    FileResult result;
    result.path = std::move(display_name);
    result.status = FileStatus::Error;
    result.message = e.what();
    return result;
  }
}

// Chunked scan. The automaton restarts on every buffer, so each buffer starts with a copy of the
// end of the previous one. A hit is reported in the first buffer that holds the whole pattern and
// the ctx_bytes after it (needed for the snippet), and in no other: `covered` is how far earlier
// buffers got and `ready` is how far this one gets, both measured by where a hit ends.
FileResult Scanner::scan_stream(const ReadFn& read, std::string display_name) const {
  FileResult result;
  result.path = std::move(display_name);
  const Ruleset& rs = *ruleset_;
  const auto& patterns = rs.patterns();
  std::vector<std::uint64_t> counts(rs.strings().size(), 0);
  std::vector<std::vector<MatchRecord>> records(patterns.size());

  const std::size_t chunk = options_.chunk_size;
  const std::size_t ctx_bytes = options_.snippet_context;
  // A hit left for the next buffer ends less than ctx_bytes before the end of this one. It can
  // start (longest pattern - 1) bytes before that, and its snippet ctx_bytes earlier still.
  const std::size_t overlap =
      (rs.max_pattern_length() > 0 ? rs.max_pattern_length() - 1 : 0) + (2 * ctx_bytes);
  std::vector<std::uint8_t> buffer;
  buffer.reserve(overlap + chunk);
  std::uint64_t base = 0;     // file offset of buffer[0]
  std::uint64_t covered = 0;  // hits ending at or before this offset are already recorded
  std::uint64_t total = 0;

  for (bool at_end = false; !at_end;) {
    const std::size_t keep = buffer.size();
    buffer.resize(keep + chunk);
    const std::size_t n = std::min(read(std::span<std::uint8_t>(buffer).subspan(keep)), chunk);
    buffer.resize(keep + n);
    at_end = n == 0;
    total += n;
    if (total > options_.max_filesize) {
      result.status = FileStatus::Skipped;
      result.size = total;
      result.message = too_large_message(total, options_.max_filesize) + " (grew while reading)";
      return result;
    }

    const std::span<const std::uint8_t> view(buffer);
    const std::size_t wait = at_end ? 0 : std::min(ctx_bytes, view.size());
    const std::uint64_t ready = base + view.size() - wait;
    rs.for_each_hit(view, [&](std::size_t pattern_id, std::size_t start) {
      const Pattern& p = patterns[pattern_id];
      const std::uint64_t hit_end = base + start + p.size();
      if (hit_end <= covered || hit_end > ready) {
        return;
      }
      // With `ascii wide`, both forms can match at one offset. That is one occurrence, and the
      // ascii form (always the first pattern of the string) is the one that counts it.
      const auto& forms = rs.strings()[p.string_id].pattern_ids;
      if (pattern_id != forms.front() && patterns[forms.front()].matches_at(view, start)) {
        return;
      }
      ++counts[p.string_id];
      if (records[pattern_id].size() >= options_.max_matches_per_string) {
        return;
      }
      MatchRecord m;
      m.offset = base + start;
      m.length = static_cast<std::uint32_t>(p.size());
      const std::size_t ctx_start = start >= ctx_bytes ? start - ctx_bytes : 0;
      const std::size_t ctx_end =
          std::min(view.size(), start + std::min(p.size(), kMaxSnippetMatchBytes) + ctx_bytes);
      m.context.assign(view.begin() + static_cast<std::ptrdiff_t>(ctx_start),
                       view.begin() + static_cast<std::ptrdiff_t>(ctx_end));
      m.context_offset = base + ctx_start;
      records[pattern_id].push_back(std::move(m));
    });

    covered = ready;
    if (buffer.size() > overlap) {
      const std::size_t drop = buffer.size() - overlap;
      buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(drop));
      base += drop;
    }
  }
  result.size = total;

  // Each pattern's hits are already in offset order. Put the forms of a string together and keep
  // the first ones by offset.
  std::vector<StringHits> hits(rs.strings().size());
  for (std::size_t s = 0; s < hits.size(); ++s) {
    StringHits& h = hits[s];
    h.count = counts[s];
    for (const std::size_t pattern_id : rs.strings()[s].pattern_ids) {
      std::move(records[pattern_id].begin(), records[pattern_id].end(),
                std::back_inserter(h.matches));
    }
    std::sort(h.matches.begin(), h.matches.end(),
              [](const MatchRecord& a, const MatchRecord& b) { return a.offset < b.offset; });
    if (h.matches.size() > options_.max_matches_per_string) {
      h.matches.resize(options_.max_matches_per_string);
    }
  }

  const auto& rules = rs.rules();
  for (std::size_t r = 0; r < rules.size(); ++r) {
    const Rule& rule = rules[r];
    const std::size_t first = rs.first_string(r);
    const EvalContext ctx{std::span<const StringHits>(hits).subspan(first, rule.strings.size()),
                          total};
    if (!rule.condition || !evaluate(*rule.condition, ctx)) {
      continue;
    }
    RuleMatch match;
    match.rule_index = r;
    match.why = explain(rule, ctx);
    for (std::size_t i = 0; i < rule.strings.size(); ++i) {
      if (ctx.hits[i].count > 0) {
        match.strings.push_back(StringReport{rule.strings[i].id, ctx.hits[i]});
      }
    }
    result.matches.push_back(std::move(match));
  }
  return result;
}

}  // namespace sigscan
