// SPDX-License-Identifier: Apache-2.0
// nanom example (parse + craft): a ZIP archive, read the way unzip reads it: from the end.
//   [local header + name + data]...  [central directory entry + name]...  [end of central dir]
//   Each of the three records is a described struct with record_rules: its signature is a magic
//   field, and its name, extra, comment and data are sized by their length fields. parse_record and
//   emit_record read and write them, filling the lengths in.
//   parse: the end record (last 22 bytes) gives the central directory's offset; each central entry
//          gives its local header's offset. Seeking is `whole.advance(offset)` on the whole input,
//          so errors still report file offsets. Each file's CRC-32 is checked.
//   craft: offsets are only known while writing, so the records are appended to one vector and
//          each offset is recorded first.
// Checked against an archive written by Python's zipfile: parse -> craft gives the same bytes.
#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>
#include <nanom/record.hpp>

#include <string>
#include "golden.hpp"

namespace nm = nanom;
using u16 = nm::le<std::uint16_t>;
using u32 = nm::le<std::uint32_t>;
using sig = std::array<std::uint8_t, 4>;
using blob = std::vector<std::byte>;

struct local_file {
  sig magic;
  u16 version, flags, method, time, date;
  u32 crc, csize, usize;
  u16 name_len, extra_len;
  std::string name;
  blob extra, data;
};
NANOM_DESCRIBE(local_file, magic, version, flags, method, time, date, crc, csize, usize, name_len,
               extra_len, name, extra, data);
template <> struct nm::record_rules<local_file> {
  static constexpr auto rules = std::tuple{nm::magic<"magic">(sig{'P', 'K', 3, 4}), nm::sized_by<"name", "name_len">(),
                                           nm::sized_by<"extra", "extra_len">(), nm::sized_by<"data", "csize">()};
};

struct central_entry {
  sig magic;
  u16 made_by, version, flags, method, time, date;
  u32 crc, csize, usize;
  u16 name_len, extra_len, comment_len, disk, int_attr;
  u32 ext_attr, local_offset;
  std::string name;
  blob extra, comment;
};
NANOM_DESCRIBE(central_entry, magic, made_by, version, flags, method, time, date, crc, csize, usize,
               name_len, extra_len, comment_len, disk, int_attr, ext_attr, local_offset, name, extra, comment);
template <> struct nm::record_rules<central_entry> {
  static constexpr auto rules = std::tuple{nm::magic<"magic">(sig{'P', 'K', 1, 2}), nm::sized_by<"name", "name_len">(),
                                           nm::sized_by<"extra", "extra_len">(), nm::sized_by<"comment", "comment_len">()};
};

struct end_record {
  sig magic;
  u16 disk, cd_disk, disk_entries, entries;
  u32 cd_size, cd_offset;
  u16 comment_len;
  std::string comment;
};
NANOM_DESCRIBE(end_record, magic, disk, cd_disk, disk_entries, entries, cd_size, cd_offset, comment_len, comment);
template <> struct nm::record_rules<end_record> {
  static constexpr auto rules = std::tuple{nm::magic<"magic">(sig{'P', 'K', 5, 6}), nm::sized_by<"comment", "comment_len">()};
};

struct entry { central_entry c; blob data; };

nm::result<std::vector<entry>> read_zip(nm::input whole) {
  auto at = [&](std::size_t off) { return whole.advance(std::min(off, whole.size())); };  // seek
  auto end = nm::parse_record<end_record>()(at(whole.size() - 22));
  if (!end) return nm::unexp(end.error());
  auto central = nm::count(nm::parse_record<central_entry>(), end->value.entries)(at(end->value.cd_offset));
  if (!central) return nm::unexp(central.error());
  std::vector<entry> out;
  for (auto& c : central->value) {          // each file's data, at the offset its entry names
    auto local = nm::parse_record<local_file>()(at(c.local_offset));
    if (!local) return nm::unexp(local.error());
    if (nm::crc32::compute(std::span(local->value.data)) != c.crc) return nm::make_err(at(c.local_offset), "file CRC");
    out.push_back({c, std::move(local->value.data)});
  }
  return nm::done{std::move(out), whole.advance(whole.size())};
}

std::vector<std::byte> write_zip(const std::vector<entry>& files) {
  std::vector<std::byte> out;
  nm::vector_sink sink{&out};
  std::vector<central_entry> central;
  for (const auto& f : files) {             // local records, recording where each starts
    central_entry c = f.c;                  // times and attributes as given; sizes and CRC computed
    c.crc = nm::crc32::compute(std::span(f.data));
    c.csize = c.usize = std::uint32_t(f.data.size());
    c.extra.clear(), c.comment.clear();
    c.local_offset = std::uint32_t(out.size());
    const local_file l{{}, c.version, c.flags, c.method, c.time, c.date, c.crc, 0, c.usize, 0, 0, c.name, {}, f.data};
    (void)nm::emit_record(l, sink);         // a vector_sink never refuses bytes
    central.push_back(c);
  }
  const auto cd_offset = std::uint32_t(out.size());
  for (const auto& c : central) (void)nm::emit_record(c, sink);
  const auto n = std::uint16_t(files.size());
  (void)nm::emit_record(end_record{{}, 0, 0, n, n, std::uint32_t(out.size() - cd_offset), cd_offset, 0, ""}, sink);
  return out;
}

int main() {
  // Python: ZipFile(f, "w", ZIP_STORED); writestr(ZipInfo("hello.txt", (2026, 12, 8, 9, 30, 0)),
  // b"hello, zip\n"); writestr(ZipInfo("dir/data.bin", (2026, 12, 8, 9, 30, 2)), bytes(range(5)))
  const auto golden = unhex(
      "504b0304140000000000c04b885d1b3872cb0b0000000b0000000900000068656c6c6f2e74787468656c6c6f2c207a69"
      "700a"
      "504b0304140000000000c14b885dccd35a5105000000050000000c0000006469722f646174612e62696e0001020304"
      "504b01021403140000000000c04b885d1b3872cb0b0000000b0000000900000000000000000000008001000000006865"
      "6c6c6f2e747874"
      "504b01021403140000000000c14b885dccd35a5105000000050000000c00000000000000000000008001320000006469"
      "722f646174612e62696e"
      "504b0506000000000200020071000000610000000000");
  auto r = read_zip(nm::from(golden));
  EXPECT(r && r->value.size() == 2 && r->value[1].c.name == "dir/data.bin");
  EXPECT(std::string_view(reinterpret_cast<const char*>(r->value[0].data.data()), 11) == "hello, zip\n");
  EXPECT(same_bytes(write_zip(r->value), golden));          // parse -> craft: the same archive

  auto files = r->value;                                    // change a file: sizes, CRC, offsets follow
  files[0].data.assign(100, std::byte{'z'});
  auto changed = write_zip(files);
  auto back = read_zip(nm::from(changed));
  EXPECT(back && back->value[0].data.size() == 100 && back->value[1].data == r->value[1].data);

  changed[40] ^= std::byte{1};                              // inside hello.txt's data
  auto in = nm::from(changed);
  auto bad = read_zip(in);
  EXPECT(!bad && bad.error().render(in).find("file CRC") != std::string::npos);
  std::puts("zip OK");
  return 0;
}
