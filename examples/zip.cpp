// SPDX-License-Identifier: Apache-2.0
// nanom example (parse + craft): a ZIP archive, read the way unzip reads it: from the end.
//   [local header + name + data]...  [central directory entry + name]...  [end of central dir]
//   parse: the end record (last 22 bytes) gives the central directory's offset; each central entry
//          gives its local header's offset. Seeking is `whole.advance(offset)` on the whole input,
//          so errors still report file offsets. Each file's CRC-32 is checked.
//   craft: offsets and sizes are only known while writing, so files are appended to one vector and
//          their offsets recorded; CRCs, sizes and offsets are computed, the rest copied.
// Checked against an archive written by Python's zipfile: parse -> craft gives the same bytes.
#include <nanom/checksum.hpp>
#include <nanom/craft.hpp>
#include <nanom/nanom.hpp>

#include <string>
#include "golden.hpp"

namespace nm = nanom;
namespace nc = nanom::craft;
using u16 = nm::le<std::uint16_t>;
using u32 = nm::le<std::uint32_t>;

struct local_hdr {
  u16 version, flags, method, time, date;
  u32 crc, csize, usize;
  u16 name_len, extra_len;
};
NANOM_DESCRIBE(local_hdr, version, flags, method, time, date, crc, csize, usize, name_len, extra_len);
struct central_hdr {
  u16 made_by, version, flags, method, time, date;
  u32 crc, csize, usize;
  u16 name_len, extra_len, comment_len, disk, int_attr;
  u32 ext_attr, local_offset;
};
NANOM_DESCRIBE(central_hdr, made_by, version, flags, method, time, date, crc, csize, usize, name_len,
               extra_len, comment_len, disk, int_attr, ext_attr, local_offset);
struct end_record { u16 disk, cd_disk, disk_entries, entries; u32 cd_size, cd_offset; u16 comment_len; };
NANOM_DESCRIBE(end_record, disk, cd_disk, disk_entries, entries, cd_size, cd_offset, comment_len);

struct entry { central_hdr c; std::string name; std::vector<std::byte> data; };

nm::result<std::vector<entry>> read_zip(nm::input whole) {
  auto at = [&](std::size_t off) { return whole.advance(std::min(off, whole.size())); };  // seek
  auto end = nm::preceded(nm::tag("PK\x05\x06"), nm::strct<end_record>())(at(whole.size() - 22));
  if (!end) return nm::unexp(end.error());
  auto central_hdr_p = nm::preceded(nm::tag("PK\x01\x02"), nm::strct<central_hdr>());
  auto central = nm::flat_map(central_hdr_p, [](central_hdr c) {
    return nm::map(nm::terminated(nm::take(c.name_len), nm::take(c.extra_len + c.comment_len)),
                   [c](nm::bytes name) { return entry{c, std::string(nm::as_str(name)), {}}; });
  });
  auto entries = nm::count(central, end->value.entries)(at(end->value.cd_offset));
  if (!entries) return nm::unexp(entries.error());
  for (auto& e : entries->value) {          // each file's data, at the offset its entry names
    auto data = nm::preceded(nm::pair(nm::tag("PK\x03\x04"), nm::strct<local_hdr>()),
                             nm::preceded(nm::take(e.name.size()), nm::take(e.c.csize)));
    auto checked = nm::context("file CRC", nm::verify(data, [&](nm::bytes d) {
      return nm::crc32::compute(std::span(d.data(), d.size())) == e.c.crc;
    }));
    auto r = checked(at(e.c.local_offset));
    if (!r) return nm::unexp(r.error());
    e.data.assign(r->value.begin(), r->value.end());
  }
  return nm::done{std::move(entries->value), whole.advance(whole.size())};
}

std::vector<std::byte> write_zip(const std::vector<entry>& files) {
  std::vector<std::byte> out;
  nm::vector_sink sink{&out};
  std::vector<central_hdr> central;
  for (const auto& f : files) {             // the local headers and data, recording each offset
    central_hdr c = f.c;                    // times and attributes as given; the rest computed here
    c.crc = nm::crc32::compute(std::span(f.data));
    c.csize = c.usize = std::uint32_t(f.data.size());
    c.name_len = std::uint16_t(f.name.size());
    c.extra_len = c.comment_len = 0;
    c.local_offset = std::uint32_t(out.size());
    local_hdr l{c.version, c.flags, c.method, c.time, c.date, c.crc, c.csize, c.usize, c.name_len, 0};
    auto local = nc::put_lit("PK\x03\x04") + nc::put_struct(l) + nc::put_lit(f.name) + nc::put_bytes(f.data);
    (void)nc::write(local, sink);           // a vector_sink never refuses bytes
    central.push_back(c);
  }
  const auto cd_offset = std::uint32_t(out.size());
  for (std::size_t i = 0; i < files.size(); ++i)
    (void)nc::write(nc::put_lit("PK\x01\x02") + nc::put_struct(central[i]) + nc::put_lit(files[i].name),
                    sink);
  const auto n = std::uint16_t(files.size());
  end_record e{0, 0, n, n, std::uint32_t(out.size() - cd_offset), cd_offset, 0};
  (void)nc::write(nc::put_lit("PK\x05\x06") + nc::put_struct(e), sink);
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
  EXPECT(r && r->value.size() == 2 && r->value[1].name == "dir/data.bin");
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
