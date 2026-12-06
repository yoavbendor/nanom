// SPDX-License-Identifier: Apache-2.0
// nanom/arrow.hpp — first-class zero-copy Arrow C Data Interface & C Stream Interface exporter for
// nanom::soa<T>. Zero third-party dependencies (ABI-stable Arrow structs guarded by the standard
// ARROW_C_DATA_INTERFACE / ARROW_C_STREAM_INTERFACE macros, interoperable with nanoarrow, pyarrow,
// Polars, DuckDB, and Lance).
//
//   nm::soa<eth_hdr> tbl;
//   tbl.push_wire_batch(in);
//   ArrowArrayStream stream{};
//   nm::arrow::export_stream(std::move(tbl), &stream);   // zero-copy across all chunks
//
// Each child ArrowArray retains a reference to the owning soa<T>, so consumers may safely move
// individual columns out of the struct batch and release the parent batch first.
#ifndef NANOM_PUBLIC_ARROW_HPP_INCLUDED
#define NANOM_PUBLIC_ARROW_HPP_INCLUDED

#include "soa.hpp"

#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifndef ARROW_C_DATA_INTERFACE
#define ARROW_C_DATA_INTERFACE
#define ARROW_FLAG_DICTIONARY_ORDERED 1
#define ARROW_FLAG_NULLABLE 2
#define ARROW_FLAG_MAP_KEYS_SORTED 4
extern "C" {
struct ArrowSchema {
  const char* format;
  const char* name;
  const char* metadata;
  int64_t flags;
  int64_t n_children;
  struct ArrowSchema** children;
  struct ArrowSchema* dictionary;
  void (*release)(struct ArrowSchema*);
  void* private_data;
};
struct ArrowArray {
  int64_t length;
  int64_t null_count;
  int64_t offset;
  int64_t n_buffers;
  int64_t n_children;
  const void** buffers;
  struct ArrowArray** children;
  struct ArrowArray* dictionary;
  void (*release)(struct ArrowArray*);
  void* private_data;
};
}
#endif

#ifndef ARROW_C_STREAM_INTERFACE
#define ARROW_C_STREAM_INTERFACE
extern "C" {
struct ArrowArrayStream {
  int (*get_schema)(struct ArrowArrayStream*, struct ArrowSchema* out);
  int (*get_next)(struct ArrowArrayStream*, struct ArrowArray* out);
  const char* (*get_last_error)(struct ArrowArrayStream*);
  void (*release)(struct ArrowArrayStream*);
  void* private_data;
};
}
#endif

namespace nanom::arrow {

struct export_options {
  /// Separator used in place of '.' in nested field names (use "/" for Lance compatibility).
  std::string_view name_separator = ".";
};

namespace detail {

inline std::string rewrite_name(std::string_view name, std::string_view sep) {
  if (sep == ".") return std::string(name);
  std::string out;
  out.reserve(name.size());
  for (char c : name) {
    if (c == '.') out.append(sep);
    else out.push_back(c);
  }
  return out;
}

inline char* dup_str(std::string_view s) {
  char* p = new char[s.size() + 1];
  if (!s.empty()) std::memcpy(p, s.data(), s.size());
  p[s.size()] = '\0';
  return p;
}

inline void release_schema(ArrowSchema* s) {
  if (!s || !s->release) return;
  delete[] s->format;
  delete[] s->name;
  for (int64_t i = 0; i < s->n_children; ++i) {
    if (s->children[i]) {
      if (s->children[i]->release) s->children[i]->release(s->children[i]);
      delete s->children[i];
    }
  }
  delete[] s->children;
  s->release = nullptr;
}

inline void build_struct_schema(const std::vector<std::string>& names,
                                const std::vector<std::string>& formats, ArrowSchema* out) {
  *out = {};
  out->format = dup_str("+s");
  out->name = dup_str("");
  out->n_children = static_cast<int64_t>(names.size());
  out->children = names.empty() ? nullptr : new ArrowSchema*[names.size()];
  for (std::size_t i = 0; i < names.size(); ++i) {
    auto* c = new ArrowSchema{};
    c->format = dup_str(formats[i]);
    c->name = dup_str(names[i]);
    c->flags = 0;
    c->release = release_schema;
    out->children[i] = c;
  }
  out->release = release_schema;
}

struct child_holder {
  std::shared_ptr<const void> keepalive;
};

inline void release_leaf_array(ArrowArray* a) {
  if (!a || !a->release) return;
  delete[] a->buffers;
  delete static_cast<child_holder*>(a->private_data);
  a->release = nullptr;
}

inline void release_struct_array(ArrowArray* a) {
  if (!a || !a->release) return;
  for (int64_t i = 0; i < a->n_children; ++i) {
    if (a->children[i]) {
      if (a->children[i]->release) a->children[i]->release(a->children[i]);
      delete a->children[i];
    }
  }
  delete[] a->children;
  delete[] a->buffers;
  delete static_cast<child_holder*>(a->private_data);
  a->release = nullptr;
}

inline void build_struct_array(int64_t rows, const std::vector<const void*>& col_ptrs,
                               const std::shared_ptr<const void>& keepalive, ArrowArray* out) {
  *out = {};
  out->length = rows;
  out->null_count = 0;
  out->n_buffers = 1;
  out->buffers = new const void*[1]{nullptr};
  out->n_children = static_cast<int64_t>(col_ptrs.size());
  out->children = col_ptrs.empty() ? nullptr : new ArrowArray*[col_ptrs.size()];
  for (std::size_t i = 0; i < col_ptrs.size(); ++i) {
    auto* c = new ArrowArray{};
    c->length = rows;
    c->null_count = 0;
    c->n_buffers = 2;  // [validity (null), data]
    c->buffers = new const void*[2]{nullptr, col_ptrs[i]};
    c->private_data = new child_holder{keepalive};
    c->release = release_leaf_array;
    out->children[i] = c;
  }
  out->private_data = new child_holder{keepalive};
  out->release = release_struct_array;
}

struct stream_state {
  std::shared_ptr<const void> keepalive;
  std::vector<std::string> names;
  std::vector<std::string> formats;
  struct batch {
    int64_t rows = 0;
    std::vector<const void*> col_ptrs;
  };
  std::vector<batch> batches;
  std::size_t next = 0;
  std::string last_error;
};

inline int stream_get_schema(ArrowArrayStream* self, ArrowSchema* out) {
  auto* st = static_cast<stream_state*>(self->private_data);
  build_struct_schema(st->names, st->formats, out);
  return 0;
}

inline int stream_get_next(ArrowArrayStream* self, ArrowArray* out) {
  auto* st = static_cast<stream_state*>(self->private_data);
  if (st->next >= st->batches.size()) {
    *out = {};
    out->release = nullptr;  // Arrow C Stream end-of-stream marker
    return 0;
  }
  const auto& b = st->batches[st->next++];
  build_struct_array(b.rows, b.col_ptrs, st->keepalive, out);
  return 0;
}

inline const char* stream_get_last_error(ArrowArrayStream* self) {
  auto* st = static_cast<stream_state*>(self->private_data);
  return st->last_error.empty() ? nullptr : st->last_error.c_str();
}

inline void stream_release(ArrowArrayStream* self) {
  if (!self || !self->release) return;
  delete static_cast<stream_state*>(self->private_data);
  self->private_data = nullptr;
  self->release = nullptr;
}

}  // namespace detail

/// Export the ArrowSchema of an soa<T> without requiring any rows.
template <Described T>
void export_schema(ArrowSchema* out, export_options opts = {}) {
  soa<T> empty(1);
  std::vector<std::string> names, formats;
  names.reserve(empty.columns().size());
  formats.reserve(empty.columns().size());
  for (const auto& c : empty.columns()) {
    names.push_back(detail::rewrite_name(c.name, opts.name_separator));
    formats.push_back(c.arrow);
  }
  detail::build_struct_schema(names, formats, out);
}

/// Export a single chunk of `table` as an ArrowSchema + ArrowArray pair (zero-copy).
/// Returns false if `chunk_index >= table->chunk_count()`.
template <Described T>
bool export_chunk(std::shared_ptr<const soa<T>> table, std::size_t chunk_index,
                  ArrowSchema* schema_out, ArrowArray* array_out, export_options opts = {}) {
  if (!table || chunk_index >= table->chunk_count()) return false;
  std::vector<std::string> names, formats;
  names.reserve(table->columns().size());
  formats.reserve(table->columns().size());
  for (const auto& c : table->columns()) {
    names.push_back(detail::rewrite_name(c.name, opts.name_separator));
    formats.push_back(c.arrow);
  }
  if (schema_out) detail::build_struct_schema(names, formats, schema_out);
  const auto& ch = table->chunk_at(chunk_index);
  std::vector<const void*> ptrs;
  ptrs.reserve(ch.cols.size());
  for (std::size_t i = 0; i < ch.cols.size(); ++i) ptrs.push_back(ch.cols[i].data());
  detail::build_struct_array(static_cast<int64_t>(ch.rows), ptrs,
                             std::static_pointer_cast<const void>(table), array_out);
  return true;
}

/// Non-const shared_ptr forwarding overload for export_chunk.
template <Described T>
bool export_chunk(const std::shared_ptr<soa<T>>& table, std::size_t chunk_index,
                  ArrowSchema* schema_out, ArrowArray* array_out, export_options opts = {}) {
  return export_chunk(std::shared_ptr<const soa<T>>(table), chunk_index, schema_out, array_out, opts);
}

/// Export all chunks of `table` as a zero-copy ArrowArrayStream (shared ownership).
template <Described T>
void export_stream(std::shared_ptr<const soa<T>> table, ArrowArrayStream* out,
                   export_options opts = {}) {
  auto* st = new detail::stream_state{};
  st->keepalive = std::static_pointer_cast<const void>(table);
  st->names.reserve(table->columns().size());
  st->formats.reserve(table->columns().size());
  for (const auto& c : table->columns()) {
    st->names.push_back(detail::rewrite_name(c.name, opts.name_separator));
    st->formats.push_back(c.arrow);
  }
  table->for_each_chunk([&](const typename soa<T>::chunk& ch) {
    detail::stream_state::batch b;
    b.rows = static_cast<int64_t>(ch.rows);
    b.col_ptrs.reserve(ch.cols.size());
    for (std::size_t i = 0; i < ch.cols.size(); ++i) b.col_ptrs.push_back(ch.cols[i].data());
    st->batches.push_back(std::move(b));
  });
  *out = {};
  out->get_schema = detail::stream_get_schema;
  out->get_next = detail::stream_get_next;
  out->get_last_error = detail::stream_get_last_error;
  out->release = detail::stream_release;
  out->private_data = st;
}

/// Non-const shared_ptr forwarding overload for export_stream.
template <Described T>
void export_stream(const std::shared_ptr<soa<T>>& table, ArrowArrayStream* out,
                   export_options opts = {}) {
  export_stream(std::shared_ptr<const soa<T>>(table), out, opts);
}

/// Convenience overload: transfer ownership of `table` into a zero-copy ArrowArrayStream.
template <Described T>
void export_stream(soa<T>&& table, ArrowArrayStream* out, export_options opts = {}) {
  export_stream(std::make_shared<const soa<T>>(std::move(table)), out, opts);
}

}  // namespace nanom::arrow

#endif  // NANOM_PUBLIC_ARROW_HPP_INCLUDED
