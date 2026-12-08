# Advanced C++ used in nanom

You don't need any of this to *use* nanom. It is for reading the headers. nanom's code is mostly plain
functions returning lambdas, but a few modern C++ techniques appear at key spots. Each spot is marked
with a one-line comment you can grep for:

```sh
grep -rn '\[adv:' include/       # every marked spot, with the anchor of its entry below
```

## Concepts

`template <class P> concept Parser = std::invocable<const P&, input> && ...` names a requirement on a
type; `template <Parser P>` then accepts any type that meets it, with a readable error when one
doesn't. This is how "a parser is any callable `input -> result<T>`" is enforced with no base class.
On the write side, a tag type (`crafter_tag`) plus a concept keeps crafters and parsers apart: no type
can be both. Marked `[adv:concepts]`.
[cppreference: constraints and concepts](https://en.cppreference.com/w/cpp/language/constraints).

## Expected

`std::expected<T, E>` (C++23) holds either a value or an error, like Rust's `Result`. `result<T>` is
`expected<done<T>, error>`, so `if (!r)`, `r->value`, `r.error()` work as with `std::optional`.
nanom ships a small stand-in for toolchains whose standard library lacks it. Marked `[adv:expected]`.
[cppreference: std::expected](https://en.cppreference.com/w/cpp/utility/expected).

## NTTP string

`fixed_string<N>` lets a string literal be a template argument (a "non-type template parameter",
C++20), which is how `view.get<"vid">()` and `calc<"length">(...)` check field names at compile
time: a typo is a compile error, not a runtime lookup. Marked `[adv:nttp-string]`.
[cppreference: template parameters](https://en.cppreference.com/w/cpp/language/template_parameters#Non-type_template_parameter).

## Index sequence fold

`seq(p1, p2, p3)` has to run a *pack* of parsers in order and stop at the first error. The idiom is a
template lambda over `std::index_sequence<0, 1, 2>` with a comma fold `(step(I), ...)`: the compiler
unrolls it into straight-line code with no loop or recursion. Marked `[adv:index-sequence-fold]`.
[cppreference: fold expressions](https://en.cppreference.com/w/cpp/language/fold),
[std::integer_sequence](https://en.cppreference.com/w/cpp/utility/integer_sequence).

## Bit cast

`be<T>` and `le<T>` store raw wire bytes and assemble the value byte by byte; for floating point the
assembled integer becomes a `float` / `double` with `std::bit_cast`. Nothing is ever read through a
`reinterpret_cast` pointer, so unaligned and aliasing rules can't be broken. Marked `[adv:bit-cast]`.
[cppreference: std::bit_cast](https://en.cppreference.com/w/cpp/numeric/bit_cast).

## Requires expression

`if constexpr (requires { F::order; F::bits; })` asks "does this type have these members?" at compile
time and picks a branch; the other branches are never compiled for that type. It is how one
`emit_field` handles `be<>`, `ubits<>`, arrays, nested structs and custom wire types.
Marked `[adv:requires-expression]`.
[cppreference: requires expression](https://en.cppreference.com/w/cpp/language/requires).

## Preprocessor foreach

Before C++26 there is no way to list a struct's members, so `NANOM_DESCRIBE(T, a, b, c)` expands to
one entry per field with a counted macro chain (`NANOM_PP_M1` … `NANOM_PP_M64`). Under C++26 the
macro is replaced by reflection (next entry). Marked `[adv:preprocessor-foreach]`.

## ADL registration

`NANOM_DESCRIBE(T, ...)` does not specialize a nanom template (a specialization must be written at
global scope). Instead it declares two `constexpr` functions, `nanom_describe_name(::nanom_adl_tag,
T*)` and `nanom_describe_fields(::nanom_adl_tag, T*)`, wherever the macro is written.
`nanom::describe<T>` calls them unqualified, so argument-dependent lookup searches the namespaces
associated with the arguments. `T*` brings in `T`'s namespace, and the global `nanom_adl_tag` brings
in the global namespace. So the macro works both next to the type and at global scope with a
qualified name. A hand-written `template <> struct nanom::describe<T>` is still an explicit
specialization and wins. Marked `[adv:adl-registration]`.
[ADL on cppreference](https://en.cppreference.com/w/cpp/language/adl).

## P2996 reflection

C++26 static reflection (P2996) reads a struct's members at compile time: `^^T` reflects a type,
`std::meta::nonstatic_data_members_of` lists members, and `[: m :]` splices one back into code.
`nanom26.hpp` uses about six such calls to build the same description the macro builds, so no
registration line is needed. Marked `[adv:p2996-reflection]`. [P2996](https://wg21.link/p2996),
[toolchain notes](P2996_COMPAT.md).

## Lifetimebound

`[[clang::lifetimebound]]` on a parameter tells Clang that the returned view points into that
argument, so binding a view to a temporary is diagnosed at compile time. It costs nothing at run
time and is applied to the zero-copy entry points (`from`, `as_str`). Marked `[adv:lifetimebound]`.
[Clang attribute reference](https://clang.llvm.org/docs/AttributeReference.html#lifetimebound).
