# Parse CSV of numbers

Implement, in `solution.hpp`:

```cpp
// Rows separated by '\n' (a final '\n' is optional); values in a row separated by ','; every value
// is a decimal floating-point number such as 1, -2.5, 3e2, 0.25. No spaces, quotes or empty values.
// Return std::nullopt on anything else, including empty input.
std::optional<std::vector<std::vector<double>>> parse_csv(std::string_view text);
```
