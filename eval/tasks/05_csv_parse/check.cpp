#include "solution.hpp"
#include "../../check.hpp"

int main() {
  auto r = parse_csv("1,-2.5,3e2\n0.25,4,5\n");
  CHECK(r && r->size() == 2 && (*r)[0].size() == 3 && (*r)[1].size() == 3);
  CHECK(r && (*r)[0][1] == -2.5 && (*r)[0][2] == 300.0 && (*r)[1][0] == 0.25);
  auto n = parse_csv("7\n8,9");
  CHECK(n && n->size() == 2 && (*n)[0].size() == 1 && (*n)[1][1] == 9.0);
  CHECK(!parse_csv(""));
  CHECK(!parse_csv("1,,2"));
  CHECK(!parse_csv("1, 2"));
  CHECK(!parse_csv("1,x"));
  CHECK(!parse_csv("1\n\n2"));
  return EVAL_DONE();
}
