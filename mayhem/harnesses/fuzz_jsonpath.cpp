// JSONPath queries: input is "<jsonpath>\n<json>". Runs the on-demand
// scanner (GetByJsonPathOnDemand, two serialize flag sets) and the DOM
// evaluator (GetByJsonPath / GetByJsonPaths). Both the path and the JSON are
// attacker-controlled in sonic-cpp's users (e.g. SQL get_json_object).
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

#include "sonic/sonic.h"

using namespace sonic_json;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const uint8_t* nl = static_cast<const uint8_t*>(memchr(data, '\n', size));
  if (!nl) return -1;
  size_t plen = nl - data;
  size_t jlen = size - plen - 1;
  // Exact-size heap copies so ASan sees over-reads of either buffer.
  std::unique_ptr<char[]> path(new char[plen ? plen : 1]);
  std::unique_ptr<char[]> json(new char[jlen ? jlen : 1]);
  if (plen) memcpy(path.get(), data, plen);
  if (jlen) memcpy(json.get(), nl + 1, jlen);
  StringView sp(path.get(), plen), sj(json.get(), jlen);

  auto r1 = GetByJsonPathOnDemand(sj, sp);
  auto r2 = GetByJsonPathOnDemand<kSerializeJavaStyleFlag>(sj, sp);
  auto r3 = GetByJsonPath(sj, sp);
  // Split the path on '|' into several paths for GetByJsonPaths.
  std::vector<StringView> paths;
  size_t start = 0;
  for (size_t i = 0; i <= plen; i++) {
    if (i == plen || path[i] == '|') {
      paths.emplace_back(path.get() + start, i - start);
      start = i + 1;
    }
  }
  auto r4 = GetByJsonPaths(sj, paths);
  (void)r1; (void)r2; (void)r3; (void)r4;
  return 0;
}
