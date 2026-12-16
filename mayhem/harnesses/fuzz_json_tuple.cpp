// JsonTupleWithCodeGen: byte 0 = legacy flag (bit 7) + key count (low 3 bits
// + 1); then each key as <len byte><bytes>; the rest is the JSON object.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

#include "sonic/sonic.h"

using namespace sonic_json;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  bool legacy = data[0] & 0x80;
  bool java = data[0] & 0x40;
  size_t nkeys = (data[0] & 7) + 1;
  size_t off = 1;
  std::vector<std::unique_ptr<char[]>> keybufs;
  std::vector<StringView> keys;
  for (size_t k = 0; k < nkeys; k++) {
    if (off >= size) return -1;
    size_t klen = data[off++];
    if (klen > size - off) return -1;
    keybufs.emplace_back(new char[klen ? klen : 1]);
    if (klen) memcpy(keybufs.back().get(), data + off, klen);
    keys.emplace_back(keybufs.back().get(), klen);
    off += klen;
  }
  size_t jlen = size - off;
  std::unique_ptr<char[]> json(new char[jlen ? jlen : 1]);
  if (jlen) memcpy(json.get(), data + off, jlen);
  StringView sj(json.get(), jlen);
  size_t total = 0;
  if (java) {
    auto res = JsonTupleWithCodeGen<kSerializeJavaStyleFlag>(sj, keys, legacy);
    for (auto& r : res) if (r) total += r->size();
  } else {
    auto res = JsonTupleWithCodeGen(sj, keys, legacy);
    for (auto& r : res) if (r) total += r->size();
  }
  (void)total;
  return 0;
}
