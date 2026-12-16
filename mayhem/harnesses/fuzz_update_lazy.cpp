// UpdateLazy(target, source): input is "<target json>\0<source json>".
// Byte-level split; byte 0 selects the parse flags.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>

#include "sonic/experiment/lazy_update.h"
#include "sonic/sonic.h"

using namespace sonic_json;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  unsigned sel = data[0];
  data++; size--;
  const uint8_t* z = static_cast<const uint8_t*>(memchr(data, '\0', size));
  if (!z) return -1;
  size_t tlen = z - data, slen = size - tlen - 1;
  std::unique_ptr<char[]> t(new char[tlen ? tlen : 1]);
  std::unique_ptr<char[]> s(new char[slen ? slen : 1]);
  if (tlen) memcpy(t.get(), data, tlen);
  if (slen) memcpy(s.get(), z + 1, slen);
  StringView st(t.get(), tlen), ss(s.get(), slen);
  std::string out;
  switch (sel % 3) {
    case 0: out = UpdateLazy(st, ss); break;
    case 1: out = UpdateLazy<ParseFlags::kParseAllowUnescapedControlChars>(st, ss); break;
    case 2: out = UpdateLazy<ParseFlags::kParseOverflowNumAsNumStr>(st, ss); break;
  }
  (void)out;
  return 0;
}
