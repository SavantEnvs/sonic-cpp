// Document::Parse<ParseFlags> + Serialize<SerializeFlags> over every flag
// variant. Byte 0 picks the parse flags (low nibble) and serialize flags
// (high nibble); the rest is JSON. Flags are template parameters, so each
// combination is a fixed instantiation chosen by a switch. Reaches the
// emoji-escape path (kSerializeEscapeEmoji, upstream fix ee76cf28ce) and the
// raw/overflow number paths of the parser.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>

#include "sonic/sonic.h"

using namespace sonic_json;

template <ParseFlags PF, SerializeFlags SF>
static void Run(const char* p, size_t n) {
  Document doc;
  doc.Parse<PF>(p, n);
  if (doc.HasParseError()) return;
  WriteBuffer wb;
  doc.template Serialize<SF>(wb);
  // Serialize again into an appended buffer.
  doc.template Serialize<SF | SerializeFlags::kSerializeAppendBuffer>(wb);
}

template <ParseFlags PF>
static void RunSF(unsigned s, const char* p, size_t n) {
  constexpr auto D = SerializeFlags::kSerializeDefault;
  constexpr auto E = SerializeFlags::kSerializeEscapeEmoji;
  constexpr auto I = SerializeFlags::kSerializeInfNan;
  constexpr auto U = SerializeFlags::kSerializeUnicodeEscapeUppercase;
  constexpr auto J = SerializeFlags::kSerializeFloatFormatJava;
  switch (s % 8) {
    case 0: Run<PF, D>(p, n); break;
    case 1: Run<PF, E>(p, n); break;
    case 2: Run<PF, I>(p, n); break;
    case 3: Run<PF, U>(p, n); break;
    case 4: Run<PF, J>(p, n); break;
    case 5: Run<PF, kSerializeJavaStyleFlag>(p, n); break;
    case 6: Run<PF, E | kSerializeJavaStyleFlag>(p, n); break;
    case 7: Run<PF, E | I | U | J>(p, n); break;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return -1;
  unsigned sel = data[0];
  size_t n = size - 1;
  // Exact-size heap copy so ASan sees reads past the JSON text.
  std::unique_ptr<char[]> buf(new char[n ? n : 1]);
  if (n) memcpy(buf.get(), data + 1, n);
  const char* p = buf.get();
  constexpr auto A = ParseFlags::kParseAllowUnescapedControlChars;
  constexpr auto R = ParseFlags::kParseIntegerAsRaw;
  constexpr auto O = ParseFlags::kParseOverflowNumAsNumStr;
  constexpr auto F = ParseFlags::kParseFloatAndOverflowNumAsNumStr;
  unsigned s = sel >> 4;
  switch (sel % 8) {
    case 0: RunSF<ParseFlags::kParseDefault>(s, p, n); break;
    case 1: RunSF<A>(s, p, n); break;
    case 2: RunSF<R>(s, p, n); break;
    case 3: RunSF<O>(s, p, n); break;
    case 4: RunSF<F>(s, p, n); break;
    case 5: RunSF<A | R>(s, p, n); break;
    case 6: RunSF<A | O>(s, p, n); break;
    case 7: RunSF<A | F>(s, p, n); break;
  }
  return 0;
}
