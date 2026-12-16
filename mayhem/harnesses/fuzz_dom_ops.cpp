// DOM mutation after Parse. Input: <u16 LE json length><json><ops...>.
// Byte after the length header picks the allocator (Document with the
// default MemoryPoolAllocator, or DNode<SimpleAllocator>). Each op is one
// opcode byte plus operands; every op is guarded by the type check the API
// documents (sonic_assert preconditions), so only library bugs crash.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "sonic/sonic.h"

using namespace sonic_json;

namespace {
struct Reader {
  const uint8_t* p;
  size_t n;
  bool more() const { return n > 0; }
  uint8_t u8() { if (!n) return 0; n--; return *p++; }
  std::string str() {
    size_t l = u8() % 16;
    if (l > n) l = n;
    std::string s(reinterpret_cast<const char*>(p), l);
    p += l; n -= l;
    return s;
  }
};

template <typename Doc>
void RunOps(const char* json, size_t jlen, Reader& r) {
  using NodeType = typename Doc::NodeType;
  Doc doc;
  doc.Parse(json, jlen);
  if (doc.HasParseError()) return;
  auto& alloc = doc.GetAllocator();
  NodeType* cur = &doc;  // current cursor, re-rooted at doc after structural ops
  int ops = 0;
  while (r.more() && ops++ < 64) {
    uint8_t op = r.u8();
    switch (op % 14) {
      case 0: {  // descend into member by key
        std::string k = r.str();
        if (cur->IsObject()) {
          auto it = cur->FindMember(StringView(k));
          if (it != cur->MemberEnd()) cur = &it->value;
        }
        break;
      }
      case 1: {  // descend into array element
        size_t i = r.u8();
        if (cur->IsArray() && i < cur->Size()) cur = &(*cur)[i];
        break;
      }
      case 2: {  // AtPointer with keys/indexes from root
        GenericJsonPointer<std::string> jp;
        size_t cnt = r.u8() % 4;
        for (size_t i = 0; i < cnt; i++) {
          if (r.u8() & 1) jp.emplace_back(static_cast<int>(r.u8()));
          else jp.emplace_back(r.str());
        }
        NodeType* n = doc.AtPointer(jp);
        if (n) cur = n;
        break;
      }
      case 3: {  // AddMember with a string value
        std::string k = r.str(), v = r.str();
        if (cur->IsObject()) {
          NodeType val;
          val.SetString(StringView(v), alloc);
          cur->AddMember(StringView(k), std::move(val), alloc);
        }
        break;
      }
      case 4: {  // RemoveMember
        std::string k = r.str();
        if (cur->IsObject()) {
          cur->RemoveMember(StringView(k));
          cur = &doc;
        }
        break;
      }
      case 5: {  // PushBack a number / object / array
        uint8_t kind = r.u8();
        if (cur->IsArray()) {
          NodeType val;
          if (kind % 3 == 0) val.SetInt64(static_cast<int64_t>(kind) - 128);
          else if (kind % 3 == 1) val.SetObject();
          else val.SetArray();
          cur->PushBack(std::move(val), alloc);
        }
        break;
      }
      case 6:  // PopBack
        if (cur->IsArray() && !cur->Empty()) { cur->PopBack(); cur = &doc; }
        break;
      case 7:  // CreateMap (object member index)
        if (cur->IsObject()) cur->CreateMap(alloc);
        break;
      case 8:  // DestroyMap
        if (cur->IsObject()) cur->DestroyMap();
        break;
      case 9: {  // CopyFrom cursor into a fresh node, then serialize it
        NodeType copy;
        copy.CopyFrom(*cur, alloc, r.u8() & 1);
        WriteBuffer wb;
        copy.Serialize(wb);
        break;
      }
      case 10: {  // Erase array range
        if (cur->IsArray() && !cur->Empty()) {
          size_t a = r.u8() % cur->Size();
          size_t b = a + r.u8() % (cur->Size() - a + 1);
          cur->Erase(a, b);
          cur = &doc;
        }
        break;
      }
      case 11:  // reset cursor
        cur = &doc;
        break;
      case 12: {  // replace cursor value with a string
        std::string v = r.str();
        cur->SetString(StringView(v), alloc);
        cur = &doc;
        break;
      }
      case 13: {  // Serialize whole document
        WriteBuffer wb;
        doc.Serialize(wb);
        break;
      }
    }
  }
  WriteBuffer wb;
  doc.Serialize(wb);
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 3) return -1;
  size_t jlen = data[0] | (static_cast<size_t>(data[1]) << 8);
  bool simple = data[2] & 1;
  data += 3; size -= 3;
  if (jlen > size) return -1;
  std::unique_ptr<char[]> json(new char[jlen ? jlen : 1]);
  if (jlen) memcpy(json.get(), data, jlen);
  Reader r{data + jlen, size - jlen};
  if (simple)
    RunOps<GenericDocument<DNode<SimpleAllocator>>>(json.get(), jlen, r);
  else
    RunOps<Document>(json.get(), jlen, r);
  return 0;
}
