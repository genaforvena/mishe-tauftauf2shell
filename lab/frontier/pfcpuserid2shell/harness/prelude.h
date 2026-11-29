/* Harness-only prelude: system includes and the minimal pfcp base stubs
 * needed before the byte-exact vendor slices are included. */
#ifndef PFCPUSERID_PRELUDE_H
#define PFCPUSERID_PRELUDE_H

#include <cstdint>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

typedef uint64_t imsi64_t;

namespace pfcp {

static const uint16_t PFCP_IE_USER_ID = 141;

struct stream_serializable {
  virtual ~stream_serializable() {}
};

class pfcp_tlv : public stream_serializable {
 public:
  uint16_t type;
  uint16_t length;
  pfcp_tlv() : type(0), length(0) {}
  void set_length(uint16_t l) { length = l; }
  void add_length(uint16_t l) { length = (uint16_t)(length + l); }
  uint16_t get_length() const { return length; }
  void dump_to(std::ostream& os) const {
    uint16_t t = type, l = length;
    os.write(reinterpret_cast<const char*>(&t), sizeof(t));
    os.write(reinterpret_cast<const char*>(&l), sizeof(l));
  }
  void load_from(std::istream& is) {
    is.read(reinterpret_cast<char*>(&type), sizeof(type));
    is.read(reinterpret_cast<char*>(&length), sizeof(length));
  }
};

class pfcp_ie : public stream_serializable {
 public:
  pfcp_tlv tlv;
  explicit pfcp_ie(uint16_t t) { tlv.type = t; }
  explicit pfcp_ie(const pfcp_tlv& t) : tlv(t) {}
};

}  // namespace pfcp

#endif
