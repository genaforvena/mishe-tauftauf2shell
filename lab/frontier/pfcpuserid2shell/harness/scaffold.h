/* Harness-only types that require the pinned imsi_t/msisdn_t slices.
 * The vulnerable and fixed class slices themselves are byte-exact vendor
 * text (or that text plus one clearly labelled local guard line).
 */
#ifndef PFCPUSERID_SCAFFOLD_H
#define PFCPUSERID_SCAFFOLD_H

namespace pfcp {

struct user_id_t {
  uint8_t naif;
  uint8_t msisdnf;
  uint8_t imeif;
  uint8_t imsif;
  uint8_t length_of_imsi;
  imsi_t imsi;
  uint8_t length_of_imei;
  std::string imei;
  uint8_t length_of_msisdn;
  msisdn_t msisdn;
  uint8_t length_of_nai;
  std::string nai;
};

struct pfcp_ies_container {
  std::vector<user_id_t> stored;
  void set(const user_id_t& b) { stored.push_back(b); }
};

}  // namespace pfcp

#endif
