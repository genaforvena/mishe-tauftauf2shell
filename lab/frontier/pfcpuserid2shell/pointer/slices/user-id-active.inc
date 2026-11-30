#line 8449 "3gpp_29.244.hpp"
class pfcp_user_id_ie : public pfcp_ie {
 public:
  union {
    struct {
      uint8_t imsif : 1;
      uint8_t imeif : 1;
      uint8_t msisdnf : 1;
      uint8_t naif : 1;
      uint8_t spare : 4;
    } bf;
    uint8_t b;
  } u1;

  uint8_t length_of_imsi;
  imsi_t imsi;
  uint8_t length_of_imei;
  std::string imei;
  uint8_t length_of_msisdn;
  msisdn_t msisdn;
  ;
  uint8_t length_of_nai;
  std::string nai;

  //--------
  explicit pfcp_user_id_ie(const pfcp::user_id_t& b)
      : pfcp_ie(PFCP_IE_USER_ID) {
    u1.b             = 0;
    length_of_imsi   = 0;
    length_of_imei   = 0;
    length_of_msisdn = 0;
    length_of_nai    = 0;
    imsi             = {};
    imei             = {};
    msisdn           = {};
    nai              = {};
    tlv.set_length(1);

    u1.bf.naif    = b.naif;
    u1.bf.msisdnf = b.msisdnf;
    u1.bf.imeif   = b.imeif;
    u1.bf.imsif   = b.imsif;
    if (u1.bf.imsif) {
      length_of_imsi = b.length_of_imsi;
      imsi           = b.imsi;
      tlv.add_length(1 + length_of_imsi);
    }
    if (u1.bf.imeif) {
      length_of_imei = b.length_of_imei;
      imei           = b.imei;
      tlv.add_length(1 + length_of_imei);
    }
    if (u1.bf.msisdnf) {
      length_of_msisdn = b.length_of_msisdn;
      msisdn           = b.msisdn;
      tlv.add_length(1 + length_of_msisdn);
    }
    if (u1.bf.naif) {
      length_of_nai = b.length_of_nai;
      nai           = b.nai;
      tlv.add_length(1 + length_of_nai);
    }
  }
  //--------
  pfcp_user_id_ie() : pfcp_ie(PFCP_IE_USER_ID) {
    u1.b             = 0;
    length_of_imsi   = 0;
    length_of_imei   = 0;
    length_of_msisdn = 0;
    length_of_nai    = 0;
    imsi             = {};
    imei             = {};
    msisdn           = {};
    nai              = {};
    tlv.set_length(1);
  }
  //--------
  explicit pfcp_user_id_ie(const pfcp_tlv& t) : pfcp_ie(t) {};
  //--------
  void to_core_type(pfcp::user_id_t& b) {
    b.naif    = u1.bf.naif;
    b.msisdnf = u1.bf.msisdnf;
    b.imeif   = u1.bf.imeif;
    b.imsif   = u1.bf.imsif;
    if (u1.bf.imsif) {
      b.length_of_imsi = length_of_imsi;
      b.imsi           = imsi;
    }
    if (u1.bf.imeif) {
      b.length_of_imei = length_of_imei;
      b.imei           = imei;
    }
    if (u1.bf.msisdnf) {
      b.length_of_msisdn = length_of_msisdn;
      b.msisdn           = msisdn;
    }
    if (u1.bf.naif) {
      b.length_of_nai = length_of_nai;
      b.nai           = nai;
    }
  }
  //--------
  void dump_to(std::ostream& os) {
    if (u1.bf.imsif) {
      if (imsi.num_digits > 15) imsi.num_digits = 15;
      length_of_imsi = imsi.num_digits / 2;
      if (imsi.num_digits & 1) {
        imsi.u1.b[length_of_imsi] |= 0xF0;
        length_of_imsi++;
      }
      tlv.add_length(1 + length_of_imsi);
    }
    if (u1.bf.imeif) {
      tlv.add_length(1 + length_of_imei);
    }
    if (u1.bf.msisdnf) {
      if (msisdn.num_digits > 15) msisdn.num_digits = 15;
      length_of_msisdn = msisdn.num_digits / 2;
      if (msisdn.num_digits & 1) {
        msisdn.u1.b[length_of_msisdn] |= 0xF0;
        length_of_msisdn++;
      }
      tlv.add_length(1 + length_of_msisdn);
    }
    if (u1.bf.naif) {
      tlv.add_length(1 + length_of_nai);
    }

    tlv.dump_to(os);
    os.write(reinterpret_cast<const char*>(&u1.b), sizeof(u1.b));
    if (u1.bf.imsif) {
      os.write(
          reinterpret_cast<const char*>(&length_of_imsi),
          sizeof(length_of_imsi));
      os.write(reinterpret_cast<const char*>(&imsi.u1.b[0]), length_of_imsi);
    }
    if (u1.bf.imeif) {
      os.write(
          reinterpret_cast<const char*>(&length_of_imei),
          sizeof(length_of_imei));
      os << imei;
    }
    if (u1.bf.msisdnf) {
      os.write(
          reinterpret_cast<const char*>(&length_of_msisdn),
          sizeof(length_of_msisdn));
      os.write(
          reinterpret_cast<const char*>(&msisdn.u1.b[0]), length_of_msisdn);
    }
    if (u1.bf.naif) {
      os.write(
          reinterpret_cast<const char*>(&length_of_nai), sizeof(length_of_nai));
      os << nai;
    }
  }
  //--------
  void load_from(std::istream& is) {
    // tlv.load_from(is);
    is.read(reinterpret_cast<char*>(&u1.b), sizeof(u1.b));
    if (u1.bf.imsif) {
      is.read(reinterpret_cast<char*>(&length_of_imsi), sizeof(length_of_imsi));
      if (length_of_imsi > sizeof(imsi.u1.b)) length_of_imsi = sizeof(imsi.u1.b); // LOCAL GUARD
      is.read(reinterpret_cast<char*>(imsi.u1.b), length_of_imsi);
      imsi.num_digits = length_of_imsi * 2;
      if ((imsi.u1.b[length_of_imsi - 1] & 0xF0) == 0xF0) {
        imsi.num_digits -= 1;
      }
      if (imsi.num_digits > 15) imsi.num_digits = 15;  // should not happen
    }
    if (u1.bf.imeif) {
      is.read(reinterpret_cast<char*>(&length_of_imei), sizeof(length_of_imei));
      char e[length_of_imei];
      is.read(e, length_of_imei);
      imei.assign(e, length_of_imei);
    }
    if (u1.bf.msisdnf) {
      is.read(
          reinterpret_cast<char*>(&length_of_msisdn), sizeof(length_of_msisdn));
      is.read(reinterpret_cast<char*>(msisdn.u1.b), length_of_msisdn);
      msisdn.num_digits = length_of_msisdn * 2;
      if ((msisdn.u1.b[length_of_msisdn - 1] & 0xF0) == 0xF0) {
        msisdn.num_digits -= 1;
      }
    }
    if (u1.bf.naif) {
      is.read(reinterpret_cast<char*>(&length_of_nai), sizeof(length_of_nai));
      char e[length_of_nai];
      is.read(e, length_of_nai);
      nai.assign(e, length_of_nai);
    }
  }
  //--------
  void to_core_type(pfcp_ies_container& s) {
    pfcp::user_id_t user_id = {};
    to_core_type(user_id);
    s.set(user_id);
  }
};
