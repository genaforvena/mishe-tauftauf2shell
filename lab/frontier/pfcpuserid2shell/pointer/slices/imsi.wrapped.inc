#line 373 "3gpp_29.274.h"
struct imsi_s {
  union {
    struct {
      uint8_t digit1 : 4;
      uint8_t digit2 : 4;
      uint8_t digit3 : 4;
      uint8_t digit4 : 4;
      uint8_t digit5 : 4;
      uint8_t digit6 : 4;
      uint8_t digit7 : 4;
      uint8_t digit8 : 4;
      uint8_t digit9 : 4;
      uint8_t digit10 : 4;
      uint8_t digit11 : 4;
      uint8_t digit12 : 4;
      uint8_t digit13 : 4;
      uint8_t digit14 : 4;
      uint8_t digit15 : 4;
      uint8_t filler : 4;
    } digits;
#define IMSI_BCD8_SIZE 8
    uint8_t b[IMSI_BCD8_SIZE];
  } u1;
  uint num_digits;

  imsi_s() : num_digits(0) { memset(u1.b, 0, sizeof(u1.b)); }

  imsi_s(const imsi_s& i) : num_digits(i.num_digits) {
    memcpy(u1.b, i.u1.b, sizeof(u1.b));
  }

  std::string toString() const {
    std::string s = {};
    int l_i       = 0;
    int l_j       = 0;
    while (l_i < IMSI_BCD8_SIZE) {
      if ((u1.b[l_i] & 0xf) > 9) break;
      s.append(std::to_string(u1.b[l_i] & 0xf));
      l_j++;
      if (((u1.b[l_i] & 0xf0) >> 4) > 9) break;
      s.append(std::to_string((u1.b[l_i] & 0xf0) >> 4));
      l_j++;
      l_i++;
    }
    return s;
  }

  //------------------------------------------------------------------------------
  imsi64_t to_imsi64() const {
    imsi64_t imsi64 = 0;
    for (int i = 0; i < IMSI_BCD8_SIZE; i++) {
      uint8_t d1 = u1.b[i];
      uint8_t d2 = (d1 & 0xf0) >> 4;
      d1         = d1 & 0x0f;
      if (10 > d1) {
        imsi64 = imsi64 * 10 + d1;
        if (10 > d2) {
          imsi64 = imsi64 * 10 + d2;
        } else {
          break;
        }
      } else {
        break;
      }
    }
    return imsi64;
  }

  imsi_s& operator++()  // prefix ++
  {
    int l_i       = IMSI_BCD8_SIZE - 1;
    uint8_t carry = 1;
    while (l_i > 5) {
      uint8_t b  = u1.b[l_i];
      uint8_t d0 = b & 0x0f;
      uint8_t d1 = b & 0xf0;
      if (d0 <= 9) {
        d0 += carry;
        if (d0 <= 9) {
          u1.b[l_i] = d0 | d1;
          return (*this);
        } else {
          d0        = 0;
          u1.b[l_i] = d0 | d1;
        }
      }
      if (d1 <= 9) {
        d1 += carry;
        if (d1 <= 9) {
          u1.b[l_i] = d0 | d1;
          return (*this);
        } else {
          d1        = 0;
          u1.b[l_i] = d0 | d1;
        }
      }
      l_i++;
    }
    return (*this);
  }
};
typedef struct imsi_s imsi_t;
