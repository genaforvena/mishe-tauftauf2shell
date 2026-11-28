# W388: minimal read-only probe of the terminal loader stage on the W361
# 49-map geometry. Software breakpoints and read_memory only: no hardware
# watchpoint, no signal handler, no target memory or register write.
#
# The terminal instruction is `testb $0x4,0x356(%rbx)` (objdump of the
# AppImage ld.so at file offset 0xa33e). The depth-queue note's
# base+0x933e is this same instruction when the mapping base is 0x1000
# higher; W359 and W381 both logged the r--p mapping base as
# 0x7ffff7fc7000, for which the terminal PC was base+0xa33e.
set pagination off
set confirm off
set print thread-events off
python
import gdb, os, struct

LOG_PATH = os.environ.get("W337_LOG", "/tmp/w388-terminal.log")
AVAIL = int(os.environ.get("W361_AVAIL", "0x8000000c"), 0)
TERM_OFF = int(os.environ.get("W388_TERM_OFF", "0xa33e"), 0)
M = int(os.environ.get("W388_M", "0x5555556a0050"), 0)
_log = open(LOG_PATH, "w", buffering=1)
_state = {"idx": None, "ret": None, "base": None, "hits": 0, "returned": False}


def emit(msg):
    text = str(msg)
    print(text)
    _log.write(text + "\n")


def reg(name):
    return int(gdb.parse_and_eval("$" + name))


def read(addr, size):
    return int.from_bytes(gdb.selected_inferior().read_memory(addr, size).tobytes(), "little")


def ld_base(pid):
    with open("/proc/%d/maps" % pid) as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 6 and parts[-1].endswith("ld-linux-x86-64.so.2") \
                    and parts[1] == "r--p":
                return int(parts[0].split("-")[0], 16)
    return None


class TerminalBP(gdb.Breakpoint):
    def __init__(self, addr):
        super(TerminalBP, self).__init__("*%#x" % addr, internal=True)

    def stop(self):
        _state["hits"] += 1
        pc, rax, rbx, r14 = reg("pc"), reg("rax"), reg("rbx"), reg("r14")
        idx = _state["idx"]
        emit("W388 TERM n=%d pc=%#x off_from_logged_base=%s rax=%#x rbx=%#x "
             "r14=%#x rb_minus_idx=%s returned=%s" %
             (_state["hits"], pc,
              ("%#x" % (pc - _state["base"])) if _state["base"] else "UNKNOWN",
              rax, rbx, r14,
              ("%#x" % (rbx - idx)) if idx else "UNKNOWN",
              _state["returned"]))
        try:
            emit("W388 TERM_INS " + gdb.execute("x/i $pc", to_string=True).strip())
        except Exception as e:
            emit("W388 TERM_INS_ERROR %s" % e)
        for name, addr, size in (
                ("flag356", rbx + 0x356, 1),
                ("l_addr", rbx, 8),
                ("l_real28", rbx + 0x28, 8),
                ("nbuckets32c", rbx + 0x32c, 4),
                ("bitmask338", rbx + 0x338, 8),
                ("buckets340", rbx + 0x340, 8),
                ("chain348", rbx + 0x348, 8),
                ("mask4a0", rbx + 0x4a0, 8),
                ("chain4c0", rbx + 0x4c0, 4),
                ("strtab500", rbx + 0x500, 8),
                ("M", M, 8)):
            try:
                emit("W388 READ %s addr=%#x value=%#x" % (name, addr, read(addr, size)))
            except Exception as e:
                emit("W388 READ %s addr=%#x ERROR=%s" % (name, addr, e))
        if _state["hits"] >= 40:
            self.delete()
        return False


class RetBP(gdb.Breakpoint):
    def __init__(self, addr):
        super(RetBP, self).__init__("*%#x" % addr, internal=True)

    def stop(self):
        strm = _state["ret"]
        _state["returned"] = True
        try:
            emit("W388 INFLATE_RETURN ret=%#x total_out=%#x next_out=%#x "
                 "avail_out=%#x" %
                 (reg("rax"), read(strm + 40, 8), read(strm + 24, 8),
                  read(strm + 32, 4)))
        except Exception as e:
            emit("W388 RETURN_ERROR %s" % e)
        self.delete()
        return False


class InflateBP(gdb.Breakpoint):
    def stop(self):
        try:
            strm = reg("rdi")
            if read(strm + 32, 4) != AVAIL:
                return False
            idx = read(strm + 24, 8)
            ret = read(int(gdb.parse_and_eval("$rsp")), 8)
            _state["idx"] = idx
            _state["ret"] = strm
            emit("W388 PRE avail=%#x idx=%#x ret=%#x M=%#x M_minus_idx=%#x" %
                 (AVAIL, idx, ret, M, M - idx))
            base = ld_base(gdb.selected_inferior().pid)
            _state["base"] = base
            emit("W388 LD base=%s term_off=%#x term_addr=%s" %
                 ("%#x" % base if base else "UNKNOWN", TERM_OFF,
                  "%#x" % (base + TERM_OFF) if base else "UNKNOWN"))
            if base:
                TerminalBP(base + TERM_OFF)
            RetBP(ret)
        except Exception as e:
            emit("W388 INFLATE_ERROR %s" % e)
        return False


InflateBP("inflate")
end
run
