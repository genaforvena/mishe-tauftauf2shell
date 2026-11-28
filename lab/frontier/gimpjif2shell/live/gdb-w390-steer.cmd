# W390: read-only observer for the chain-fixed coherent fake link_map.
# Adds a check_match-accept breakpoint (ld.so file offset 0xa4d0, where the
# accepted ElfW(Sym)* is in rcx and the map is in rbx) to W389's terminal,
# l_used and GOT-store probes. Software breakpoints and read_memory only:
# no signal handler, hardware watchpoint, target memory or register write.
set pagination off
set confirm off
set print thread-events off
python
import gdb, os

LOG_PATH = os.environ.get("W337_LOG", "/tmp/w390-steer.log")
AVAIL = int(os.environ.get("W361_AVAIL", "0x8000000c"), 0)
TERM_OFF = int(os.environ.get("W389_TERM_OFF", "0xa33e"), 0)
M = int(os.environ.get("W389_M", "0x5555556a0050"), 0)
SPACING = int(os.environ.get("W389_SPACING", "0x600"), 0)
K = int(os.environ.get("W389_K", "0x30"), 0)
_log = open(LOG_PATH, "w", buffering=1)
_state = {"idx": None, "base": None, "ret": None, "chosen": 0,
          "returned": False, "name": None, "hash": None, "entries": 0,
          "matched": 0}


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


def in_map_band(addr):
    return M <= addr <= M + SPACING * K + 0x600


class EntryBP(gdb.Breakpoint):
    def __init__(self, addr):
        super(EntryBP, self).__init__("*%#x" % addr, internal=True)

    def stop(self):
        _state["entries"] += 1
        if _state["entries"] <= 48:
            name = None
            try:
                name = gdb.parse_and_eval("(char*)$rdi").string()
            except Exception:
                pass
            _state["name"] = name
            _state["hash"] = reg("rsi")
            emit("W390 ENTRY n=%d pc=%#x name=%s hash=%#x" %
                 (_state["entries"], reg("pc"), name, _state["hash"]))
        return False


class TerminalBP(gdb.Breakpoint):
    def __init__(self, addr):
        super(TerminalBP, self).__init__("*%#x" % addr, internal=True)

    def stop(self):
        rbx = reg("rbx")
        if in_map_band(rbx):
            _state["chosen"] += 1
            if _state["chosen"] <= 8 or _state["chosen"] % 20 == 0:
                emit("W390 TERM_CHOSEN n=%d pc=%#x rax=%#x rbx=%#x off=%#x "
                     "flag356=%#x returned=%s" %
                     (_state["chosen"], reg("pc"), reg("rax"), rbx,
                      rbx - _state["idx"], read(rbx + 0x356, 1),
                      _state["returned"]))
        return False


class MatchBP(gdb.Breakpoint):
    def __init__(self, addr):
        super(MatchBP, self).__init__("*%#x" % addr, internal=True)

    def stop(self):
        rbx, rcx = reg("rbx"), reg("rcx")
        if in_map_band(rbx) and M <= rcx <= M + SPACING * K + 0x800:
            _state["matched"] += 1
            if _state["matched"] <= 16:
                emit("W390 MATCH n=%d pc=%#x map=%#x sym=%#x st_name=%#x "
                     "st_info=%#x st_shndx=%#x st_value=%#x st_size=%#x "
                     "name=%s" %
                     (_state["matched"], reg("pc"), rbx, rcx,
                      read(rcx, 4), read(rcx + 4, 1), read(rcx + 6, 2),
                      read(rcx + 8, 8), read(rcx + 16, 8), _state["name"]))
        return False


class SinkBP(gdb.Breakpoint):
    def __init__(self, addr, label):
        super(SinkBP, self).__init__("*%#x" % addr, internal=True)
        self.label = label
        self.count = 0

    def stop(self):
        self.count += 1
        if self.label == "LUSED":
            r15 = reg("r15")
            emit("W390 LUSED n=%d pc=%#x r15=%#x chosen=%s before=%#x" %
                 (self.count, reg("pc"), r15, in_map_band(r15),
                  read(r15 + 0x414, 4)))
        else:
            r13, rax = reg("r13"), reg("rax")
            emit("W390 GOT n=%d pc=%#x rel_addr=%#x value=%#x "
                 "rel_chosen=%s value_chosen=%s" %
                 (self.count, reg("pc"), r13, rax,
                  in_map_band(r13), in_map_band(rax)))
        if self.count >= 32:
            self.delete()
        return False


class RetBP(gdb.Breakpoint):
    def __init__(self, addr):
        super(RetBP, self).__init__("*%#x" % addr, internal=True)

    def stop(self):
        _state["returned"] = True
        strm = _state["ret"]
        try:
            emit("W390 INFLATE_RETURN ret=%#x total_out=%#x next_out=%#x "
                 "chosen_hits=%d" %
                 (reg("rax"), read(strm + 40, 8), read(strm + 24, 8),
                  _state["chosen"]))
        except Exception as e:
            emit("W390 RETURN_ERROR %s" % e)
        self.delete()
        return False


class InflateBP(gdb.Breakpoint):
    def stop(self):
        try:
            strm = reg("rdi")
            if read(strm + 32, 4) != AVAIL:
                return False
            _state["idx"] = read(strm + 24, 8)
            _state["ret"] = strm
            emit("W390 PRE avail=%#x idx=%#x M=%#x band=%#x..%#x" %
                 (AVAIL, _state["idx"], M, M, M + SPACING * K + 0x600))
            base = ld_base(gdb.selected_inferior().pid)
            _state["base"] = base
            if not base:
                emit("W390 LD base=UNKNOWN")
                return False
            emit("W390 LD base=%#x term=%#x lused=%#x got=%#x match=%#x" %
                 (base, base + TERM_OFF, base + 0xb200, base + 0x11257,
                  base + 0xa4d0))
            EntryBP(base + 0xa220)
            TerminalBP(base + TERM_OFF)
            MatchBP(base + 0xa4d0)
            SinkBP(base + 0xb200, "LUSED")
            SinkBP(base + 0x11257, "GOT")
            RetBP(read(int(gdb.parse_and_eval("$rsp")), 8))
        except Exception as e:
            emit("W390 INFLATE_ERROR %s" % e)
        return False


InflateBP("inflate")
end
run
