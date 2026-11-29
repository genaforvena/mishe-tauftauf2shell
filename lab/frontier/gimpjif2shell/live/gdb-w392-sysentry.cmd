# W391: read-only observer for the W390 chosen-address store.
# Reuses W390's pinned inflate/entry/match/GOT/LUSED software breakpoints and
# adds a stop-event dump of the argument registers at the chosen-address fault.
# No target memory or register write, no signal forwarding change.
set pagination off
set confirm off
set print thread-events off
python
import gdb, os

LOG_PATH = os.environ.get("W337_LOG", "/tmp/w391-args.log")
AVAIL = int(os.environ.get("W361_AVAIL", "0x8000000c"), 0)
TERM_OFF = int(os.environ.get("W389_TERM_OFF", "0xa33e"), 0)
M = int(os.environ.get("W389_M", "0x5555556a0050"), 0)
SPACING = int(os.environ.get("W389_SPACING", "0x600"), 0)
K = int(os.environ.get("W389_K", "0x30"), 0)
_log = open(LOG_PATH, "w", buffering=1)
_state = {"idx": None, "base": None, "entries": 0, "matched": 0}


def emit(msg):
    text = str(msg)
    print(text)
    _log.write(text + "\n")


def reg(name):
    return int(gdb.parse_and_eval("$" + name))


def read(addr, size):
    return int.from_bytes(gdb.selected_inferior().read_memory(addr, size).tobytes(), "little")



def zstate(tag, strm=None):
    try:
        if strm is None:
            strm = _state.get("strm")
        state = _state.get("state") or read(strm + 56, 8)
        _state["state"] = state
        emit("W391 %s ZSTATE strm=%#x state=%#x state_from_idx=%#x" %
             (tag, strm, state,
              state - _state["idx"] if _state.get("idx") else -1))
        for off in (0x38, 0x3c, 0x40, 0x44, 0x48):
            field = state + off
            try:
                value = read(field, 8 if off in (0x38, 0x48) else 4)
            except Exception as e:
                value = "READ_FAILED %s" % e
            emit("W391 %s ZFIELD +%#x addr=%#x from_idx=%#x value=%s" %
                 (tag, off, field,
                  field - _state["idx"] if _state.get("idx") else -1,
                  value))
    except Exception as e:
        emit("W391 %s ZSTATE_ERROR %s" % (tag, e))

def maps(pid):
    with open("/proc/%d/maps" % pid) as f:
        return [line.split() for line in f if len(line.split()) >= 5]


def where(addr):
    for p in maps(gdb.selected_inferior().pid):
        lo, hi = (int(x, 16) for x in p[0].split("-"))
        if lo <= addr < hi:
            return "%s %s %s" % (p[1], p[-1], p[-2] if len(p) >= 6 else "")
    return "unmapped"


def bytes_at(addr, n=48):
    try:
        raw = gdb.selected_inferior().read_memory(addr, n).tobytes()
        return raw.hex()
    except Exception as e:
        return "READ_FAILED %s" % e


def on_stop(ev):
    if not isinstance(ev, gdb.SignalEvent) or ev.stop_signal != "SIGSEGV":
        return
    pid = gdb.selected_inferior().pid
    emit("W391 SIGNAL pc=%#x map=%s pid=%d" % (reg("pc"), where(reg("pc")), pid))
    for name in ("rdi", "rsi", "rdx", "rsp"):
        v = reg(name)
        emit("W391 ARG %s=%#x map=%s" % (name, v, where(v)))
    for name in ("rdi", "rsi"):
        v = reg(name)
        emit("W391 BYTES %s %s" % (name, bytes_at(v)))
    emit("W391 STACK %s" % bytes_at(reg("rsp"), 64))
    zstate("FAULT")
    try:
        emit("W392 BT\n" + gdb.execute("bt 14", to_string=True))
    except Exception as e:
        emit("W392 BT_ERROR %s" % e)
    if _state.get("idx"):
        for off in (0x70f20, 0x70f28, 0x70f30, 0x70f34, 0x70f38, 0x70f3c, 0x70f40):
            emit("W392 PLAIN idx+%#x %s" % (off, bytes_at(_state["idx"] + off, 24)))
    sp = reg("rsp")
    raw = gdb.selected_inferior().read_memory(sp, 512).tobytes()
    for i in range(0, 512, 8):
        v = int.from_bytes(raw[i:i+8], "little")
        m = where(v)
        if "libz" in m or "ld-linux" in m or "file-gif-load" in m:
            emit("W392 STACKRET +%#x %#x %s" % (i, v, m))
    for name in ("system", "puts", "memcpy"):
        try:
            emit("W391 SYM %s=%s" % (name, gdb.parse_and_eval("&" + name)))
        except Exception as e:
            emit("W391 SYM %s FAILED %s" % (name, e))


class EntryBP(gdb.Breakpoint):
    def __init__(self, addr):
        super(EntryBP, self).__init__("*%#x" % addr, internal=True)

    def stop(self):
        _state["entries"] += 1
        if _state["entries"] <= 8:
            try:
                name = gdb.parse_and_eval("(char*)$rdi").string()
            except Exception:
                name = None
            emit("W391 ENTRY n=%d name=%s hash=%#x" %
                 (_state["entries"], name, reg("rsi")))
        return False


class MatchBP(gdb.Breakpoint):
    def __init__(self, addr):
        super(MatchBP, self).__init__("*%#x" % addr, internal=True)

    def stop(self):
        rbx, rcx = reg("rbx"), reg("rcx")
        if M <= rbx <= M + SPACING * K + 0x600:
            _state["matched"] += 1
            emit("W391 MATCH n=%d map=%#x sym=%#x st_value=%#x name=%s" %
                 (_state["matched"], rbx, rcx, read(rcx + 8, 8),
                  _state.get("name")))
        return False


class SinkBP(gdb.Breakpoint):
    def __init__(self, addr, label):
        super(SinkBP, self).__init__("*%#x" % addr, internal=True)
        self.label = label
        self.count = 0

    def stop(self):
        self.count += 1
        if self.label == "LUSED":
            emit("W391 LUSED n=%d r15=%#x" % (self.count, reg("r15")))
        else:
            emit("W391 GOT n=%d rel_addr=%#x value=%#x chosen=%s" %
                 (self.count, reg("r13"), reg("rax"),
                  M <= reg("rax") <= M + SPACING * K + 0x800))
        return False


class SystemBP(gdb.Breakpoint):
    def __init__(self, addr):
        super(SystemBP, self).__init__("*%#x" % addr, internal=True)
        self.n = 0

    def stop(self):
        self.n += 1
        if self.n > 4:
            return False
        emit("W392 SYS n=%d rdi=%#x rsi=%#x rdx=%#x" %
             (self.n, reg("rdi"), reg("rsi"), reg("rdx")))
        emit("W392 SYSBYTES rdi %s" % bytes_at(reg("rdi"), 64))
        try:
            emit("W392 SYSBT\n" + gdb.execute("bt 7", to_string=True))
        except Exception as e:
            emit("W392 SYSBT_ERROR %s" % e)
        return False
class InflateBP(gdb.Breakpoint):
    def stop(self):
        try:
            strm = reg("rdi")
            if read(strm + 32, 4) != AVAIL:
                return False
            _state["idx"] = read(strm + 24, 8)
            emit("W391 PRE idx=%#x M=%#x" % (_state["idx"], M))
            _state["strm"] = strm
            zstate("PRE", strm)
            base = None
            for p in maps(gdb.selected_inferior().pid):
                if len(p) >= 6 and p[-1].endswith("ld-linux-x86-64.so.2") \
                        and p[1] == "r--p":
                    base = int(p[0].split("-")[0], 16)
                    break
            if base is None:
                emit("W391 LD base=UNKNOWN")
                return False
            _state["base"] = base
            emit("W391 LD base=%#x" % base)
            EntryBP(base + 0xa220)
            MatchBP(base + 0xa4d0)
            SinkBP(base + 0xb200, "LUSED")
            SinkBP(base + 0x11257, "GOT")
            try:
                SystemBP(int(gdb.parse_and_eval("&system")))
            except Exception as e:
                emit("W392 SYSBP_FAILED %s" % e)
            for name in ("system", "puts", "memcpy"):
                try:
                    emit("W391 SYM %s=%s" % (name, gdb.parse_and_eval("&" + name)))
                except Exception as e:
                    emit("W391 SYM %s FAILED %s" % (name, e))
        except Exception as e:
            emit("W391 INFLATE_ERROR %s" % e)
        return False


gdb.events.stop.connect(on_stop)
InflateBP("inflate")
end
run
