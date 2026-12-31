#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Turn off vhost-net for KVM guests managed by libvirt (CVE-2026-137688).

  vhost-net-off.py status                which running VMs still use vhost-net?
  vhost-net-off.py check  [vm ...]       show what would change, changes nothing
  vhost-net-off.py apply  [vm ...]       back up and change the stored config
  vhost-net-off.py reload vm [vm ...]    pause a VM, save its memory, resume it
                                         in a new QEMU process without vhost-net
  vhost-net-off.py reload --all          all active VMs, smallest first

Options for reload:
  --max=N         stop after N VMs, run again to continue
  --min-free=G    stop when less than G GiB of host memory is available
  --reserve=G     memory that must stay free on the host while a VM is reloaded
                  (default 5% of the host's memory, at least 4 GiB)
  --parallel=N    channels for saving and loading (default 8, 1 = off)
  --keep-thp      do not touch transparent_hugepage/defrag during the reload
  --ignore-tc     continue when a VM loses traffic shaping that was set with tc
  --outdated      also reload VMs that still run the QEMU from before an update
  --force         reload the VMs you name, even if there is no reason to

Memory is saved in /var/lib/libvirt/vhost-reload. Mount a tmpfs there to use RAM.
Log: /root/vhost-net-off.log. Old tc rules: /root/vhost-net-off-tc.txt. Without VM names, check and apply cover all VMs.
No warranty. Test on a VM you can afford to lose.
"""
import difflib, glob, os, re, signal, struct, subprocess, sys, tempfile, time

ENV = os.environ.get
RUN_DIR = ENV("VHOST_RUN_DIR", "/run/libvirt/qemu")
PROC = ENV("VHOST_PROC", "/proc")
KVM_STATS = ENV("VHOST_KVM_STATS", "/sys/kernel/debug/kvm")
BACKUP_ROOT = ENV("VHOST_BACKUP", "/root")
STATE_DIR = ENV("VHOST_STATE", "/var/lib/libvirt/vhost-reload")
LOG = ENV("VHOST_LOG", "/root/vhost-net-off.log")
TC_RULES = ENV("VHOST_TC_RULES", "/root/vhost-net-off-tc.txt")
THP = ENV("VHOST_THP", "/sys/kernel/mm/transparent_hugepage/defrag")
MEMINFO = ENV("VHOST_MEMINFO", "/proc/meminfo")
GIB = 2 ** 30
STOP = []

IFACE = re.compile(r"<interface\b.*?</interface>", re.S)
SKIP = re.compile(r"<interface\b[^>]*\btype=['\"](vhostuser|vdpa|hostdev)['\"]")
MODEL = re.compile(r"([ \t]*)<model\b[^>]*\btype=['\"]virtio(?:-transitional|-non-transitional)?['\"][^>]*/>")
DRIVER = re.compile(r"<driver\b[^>]*>")
NAME = re.compile(r"\bname=(['\"])[^'\"]*\1")
NUMA = re.compile(r"<mem(?:ory|node)\b[^>]*\bmode=['\"](?:strict|restrictive)['\"]")


def run(*cmd):
    """Run a command in its own session: Ctrl-C or a lost terminal cannot interrupt it."""
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          encoding="utf-8", errors="replace", env=dict(os.environ, LC_ALL="C"),
                          start_new_session=True)


def virsh(*args):
    r = run("virsh", "-c", "qemu:///system", *args)
    if r.returncode:
        raise RuntimeError(" ".join(r.stderr.split()) or "virsh returned an error")
    return r.stdout


def names(*args):
    return [v for v in virsh("list", "--name", *args).split("\n") if v.strip()]


def say(msg):
    """Log and print. A lost terminal must never interrupt a reload."""
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%F %T ") + msg.strip("\n") + "\n")
    except OSError:
        pass
    try:
        print(msg, flush=True)
    except OSError:
        sys.stdout = open(os.devnull, "w")


def fix_iface(m):
    block = m.group(0)
    model = MODEL.search(block)
    if SKIP.match(block) or not model:
        return block
    drv = DRIVER.search(block)
    if not drv:
        return block[:model.end()] + "\n" + model.group(1) + "<driver name='qemu'/>" + block[model.end():]
    tag = drv.group(0)
    if NAME.search(tag):
        tag = NAME.sub("name='qemu'", tag, count=1)
    else:
        tag = tag.replace("<driver", "<driver name='qemu'", 1)
    return block[:drv.start()] + tag + block[drv.end():]


def fix(xml):
    return IFACE.sub(fix_iface, xml)


def qemu_pid(vm):
    with open(f"{RUN_DIR}/{vm}.pid") as f:
        return int(f.read())


def vhost_fds(vm):
    """Number of /dev/vhost-net handles the running QEMU process has open."""
    fds, n = f"{PROC}/{qemu_pid(vm)}/fd", 0
    for x in os.listdir(fds):
        try:
            n += os.readlink(f"{fds}/{x}").startswith("/dev/vhost-net")
        except FileNotFoundError:
            pass
    return n


def outdated(vm):
    """Was the QEMU program replaced by an update after this VM started?"""
    return os.readlink(f"{PROC}/{qemu_pid(vm)}/exe").endswith(" (deleted)")


def qemu_version(vm):
    """The QEMU this VM runs in, which can be older than the one that is installed now."""
    try:
        m = re.search(r"version (\d+)\.(\d+)", run(f"{PROC}/{qemu_pid(vm)}/exe", "--version").stdout)
    except (OSError, ValueError):
        m = None
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def nested_on_amd(vm):
    """Has this VM run VMs of its own on an AMD host? Then it is not safe to save, see
    https://docs.kernel.org/virt/kvm/x86/running-nested-guests.html"""
    try:
        with open(f"{PROC}/cpuinfo") as f:
            if not re.search(r"^flags\s*:.*\bsvm\b", f.read(), re.M):
                return False
        for path in glob.glob(f"{KVM_STATS}/{qemu_pid(vm)}-*/nested_run"):
            with open(path) as f:
                if int(f.read()):
                    return True
    except (OSError, ValueError):
        pass
    return False


def shaping(vm, keep=False):
    """Traffic shaping (tc) on the host side of each network card."""
    found = []
    for iface in IFACE.findall(virsh("dumpxml", vm)):
        dev = re.search(r"<target dev=['\"]([^'\"]+)", iface)
        try:
            out = run("tc", "qdisc", "show", "dev", dev.group(1)).stdout if dev else ""
            kinds = set(re.findall(r"^qdisc (\S+)", out, re.M)) - {"noqueue", "mq", "pfifo_fast", "fq_codel", "fq"}
            if kinds and keep:  # the rules disappear with the device, so write them down first
                rules = [out] + [run("tc", *x.split(), "dev", dev.group(1), *y.split()).stdout for x, y in
                                 (("class show", ""), ("filter show", ""), ("filter show", "parent ffff:"))]
                with open(TC_RULES, "a", encoding="utf-8") as f:
                    f.write(time.strftime(f"== {vm} {dev.group(1)} %F %T\n") + "".join(rules) + "\n")
        except FileNotFoundError:  # tc is not installed
            kinds = set()
        found.append(kinds)
    return found


def status():
    on = off = unknown = old = 0
    for vm in sorted(names()):
        try:
            n = vhost_fds(vm)
        except (OSError, ValueError) as e:
            unknown += 1
            print(f"[UNKNOWN]   {vm}: {e}")
            continue
        if n:
            on += 1
            print(f"[vhost-net] {vm}: reload, or stop and start")
        else:
            off += 1
        try:
            if outdated(vm):
                old += 1
                print(f"[old QEMU]  {vm}: started before the last QEMU update")
        except (OSError, ValueError):
            pass
    print(f"\n{on} with vhost-net, {off} without, {unknown} unknown")
    if old:
        print(f"{old} started before the last QEMU update")
    return 1 if on or unknown else 0


def change(vms, apply):
    backup, done, same, bad = None, 0, 0, 0
    transient = names("--transient")
    for vm in vms or names("--all"):
        try:
            if vm in transient:
                raise RuntimeError("is transient, so it has no stored config. Change it in the tool that manages it")
            # --security-info: without it, define would drop VNC/SPICE passwords
            old = virsh("dumpxml", "--inactive", "--security-info", vm)
            new = fix(old)
            if new == old:
                same += 1
                print(f"[ok]        {vm}: nothing to change")
                continue
            if not apply:
                done += 1
                print(f"[check]     {vm}")
                for l in difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=0):
                    if l[0] in "+-" and l[:3] not in ("+++", "---"):
                        print("   ", l)
                continue
            if backup is None:
                backup = tempfile.mkdtemp(prefix=time.strftime("vhost-backup-%Y%m%d-%H%M%S-"), dir=BACKUP_ROOT)
            with open(os.path.join(backup, vm + ".xml"), "w", encoding="utf-8") as f:
                os.fchmod(f.fileno(), 0o600)
                f.write(old)
            with tempfile.NamedTemporaryFile("w", suffix=".xml", encoding="utf-8") as f:
                f.write(new)
                f.flush()
                virsh("define", f.name)
            now = virsh("dumpxml", "--inactive", "--security-info", vm)
            if fix(now) != now:
                raise RuntimeError("the change did not stick")
            done += 1
            print(f"[changed]   {vm}: active after a reload, or a full stop and start")
        except (RuntimeError, OSError, ValueError) as e:
            bad += 1
            print(f"[ERROR]     {vm}: {e}")
    print(f"\n{done} {'changed' if apply else 'to change'}, {same} already fine, {bad} failed")
    if backup:
        print(f"Backup: {backup}")
    return 1 if bad else 0


def meminfo(key):
    with open(MEMINFO) as f:
        return next(int(l.split()[1]) * 1024 for l in f if l.startswith(key + ":"))


def guest_mem(xml):
    m = re.search(r"<memory\b[^>]*\bunit='KiB'>(\d+)<", xml)
    if not m:
        raise RuntimeError("memory size not found")
    return int(m.group(1)) * 1024


def on_tmpfs(path):
    path, best = os.path.realpath(path), ("", "")
    with open("/proc/self/mounts") as f:
        for l in f:
            mnt, typ = l.split()[1:3]
            if (path == mnt or path.startswith(mnt.rstrip("/") + "/")) and len(mnt) >= len(best[0]):
                best = (mnt, typ)
    return best[1] in ("tmpfs", "ramfs")


def thp_off():
    """Do not let the kernel stall on memory compaction while loading."""
    try:
        with open(THP) as f:
            old = re.search(r"\[(\S+)\]", f.read()).group(1)
        if old not in ("always", "madvise", "defer+madvise"):
            return None
        with open(THP, "w") as f:
            f.write("never")
        say(f"transparent_hugepage/defrag: {old} -> never (temporary)")
        return old
    except (OSError, AttributeError) as e:
        say(f"Could not change transparent_hugepage/defrag ({e}), reloads may take longer")
        return None


def thp_restore(old):
    if not old:
        return
    try:
        with open(THP, "w") as f:
            f.write(old)
        say(f"transparent_hugepage/defrag is back on {old}")
    except OSError as e:
        say(f"[WARNING]   transparent_hugepage/defrag not restored: {e}. Run: echo {old} > {THP}")


def raise_quota(vm, channels):
    """A CPU limit on the emulator threads would slow down parallel channels."""
    try:
        info = dict(re.findall(r"^(\w+)\s*:\s*(-?\d+)\s*$", virsh("schedinfo", vm, "--live"), re.M))
        old, new = int(info["emulator_quota"]), (channels + 4) * int(info["emulator_period"])
        if old <= 0 or old >= new:
            return None
        virsh("schedinfo", vm, "--live", "--set", f"emulator_quota={new}")
        return old, new
    except (RuntimeError, KeyError, ValueError):
        return None


def restore_quota(vm, quota):
    if not quota:
        return True
    try:
        virsh("schedinfo", vm, "--live", "--set", f"emulator_quota={quota[0]}")
        return True
    except RuntimeError as e:
        say(f"[WARNING]   {vm}: CPU limit not restored: {e}\n"
            f"            Run: virsh schedinfo {vm} --live --set emulator_quota={quota[0]}")
        return False


def reload_all(vms, opt):
    # Ctrl-C, kill or a lost SSH session: finish the current VM first
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda *_: STOP.append(1))
    channels = opt["--parallel"]
    if channels > 1 and "--parallel-channels" not in virsh("help", "save"):
        say("This libvirt cannot save in parallel, continuing with one channel (slower)")
        channels = 1
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    say(f"Saving memory to {'RAM (tmpfs)' if on_tmpfs(STATE_DIR) else 'disk'}: {STATE_DIR}")
    if vms == ["--all"]:
        vms = sorted(names(), key=lambda v: guest_mem(virsh("dumpxml", v)))
    old = None if opt["--keep-thp"] else thp_off()
    skipped = done = refused = 0
    try:
        for vm in vms:
            if STOP:
                say(f"Stopped on request before {vm}. Run again to continue.")
                return 1
            if opt["--max"] and done >= opt["--max"]:
                say(f"Stopped after {done} VMs (--max). Run again to continue with {vm}.")
                return 0
            if opt["--min-free"] and meminfo("MemAvailable") < opt["--min-free"] * GIB:
                say(f"Stopped before {vm}: less than {opt['--min-free']} GiB of memory available.")
                return 1
            result = reload_vm(vm, channels, opt)
            if result == "failed":
                return 1
            if result == "shaping":
                say("Stopped: the next VMs would lose their traffic shaping too. Find out how to put it back,\n"
                    "or use --ignore-tc to continue without it.")
                return 1
            done += result == "done"
            skipped += result in ("skipped", "refused")
            refused = {"refused": refused + 1, "done": 0}.get(result, refused)
            if refused == 3:
                say("Stopped: three VMs in a row could not be saved. Find out why first.")
                return 1
        if skipped:
            say(f"\n{skipped} skipped")
        return 1 if skipped else 0
    finally:
        thp_restore(old)


def edit_saved(path):
    """Change the VM configuration inside a save file. Returns the old first part of the file.

    Libvirt refuses to add a <driver> element to a network card that has none, although it does not
    change anything for the guest. That goes for save --xml, restore --xml and save-image-define.
    The layout is that of qemu_saveimage.c: a header, the configuration and a cookie in a block with
    64 KiB to spare, and then the memory, which does not move."""
    with open(path, "r+b") as f:
        head = f.read(92)
        magic, version, length, _, _, cookie_at = struct.unpack("=16s5I", head[:36])
        if magic != b"LibvirtQemudSave" or version != 2 or not cookie_at < length < 64 << 20:
            raise RuntimeError("unknown save file format")
        block = f.read(length)
        new = fix(block.split(b"\0")[0].decode("utf-8")).encode("utf-8") + b"\0"
        cookie = block[cookie_at:].split(b"\0")[0] + b"\0" if cookie_at else b""
        if len(block) != length or len(new + cookie) > length:
            raise RuntimeError("no room for the new configuration")
        f.seek(0)
        f.write(head[:32] + struct.pack("=I", len(new) if cookie_at else 0) + head[36:]
                + (new + cookie).ljust(length, b"\0"))
    return head + block


def restore(vm, state, mode, par, pid):
    """Large VMs can need a while to exit after the save. Until then, their log file and disks are in use."""
    end = time.time() + 180
    while os.path.exists(f"{PROC}/{pid}") and time.time() < end:
        time.sleep(0.1)
    while True:
        try:
            return virsh("restore", state, mode, *par)
        except RuntimeError as e:  # refused before anything was started, so the save file is still good
            if "resource busy" not in str(e) or time.time() > end:
                raise
            time.sleep(1)


def reload_vm(vm, channels, opt):
    state = os.path.join(STATE_DIR, vm + ".save")
    ram = on_tmpfs(STATE_DIR)
    # Phase 1: checks only, the VM keeps running
    try:
        st = " ".join(virsh("domstate", vm, "--reason").split())
        if os.path.exists(state):
            raise RuntimeError(f"{state} already exists, find out why first")
        if not (opt["--force"] or vhost_fds(vm) or (opt["--outdated"] and outdated(vm))):
            say(f"[ok]        {vm}: nothing to do")
            return "ok"
        # A VM that was paused on purpose stays paused. An I/O error needs a human.
        paused = st == "paused (user)"
        if not paused and not st.startswith("running"):
            raise RuntimeError(f"state is '{st}', find out why first")
        if vm in names("--transient"):
            raise RuntimeError("is transient, use the tool that manages it")
        if nested_on_amd(vm):
            raise RuntimeError("has run its own VMs, which makes it unsafe to save on AMD. Stop and start it instead")
        stored = virsh("dumpxml", "--inactive", "--security-info", vm)
        if fix(stored) != stored:
            raise RuntimeError("stored config not changed yet, run apply first")
        live = virsh("dumpxml", "--migratable", "--security-info", vm)
        mem = guest_mem(live)
        fs = os.statvfs(STATE_DIR)
        if fs.f_bavail * fs.f_frsize < mem * 1.1:
            raise RuntimeError(f"not enough space in {STATE_DIR} (needs {mem * 1.1 / GIB:.1f} GiB)")
        if ram:
            need = mem * 1.1 + (opt["--reserve"] * GIB or max(4 * GIB, meminfo("MemTotal") * 0.05))
            if meminfo("MemAvailable") < need:
                raise RuntimeError(f"not enough free host memory (needs {need / GIB:.1f} GiB)")
            if NUMA.search(live):
                raise RuntimeError("is tied to a NUMA node, and only the memory of the whole host is checked. "
                                   "Save it to disk, or stop and start it")
            if "<hard_limit" in live:
                channels = 1  # with parallel channels, the file would count towards the VM's own limit
        # QEMU 9.0.0 and 9.0.1 wipe the VM configuration in the file when they save in parallel,
        # and then it cannot be restored. Fixed in 9.0.2, but stay on the safe side.
        if channels > 1 and qemu_version(vm) < (9, 1):
            say(f"            {vm} still runs an older QEMU, saving with one channel (slower)")
            channels = 1
        pid = qemu_pid(vm)
        # Without a <driver> element, the configuration can only be changed in the save file
        edit = any(MODEL.search(x) and not DRIVER.search(x) and not SKIP.match(x) for x in IFACE.findall(live))
        before = shaping(vm, keep=True)
    except (RuntimeError, OSError, ValueError) as e:
        say(f"[SKIPPED]   {vm}: {e}. VM not touched.")
        return "skipped"

    # Phase 2: from here on, the VM is paused
    mode = "--paused" if paused else "--running"
    par = ["--parallel-channels", str(channels)] if channels > 1 else []
    quota = raise_quota(vm, channels) if par else None
    xml = fix(live)
    if quota:
        xml = re.sub(r"<emulator_quota>-?\d+<", f"<emulator_quota>{quota[1]}<", xml)
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".xml", encoding="utf-8") as f:
            f.write(xml)
            f.flush()
            save = ["save", vm, state, mode] + ([] if edit else ["--xml", f.name])
            t0 = time.time()
            try:
                virsh(*save, *(["--image-format", "sparse"] + par if par else []))
            except RuntimeError as e:
                # Refused before the pause: this VM still runs a QEMU without support for it
                if not par or "not supported by this QEMU" not in str(e):
                    raise
                par, channels, t0 = [], 1, time.time()
                virsh(*save)
            t1 = time.time()
    except (RuntimeError, OSError) as e:
        restore_quota(vm, quota)
        try:
            back = virsh("domstate", vm).split() == st.split()[:1]
        except RuntimeError:
            back = False
        if back:
            say(f"[REFUSED]   {vm}: could not be saved, but it is still {st.split()[0]}: {e}\n"
                f"            Fix the cause and try again, or stop and start it.")
            return "refused"
        say(f"[FAILED]    {vm}: save failed: {e}\n            Check: virsh domstate {vm}")
        return "failed"
    if edit:
        old = None
        try:
            old = edit_saved(state)
            saved = virsh("save-image-dumpxml", state, "--security-info")
            if fix(saved) != saved:
                raise RuntimeError("the change did not take effect")
        except (RuntimeError, OSError, ValueError, struct.error) as e:
            say(f"            {vm}: could not change the save file ({e}), so it resumes with vhost-net")
            if old:
                with open(state, "r+b") as f:
                    f.write(old)
    try:
        restore(vm, state, mode, par, pid)
    except RuntimeError as e:
        say(f"[FAILED]    {vm}: restore failed: {e}")
        say(f"            The VM is now OFF. Its memory is still in {state}")
        if ram:
            say("            That file is in RAM: do not unmount it and do not reboot the host.")
        say(f"            Try again: virsh restore {state} {mode}")
        if quota:
            say(f"            Then: virsh schedinfo {vm} --live --set emulator_quota={quota[0]}")
        say(f"            Cold boot: virsh start {vm}. After that, NEVER use {state} again.")
        return "failed"
    t2 = time.time()
    quota_ok = restore_quota(vm, quota)
    size = os.stat(state).st_blocks * 512 / GIB
    # Never restore this file twice. Empty it first: with parallel channels QEMU keeps
    # it open, so deleting alone would not free the memory until the VM stops.
    os.truncate(state, 0)
    os.unlink(state)
    try:
        left = vhost_fds(vm)
        lost = [", ".join(sorted(b - a)) for b, a in zip(before, shaping(vm)) if b - a]
    except (RuntimeError, OSError, ValueError) as e:
        say(f"[UNKNOWN]   {vm}: resumed, but could not be checked: {e}")
        return "failed"
    if left:
        say(f"[FAILED]    {vm}: resumed, but still uses vhost-net")
        return "failed"
    say(f"{'[converted]' if paused else '[resumed]  '} {vm}: {t2 - t0:.1f} s"
        f"{', still paused' if paused else ' pause'}"
        f" (save {t1 - t0:.1f}, load {t2 - t1:.1f}, {size:.1f} GiB, channels {channels})")
    if lost:
        say(f"[WARNING]   {vm}: traffic shaping is gone ({'; '.join(lost)}). It was set outside libvirt.\n"
            f"            The old rules are in {TC_RULES}")
        if quota_ok and not opt["--ignore-tc"]:
            return "shaping"
    return "done" if quota_ok else "failed"


def main():
    # Old Python versions with LANG=C cannot print every VM name
    sys.stdout = open(sys.stdout.fileno(), "w", encoding="utf-8", errors="replace", closefd=False)
    cmd, args = (sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else ("", [])
    opt = {"--parallel": min(8, os.cpu_count() or 1), "--max": 0, "--min-free": 0, "--reserve": 0,
           "--keep-thp": False, "--ignore-tc": False, "--outdated": False, "--force": False}
    vms = []
    for x in args:
        k, eq, v = x.partition("=")
        if cmd == "reload" and k in ("--parallel", "--max", "--min-free", "--reserve") and v.isdigit() and int(v) > 0:
            opt[k] = int(v)
        elif cmd == "reload" and x in ("--keep-thp", "--ignore-tc", "--outdated", "--force"):
            opt[x] = True
        elif not x.startswith("-") or (cmd == "reload" and x == "--all"):
            vms.append(x)
        else:
            sys.exit(__doc__)
    if (cmd not in ("status", "check", "apply", "reload") or (cmd == "status" and vms) or opt["--parallel"] > 32
            or (cmd == "reload" and (not vms or ("--all" in vms and (len(vms) > 1 or opt["--force"]))))):
        sys.exit(__doc__)
    if os.geteuid():
        sys.exit("Run this as root.")
    try:
        if cmd == "status":
            return status()
        if cmd == "reload":
            return reload_all(vms, opt)
        return change(vms, cmd == "apply")
    except (RuntimeError, OSError) as e:
        return f"ERROR: {e}"


if __name__ == "__main__":
    sys.exit(main())
