#!/usr/bin/env python3
"""Tests for vhost-net-off.py. They use a fake virsh and tc, so no VMs are touched.

Run as root (the script insists on it):  python3 -m unittest discover -s tests -v
"""
import json, os, re, shutil, signal, subprocess, sys, tempfile, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "vhost-net-off.py")

FAKE_VIRSH = r'''#!%(python)s
import json, os, re, shutil, struct, subprocess, sys, time
W = os.environ["FAKE"]
conf = json.load(open(W + "/conf.json"))
a = sys.argv[3:]                                  # skip: -c qemu:///system
open(W + "/calls", "a").write(json.dumps(a) + "\n")
def die(msg):
    sys.stderr.write("error: " + msg + "\n"); sys.exit(1)
def spawn(vm, xml, hold=None):
    """Start a 'QEMU process': a directory in the fake /proc."""
    pid = str(int(open(W + "/lastpid").read()) + 1)
    open(W + "/lastpid", "w").write(pid)
    fd = W + "/proc/" + pid + "/fd"
    os.makedirs(fd)
    exe = W + "/bin/qemu-" + pid
    open(exe, "w").write("#!/bin/sh\necho 'QEMU emulator version " + conf.get("qemu", {}).get(vm, "10.1.0") + " (qemu-kvm)'\n")
    os.chmod(exe, 0o755)
    os.symlink(exe, W + "/proc/" + pid + "/exe")
    names = re.findall(r"<interface.*?</interface>", xml, re.S)
    n = sum("type='virtio'" in i and "vhostuser" not in i and "name='qemu'" not in i for i in names)
    if vm in conf.get("sticky", []):
        n = 1
    for i in range(n):
        os.symlink("/dev/vhost-net", fd + "/" + str(40 + i))
    open(W + "/run/" + vm + ".pid", "w").write(pid)
    if hold:                                      # QEMU keeps the save file open
        subprocess.Popen(["sleep", "3"], stdin=open(hold), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
cmd = a[0]
if cmd == "help":
    print("save\n" + ("" if conf.get("old_libvirt") else "--image-format <string>\n--parallel-channels <number>"))
elif cmd == "list":
    if "--transient" in a:
        print("\n".join(conf.get("transient", [])))
    else:
        live = {f[:-4] for f in os.listdir(W + "/live")}
        print("\n".join(sorted({f[:-4] for f in os.listdir(W + "/stored")} | live if "--all" in a else live)))
elif cmd == "domstate":
    st = conf.get("state", {}).get(a[1], "running (booted)")
    if not os.path.exists(W + "/live/" + a[1] + ".xml"):
        st = "shut off (saved)"
    print(st if "--reason" in a else st.split(" (")[0])
elif cmd == "schedinfo":
    q = W + "/quota." + a[1]
    if "--set" in a:
        open(q, "w").write(a[-1].split("=")[1])
    print("Scheduler      : posix\nemulator_period: 100000\nemulator_quota : "
          + (open(q).read() if os.path.exists(q) else str(conf.get("quota", 100000))))
elif cmd == "dumpxml":
    vm = a[-1]
    inactive = "--inactive" in a and vm not in conf.get("transient", [])
    xml = open(W + ("/stored/" if inactive else "/live/") + vm + ".xml").read()
    sys.stdout.write(xml if "--security-info" in a else xml.replace(" passwd='secret'", ""))
elif cmd == "define":
    xml = open(a[1]).read()
    vm = re.search("<name>(.*?)<", xml).group(1)
    if vm in conf.get("define_fails", []):
        die("define refused")
    if vm not in conf.get("define_ignored", []):
        open(W + "/stored/" + vm + ".xml", "w").write(xml)
elif cmd == "save":
    vm, path = a[1], a[2]
    if vm in conf.get("refuse", []):
        die("Failed to save domain\nerror: Operation not supported: cannot migrate a domain with <hostdev>")
    if "sparse" in a and vm in conf.get("old_qemu", []):
        die("Failed to save domain\nerror: Operation not supported: save image format sparse is not supported by this QEMU binary")
    if vm in conf.get("save_breaks", []):
        os.remove(W + "/live/" + vm + ".xml")
        die("connection lost")
    old = open(W + "/live/" + vm + ".xml").read()
    new = open(a[a.index("--xml") + 1]).read() if "--xml" in a else old
    cards = lambda x: ["<driver" in i for i in re.findall(r"<interface.*?</interface>", x, re.S) if "type='virtio'" in i]
    if cards(new) != cards(old):                  # what libvirt really does
        die("unsupported configuration: Target device virtio options don't match the source")
    q = lambda x: re.findall(r"queues='(\d+)'", x)
    if q(new) != q(old):
        die("Target network card queues do not match source")
    shutil.copy(W + "/thp", W + "/thp.during")
    if conf.get("slow"):
        subprocess.call(["sleep", str(conf["slow"])])
    with open(path, "wb") as f:
        xml, cookie = new.encode() + b"\0", b"<cookie/>\0"
        size = len(xml + cookie) + (conf.get("room", 65536))
        f.write(b"LibvirtQemudSave" + struct.pack("=5I", conf.get("version", 2), size, 1, 6 if "sparse" in a else 0, len(xml))
                + bytes(56) + (xml + cookie).ljust(size, b"\0") + b"MEMORY" + os.urandom(8 << 20))
    os.remove(W + "/live/" + vm + ".xml")
    pid = open(W + "/run/" + vm + ".pid").read()
    open(W + "/saved." + vm, "w").write(pid)
    if conf.get("slow_exit"):
        subprocess.Popen(["sh", "-c", "sleep 1; rm -r " + W + "/proc/" + pid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        shutil.rmtree(W + "/proc/" + pid)
    os.remove(W + "/run/" + vm + ".pid")
elif cmd in ("restore", "save-image-dumpxml"):
    data = open(a[1], "rb").read()
    size, _, fmt, cookie = struct.unpack("=4I", data[20:36])
    xml = data[92:92 + cookie].rstrip(b"\0").decode()
    if data[:16] != b"LibvirtQemudSave" or data[92 + cookie:92 + size].rstrip(b"\0") != b"<cookie/>" or data[92 + size:98 + size] != b"MEMORY":
        die("save file is damaged")
    if cmd != "restore":
        print(xml if "--security-info" in a and not conf.get("edit_ignored") else xml.replace("name='qemu'/>", "/>"))
        sys.exit()
    vm, sparse = re.search("<name>(.*?)<", xml).group(1), fmt == 6
    n = len([c for c in open(W + "/calls") if json.loads(c)[0] == "restore"])
    if n <= conf.get("busy", 0):
        die("can't connect to virtlogd: Cannot open log file: 'x.log': Device or resource busy")
    if any(os.path.isdir(W + "/proc/" + p) and not os.path.exists(W + "/live/" + vm + ".xml") and p == open(W + "/saved." + vm).read() for p in os.listdir(W + "/proc")):
        die("Failed to get write lock")
    if vm in conf.get("restore_fails", []):
        die("restore broken")
    if ("--parallel-channels" in a) != sparse:
        die("save image was not made for parallel restore")
    open(W + "/live/" + vm + ".xml", "w").write(xml)
    spawn(vm, xml, a[1] if sparse else None)
    open(W + "/restored", "a").write(vm + "\n")
elif cmd == "_spawn":
    spawn(a[1], open(W + "/live/" + a[1] + ".xml").read())
else:
    die("unexpected command: " + " ".join(a))
'''

FAKE_TC = r'''#!%(python)s
import os, sys
W = os.environ["FAKE"]
vm = sys.argv[sys.argv.index("dev") + 1][4:]      # tap-<vm>
if sys.argv[1] != "qdisc":
    sys.exit()
restored = os.path.exists(W + "/restored") and vm in open(W + "/restored").read().split()
print("qdisc %s 0: root refcnt 2" % ("noqueue" if restored else "fq_codel"))
if vm == "limited" and not restored:
    print("qdisc htb 1: root refcnt 2 r2q 10 default 0x1\nqdisc ingress ffff: parent ffff:fff1 ----------------")
'''

IFACES = {
    "vhost": "<driver name='vhost' queues='4'/>",
    "none": "",
    "bare": "<driver queues='2' rx_queue_size='512'/>",
    "nested": "<driver name=\"vhost\" txmode='iothread'>\n        <host csum='off'/>\n      </driver>",
    "qemu": "<driver name='qemu' queues='4'/>",
}


def domain(name, mem_gib=1, drivers=("vhost",), model="virtio", itype="bridge", extra="", numa=""):
    nics = "".join(
        "    <interface type='%s'>\n      <mac address='52:54:00:00:00:%02x'/>\n      <source bridge='br0'/>\n"
        "      <target dev='tap-%s'/>\n      <model type='%s'/>\n%s    </interface>\n"
        % (itype, i, name, model, "      " + IFACES[d] + "\n" if IFACES[d] else "")
        for i, d in enumerate(drivers))
    return ("<domain type='kvm'>\n  <name>%s</name>\n  <memory dumpCore='off' unit='KiB'>%d</memory>\n%s"
            "  <cputune>\n    <emulator_quota>100000</emulator_quota>\n  </cputune>\n  <devices>\n"
            "    <disk type='file' device='disk'>\n      <driver name='qemu' type='qcow2'/>\n    </disk>\n%s"
            "    <graphics type='vnc' passwd='secret'/>\n%s  </devices>\n</domain>\n"
            % (name, int(mem_gib * 1048576), numa, nics, extra))


@unittest.skipUnless(os.geteuid() == 0, "needs root")
class Base(unittest.TestCase):
    def setUp(self, state_base="/dev/shm"):
        self.w = tempfile.mkdtemp(prefix="vhost-test-")
        self.state = tempfile.mkdtemp(prefix="vhost-test-", dir=state_base)
        for d in ("bin", "stored", "live", "run", "proc", "kvm", "backup"):
            os.mkdir(self.path(d))
        for name, text in (("virsh", FAKE_VIRSH), ("tc", FAKE_TC)):
            self.write("bin/" + name, text.replace("%(python)s", sys.executable))
            os.chmod(self.path("bin", name), 0o755)
        self.write("lastpid", "1000")
        self.write("calls", "")
        self.write("thp", "always defer defer+madvise [madvise] never")
        self.write("proc/cpuinfo", "vendor_id : GenuineIntel\nflags : fpu vmx\n")
        self.memory(64)
        self.conf()
        self.env = dict(os.environ, FAKE=self.w, PATH=self.path("bin") + ":" + os.environ["PATH"],
                        VHOST_STATE=self.state, VHOST_TC_RULES=self.path("tc-rules"), VHOST_LOG=self.path("log"), VHOST_MEMINFO=self.path("meminfo"),
                        VHOST_RUN_DIR=self.path("run"), VHOST_PROC=self.path("proc"), VHOST_THP=self.path("thp"),
                        VHOST_BACKUP=self.path("backup"), VHOST_KVM_STATS=self.path("kvm"))

    def tearDown(self):
        shutil.rmtree(self.w)
        shutil.rmtree(self.state)

    def path(self, *p):
        return os.path.join(self.w, *p)

    def read(self, p):
        with open(self.path(p), encoding="utf-8") as f:
            return f.read()

    def write(self, p, text):
        with open(self.path(p), "w", encoding="utf-8") as f:
            f.write(text)

    def conf(self, **kw):
        self.write("conf.json", json.dumps(kw))

    def memory(self, available, total=128):
        self.write("meminfo", "MemTotal: %d kB\nMemAvailable: %d kB\n" % (total << 20, available << 20))

    def vm(self, name, stored=None, running=True, **kw):
        self.write("stored/%s.xml" % name, domain(name, **dict(kw, **(stored or {}))))
        if running:
            self.write("live/%s.xml" % name, domain(name, **kw))
            subprocess.check_call([self.path("bin/virsh"), "-c", "x", "_spawn", name], env=self.env)

    def ready(self, name, **kw):
        """A running VM with vhost-net whose stored config was already changed."""
        self.vm(name, stored={"drivers": ("qemu",)}, **kw)

    def pid(self, name):
        return self.read("run/%s.pid" % name)

    def run_script(self, *args):
        r = subprocess.run([sys.executable, SCRIPT, *args], env=self.env, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, encoding="utf-8")
        self.assertNotIn("Traceback", r.stdout)
        return r.returncode, r.stdout

    def calls(self, cmd):
        return [c for c in map(json.loads, self.read("calls").splitlines()) if c[0] == cmd]


class StoredConfig(Base):
    def test_check_changes_nothing(self):
        self.vm("web", drivers=("vhost", "none"))
        before = self.read("stored/web.xml")
        rc, out = self.run_script("check")
        self.assertEqual(rc, 0)
        self.assertIn("    -      <driver name='vhost' queues='4'/>\n    +      <driver name='qemu' queues='4'/>\n", out)
        self.assertIn("1 to change", out)
        self.assertEqual(self.read("stored/web.xml"), before)
        self.assertEqual(self.calls("define"), [])

    def test_apply_handles_every_kind_of_driver_line(self):
        self.vm("web", drivers=("vhost", "none", "bare", "nested", "qemu"))
        old = self.read("stored/web.xml")
        rc, out = self.run_script("apply")
        new = self.read("stored/web.xml")
        self.assertEqual(rc, 0, out)
        nics = re.findall(r"<interface.*?</interface>", new, re.S)
        self.assertEqual([len(re.findall(r"name=['\"]qemu['\"]", n)) for n in nics], [1] * 5)
        self.assertNotIn("vhost", new)
        self.assertEqual(re.findall(r"queues='\d+'", old), re.findall(r"queues='\d+'", new))
        self.assertIn("rx_queue_size='512'", new)
        self.assertIn("<host csum='off'/>", new)
        self.assertIn("passwd='secret'", new)
        self.assertIn("<driver name='qemu' type='qcow2'/>", new)

    def test_apply_makes_a_private_backup_and_is_repeatable(self):
        self.vm("web")
        old = self.read("stored/web.xml")
        self.run_script("apply")
        folder, = os.listdir(self.path("backup"))
        backup = self.path("backup", folder, "web.xml")
        self.assertEqual(os.stat(backup).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(backup)).st_mode & 0o777, 0o700)
        with open(backup) as f:
            self.assertEqual(f.read(), old)
        rc, out = self.run_script("apply")
        self.assertIn("1 already fine", out)
        self.assertEqual(len(os.listdir(self.path("backup"))), 1)

    def test_other_network_cards_are_left_alone(self):
        self.vm("e1000", model="e1000", drivers=("none",))
        self.vm("dpdk", itype="vhostuser", drivers=("bare",))
        rc, out = self.run_script("apply")
        self.assertIn("0 changed, 2 already fine", out)

    def test_vms_that_are_off_are_changed_too(self):
        self.vm("off", running=False)
        self.run_script("apply")
        self.assertIn("name='qemu' queues", self.read("stored/off.xml"))

    def test_errors_do_not_stop_the_rest(self):
        for n in ("a", "b", "c", "d"):
            self.vm(n)
        self.conf(define_fails=["a"], define_ignored=["b"], transient=["c"])
        rc, out = self.run_script("apply")
        self.assertEqual(rc, 1)
        self.assertIn("[ERROR]     a: error: define refused", out)
        self.assertIn("[ERROR]     b: the change did not stick", out)
        self.assertIn("[ERROR]     c: is transient", out)
        self.assertIn("1 changed, 0 already fine, 3 failed", out)


class Status(Base):
    def test_status(self):
        self.vm("web")
        self.vm("db", drivers=("qemu",))
        self.vm("odd")
        os.remove(self.path("run/odd.pid"))
        exe = self.path("proc", self.pid("db"), "exe")
        os.remove(exe)
        os.symlink("/usr/bin/qemu (deleted)", exe)
        rc, out = self.run_script("status")
        self.assertEqual(rc, 1)
        self.assertIn("[vhost-net] web", out)
        self.assertIn("[old QEMU]  db", out)
        self.assertIn("[UNKNOWN]   odd", out)
        self.assertIn("1 with vhost-net, 1 without, 1 unknown", out)

    def test_all_clear(self):
        self.vm("db", drivers=("qemu",))
        rc, out = self.run_script("status")
        self.assertEqual((rc, out), (0, "\n0 with vhost-net, 1 without, 0 unknown\n"))


class Reload(Base):
    def shmem(self):
        with open("/proc/meminfo") as f:
            return next(int(l.split()[1]) >> 10 for l in f if l.startswith("Shmem:"))

    def test_needs_apply_first(self):
        self.vm("web")
        rc, out = self.run_script("reload", "web")
        self.assertEqual(rc, 1)
        self.assertIn("run apply first. VM not touched", out)
        self.assertEqual(self.calls("save"), [])

    def test_all_smallest_first(self):
        for n, g in (("big", 3), ("small", 1), ("mid", 2), ("off", 1)):
            self.vm(n, mem_gib=g, running=n != "off")
        self.run_script("apply")
        rc, out = self.run_script("reload", "--all", "--parallel=8")
        self.assertEqual(rc, 0, out)
        self.assertEqual([c[1] for c in self.calls("save")], ["small", "mid", "big"])
        self.assertEqual(out.count("[resumed]"), 3)
        for c in self.calls("save"):
            self.assertEqual(c[-4:], ["--image-format", "sparse", "--parallel-channels", "8"])
            self.assertIn("--running", c)
        self.assertEqual(os.listdir(self.state), [])
        self.assertEqual(self.read("thp.during"), "never")
        self.assertEqual(self.read("thp"), "madvise")
        self.assertEqual(self.read("quota.big"), "100000")
        self.assertEqual(self.run_script("status")[0], 0)

    def test_memory_is_freed_while_qemu_keeps_the_file_open(self):
        before = self.shmem()
        for n in "abcd":
            self.ready(n)
        self.run_script("reload", "--all", "--parallel=8")
        self.assertLess(self.shmem() - before, 8)       # 4 files of 8 MiB, still open

    def test_old_libvirt_uses_one_channel(self):
        self.ready("web")
        self.conf(old_libvirt=True)
        rc, out = self.run_script("reload", "web", "--parallel=8")
        self.assertEqual(rc, 0, out)
        self.assertIn("channels 1)", out)
        self.assertNotIn("sparse", self.calls("save")[0])

    def test_vm_on_an_old_qemu_falls_back_to_one_channel(self):
        self.ready("old")
        self.ready("new", mem_gib=2)
        self.conf(old_qemu=["old"])
        rc, out = self.run_script("reload", "--all", "--parallel=8")
        self.assertEqual(rc, 0, out)
        self.assertEqual(["sparse" in c for c in self.calls("save")], [True, False, True])
        self.assertIn("channels 1)", out)
        self.assertIn("channels 8)", out)

    def test_refused_vm_keeps_running_and_the_rest_continues(self):
        for i, n in enumerate(("a", "b", "c")):
            self.ready(n, mem_gib=i + 1)
        self.conf(refuse=["b"])
        rc, out = self.run_script("reload", "--all", "--parallel=8")
        self.assertEqual(rc, 1)
        self.assertIn("[REFUSED]   b: could not be saved, but it is still running", out)
        self.assertEqual(out.count("[resumed]"), 2)
        self.assertEqual(self.read("quota.b"), "100000")

    def test_stops_after_three_refusals_in_a_row(self):
        for i, n in enumerate("abcde"):
            self.ready(n, mem_gib=i + 1)
        self.conf(refuse=list("abcd"))
        rc, out = self.run_script("reload", "--all")
        self.assertEqual(rc, 1)
        self.assertIn("three VMs in a row", out)
        self.assertEqual(self.calls("save")[-1][1], "c")
        self.assertEqual(self.read("thp"), "madvise")

    def test_stops_when_a_save_breaks_halfway(self):
        self.ready("a")
        self.ready("b", mem_gib=2)
        self.conf(save_breaks=["a"])
        rc, out = self.run_script("reload", "--all")
        self.assertEqual(rc, 1)
        self.assertIn("[FAILED]    a: save failed", out)
        self.assertEqual(self.calls("save")[-1][1], "a")

    def test_failed_restore_keeps_the_memory_and_explains(self):
        self.ready("a")
        self.ready("b", mem_gib=2)
        self.conf(restore_fails=["a"])
        rc, out = self.run_script("reload", "--all", "--parallel=8")
        path = os.path.join(self.state, "a.save")
        self.assertEqual(rc, 1)
        self.assertTrue(os.path.exists(path))
        self.assertIn("virsh restore %s --running" % path, out)
        self.assertIn("do not unmount it and do not reboot the host", out)
        self.assertIn("emulator_quota=100000", out)
        self.assertEqual(len(self.calls("save")), 1)
        self.assertEqual(self.read("thp"), "madvise")
        self.conf()
        rc, out = self.run_script("reload", "b", "a")    # never overwrite that file
        self.assertEqual([c[1] for c in self.calls("save")], ["a", "b"])

    def test_never_overwrites_an_older_save_file(self):
        self.ready("web")
        path = os.path.join(self.state, "web.save")
        with open(path, "w") as f:
            f.write("memory of a VM")
        rc, out = self.run_script("reload", "web")
        self.assertEqual(rc, 1)
        self.assertIn("already exists, find out why first", out)
        self.assertEqual(self.calls("save"), [])
        with open(path) as f:
            self.assertEqual(f.read(), "memory of a VM")

    def test_console_password_survives(self):
        self.ready("web")
        self.run_script("reload", "web")
        self.assertIn("passwd='secret'", self.read("live/web.xml"))

    def test_still_vhost_after_reload_is_an_error(self):
        self.ready("web")
        self.conf(sticky=["web"])
        rc, out = self.run_script("reload", "web")
        self.assertEqual(rc, 1)
        self.assertIn("resumed, but still uses vhost-net", out)

    def test_paused_vm_stays_paused(self):
        self.ready("web")
        self.conf(state={"web": "paused (user)"})
        rc, out = self.run_script("reload", "web")
        self.assertEqual(rc, 0, out)
        self.assertIn("[converted]", out)
        self.assertIn("still paused", out)
        self.assertIn("--paused", self.calls("save")[0])
        self.assertIn("--paused", self.calls("restore")[0])

    def test_vms_in_trouble_or_not_ours_are_skipped(self):
        for n in ("io", "temp", "numa"):
            self.ready(n, numa="  <numatune>\n    <memory mode='strict' nodeset='0'/>\n  </numatune>\n" if n == "numa" else "")
        self.conf(state={"io": "paused (I/O error)"}, transient=["temp"])
        rc, out = self.run_script("reload", "io", "temp", "numa")
        self.assertEqual(rc, 1)
        self.assertIn("state is 'paused (I/O error)'", out)
        self.assertIn("temp: is transient", out)
        self.assertIn("numa: is tied to a NUMA node", out)
        self.assertEqual(self.calls("save"), [])

    def test_nested_vms_on_amd_only(self):
        self.ready("lab")
        self.ready("web", mem_gib=2)
        for n, runs in (("lab", "7"), ("web", "0")):
            os.mkdir(self.path("kvm", self.pid(n) + "-12"))
            self.write("kvm/%s-12/nested_run" % self.pid(n), runs + "\n")
        intel = self.read("proc/cpuinfo")
        self.write("proc/cpuinfo", "vendor_id : AuthenticAMD\nflags\t\t: fpu svm npt\n")
        rc, out = self.run_script("reload", "--all")
        self.assertIn("lab: has run its own VMs", out)
        self.assertEqual([c[1] for c in self.calls("save")], ["web"])
        self.write("proc/cpuinfo", intel)
        rc, out = self.run_script("reload", "lab")
        self.assertEqual(rc, 0, out)

    def test_hard_limit_uses_one_channel(self):
        self.ready("web", extra="    <!-- --><hard_limit unit='KiB'>9</hard_limit>\n")
        rc, out = self.run_script("reload", "web", "--parallel=8")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("sparse", self.calls("save")[0])

    def test_memory_checks(self):
        self.ready("web", mem_gib=2)
        self.memory(available=8)                         # needs 2 x 1.1 + 5% of 128 GiB
        rc, out = self.run_script("reload", "web")
        self.assertIn("not enough free host memory (needs 8.6 GiB)", out)
        self.memory(available=9)
        rc, out = self.run_script("reload", "web", "--min-free=10")
        self.assertIn("Stopped before web: less than 10 GiB", out)
        self.assertEqual(self.calls("save"), [])
        self.assertEqual(self.run_script("reload", "web")[0], 0)

    def test_not_enough_room_for_the_file(self):
        self.ready("huge", mem_gib=1 << 30)
        rc, out = self.run_script("reload", "huge")
        self.assertIn("not enough space", out)

    def test_max_and_continue(self):
        for i, n in enumerate("abc"):
            self.ready(n, mem_gib=i + 1)
        rc, out = self.run_script("reload", "--all", "--max=2")
        self.assertEqual(rc, 0)
        self.assertIn("Run again to continue with c", out)
        rc, out = self.run_script("reload", "--all", "--max=2")
        self.assertEqual([c[1] for c in self.calls("save")], ["a", "b", "c"])

    def test_older_qemu_process_never_saves_in_parallel(self):
        """QEMU 9.0.0 wipes the configuration in the save file, so the VM could not be restored."""
        self.conf(qemu={"a": "9.0.0", "b": "8.2.0", "c": "9.1.0", "d": "10.0.3", "e": "11.1.3", "f": "?"})
        for i, vm in enumerate("abcdef"):
            self.ready(vm, mem_gib=1 + i)
        rc, out = self.run_script("reload", "--all", "--parallel=8")
        self.assertEqual(rc, 0, out)
        self.assertEqual([(c[1], "sparse" in c) for c in self.calls("save")],
                         [("a", False), ("b", False), ("c", True), ("d", True), ("e", True), ("f", False)])
        self.assertIn("a still runs an older QEMU", out)

    def test_card_without_driver_element(self):
        """Libvirt refuses to add a <driver> element, so the save file has to be changed."""
        self.vm("web", drivers=("none", "vhost", "none"), stored={"drivers": ("qemu", "qemu", "qemu")})
        rc, out = self.run_script("reload", "web", "--parallel=8")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("--xml", self.calls("save")[0])
        self.assertIn("sparse", self.calls("save")[0])
        after, no_driver = self.read("live/web.xml"), lambda x: re.sub(r" *<driver name='(qemu|vhost)'[^>]*/>\n", "", x)
        self.assertEqual(after.count("<driver name='qemu'/>"), 2)
        self.assertEqual(after.count("<driver name='qemu' queues='4'/>"), 1)
        self.assertEqual(no_driver(after), no_driver(domain("web", drivers=("none", "vhost", "none"))))
        self.assertIn("passwd='secret'", self.read("live/web.xml"))
        self.assertEqual(os.listdir(self.state), [])

    def test_save_file_that_cannot_be_changed_is_put_back(self):
        for conf in ({"room": 3}, {"version": 3}, {"edit_ignored": 1}):
            self.conf(**conf)
            self.vm("web", drivers=("none",), stored={"drivers": ("qemu",)})
            rc, out = self.run_script("reload", "web")
            self.assertEqual(rc, 1)
            self.assertIn("could not change the save file", out)
            self.assertIn("resumed, but still uses vhost-net", out)
            self.assertEqual(self.read("live/web.xml"), domain("web", drivers=("none",)))
            self.assertEqual(os.listdir(self.state), [])

    def test_restore_waits_for_the_old_process(self):
        self.ready("web")
        self.conf(slow_exit=1, busy=2)
        rc, out = self.run_script("reload", "web")
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(self.calls("restore")), 3)

    def test_reserve(self):
        if not self.state.startswith("/dev/shm"):
            self.skipTest("only when saving to RAM")
        self.ready("web", mem_gib=2)
        self.memory(available=8, total=500)
        self.assertIn("not enough free host memory (needs 27.2 GiB)", self.run_script("reload", "web")[1])
        self.assertIn("(needs 9.2 GiB)", self.run_script("reload", "web", "--reserve=7")[1])
        self.assertEqual(self.run_script("reload", "web", "--reserve=5")[0], 0)

    def test_outdated_and_force(self):
        self.vm("new", drivers=("qemu",))
        self.vm("old", drivers=("qemu",), mem_gib=2)
        exe = self.path("proc", self.pid("old"), "exe")
        os.remove(exe)
        os.symlink("/usr/bin/qemu (deleted)", exe)
        self.run_script("reload", "--all")
        self.assertEqual(self.calls("save"), [])
        rc, out = self.run_script("reload", "--all", "--outdated")
        self.assertEqual([c[1] for c in self.calls("save")], ["old"])
        self.run_script("reload", "--all", "--outdated")
        self.assertEqual(len(self.calls("save")), 1)
        self.run_script("reload", "new", "--force")
        self.assertEqual([c[1] for c in self.calls("save")], ["old", "new"])

    def test_unlimited_or_high_quota_is_not_touched(self):
        self.ready("web")
        self.conf(quota=17592186044415)
        self.run_script("reload", "web", "--parallel=8")
        self.assertFalse(any("--set" in c for c in self.calls("schedinfo")))

    def test_warns_when_traffic_shaping_is_lost(self):
        self.ready("limited")
        self.ready("db", mem_gib=2)
        rc, out = self.run_script("reload", "--all", "--ignore-tc")
        self.assertEqual(rc, 0, out)
        self.assertIn("[WARNING]   limited: traffic shaping is gone (htb, ingress)", out)
        self.assertEqual(out.count("[WARNING]"), 1)

    def test_stops_when_traffic_shaping_is_lost(self):
        self.ready("limited")
        self.ready("db", mem_gib=2)
        rc, out = self.run_script("reload", "--all")
        self.assertEqual(rc, 1)
        self.assertIn("[resumed]   limited", out)
        self.assertIn("--ignore-tc", out)
        self.assertEqual([c[1] for c in self.calls("save")], ["limited"])
        self.assertEqual(self.read("thp"), "madvise")
        rules = self.read("tc-rules")
        self.assertIn("== limited tap-limited ", rules)
        self.assertIn("qdisc htb 1: root", rules)
        rc, out = self.run_script("reload", "--all")     # no shaping on db, so this continues
        self.assertEqual([c[1] for c in self.calls("save")], ["limited", "db"])

    def test_names_that_are_not_ascii(self):
        self.ready("caf\u00e9")
        self.env.update(LANG="C", LC_ALL="C")
        rc, out = self.run_script("reload", "--all")
        self.assertEqual(rc, 0, out)

    def interrupted(self, sig):
        for i, n in enumerate("ab"):
            self.ready(n, mem_gib=i + 1)
        self.conf(slow=2)
        with open(self.path("out"), "w") as f:
            p = subprocess.Popen([sys.executable, SCRIPT, "reload", "--all"], env=self.env, stdout=f, stderr=f)
        deadline = time.time() + 20
        while not self.calls("save") and time.time() < deadline:
            time.sleep(0.05)
        p.send_signal(sig)
        self.assertEqual(p.wait(30), 1)
        out = self.read("out")
        self.assertIn("[resumed]   a", out)
        self.assertIn("Stopped on request before b", out)
        self.assertEqual(os.listdir(self.state), [])
        self.assertEqual(self.read("thp"), "madvise")

    def test_ctrl_c_finishes_the_current_vm(self):
        self.interrupted(signal.SIGINT)

    def test_lost_ssh_session_finishes_the_current_vm(self):
        self.interrupted(signal.SIGHUP)

    def test_lost_terminal_does_not_interrupt(self):
        for i, n in enumerate("ab"):
            self.ready(n, mem_gib=i + 1)
        r, w = os.pipe()
        os.close(r)                                      # nobody reads the output
        p = subprocess.Popen([sys.executable, SCRIPT, "reload", "--all"], env=self.env, stdout=w, stderr=w)
        os.close(w)
        p.wait(30)
        self.assertEqual(self.read("restored").split(), ["a", "b"])
        self.assertIn("[resumed]   b", self.read("log"))


class ReloadToDisk(Reload):
    """The same tests with the memory saved to a normal directory."""
    def setUp(self):
        Base.setUp(self, "/var/tmp")

    def test_memory_checks(self):
        self.ready("web", mem_gib=2)
        self.memory(available=1)                         # does not matter when saving to disk
        rc, out = self.run_script("reload", "web")
        self.assertIn("Saving memory to disk", out)
        self.assertEqual(rc, 0, out)

    def test_failed_restore_keeps_the_memory_and_explains(self):
        self.ready("a")
        self.conf(restore_fails=["a"])
        rc, out = self.run_script("reload", "a")
        self.assertTrue(os.path.exists(os.path.join(self.state, "a.save")))
        self.assertNotIn("That file is in RAM", out)

    def test_vms_in_trouble_or_not_ours_are_skipped(self):
        self.ready("numa", numa="  <numatune>\n    <memory mode='strict' nodeset='0'/>\n  </numatune>\n")
        self.assertEqual(self.run_script("reload", "numa")[0], 0)

    def test_hard_limit_uses_one_channel(self):
        self.ready("web", extra="    <!-- --><hard_limit unit='KiB'>9</hard_limit>\n")
        rc, out = self.run_script("reload", "web", "--parallel=8")
        self.assertIn("sparse", self.calls("save")[0])


class Input(Base):
    def test_bad_input_shows_the_help(self):
        for args in ("", "foo", "status web", "apply --all", "reload", "reload --all web", "reload --all --force",
                     "reload --parallel=0 web", "reload --parallel=33 web", "reload --max web", "reload --nope web"):
            rc, out = self.run_script(*args.split())
            self.assertEqual(rc, 1, args)
            self.assertIn("vhost-net-off.py status", out, args)
        self.assertEqual(self.read("calls"), "")


if __name__ == "__main__":
    unittest.main()
