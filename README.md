# kvm-vhost-net-off

Turn off vhost-net for running KVM VMs, without rebooting the guest.

This is a temporary protection against [CVE-2026-137688](https://access.redhat.com/security/cve/CVE-2026-137688), a VM escape through QEMU and vhost-net. The script is made for KVM hosts that are managed by libvirt.

It does two things:

1. It changes the stored configuration of your VMs, so that virtio network cards use `<driver name='qemu'/>`.
2. It saves the memory of a running VM and restores it in a new QEMU process with that setting. The guest pauses for a few seconds and then carries on, with the same uptime.

**[Read the full article first](https://my.host/blog/cve-2026-137688-protect-kvm-vms-without-a-reboot/).** It explains how this works, how long the pause is and what can go wrong.

> [!WARNING]
> This is a mitigation, not a patch, and it comes without any warranty. If a restore fails, the VM is off until you fix the cause or start it cold. Make sure you have working backups, and start with a VM you can afford to lose.

## Requirements

- A KVM host managed by libvirt, root access and Python 3.6 or later. There are no other dependencies.
- Libvirt 11.2 and QEMU 9.1 or later for the shortest pause. Older versions use one channel instead of eight, which is slower. What counts is the QEMU that the VM is running in, which can be older than the one you have installed. The script checks this for each VM.
- Free host memory: 1.1 times the memory of the VM, plus the larger of 4 GB or 5% of the host's memory (change that part with `--reserve`). You can save to disk instead, but then the pause is much longer.

Proxmox VE does not use libvirt, so this script does not work there. Version 9 already has a fixed package.

> [!IMPORTANT]
> Does the help text of your copy not mention `--reserve`? Then get the new version. Older versions of this script could lose the memory of a VM that still runs in QEMU 9.0.0 or 9.0.1, and then that VM has to be started cold.

## Usage

```sh
curl -fLO https://raw.githubusercontent.com/mijnhost/kvm-vhost-net-off/main/vhost-net-off.py
chmod 700 vhost-net-off.py

./vhost-net-off.py status     # which running VMs still use vhost-net?
./vhost-net-off.py check      # show what would change
./vhost-net-off.py apply      # back up and change the stored configuration
```

Mount a RAM disk for the save files. Make it at least 1.1 times as large as your largest VM:

```sh
mkdir -p /var/lib/libvirt/vhost-reload
mount -t tmpfs -o size=40G,mode=0700,noswap tmpfs /var/lib/libvirt/vhost-reload
restorecon /var/lib/libvirt/vhost-reload     # only on systems with SELinux
```

The `noswap` option needs Linux 6.4 or later. Leave it out on older kernels.

Reload one test VM, check it, and then do the rest in small groups:

```sh
./vhost-net-off.py reload testvm
./vhost-net-off.py reload --all --max=5 --min-free=60
```

### Options for reload

| Option | What it does |
| --- | --- |
| `--max=N` | Stop after N VMs. Run it again to continue. |
| `--min-free=G` | Stop when less than G GiB of host memory is available. |
| `--parallel=N` | Number of channels for saving and loading (default 8, 1 = off). |
| `--reserve=G` | Memory that must stay free on the host while a VM is reloaded (default 5%, at least 4 GiB). |
| `--keep-thp` | Do not touch `transparent_hugepage/defrag` during the reload. |
| `--ignore-tc` | Continue when a VM loses traffic shaping that was set with `tc`. |
| `--outdated` | Also reload VMs that still run the QEMU from before an update. |
| `--force` | Reload the VMs you name, even if there is no reason to. |

### After a QEMU update

Once your distribution has a patched QEMU, you can move running VMs to it in the same way:

```sh
./vhost-net-off.py status                    # also shows VMs from before the update
./vhost-net-off.py reload --all --outdated --max=5 --min-free=60
```

## Do not use it for

- **A VM that may have been used for an attack.** Isolate it, keep its memory and disk, and examine the host.
- **VMs managed by a cluster or cloud platform** (Pacemaker, OpenStack, CloudStack, oVirt), unless you turn on maintenance mode first. The platform could start a second copy on the same disk.

The script leaves these VMs alone and tells you why:

- VMs that libvirt refuses to save, for example because of a passthrough device or a running backup.
- VMs on an AMD host that have run VMs of their own. [Saving those is not safe](https://docs.kernel.org/virt/kvm/x86/running-nested-guests.html).
- VMs that are tied to a NUMA node, when you save to RAM.
- Transient VMs, VMs with an I/O error, and VMs that do not fit in memory.

## Check your speed limits

A reloaded VM gets a new network device on the host. Libvirt puts back what it manages itself, but **traffic shaping that something else set with `tc` is gone**. Many control panels limit the speed of a VM this way, and only do so when the VM starts.

The script writes the old rules to `/root/vhost-net-off-tc.txt` before each reload. It stops after the first VM that loses its shaping, so that you can find out how to put it back. Use `--ignore-tc` to continue anyway. It does not restore the rules itself, because every setup is different.

Firewall rules that refer to the name of a network device need a check too.

## If a restore fails

The VM is off, but its memory is still in the save file. Do not reboot the host and do not unmount the RAM disk. Fix the cause and try again:

```sh
virsh restore /var/lib/libvirt/vhost-reload/myvm.save --running
```

If that does not work, start the VM cold with `virsh start myvm`. Then delete the save file and never use it again: the disk has changed in the meantime.

The log is in `/root/vhost-net-off.log`. Backups of the old configuration are in `/root/vhost-backup-*`.

## Tests

The tests use a fake `virsh`, so they do not touch any VM:

```sh
sudo python3 -m unittest discover -s tests
```

## License

[MIT](LICENSE)
