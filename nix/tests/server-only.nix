# A control plane without a node: that the server does all it has to under the
# limits of nix/module.nix, on a machine without a container runtime.
{ module }:
{ pkgs, ... }:
{
  name = "vibernetes-server-only";
  globalTimeout = 600;

  nodes.machine =
    { config, ... }:
    {
      imports = [ module ];
      services.vibernetes = {
        enable = true;
        role = "server";
        disableAgent = true;
        nodeIp = config.networking.primaryIPAddress;
        openFirewall = true;
        snapshots.directory = "/var/backup/vibernetes";
        snapshots.schedule = "* * * * *";
        slice.enable = true;
      };
      systemd.tmpfiles.rules = [ "d /var/backup/vibernetes 0700 root root -" ];
      environment.systemPackages = [ pkgs.kubectl ];
      environment.variables.KUBECONFIG = "/var/lib/vibernetes/admin.kubeconfig";
      virtualisation = {
        cores = 1;
        memorySize = 1024;
        qemu.options = [ "-cpu qemu64" ];
      };
    };

  testScript = ''
    unit = "vibernetes.service"

    machine.wait_for_unit(unit)

    with subtest("the API serves and keeps what it is given"):
        machine.succeed("kubectl get --raw /readyz")
        machine.succeed("kubectl create configmap kept --from-literal=k=v")
        machine.succeed(f"systemctl restart {unit}")
        machine.succeed("test $(kubectl get configmap kept -o jsonpath={.data.k}) = v")

    with subtest("controllers run"):
        machine.wait_until_succeeds("kubectl -n default get serviceaccount default", timeout=120)

    with subtest("no node, no container runtime"):
        assert machine.succeed("kubectl get nodes -o name").strip() == ""
        machine.fail("systemctl cat containerd.service")

    with subtest("snapshots are written, on request and on schedule"):
        machine.succeed("vibernetes snapshot save /root/snapshot")
        machine.wait_until_succeeds("test -n \"$(ls /var/backup/vibernetes)\"", timeout=120)

    with subtest("the unit has the rights it needs and no others"):
        pid = machine.succeed(f"systemctl show -P MainPID {unit}").strip()
        status = machine.succeed(f"cat /proc/{pid}/status")
        fields = dict(line.split(":\t", 1) for line in status.splitlines() if ":\t" in line)
        # CAP_NET_BIND_SERVICE is number 10.
        for held in ("CapPrm", "CapEff", "CapBnd"):
            assert int(fields[held], 16) == 1 << 10, f"{held} is {fields[held]}"
        machine.fail(f"ls -l /proc/{pid}/fd | grep /dev/kmsg")
        assert fields["NoNewPrivs"].strip() == "1"
        assert fields["Seccomp"].strip() == "2"
        inside = f"nsenter --target {pid} --mount"
        machine.fail(f"{inside} touch /etc/probe")
        machine.succeed(f"{inside} touch /var/lib/vibernetes/probe")
        machine.succeed(f"grep -q vibernetes.slice /proc/{pid}/cgroup")
        print(machine.succeed(f"systemd-analyze security --no-pager {unit}"))

    with subtest("nothing was refused that the server asked for"):
        machine.fail(f"journalctl -u {unit} | grep -iE 'operation not permitted|read-only file system'")
  '';
}
