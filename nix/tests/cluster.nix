# Two-node cluster at the budgets of the target machines.
#
# Hermetic (`dev = false`): the package is the flake's and the test ends after
# the baseline assertions. Dev loop (`dev = true`): the VMs run the binary that
# cargo built on the host, reach the internet, and stay up for kubectl and
# e2e.test on the host until `nix/tests/vm down`.
#
# `servers = 3` replicates the control plane: `server` starts it, `server2` and
# `server3` join it, each with a token `server` makes for it, and the agent
# joins through `server`.
{
  module,
  dev ? false,
  servers ? 1,
}:
{ pkgs, lib, ... }:
let
  replicated = servers > 1;
  joiners = map (n: "server${toString n}") (lib.range 2 servers);

  # nix/tests/vm knows these numbers.
  hostPorts = {
    api = {
      server = 16443;
      server2 = 16444;
      server3 = 16445;
    };
    ssh = {
      server = 16022;
      agent = 16023;
      server2 = 16024;
      server3 = 16025;
    };
  };
  apiForward = name: {
    from = "host";
    host.address = "127.0.0.1";
    host.port = hostPorts.api.${name};
    guest.port = 6443;
  };

  tokenText = "vmtest.0123456789abcdef";
  token = pkgs.writeText "vibernetes-test-token" tokenText;
  # The agent's token file also names the cluster's certificate authority, which
  # exists only once the server has run; the test script writes it.
  joinToken = "/run/vibernetes-join/token";
  # What a server joins the control plane with; a member makes one for each.
  memberToken = "/run/vibernetes-join/member-token";

  devBinDir = "/run/vibernetes-dev";
  devPackage = pkgs.runCommand "vibernetes-dev" { meta.mainProgram = "vibernetes"; } ''
    mkdir -p $out/bin
    ln -s ${devBinDir}/vibernetes $out/bin/vibernetes
  '';

  node =
    { config, ... }:
    {
      imports = [ module ];

      services.vibernetes = {
        enable = true;
        package = lib.mkIf dev devPackage;
        openFirewall = true;
      };
      services.openssh = lib.mkIf dev {
        enable = true;
        settings.PermitRootLogin = "prohibit-password";
      };

      virtualisation = {
        diskSize = 20480;
        # x86-64 baseline only, like the target thin client: no SSE4.2, no AVX.
        qemu.options = [ "-cpu qemu64" ];
        forwardPorts = lib.optional dev {
          from = "host";
          host.address = "127.0.0.1";
          host.port = hostPorts.ssh.${config.networking.hostName};
          guest.port = 22;
        };
        sharedDirectories = lib.optionalAttrs dev {
          vibernetes-dev = {
            source = ''"$VIBERNETES_DEV_BIN"'';
            target = devBinDir;
          };
        };
      };

      # The dev loop runs suites whose pods listen on arbitrary host ports;
      # V8S_FIREWALL=1 (impure) keeps the firewall of a real install on.
      networking.firewall.enable = !dev || builtins.getEnv "V8S_FIREWALL" == "1";

      environment.systemPackages = [
        pkgs.cri-tools
        pkgs.jq
        pkgs.nftables
      ];
      environment.etc."crictl.yaml".text = ''
        runtime-endpoint: unix:///run/containerd/containerd.sock
      '';
    };

  joiner =
    { config, nodes, ... }:
    {
      imports = [ node ];
      services.vibernetes = {
        role = "server";
        nodeIp = config.networking.primaryIPAddress;
        tlsSans = [
          "127.0.0.1"
          config.networking.hostName
        ];
        join = "${nodes.server.networking.primaryIPAddress}:6444";
        joinTokenFile = memberToken;
      };
      systemd.services.vibernetes.unitConfig.ConditionPathExists = memberToken;
      virtualisation = {
        cores = 1;
        memorySize = 1024;
        forwardPorts = lib.optional dev (apiForward config.networking.hostName);
      };
    };

  machines = lib.concatStringsSep ", " (
    [
      "server"
      "agent"
    ]
    ++ joiners
  );
in
{
  name = "vibernetes-cluster";
  globalTimeout = if dev then 7 * 24 * 3600 else 900;

  nodes.server =
    { config, ... }:
    {
      imports = [ node ];
      services.vibernetes = {
        role = "server";
        nodeIp = config.networking.primaryIPAddress;
        tlsSans = [
          "127.0.0.1"
          config.networking.hostName
        ];
        tokenFile = token;
        clusterInit = replicated;
      };
      # Four machines share the host: a replicated server gets half of what a
      # single one has.
      virtualisation = {
        cores = if replicated then 1 else 2;
        memorySize = if replicated then 1024 else 2048;
        forwardPorts = lib.optional dev (apiForward "server");
      };
    };

  imports = [ { nodes = lib.genAttrs joiners (_: joiner); } ];

  nodes.agent =
    { config, ... }:
    {
      imports = [ node ];
      services.vibernetes = {
        role = "agent";
        serverUrl = "https://server:6443";
        nodeIp = config.networking.primaryIPAddress;
        tokenFile = joinToken;
      };
      systemd.services.vibernetes.unitConfig.ConditionPathExists = joinToken;
      virtualisation = {
        cores = 1;
        memorySize = 1024;
      };
    };

  testScript = ''
    start_all()

    with subtest("agent is told the certificate authority of the cluster"):
        ca = "/var/lib/vibernetes/pki/server-ca.crt"
        server.wait_for_file(ca)
        pin = server.succeed(f"vibernetes token ca-hash --ca-file={ca}").strip()
        agent.wait_for_unit("multi-user.target")
        agent.succeed(
            "install -d -m 0700 ${dirOf joinToken}",
            f"(umask 077; echo '${tokenText} {pin}' > ${joinToken})",
            "systemctl start vibernetes.service",
        )

    machines = [${machines}]

    for joining in machines[2:]:
        with subtest(f"{joining.name} joins the control plane"):
            made = "vibernetes member token --data-dir=/var/lib/vibernetes | base64 -w0"
            member_token = server.wait_until_succeeds(made, timeout=300).strip()
            joining.wait_for_unit("multi-user.target")
            joining.succeed(
                "install -d -m 0700 ${dirOf memberToken}",
                f"(umask 077; echo {member_token} | base64 -d > ${memberToken})",
                "systemctl start vibernetes.service",
            )
            voting = "journalctl -u vibernetes.service | grep -q 'joined the cluster as a voting member'"
            joining.wait_until_succeeds(voting, timeout=600)

    for m in machines:
        m.wait_for_unit("containerd.service")
        m.wait_for_unit("multi-user.target")

        with subtest(f"{m.name}: baseline CPU under KVM"):
            flags = m.succeed("grep -m1 '^flags' /proc/cpuinfo").split()
            for flag in ("ssse3", "sse4_1", "sse4_2", "popcnt", "avx", "avx2"):
                assert flag not in flags, f"CPU flag {flag} is exposed"
            m.succeed("test $(systemd-detect-virt) = kvm")

        with subtest(f"{m.name}: kernel prerequisites"):
            m.succeed("test $(stat -fc %T /sys/fs/cgroup) = cgroup2fs")
            for mod in ("overlay", "nf_tables", "nf_conntrack", "nf_nat", "wireguard", "veth"):
                m.succeed(f"test -d /sys/module/{mod}")
            m.succeed("test $(sysctl -n net.ipv4.ip_forward) = 1")
            m.succeed("ip link add wg-probe type wireguard && ip link del wg-probe")
            m.succeed("nft add table inet probe && nft list table inet probe && nft delete table inet probe")

        with subtest(f"{m.name}: containerd with crun and CNI"):
            info = "crictl info"
            m.wait_until_succeeds(info, timeout=60)
            m.succeed(f"{info} | jq -e '.config.containerd.defaultRuntimeName == \"crun\"'")
            m.succeed(f"{info} | jq -e '.config.containerd.runtimes.crun.options.SystemdCgroup'")
            m.succeed(f"{info} | jq -e '.config.cni.confDir == \"/var/lib/vibernetes/cni/net.d\"'")
            m.succeed("test -d /var/lib/vibernetes/cni/net.d")
            for plugin in ("ptp", "host-local", "loopback", "bandwidth"):
                m.succeed(f"test -x ${pkgs.cni-plugins}/bin/{plugin}")

  ''
  # The dev loop boots whatever cargo built, also a binary that cannot run a role yet.
  + lib.optionalString (!dev) ''

    for m in machines:
        with subtest(f"{m.name}: vibernetes unit"):
            m.succeed("test $(systemctl show -P Result vibernetes.service) = success")
            m.succeed("test $(systemctl show -P ExecMainStatus vibernetes.service) = 0")
  ''
  + ''

    with subtest("nodes reach each other"):
        server.succeed("ping -c1 agent")
        agent.succeed("ping -c1 server")
  ''
  + lib.optionalString dev ''

    import os
    import pathlib
    import time

    state = pathlib.Path(os.environ["V8S_STATE"])
    for m in machines:
        m.succeed("install -D -m 0600 /tmp/shared/authorized_keys /root/.ssh/authorized_keys")
        m.wait_for_open_port(22)
        (state / f"boot-{m.name}.txt").write_text(m.succeed("systemd-analyze; free -m"))
    (state / "ready").touch()
    while not (state / "stop").exists():
        time.sleep(1)
  '';
}
