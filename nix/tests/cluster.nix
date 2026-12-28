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
#
# `agentSystem = "aarch64-linux"` makes the agent a machine of that system,
# emulated without KVM.
{
  module,
  dev ? false,
  servers ? 1,
  agentSystem ? null,
}:
{ pkgs, lib, ... }:
let
  replicated = servers > 1;
  emulated = agentSystem != null;
  # The server offers the agent disks over iSCSI, for nix/tests/node-check.
  storageNetwork = dev && !replicated && !emulated;
  joiners = map (n: "server${toString n}") (lib.range 2 servers);

  # The machines of `dev` have the firewall off, since the suites that run on them
  # have pods listen on arbitrary host ports. V8S_FIREWALL (impure) turns it on,
  # as an install has it, with the backend it names: iptables or nftables.
  firewall = if dev then builtins.getEnv "V8S_FIREWALL" else "iptables";
  # What nix/tests/firewall-check switches the machines to: a port more is open, and
  # only the nodes and the host reach the cluster, but for two node ports.
  rebuilt = {
    networking.firewall.allowedTCPPorts = [ 8099 ];
    services.vibernetes = {
      openFirewallFrom = [
        "192.168.1.0/29"
        "10.0.2.0/24"
      ];
      publicNodePorts = {
        tcp = [ 30069 ];
        udp = [ 30078 ];
      };
    };
  };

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

  tokenText = "vmtest.q7x2m9k4w8r5t1zp";
  # The agent's token file also names the cluster's certificate authority, which
  # exists only once the server has run; the test script writes it.
  # On the disk, so that a machine that boots again joins again.
  joinToken = "/var/lib/vibernetes-join/token";
  # What a server joins the control plane with; a member makes one for each.
  memberToken = "/run/vibernetes-join/member-token";

  devBinDir = "/run/vibernetes-dev";
  # A link to what `nix/tests/vm` puts into the shared directory.
  devPackage =
    binary:
    pkgs.runCommand "vibernetes-dev" { meta.mainProgram = "vibernetes"; } ''
      mkdir -p $out/bin
      ln -s ${devBinDir}/${binary} $out/bin/vibernetes
    '';

  # Hermetic machines reach no registry: what their pods run comes with them.
  image = pkgs.dockerTools.buildImage {
    name = "localhost/probe";
    tag = "1";
    copyToRoot = [ pkgs.pkgsStatic.busybox ];
  };
  pause = pkgs.dockerTools.buildImage {
    name = "localhost/pause";
    tag = "1";
    config.Entrypoint = [ (lib.getExe' pkgs.kubernetes.pause "pause") ];
  };
  registryPassword = "probe:secret";
  # A pod on every node, with the volumes a node mounts and owns for it.
  probe = pkgs.writeText "probe.json" (
    builtins.toJSON {
      apiVersion = "apps/v1";
      kind = "DaemonSet";
      metadata.name = "probe";
      spec = {
        selector.matchLabels.app = "probe";
        template = {
          metadata.labels.app = "probe";
          spec = {
            tolerations = [ { operator = "Exists"; } ];
            securityContext = {
              runAsUser = 1000;
              fsGroup = 2000;
            };
            containers = [
              {
                name = "probe";
                image = "localhost/probe:1";
                command = [
                  "/bin/httpd"
                  "-f"
                  "-p"
                  "8080"
                  "-h"
                  "/memory"
                ];
                lifecycle.postStart.exec.command = [
                  "/bin/sh"
                  "-c"
                  "echo ok >/memory/index.html && echo ok >/disk/file && test -s /var/run/secrets/kubernetes.io/serviceaccount/token"
                ];
                readinessProbe.httpGet = {
                  path = "/index.html";
                  port = 8080;
                };
                volumeMounts = [
                  {
                    name = "memory";
                    mountPath = "/memory";
                  }
                  {
                    name = "disk";
                    mountPath = "/disk";
                  }
                ];
              }
            ];
            volumes = [
              {
                name = "memory";
                emptyDir = {
                  medium = "Memory";
                  sizeLimit = "1Mi";
                };
              }
              {
                name = "disk";
                emptyDir = { };
              }
            ];
          };
        };
      };
    }
  );

  early = pkgs.writeText "early.json" (
    builtins.toJSON {
      apiVersion = "v1";
      kind = "Pod";
      metadata.name = "early";
      spec = {
        nodeName = "agent";
        containers = [
          {
            name = "early";
            image = "localhost/probe:1";
            imagePullPolicy = "Never";
            command = [
              "/bin/httpd"
              "-f"
              "-p"
              "8080"
            ];
          }
        ];
      };
    }
  );

  # Objects in one stream, the second of a kind that nothing defines.
  stream = pkgs.writeText "stream.yaml" (
    lib.concatMapStringsSep "\n---\n" builtins.toJSON [
      {
        apiVersion = "v1";
        kind = "ConfigMap";
        metadata.name = "before";
      }
      {
        apiVersion = "example.org/v1";
        kind = "Unknown";
        metadata.name = "unknown";
      }
      {
        apiVersion = "v1";
        kind = "ConfigMap";
        metadata.name = "after";
      }
      {
        apiVersion = "networking.k8s.io/v1";
        kind = "NetworkPolicy";
        metadata.name = "after";
        spec.podSelector.matchLabels.app = "none";
      }
    ]
  );

  hermetic = {
    services.vibernetes = {
      preloadImages = [
        image
        pause
      ];
      registries."mirrored.example.org".mirrors = [
        {
          url = "https://mirror.example.org";
          credentialsFile = "/run/registry-password";
        }
      ];
    };
    systemd.tmpfiles.rules = [ "f /run/registry-password 0400 root root - ${registryPassword}" ];
    virtualisation.containerd.settings.plugins."io.containerd.cri.v1.images".pinned_images.sandbox =
      "localhost/pause:1";
    environment.systemPackages = [ pkgs.kubectl ];
  };

  node =
    { config, pkgs, ... }:
    {
      imports = [ module ] ++ lib.optional (!dev) hermetic;

      services.vibernetes = {
        enable = true;
        package = lib.mkIf dev (lib.mkDefault (devPackage "vibernetes"));
        openFirewall = true;
      };
      services.openssh = lib.mkIf dev {
        enable = true;
        settings.PermitRootLogin = "prohibit-password";
      };

      virtualisation = {
        diskSize = 20480;
        # An empty disk for nix/tests/csi-check, sparse on the host.
        emptyDiskImages = lib.optional dev {
          size = 6144;
          driveConfig.deviceExtraOpts.serial = "csi-check";
        };
        # Baselines only: x86-64 without SSE4.2 and AVX, like the target thin
        # client, and ARMv8.0 without its atomics, like the target boards.
        qemu.options = [
          (if pkgs.stdenv.hostPlatform.isx86_64 then "-cpu qemu64" else "-cpu cortex-a72")
        ];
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

      networking.firewall.enable = firewall != "";
      # The hermetic test has each backend on one of its machines.
      networking.nftables.enable =
        firewall == "nftables" || (!dev && config.networking.hostName == "agent");
      specialisation = lib.mkIf (dev && firewall != "") {
        rebuilt.configuration = rebuilt;
      };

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
        tokenFile = "/etc/vibernetes-token";
        clusterInit = replicated;
      };
      services.target.enable = storageNetwork;
      networking.firewall.allowedTCPPorts = lib.optional storageNetwork 3260;
      # With a mode of its own it is a file, not a link into the store.
      environment.etc.vibernetes-token = {
        text = tokenText;
        mode = "0600";
      };
      # Four machines share the host: a replicated server gets half of what a
      # single one has.
      virtualisation = {
        cores = if replicated then 1 else 2;
        memorySize = if replicated then 1024 else 2048;
        forwardPorts = lib.optional dev (apiForward "server");
      };
    };

  imports = [
    { nodes = lib.genAttrs joiners (_: joiner); }
  ]
  ++ lib.optional emulated {
    # Each machine then has the nixpkgs of its own system.
    node.pkgsReadOnly = false;
    nodes.agent = {
      nixpkgs.system = lib.mkForce agentSystem;
      services.vibernetes.package = devPackage "vibernetes-${agentSystem}";
      # qemu_kvm and qemu_test emulate the host's own system only.
      virtualisation.qemu.package = lib.mkForce pkgs.qemu;
      virtualisation.cores = lib.mkForce 2;
      # Nothing here is needed, and each would be built under emulation.
      documentation.enable = false;
    };
  };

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
      services.openiscsi = lib.mkIf storageNetwork {
        enable = true;
        name = "iqn.2003-01.org.linux-iscsi.agent:node-check";
      };
      systemd.services.vibernetes.unitConfig.ConditionPathExists = joinToken;
      virtualisation = {
        cores = 1;
        memorySize = 1024;
      };
    };

  testScript =
    lib.optionalString dev ''
      # QEMU exits when a machine reboots unless it is told otherwise.
      for m in [${machines}]:
          m.start(allow_reboot=True)
    ''
    + ''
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
      emulated = [${lib.optionalString emulated "agent"}]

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

          with subtest(f"{m.name}: baseline CPU"):
              if m in emulated:
                  m.succeed("test $(uname -m) = ${lib.head (lib.splitString "-" (toString agentSystem))}")
                  m.fail("grep -m1 '^Features' /proc/cpuinfo | grep -w atomics")
              else:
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
              m.wait_until_succeeds(info, timeout=600 if m in emulated else 60)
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

          with subtest(f"{m.name}: registries and images"):
              m.wait_for_unit("vibernetes-registries.service")
              m.wait_for_unit("vibernetes-images.service")
              hosts = "/run/vibernetes-registries/hosts/mirrored.example.org/hosts.toml"
              m.succeed(f"grep -q \"Basic $(printf %s ${registryPassword} | base64)\" {hosts}")
              m.succeed("test $(stat -c %a /run/vibernetes-registries) = 700")
              m.succeed("crictl images | grep -q localhost/probe")

          with subtest(f"{m.name}: preloaded images are pinned for as long as they are listed"):
              images = "${pkgs.containerd}/bin/ctr --namespace k8s.io images"
              pins = f"{images} ls --quiet 'labels.\"io.cri-containerd.pinned\"==pinned'"
              m.succeed(
                  f"{images} tag localhost/probe:1 localhost/unlisted:1",
                  f"{images} label localhost/unlisted:1 vibernetes.io/preloaded=true io.cri-containerd.pinned=pinned",
                  f"{pins} | grep -x localhost/unlisted:1",
                  "systemctl restart vibernetes-images.service",
                  f"{pins} | grep -x localhost/probe:1",
              )
              m.fail(f"{pins} | grep -x localhost/unlisted:1")

          with subtest(f"{m.name}: an image is imported once, and nothing waits for it"):
              m.succeed("test $(journalctl -u vibernetes-images.service | grep -c 'importing /nix/store') = 2")
              m.fail("systemctl show -P After vibernetes.service | grep -w vibernetes-images.service")

      kubectl = "kubectl --kubeconfig=/var/lib/vibernetes/admin.kubeconfig"

      with subtest("a pod runs on every node, with its volumes and its network"):
          server.wait_until_succeeds(f"test $({kubectl} get nodes -o name | wc -l) = {len(machines)}", timeout=120)
          server.succeed(f"{kubectl} apply -f ${probe}")
          server.wait_until_succeeds(
              f"test $({kubectl} get daemonset probe -o jsonpath={{.status.numberReady}}) = {len(machines)}",
              timeout=180,
          )
          pods = server.succeed(f"{kubectl} get pods -l app=probe -o jsonpath='{{.items[*].metadata.name}}'").split()
          addresses = server.succeed(f"{kubectl} get pods -l app=probe -o jsonpath='{{.items[*].status.podIP}}'").split()
          server.succeed(f"{kubectl} create service clusterip probe --tcp=80:8080")
          service = server.succeed(f"{kubectl} get service probe -o jsonpath='{{.spec.clusterIP}}'").strip()
          targets = [f"{address}:8080" for address in addresses] + [service]

          def pods_reach_each_other():
              for pod in pods:
                  for target in targets:
                      server.wait_until_succeeds(
                          f"{kubectl} exec {pod} -- wget -T 3 -qO- http://{target}/index.html | grep -q ok", timeout=30
                      )

          pods_reach_each_other()
          for pod in pods:
              owner = server.succeed(f"{kubectl} exec {pod} -- stat -c %g:%a /disk").strip()
              assert owner == "2000:2777", f"{pod}: /disk is {owner}"

      with subtest("pods reach each other after a restart of the firewall"):
          server.succeed("systemctl restart firewall.service")
          agent.succeed("systemctl restart nftables.service")
          pods_reach_each_other()

      for apply in ("apply", "apply --server-side"):
          with subtest(f"kubectl {apply}: an unknown kind keeps nothing else of the stream back"):
              said = server.fail(f"{kubectl} {apply} -f ${stream} 2>&1")
              assert 'no matches for kind "Unknown"' in said, said
              server.succeed(f"{kubectl} delete configmap/before configmap/after networkpolicy/after")

      for m in machines:
          with subtest(f"{m.name}: what a pod uses is told"):
              mine = f"-l app=probe --field-selector spec.nodeName={m.name}"
              pod = server.succeed(f"{kubectl} get pods {mine} -o jsonpath='{{.items[0].metadata.name}}'").strip()
              metrics = f"{kubectl} get --raw /api/v1/nodes/{m.name}/proxy/metrics"
              of_container = f"{{container=\"probe\",.*pod=\"{pod}\""
              server.succeed(
                  f"{metrics}/cadvisor | grep '^container_network_receive_bytes_total{{.*pod=\"{pod}\"'",
                  f"{metrics}/cadvisor | grep '^container_memory_working_set_bytes{of_container}'",
                  f"{metrics}/resource | grep '^container_memory_working_set_bytes{of_container}'",
                  f"{metrics}/resource | grep -Ex 'scrape_error 0(\\.0)?'",
              )
              server.wait_until_succeeds(f"{kubectl} top pod {pod} --containers | grep -w {pod}", timeout=90)

      for m in machines:
          with subtest(f"{m.name}: the unit is confined and misses nothing"):
              pid = m.succeed("systemctl show -P MainPID vibernetes.service").strip()
              # chown, dac_override, fowner, fsetid, net_bind_service, net_admin, sys_admin
              held = sum(1 << number for number in (0, 1, 3, 4, 10, 12, 21))
              bounding = m.succeed(f"grep CapBnd /proc/{pid}/status").split()[1]
              assert int(bounding, 16) == held, f"CapBnd is {bounding}"
              m.fail("journalctl -u vibernetes.service | grep -i 'operation not permitted'")
              m.succeed(f"ls -l /proc/{pid}/fd | grep -q /dev/kmsg")

      with subtest("a pod that comes before its image runs soon after the import"):
          agent.succeed("${pkgs.containerd}/bin/ctr --namespace k8s.io images rm localhost/probe:1")
          server.succeed(f"{kubectl} apply -f ${early}")
          reason = "jsonpath={.status.containerStatuses[0].state.waiting.reason}"
          server.wait_until_succeeds(f"{kubectl} get pod early -o '{reason}' | grep -x ErrImageNeverPull", timeout=60)
          agent.succeed("systemctl restart vibernetes-images.service")
          server.wait_until_succeeds(f"{kubectl} wait --for=condition=Ready --timeout=1s pod/early", timeout=60)

      with subtest("the second boot imports nothing"):
          agent.shutdown()
          agent.start()
          agent.wait_for_unit("vibernetes-images.service")
          told = agent.succeed("journalctl --sync && journalctl -b -u vibernetes-images.service")
          assert told.count(" is there") == 2 and "importing" not in told, told
          agent.wait_until_succeeds("crictl ps --name probe --quiet | grep .", timeout=300)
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
