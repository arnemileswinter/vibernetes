{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.vibernetes;
  cniConfDir = "${cfg.dataDir}/cni/net.d";

  # CNI names the host end of a pod's link veth<random>; the two firewall
  # backends spell the wildcard differently.
  podInterfaces = [
    "v8s-wg"
    (if config.networking.nftables.enable then "veth*" else "veth+")
  ];
  podInterfaceSet = lib.concatMapStringsSep ", " (name: ''"${name}"'') podInterfaces;

  # The node agent mounts pod volumes that containerd must see, so the unit
  # stays in the host mount namespace: no option that implies a private one
  # (ProtectSystem, ProtectHome, PrivateTmp, ReadWritePaths, ProtectKernelLogs,
  # ...). It sets the setgid bit on fsGroup volume directories, so
  # RestrictSUIDSGID is out as well.
  hardening = {
    NoNewPrivileges = true;
    ProtectClock = true;
    ProtectHostname = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    RestrictRealtime = true;
    SystemCallArchitectures = "native";
  };
in
{
  options.services.vibernetes = {
    enable = lib.mkEnableOption "Vibernetes";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The vibernetes package to run.";
    };

    role = lib.mkOption {
      type = lib.types.enum [
        "server"
        "agent"
      ];
      default = "server";
      description = "`server` runs the control plane and a node agent; `agent` runs a worker node only.";
    };

    dataDir = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/vibernetes";
      description = "Directory holding all persistent state.";
    };

    wireguardPort = lib.mkOption {
      type = lib.types.port;
      default = 51820;
      description = "UDP port of the node-to-node WireGuard mesh. The same on every node.";
    };

    clusterPort = lib.mkOption {
      type = lib.types.port;
      default = 6444;
      description = "TCP port the servers of a control plane with several members reach each other on.";
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Open what a node needs in the NixOS firewall: the WireGuard port, the
        kubelet API, on a server the Kubernetes API, traffic from and to pods,
        and the node ports.
      '';
    };

    nodePortRange = lib.mkOption {
      type = lib.types.submodule {
        options = {
          from = lib.mkOption { type = lib.types.port; };
          to = lib.mkOption { type = lib.types.port; };
        };
      };
      default = {
        from = 30000;
        to = 32767;
      };
      description = ''
        The ports the API server gives to NodePort services and to their
        health checks. Opened with openFirewall.
      '';
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Extra command-line arguments.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.role == "agent" || cfg.wireguardPort == 51820;
        message = "services.vibernetes.wireguardPort: the server role has no flag for the mesh port yet and listens on 51820.";
      }
    ];

    systemd.tmpfiles.rules = [
      "d ${cfg.dataDir} 0700 root root -"
      "d ${cfg.dataDir}/cni 0700 root root -"
      "d ${cniConfDir} 0700 root root -"
      "d /var/lib/kubelet 0700 root root -"
    ];

    boot.kernelModules = [
      "overlay"
      "nf_tables"
      "nf_conntrack"
      "nf_nat"
      "wireguard"
      "veth"
    ];

    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 1;
      "vm.overcommit_memory" = 1;
    };

    networking.firewall = lib.mkIf cfg.openFirewall {
      allowedUDPPorts = [ cfg.wireguardPort ];
      allowedTCPPorts = [
        10250
      ]
      ++ lib.optionals (cfg.role == "server") [
        6443
        cfg.clusterPort
      ];
      # A node port with endpoints is forwarded and never meets the input rules;
      # these admit the health check ports, which the agent itself listens on, and
      # let a node port without endpoints be refused instead of dropped.
      allowedTCPPortRanges = [ cfg.nodePortRange ];
      allowedUDPPortRanges = [ cfg.nodePortRange ];
      # Pods reach the node (DNS, the API, host ports) through their veth, and
      # pods of other nodes through the mesh interface.
      trustedInterfaces = podInterfaces;
      # Only read when the firewall filters forwarded packets, which needs the
      # nftables backend. Forwarded host ports are accepted there already.
      extraForwardRules = ''
        iifname { ${podInterfaceSet} } accept comment "from pods"
        oifname { ${podInterfaceSet} } accept comment "to pods"
      '';
    };

    # Both roles run a node agent, which drives containerd over CRI. The agent
    # writes the CNI configuration into cniConfDir once it knows its pod CIDR.
    virtualisation.containerd = {
      enable = true;
      settings = {
        version = lib.mkForce 4;
        plugins."io.containerd.cri.v1.runtime" = {
          containerd = {
            default_runtime_name = "crun";
            runtimes.crun = {
              runtime_type = "io.containerd.runc.v2";
              options = {
                BinaryName = lib.getExe pkgs.crun;
                SystemdCgroup = true;
              };
            };
          };
          cni = {
            bin_dirs = [ "${pkgs.cni-plugins}/bin" ];
            conf_dir = cniConfDir;
          };
        };
      };
    };

    systemd.services.vibernetes = {
      description = "Vibernetes ${cfg.role}";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      requires = [ "containerd.service" ];
      after = [
        "network-online.target"
        "containerd.service"
      ];
      # nft programs the pod network and Services; mount attaches volumes.
      path = [
        pkgs.nftables
        pkgs.util-linux
      ];

      serviceConfig = {
        ExecStart = lib.escapeShellArgs (
          [
            (lib.getExe cfg.package)
            cfg.role
          ]
          ++ lib.optional (cfg.role == "server") "--cluster-port=${toString cfg.clusterPort}"
          ++ lib.optional (cfg.role == "agent") "--wireguard-port=${toString cfg.wireguardPort}"
          ++ cfg.extraArgs
        );
        Restart = "on-failure";
        RestartSec = 2;
        WorkingDirectory = cfg.dataDir;
        UMask = "0077";

        # Pods live in their own cgroups and outlive a restart of the agent.
        Delegate = true;
        KillMode = "process";
        # Above the time a node takes to stop its pods when the machine goes down.
        TimeoutStopSec = 60;
        TasksMax = "infinity";
        LimitNOFILE = 1048576;
        OOMScoreAdjust = -999;
      }
      // hardening;
    };
  };
}
