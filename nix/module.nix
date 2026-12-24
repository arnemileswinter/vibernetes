{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.vibernetes;
  cniConfDir = "${cfg.dataDir}/cni/net.d";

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

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Extra command-line arguments.";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.tmpfiles.rules = [
      "d ${cfg.dataDir} 0700 root root -"
      "d ${cfg.dataDir}/cni 0700 root root -"
      "d ${cniConfDir} 0700 root root -"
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
      path = [ pkgs.nftables ];

      serviceConfig = {
        ExecStart = lib.escapeShellArgs (
          [
            (lib.getExe cfg.package)
            cfg.role
          ]
          ++ cfg.extraArgs
        );
        Restart = "on-failure";
        RestartSec = 2;
        WorkingDirectory = cfg.dataDir;
        UMask = "0077";

        # Pods live in their own cgroups and outlive a restart of the agent.
        Delegate = true;
        KillMode = "process";
        TasksMax = "infinity";
        LimitNOFILE = 1048576;
        OOMScoreAdjust = -999;
      }
      // hardening;
    };
  };
}
