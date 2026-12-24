{
  config,
  lib,
  ...
}:
let
  cfg = config.services.krustynetes;
in
{
  options.services.krustynetes = {
    enable = lib.mkEnableOption "Krustynetes";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The krustynetes package to run.";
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
      default = "/var/lib/krustynetes";
      description = "Directory holding all persistent state.";
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Extra command-line arguments.";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.tmpfiles.rules = [ "d ${cfg.dataDir} 0700 root root -" ];

    systemd.services.krustynetes = {
      description = "Krustynetes ${cfg.role}";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];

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

        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ cfg.dataDir ];
        ProtectHome = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
      };
    };
  };
}
