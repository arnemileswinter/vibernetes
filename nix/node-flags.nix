# How a node registers, and what it lets pods use.
{ config, lib, ... }:
let
  inherit (lib) mkOption types;
  cfg = config.services.vibernetes;

  flag = name: value: lib.optional (value != null) "--${name}=${toString value}";
  each = name: map (value: "--${name}=${value}");
  pairs =
    name: separator: values:
    lib.optional (values != null)
      "--${name}=${
        lib.concatStringsSep "," (lib.mapAttrsToList (key: value: "${key}${separator}${value}") values)
      }";

  unset =
    type: attributes:
    mkOption (
      {
        type = types.nullOr type;
        default = null;
      }
      // attributes
    );
  percent = types.ints.between 0 100;
  # What the binary waits for when the flag is not given.
  defaultShutdownGracePeriod = 30;
in
{
  options.services.vibernetes = {
    nodeName = unset types.str {
      example = "worker-1";
      description = "Name of this machine's node, the host name by default. Under another name it is another node.";
    };

    nodeLabels = mkOption {
      type = types.attrsOf types.str;
      default = { };
      example = {
        disk = "ssd";
      };
      description = ''
        Labels the node registers with. A node that exists keeps its labels,
        except for zone, region and instance type.
      '';
    };

    nodeTaints = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "dedicated=database:NoSchedule" ];
      description = "Taints the node registers with, as `<key>=<value>:<effect>`. A node that exists keeps its taints.";
    };

    nodeExternalIps = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [
        "203.0.113.7"
        "2001:db8::7"
      ];
      description = ''
        Addresses this machine is reached at from outside the cluster, IPv4,
        IPv6 or both. The node reports them as `ExternalIP` in its status; an
        empty list takes them off. On a server the serving certificate of the
        API holds them. Opens no port.
      '';
    };

    maxPods = unset types.ints.positive {
      example = 200;
      description = "Pods this node takes, 110 by default. Its share of the cluster's IPv4 addresses has room for 254.";
    };

    podMaxPids = unset types.ints.positive {
      example = 4096;
      description = "Processes per pod; not limited by default.";
    };

    allowedUnsafeSysctls = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "net.core.somaxconn" ];
      description = ''
        Sysctls pods may set although other pods or the machine notice, or
        patterns ending in `*`. Pods still need an admission level that lets
        them.
      '';
    };

    eviction = {
      hard = unset (types.attrsOf types.str) {
        example = {
          "memory.available" = "100Mi";
          "nodefs.available" = "5%";
        };
        description = "Pods are evicted at once below these. Replaces all defaults, so name every signal that is to count.";
      };
      soft = unset (types.attrsOf types.str) {
        example = {
          "memory.available" = "300Mi";
        };
        description = "Pods are evicted below these once the signal's `softGracePeriod` is over.";
      };
      softGracePeriod = unset (types.attrsOf types.str) {
        example = {
          "memory.available" = "90s";
        };
        description = "How long a signal stays below its soft threshold first. Every signal in `soft` needs one.";
      };
      minimumReclaim = unset (types.attrsOf types.str) {
        example = {
          "nodefs.available" = "500Mi";
        };
        description = "How much more than its threshold is freed. Replaces the defaults.";
      };
      maxPodGracePeriod = unset types.int {
        description = "The longest a pod evicted by a soft threshold has to stop, in seconds; negative for as long as it asks for.";
      };
      pressureTransitionPeriod = unset types.str {
        example = "2m";
        description = "How long a pressure condition outlasts its cause, `5m` by default.";
      };
    };

    imageGc = {
      highThreshold = unset percent {
        description = "Unused images go once the disk is fuller than this percentage, 85 by default.";
      };
      lowThreshold = unset percent {
        description = "They go until the disk is down to this percentage, 80 by default.";
      };
      minimumAge = unset types.str {
        example = "10m";
        description = "An image stays at least this long, `2m` by default.";
      };
      maximumAge = unset types.str {
        example = "720h";
        description = "An image unused for this long goes, however empty the disk is; never by default.";
      };
    };

    containerLogMaxSize = unset types.str {
      example = "50Mi";
      description = "Size a container log is rotated at, `10Mi` by default.";
    };

    containerLogMaxFiles = unset (types.ints.between 2 4294967295) {
      description = "Files a container log takes, 5 by default.";
    };

    shutdownGracePeriod = unset types.ints.unsigned {
      example = 120;
      description = "How long the machine's shutdown waits for pods, in seconds; 30 by default. The unit's stop timeout follows.";
    };

    shutdownGracePeriodCriticalPods = unset types.ints.unsigned {
      description = "The last part of it, for critical pods, in seconds; 10 by default.";
    };
  };

  config = lib.mkIf cfg.enable {
    services.vibernetes.extraFlags = lib.mkBefore (
      flag "node-name" cfg.nodeName
      ++ lib.mapAttrsToList (key: value: "--node-label=${key}=${value}") cfg.nodeLabels
      ++ each "node-taint" cfg.nodeTaints
      ++ each "node-external-ip" cfg.nodeExternalIps
      ++ flag "max-pods" cfg.maxPods
      ++ flag "pod-max-pids" cfg.podMaxPids
      ++ each "allowed-unsafe-sysctls" cfg.allowedUnsafeSysctls
      ++ pairs "eviction-hard" "<" cfg.eviction.hard
      ++ pairs "eviction-soft" "<" cfg.eviction.soft
      ++ pairs "eviction-soft-grace-period" "=" cfg.eviction.softGracePeriod
      ++ pairs "eviction-minimum-reclaim" "=" cfg.eviction.minimumReclaim
      ++ flag "eviction-max-pod-grace-period" cfg.eviction.maxPodGracePeriod
      ++ flag "eviction-pressure-transition-period" cfg.eviction.pressureTransitionPeriod
      ++ flag "image-gc-high-threshold" cfg.imageGc.highThreshold
      ++ flag "image-gc-low-threshold" cfg.imageGc.lowThreshold
      ++ flag "minimum-image-ttl-duration" cfg.imageGc.minimumAge
      ++ flag "maximum-image-ttl-duration" cfg.imageGc.maximumAge
      ++ flag "container-log-max-size" cfg.containerLogMaxSize
      ++ flag "container-log-max-files" cfg.containerLogMaxFiles
      ++ lib.optional (
        cfg.shutdownGracePeriod != null
      ) "--shutdown-grace-period=${toString cfg.shutdownGracePeriod}s"
      ++ lib.optional (
        cfg.shutdownGracePeriodCriticalPods != null
      ) "--shutdown-grace-period-critical-pods=${toString cfg.shutdownGracePeriodCriticalPods}s"
    );

    # Above the time a node takes to stop its pods when the machine goes down. A server
    # serves its API until then, and only after that ends the requests it has.
    systemd.services.vibernetes.serviceConfig.TimeoutStopSec =
      (if cfg.role == "server" && !cfg.disableAgent then 60 else 30)
      + lib.max defaultShutdownGracePeriod (lib.defaultTo 0 cfg.shutdownGracePeriod);
  };
}
