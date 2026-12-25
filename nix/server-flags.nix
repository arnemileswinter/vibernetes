# What the API server records, whom else it asks, and what it applies by itself.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  cfg = config.services.vibernetes;

  flag = name: value: lib.optional (value != null) "--${name}=${toString value}";
  # A file beside the configuration goes to the store: nothing in it is secret.
  public = name: file: lib.optional (file != null) "--${name}=${file}";
  unset =
    type: attributes:
    mkOption (
      {
        type = types.nullOr type;
        default = null;
      }
      // attributes
    );

  manifestsDir = "vibernetes/manifests";
  objects =
    value:
    if lib.isList value then
      lib.concatMap objects value
    else if value.kind or "" == "List" then
      lib.concatMap objects (value.items or [ ])
    else
      [ value ];
  isFile = value: lib.isPath value || lib.isString value || lib.isDerivation value;
  manifest = name: value: {
    name = "${name}.yaml";
    path =
      if isFile value then
        value
      else
        pkgs.writeText "${name}.yaml" (
          builtins.toJSON {
            apiVersion = "v1";
            kind = "List";
            items = objects value;
          }
        );
  };
  given = lib.filterAttrs (_: value: !isFile value) (lib.defaultTo { } cfg.manifests);

  flags =
    public "audit-policy-file" cfg.audit.policyFile
    ++ flag "audit-log-path" cfg.audit.logPath
    ++ flag "audit-log-maxsize" cfg.audit.maxSize
    ++ flag "audit-log-maxbackup" cfg.audit.maxBackups
    ++ flag "audit-log-maxage" cfg.audit.maxAge
    ++ public "authorization-config" cfg.authorizationConfig
    ++ flag "authentication-token-webhook-config-file" cfg.tokenWebhook.configFile
    ++ flag "authentication-token-webhook-version" cfg.tokenWebhook.version
    ++ flag "authentication-token-webhook-cache-ttl" cfg.tokenWebhook.cacheTtl
    ++ flag "default-not-ready-toleration-seconds" cfg.defaultNotReadyTolerationSeconds
    ++ flag "default-unreachable-toleration-seconds" cfg.defaultUnreachableTolerationSeconds
    ++ lib.optional cfg.disableManifests "--disable-manifests"
    ++ lib.optionals (cfg.manifests != null) [
      "--manifests-dir=${cfg.dataDir}/server/manifests"
      "--manifests-dir=/etc/${manifestsDir}"
    ];
in
{
  options.services.vibernetes = {
    audit = {
      policyFile = unset types.path {
        example = lib.literalExpression "./audit-policy.yaml";
        description = "An audit.k8s.io/v1 Policy: what the audit log records.";
      };
      logPath = unset types.str {
        example = "/var/log/vibernetes/audit.log";
        description = "The audit log, `audit.log` in dataDir by default; `-` for standard output. Its directory must exist.";
      };
      maxSize = unset types.ints.positive {
        description = "Size in MiB at which the log is rotated, 64 by default.";
      };
      maxBackups = unset types.ints.positive {
        description = "How many rotated files stay, 3 by default.";
      };
      maxAge = unset types.ints.unsigned {
        description = "How many days they stay at most; 0, the default, sets no limit.";
      };
    };

    authorizationConfig = unset types.path {
      example = lib.literalExpression "./authorization.yaml";
      description = ''
        An AuthorizationConfiguration: the authorizers and their order. The
        kubeconfig of a webhook it names is read from its own path; keep that
        file out of the Nix store.
      '';
    };

    tokenWebhook = {
      configFile = unset types.path {
        example = "/run/secrets/token-webhook.kubeconfig";
        description = "Kubeconfig of a webhook that authenticates bearer tokens. Keep it out of the Nix store.";
      };
      version =
        unset
          (types.enum [
            "v1"
            "v1beta1"
          ])
          {
            description = "The TokenReviews the webhook speaks, `v1beta1` by default.";
          };
      cacheTtl = unset types.str {
        example = "30s";
        description = "How long its answers hold, `2m` by default.";
      };
    };

    defaultNotReadyTolerationSeconds = unset types.ints.unsigned {
      description = "How long pods that say nothing else stay on a node that is not ready, 300 by default.";
    };

    defaultUnreachableTolerationSeconds = unset types.ints.unsigned {
      description = "The same for a node nobody has heard from.";
    };

    manifests =
      unset
        (types.attrsOf (
          types.oneOf [
            types.path
            (types.listOf (types.attrsOf types.anything))
            (types.attrsOf types.anything)
          ]
        ))
        {
          example = lib.literalExpression ''
            {
              ingress = ./ingress.yaml;
              team = {
                apiVersion = "v1";
                kind = "Namespace";
                metadata.name = "team";
              };
            }
          '';
          description = ''
            Objects the leading server applies, beside those in
            `server/manifests` of dataDir: each a YAML or JSON file, an object,
            or a list of objects. A change needs no restart. An entry that is
            taken out deletes the objects it created; to delete those of the
            last entry too, leave an empty set. The same on every server. All of
            it is in the Nix store, which every user can read: no Secrets.
          '';
        };

    disableManifests = mkOption {
      type = types.bool;
      default = false;
      description = "Apply no manifests, and delete none of their objects.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.role == "server" || flags == [ ];
        message = "services.vibernetes: audit, authorizationConfig, tokenWebhook, defaultNotReadyTolerationSeconds, defaultUnreachableTolerationSeconds, manifests and disableManifests are for role server.";
      }
      {
        assertion = !(cfg.disableManifests && cfg.manifests != null);
        message = "services.vibernetes: manifests and disableManifests exclude each other.";
      }
      {
        assertion = lib.all (name: builtins.match "[A-Za-z0-9_-][A-Za-z0-9._-]*" name != null) (
          lib.attrNames (lib.defaultTo { } cfg.manifests)
        );
        message = "services.vibernetes.manifests: a name is a file name of letters, digits, `.`, `_` and `-`, not starting with a dot.";
      }
      {
        assertion = lib.all (object: object.kind or "" != "Secret") (objects (lib.attrValues given));
        message = "services.vibernetes.manifests: a Secret would be readable by every user in the Nix store; put its file in ${cfg.dataDir}/server/manifests instead.";
      }
      {
        assertion =
          cfg.tokenWebhook.configFile == null
          || !(lib.hasPrefix builtins.storeDir (toString cfg.tokenWebhook.configFile));
        message = "services.vibernetes.tokenWebhook.configFile must not be in the Nix store, which every user can read.";
      }
    ];

    services.vibernetes.extraFlags = lib.mkBefore flags;

    environment.etc.${manifestsDir} = lib.mkIf (cfg.manifests != null) {
      source = pkgs.linkFarm "vibernetes-manifests" (lib.mapAttrsToList manifest cfg.manifests);
    };

    # The server creates it only when no directory is named, and deletes nothing
    # while one of them cannot be read.
    systemd.tmpfiles.rules = lib.mkIf (cfg.manifests != null) [
      "d ${cfg.dataDir}/server 0700 root root -"
      "d ${cfg.dataDir}/server/manifests 0700 root root -"
    ];

    # The unit of a server without a node writes nowhere else.
    systemd.services.vibernetes.serviceConfig.ReadWritePaths = lib.mkIf (
      cfg.disableAgent && cfg.audit.logPath != null && cfg.audit.logPath != "-"
    ) [ (dirOf cfg.audit.logPath) ];
  };
}
