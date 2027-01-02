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

  oidcFlags =
    flag "oidc-issuer-url" cfg.oidc.issuerUrl
    ++ flag "oidc-client-id" cfg.oidc.clientId
    ++ public "oidc-ca-file" cfg.oidc.caFile
    ++ flag "oidc-username-claim" cfg.oidc.usernameClaim
    ++ flag "oidc-username-prefix" cfg.oidc.usernamePrefix
    ++ flag "oidc-groups-claim" cfg.oidc.groupsClaim
    ++ flag "oidc-groups-prefix" cfg.oidc.groupsPrefix
    ++ lib.optional (
      cfg.oidc.signingAlgs != [ ]
    ) "--oidc-signing-algs=${lib.concatStringsSep "," cfg.oidc.signingAlgs}"
    ++ lib.mapAttrsToList (
      claim: value: "--oidc-required-claim=${claim}=${value}"
    ) cfg.oidc.requiredClaims;

  flags =
    public "audit-policy-file" cfg.audit.policyFile
    ++ flag "audit-log-path" cfg.audit.logPath
    ++ flag "audit-log-maxsize" cfg.audit.maxSize
    ++ flag "audit-log-maxbackup" cfg.audit.maxBackups
    ++ flag "audit-log-maxage" cfg.audit.maxAge
    ++ flag "audit-webhook-config-file" cfg.audit.webhookConfigFile
    ++ public "authentication-config" cfg.authenticationConfig
    ++ oidcFlags
    ++ public "authorization-config" cfg.authorizationConfig
    ++ flag "authentication-token-webhook-config-file" cfg.tokenWebhook.configFile
    ++ flag "authentication-token-webhook-cache-ttl" cfg.tokenWebhook.cacheTtl
    ++ public "extra-client-ca-file" cfg.extraClientCaFile
    ++ lib.optional cfg.anonymousHealthChecks "--anonymous-health-checks"
    ++ flag "encryption-provider-config" cfg.encryption.configFile
    ++ lib.optional cfg.encryption.automaticReload "--encryption-provider-config-automatic-reload"
    ++ flag "max-requests-inflight" cfg.maxRequestsInflight
    ++ flag "max-mutating-requests-inflight" cfg.maxMutatingRequestsInflight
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
      webhookConfigFile = unset types.path {
        example = "/run/secrets/audit-webhook.kubeconfig";
        description = "Kubeconfig of a webhook that gets the events besides the log. One in the Nix store is refused, also one without credentials: name a path outside it.";
      };
    };

    authenticationConfig = unset types.path {
      example = lib.literalExpression "./authentication.yaml";
      description = ''
        An AuthenticationConfiguration: the issuers whose JSON Web Tokens the
        API server accepts. Excludes `oidc`. A file named as a string is read
        again when it changes; a Nix path changes with the configuration.
      '';
    };

    oidc = {
      issuerUrl = unset types.str {
        example = "https://login.example.com";
        description = "One OpenID Connect issuer whose tokens the API server accepts. Needs `clientId`.";
      };
      clientId = unset types.str {
        example = "vibernetes";
        description = "The audience its tokens have to name.";
      };
      caFile = unset types.path {
        example = lib.literalExpression "./login-ca.pem";
        description = "Certificate authorities of the issuer, those of the system by default.";
      };
      usernameClaim = unset types.str {
        example = "email";
        description = "The claim that names the user, `sub` by default.";
      };
      usernamePrefix = unset types.str {
        example = "oidc:";
        description = "Put before user names: `<issuerUrl>#` by default, nothing for the claim `email`; `-` for nothing.";
      };
      groupsClaim = unset types.str {
        example = "groups";
        description = "The claim that lists the user's groups; none by default.";
      };
      groupsPrefix = unset types.str {
        example = "oidc:";
        description = ''
          Put before group names, nothing by default: the issuer then decides
          who is in any group that a binding of the cluster names.
        '';
      };
      signingAlgs = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "ES256" ];
        description = "Algorithms its tokens may be signed with. Empty, `RS256`.";
      };
      requiredClaims = mkOption {
        type = types.attrsOf types.str;
        default = { };
        example = {
          hd = "example.com";
        };
        description = "Claims with the values that a token has to have.";
      };
    };

    anonymousHealthChecks = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Answer `/healthz`, `/livez`, `/readyz` and `/version` without
        credentials, for a load balancer that has none.
      '';
    };

    encryption = {
      configFile = unset types.path {
        example = "/run/secrets/encryption.yaml";
        description = ''
          An EncryptionConfiguration: what stored objects are encrypted with.
          Unset, Secrets are, with the server's own key. The same on every
          server. It holds or guards keys: of root, mode 0600, and out of the
          Nix store. The unit of a KMS plugin it names goes before
          `vibernetes.service`; with disableAgent, neither the file nor the
          plugin's socket can be below `/tmp`, `/var/tmp`, `/home`, `/root` or
          `/run/user`, and root has to be able to write to the socket by its
          owner and mode.
        '';
      };
      automaticReload = mkOption {
        type = types.bool;
        default = false;
        description = "Take up changes of that file within a minute, without a restart.";
      };
    };

    maxRequestsInflight = unset types.ints.unsigned {
      description = ''
        With maxMutatingRequestsInflight, how many requests the API server
        serves at once: the sum of both, 400 and 200 by default. Both 0 lift
        the bound.
      '';
    };

    maxMutatingRequestsInflight = unset types.ints.unsigned {
      description = "See maxRequestsInflight.";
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
        description = "Kubeconfig of a webhook that answers `v1` TokenReviews for bearer tokens. Keep it out of the Nix store.";
      };
      cacheTtl = unset types.str {
        example = "30s";
        description = "How long its answers hold, `2m` by default.";
      };
    };

    extraClientCaFile = unset types.path {
      example = lib.literalExpression "./people-ca.crt";
      description = ''
        PEM bundle of further authorities whose client certificates the API
        server accepts besides the cluster's own: the common name is the user,
        the organizations are the groups, and none of them may begin with
        `system:` or `vibernetes:`. Each certificate in it is an authority by
        itself, also an intermediate. Read when the server starts; every server
        needs the same bundle.
      '';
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
        message = "services.vibernetes: audit, authenticationConfig, oidc, authorizationConfig, tokenWebhook, extraClientCaFile, anonymousHealthChecks, encryption, maxRequestsInflight, maxMutatingRequestsInflight, defaultNotReadyTolerationSeconds, defaultUnreachableTolerationSeconds, manifests and disableManifests are for role server.";
      }
      {
        assertion = cfg.authenticationConfig == null || oidcFlags == [ ];
        message = "services.vibernetes: authenticationConfig and oidc exclude each other.";
      }
      {
        assertion = oidcFlags == [ ] || (cfg.oidc.issuerUrl != null && cfg.oidc.clientId != null);
        message = "services.vibernetes.oidc needs both issuerUrl and clientId.";
      }
      {
        assertion = cfg.encryption.automaticReload -> cfg.encryption.configFile != null;
        message = "services.vibernetes.encryption.automaticReload needs configFile.";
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
