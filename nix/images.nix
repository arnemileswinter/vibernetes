# Where containerd gets images from: registries with mirrors, certificate
# authorities and credentials, and images that are in the Nix store already.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.vibernetes;
  inherit (lib) mkOption types;
  runsNode = cfg.role == "agent" || !cfg.disableAgent;

  # containerd reads <hostsDir>/<registry>/hosts.toml at every pull. The files
  # hold credentials, so they are written at start and not at build time.
  runtimeDirectory = "vibernetes-registries";
  hostsDir = "/run/${runtimeDirectory}/hosts";

  # Labels of a preloaded image in containerd: the archive it is from, and the names and
  # digests of all that came with it.
  archiveLabel = "vibernetes.io/preloaded";
  contentLabel = "vibernetes.io/preloaded-content";

  # Options of one address images are pulled from.
  source = {
    caFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Certificate authority its certificate is checked against, besides those the machine trusts.";
    };
    credentialsFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      example = "/run/secrets/registry";
      description = ''
        File holding `<user>:<password>` in one line, sent as basic
        authentication. Read when the machine starts and whenever
        vibernetes-registries.service is restarted; keep it out of the Nix
        store. A registry that hands out tokens instead, such as Docker Hub or
        ghcr.io, takes imagePullSecrets or a credential provider.
      '';
    };
  };

  mirror = types.submodule {
    options = source // {
      url = mkOption {
        type = types.str;
        example = "https://mirror.example.org";
        description = "Address of the mirror.";
      };
      overridePath = mkOption {
        type = types.bool;
        default = false;
        description = "Whether the path of url is the whole root of the registry API, to which `/v2` is not added.";
      };
    };
  };

  registry = types.submodule {
    options = source // {
      server = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "https://registry.example.org:5000";
        description = "Address of the registry itself; unset, https and its name.";
      };
      mirrors = mkOption {
        type = types.listOf mirror;
        default = [ ];
        description = "Addresses asked before the registry itself, in this order.";
      };
      fallback = mkOption {
        type = types.bool;
        default = true;
        description = "Whether the registry itself is asked when no mirror has the image.";
      };
    };
  };

  # A JSON string is a TOML string. A path of the configuration goes to the store.
  text = value: builtins.toJSON "${value}";

  # The lines of one address in hosts.toml. `table` is the prefix of its tables:
  # none for the address asked last, which stands at the top level.
  lines =
    table: from:
    [
      ''capabilities = ["pull", "resolve"]''
    ]
    ++ lib.optional (from.caFile != null) "ca = ${text from.caFile}"
    ++ lib.optional (from.overridePath or false) "override_path = true"
    ++ lib.optional (from.credentialsFile != null) "[${table}header]";

  writeHosts =
    name: registry:
    let
      own = {
        url = registry.server;
        inherit (registry) caFile credentialsFile;
      };
      last = if registry.fallback then own else lib.last registry.mirrors;
      before = if registry.fallback then registry.mirrors else lib.init registry.mirrors;
      part =
        head: table: from:
        ''
          printf '%s\n' ${lib.escapeShellArgs (head ++ lines table from)}
        ''
        + lib.optionalString (from.credentialsFile != null) ''
          authorization ${lib.escapeShellArg (toString from.credentialsFile)}
        '';
    in
    ''
      mkdir -p "$new"/${lib.escapeShellArg name}
      {
      ${part (lib.optional (last.url != null) "server = ${text last.url}") "" last}
      ${lib.concatMapStrings (
        from: part [ "[host.${text from.url}]" ] "host.${text from.url}." from
      ) before}
      } >"$new"/${lib.escapeShellArg name}/hosts.toml
    '';

  sources = lib.concatMap (
    registry: [ (registry // { url = registry.server; }) ] ++ registry.mirrors
  ) (lib.attrValues cfg.registries);
in
{
  options.services.vibernetes = {
    registries = mkOption {
      type = types.attrsOf registry;
      default = { };
      example = lib.literalExpression ''
        {
          "docker.io".mirrors = [
            {
              url = "https://mirror.example.org";
              credentialsFile = "/run/secrets/mirror";
            }
          ];
          "registry.example.org:5000".caFile = ./registry-ca.crt;
        }
      '';
      description = ''
        How containerd reaches registries, by the name in the image reference;
        `_default` is for every registry not named here.
      '';
    };

    preloadImages = mkOption {
      type = types.listOf types.path;
      default = [ ];
      example = lib.literalExpression ''
        [
          (pkgs.dockerTools.pullImage {
            imageName = "registry.k8s.io/pause";
            imageDigest = "sha256:…";
            hash = "sha256-…";
            finalImageName = "registry.k8s.io/pause";
            finalImageTag = "3.10.1";
          })
        ]
      '';
      description = ''
        Image archives, plain or compressed with gzip or zstd, imported into
        containerd at start unless it has them already. The control plane does
        not wait for that. A pod finds them unless its imagePullPolicy is
        Always; one that comes before its image is tried again. New content
        needs a new tag, or pods that start before the import run the old. They
        are pinned: a full disk does not remove them. An image that leaves the
        list loses its pin at the next start and is then like one that was
        pulled.
      '';
    };
  };

  config = lib.mkIf (cfg.enable && runsNode) {
    assertions = [
      {
        assertion = lib.all (
          from:
          from.credentialsFile == null || !lib.hasPrefix builtins.storeDir (toString from.credentialsFile)
        ) sources;
        message = "services.vibernetes.registries: a credentialsFile lies in the Nix store, where everybody can read it.";
      }
      {
        assertion = lib.all (
          from: from.credentialsFile == null || from.url == null || !lib.hasPrefix "http://" from.url
        ) sources;
        message = "services.vibernetes.registries: credentials go only to addresses with https.";
      }
      {
        assertion = lib.all (
          registry:
          registry.fallback
          || (
            registry.mirrors != [ ]
            && registry.server == null
            && registry.caFile == null
            && registry.credentialsFile == null
          )
        ) (lib.attrValues cfg.registries);
        message = "services.vibernetes.registries: a registry without fallback needs mirrors, and takes no server, caFile or credentialsFile of its own.";
      }
    ];

    virtualisation.containerd.settings = lib.mkIf (cfg.registries != { }) {
      plugins."io.containerd.cri.v1.images".registry.config_path = hostsDir;
    };

    systemd.services.vibernetes-registries = lib.mkIf (cfg.registries != { }) {
      description = "Registries of Vibernetes";
      wantedBy = [ "containerd.service" ];
      before = [ "containerd.service" ];
      script = ''
        umask 077
        failed=0
        # Without its credentials a registry is still asked where the
        # configuration says, and refuses.
        authorization() {
          if credentials=$(head -n 1 "$1" | tr -d '\r\n') && [[ $credentials == *:* ]]; then
            printf 'Authorization = "Basic %s"\n' "$(printf %s "$credentials" | base64 -w 0)"
          else
            echo "<3>$1 holds no <user>:<password>" >&2
            failed=1
          fi
        }
        new=$RUNTIME_DIRECTORY/new
        rm -rf "$new"
        ${lib.concatStrings (lib.mapAttrsToList writeHosts cfg.registries)}
        rm -rf ${hostsDir}
        mv "$new" ${hostsDir}
        exit "$failed"
      '';
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        # Again until every file with credentials is there.
        Restart = "on-failure";
        RestartSec = 30;
        RuntimeDirectory = runtimeDirectory;
        RuntimeDirectoryMode = "0700";
        RuntimeDirectoryPreserve = true;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        PrivateNetwork = true;
        PrivateDevices = true;
        CapabilityBoundingSet = [ "CAP_DAC_READ_SEARCH" ];
      };
    };

    # There with an empty list too: it takes the pins of what was listed before. Nothing
    # waits for it: a pod whose image is not there yet is tried again.
    systemd.services.vibernetes-images = {
      description = "Images of Vibernetes from the Nix store";
      wantedBy = [ "vibernetes.service" ];
      requires = [ "containerd.service" ];
      after = [ "containerd.service" ];
      path = [
        pkgs.containerd
        pkgs.gzip
        pkgs.zstd
      ];
      script = ''
        archives=(${lib.escapeShellArgs (map (image: "${image}") cfg.preloadImages)})
        archive_label='labels."${archiveLabel}"'
        content_label='labels."${contentLabel}"'
        failed=0
        images() {
          ctr --namespace k8s.io images "$@"
        }
        hash() {
          sha256sum | cut -d ' ' -f 1
        }
        # The names and digests of what containerd has from an archive.
        content() {
          images ls "$archive_label==$1" | tail -n +2 | tr -s ' ' | cut -d ' ' -f 1,3 | sort
        }
        # Whether containerd has all that came with an archive, pinned and unpacked.
        is_there() {
          local content ready
          content=$(content "$1")
          ready=$(images check --quiet \
            "$content_label==$(hash <<<"$content"),labels.\"io.cri-containerd.pinned\"==pinned" | sort)
          [ -n "$content" ] && [ "$ready" = "$(cut -d ' ' -f 1 <<<"$content")" ]
        }

        keys=()
        unlisted="$archive_label~=\".\""
        for archive in "''${archives[@]}"; do
          key=$(stat --dereference --format '%n %s %Y' "$archive" | hash)
          keys+=("$key")
          unlisted+=",$archive_label!=$key"
        done
        # Only what has the label: containerd and others pin images too.
        pinned=$(images ls --quiet "$unlisted") || failed=1
        while read -r image; do
          [ -z "$image" ] ||
            images label "$image" ${archiveLabel}= ${contentLabel}= io.cri-containerd.pinned= >/dev/null ||
            failed=1
        done <<<"$pinned"

        for i in "''${!archives[@]}"; do
          archive=''${archives[i]} key=''${keys[i]}
          if is_there "$key"; then
            echo "$archive is there"
            continue
          fi
          case $archive in
            *.gz | *.tgz) unpack="gzip -dc" ;;
            *.zst) unpack="zstd -dc" ;;
            *) unpack=cat ;;
          esac
          echo "importing $archive"
          # One bad archive keeps no other out.
          if $unpack "$archive" | images import --label ${archiveLabel}="$key" --label io.cri-containerd.pinned=pinned -; then
            content=$(content "$key")
            while read -r image _; do
              images label "$image" ${contentLabel}="$(hash <<<"$content")" >/dev/null || failed=1
            done <<<"$content"
          else
            echo "<3>$archive is not imported" >&2
            failed=1
          fi
        done
        exit "$failed"
      '';
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
    };
  };
}
