# What nix/tests/csi-check and nix/tests/monitoring-check put into the cluster,
# made from upstream releases pinned by hash.
{ pkgs, lib }:
let
  json = name: value: pkgs.writeText name (builtins.toJSON value);
in
{
  # The CSI driver TopoLVM: volumes are logical volumes of the volume group
  # `csi-check` of each machine. The chart names its image by digest.
  topolvm =
    let
      chart = pkgs.fetchurl {
        url = "https://github.com/topolvm/topolvm/releases/download/topolvm-chart-v17.4.0/topolvm-17.4.0.tgz";
        hash = "sha256-lOWwOb3D1KYfknSb+0aDo0AKOcx8RruY44nTByPYEgI=";
      };
      class = name: reclaimPolicy: {
        inherit name;
        storageClass = {
          inherit reclaimPolicy;
          fsType = "ext4";
          volumeBindingMode = "WaitForFirstConsumer";
          allowVolumeExpansion = true;
        };
      };
      values = json "topolvm-values.json" {
        controller.replicaCount = 1;
        node.lvmdEmbedded = true;
        lvmd = {
          managed = false;
          deviceClasses = [
            {
              name = "ssd";
              volume-group = "csi-check";
              default = true;
              spare-gb = 0;
            }
          ];
          # The host's LVM, where NixOS has it.
          additionalLVMDYamlContent.lvm-command-prefix = [
            "/usr/bin/nsenter"
            "-m"
            "-u"
            "-i"
            "-n"
            "-p"
            "-t"
            "1"
            "/run/current-system/sw/bin/lvm"
          ];
        };
        storageClasses = [
          (class "csi-check" "Delete")
          (class "csi-check-retain" "Retain")
        ];
      };
    in
    pkgs.runCommand "topolvm.yaml" { nativeBuildInputs = [ pkgs.kubernetes-helm ]; } ''
      export HOME=$TMPDIR
      helm template topolvm ${chart} --namespace topolvm-system --values ${values} >$out
    '';

  # rules.json and queries.json: the recording rules and the dashboard queries
  # of kube-prometheus; kube-state-metrics.json: the role its exporter needs.
  monitoring =
    let
      upstream =
        file: hash:
        pkgs.fetchurl {
          url = "https://raw.githubusercontent.com/prometheus-operator/kube-prometheus/v0.19.0/manifests/${file}.yaml";
          inherit hash;
        };
      dashboards = upstream "grafana-dashboardDefinitions" "sha256-xb7Ajqj/Ncaqpn6K4w2f7mARyNslJIx/Yu1MlIbjuf0=";
      rules = upstream "kubernetesControlPlane-prometheusRule" "sha256-pVRdq6tgwdj2PEnp2lnzvZ53No2Yq8znp49BX7nOG0M=";
      role = upstream "kubeStateMetrics-clusterRole" "sha256-FUpYZco7zicMHYEzmnOFjo37tv3OHk7tKYbz5HlD09U=";
      convert = pkgs.writeText "convert.py" ''
        import json
        import sys

        import yaml

        dashboards, rules, role, out = sys.argv[1:]


        def read(path):
            with open(path) as file:
                return yaml.load(file, Loader=yaml.CSafeLoader)


        def write(name, value):
            with open(f"{out}/{name}.json", "w") as file:
                json.dump(value, file)


        def panels(given):
            for panel in given or []:
                yield panel
                yield from panels(panel.get("panels"))


        queries = []
        for item in read(dashboards)["items"]:
            for text in item["data"].values():
                dashboard = json.loads(text)
                rows = [panel for row in dashboard.get("rows", []) for panel in row["panels"]]
                for panel in panels(dashboard.get("panels", []) + rows):
                    for target in panel.get("targets") or []:
                        if target.get("expr"):
                            queries.append(
                                {
                                    "dashboard": dashboard["title"],
                                    "panel": panel.get("title", ""),
                                    "expr": target["expr"],
                                }
                            )

        write("queries", queries)
        write("rules", {"groups": read(rules)["spec"]["groups"]})
        write("kube-state-metrics", read(role))
      '';
    in
    pkgs.runCommand "monitoring"
      { nativeBuildInputs = [ (pkgs.python3.withPackages (python: [ python.pyyaml ])) ]; }
      ''
        mkdir $out
        python3 ${convert} ${dashboards} ${rules} ${role} $out
      '';
}
