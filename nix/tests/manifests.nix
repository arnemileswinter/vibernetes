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

  # kube-prometheus-stack with the values and the role of docs/operations.md, read from
  # there. `proxy` has them as they stand; `direct` is the alternative named beside them,
  # the chart's own kubelet monitor.
  prometheusStack =
    let
      release = "kps";
      account = "${release}-kube-prometheus-stack-prometheus";
      namespace = "monitoring";
      chart = pkgs.fetchurl {
        url = "https://github.com/prometheus-community/helm-charts/releases/download/kube-prometheus-stack-96.11.2/kube-prometheus-stack-96.11.2.tgz";
        hash = "sha256-JjfBfy1Ogn2ejbIzd8rzjxETlCHSmlns5XH9C8qxE1Q=";
      };
      # What the chart's pods run: the machines import them and pull nothing.
      image =
        imageName: finalImageTag: imageDigest: hash:
        pkgs.dockerTools.pullImage {
          inherit
            imageName
            imageDigest
            hash
            finalImageTag
            ;
          finalImageName = imageName;
        };
      images = [
        (image "quay.io/prometheus-operator/prometheus-operator" "v0.96.0"
          "sha256:a723905fc35f36f63aad2cfbf2487d284fc0f5250ab64995581798a4750aabb0"
          "sha256-tinKnSl6+kRK9Rdf25YN2qAyN8wMFRo/qhX+3xFnIG0="
        )
        (image "quay.io/prometheus-operator/prometheus-config-reloader" "v0.96.0"
          "sha256:02d6d5a3370df886addab82bc6c117c7b103899964e886d919a12bdd3a775a2d"
          "sha256-4BO8fHiWbj8+hxjo9y4tnm/fuiW6M7urlV5H6Vg3HWg="
        )
        (image "quay.io/prometheus/prometheus" "v3.17.0-distroless"
          "sha256:733d21052814f68f8d65a336342f7f6e946a9c0575cf5a61da8a5f81dec9dba7"
          "sha256-mjzdFR8ZilPEx3NFblmC4E2EIkZTgWK7g/WIhb2C/Q4="
        )
        (image "quay.io/prometheus/node-exporter" "v1.13.1"
          "sha256:011e2d12c5bff759b90804bda642664775d7b4b127bf5148539bb82d3f590bb7"
          "sha256-1R2TVcAKxHDge2zveJQLjUIplZDKri3aZmYS+lVgKN4="
        )
        (image "registry.k8s.io/kube-state-metrics/kube-state-metrics" "v2.21.0"
          "sha256:f087de8d12aa88c73469aaec9e72371c299bab95ee662144ba7a31ce848b0b47"
          "sha256-7QdWIvy7A+nlIfuRrVLFS6GxEhHDEFTrFXs4ivlfUCM="
        )
      ];
      # Beside the documented values: only the parts the check looks at, on the machine
      # with the memory for them, and evaluated often enough for a short run.
      values = json "check-values.json" {
        alertmanager.enabled = false;
        grafana = {
          enabled = false;
          forceDeployDashboards = true;
        };
        prometheusOperator = {
          admissionWebhooks.enabled = false;
          tls.enabled = false;
        };
        prometheus.prometheusSpec = {
          scrapeInterval = "15s";
          evaluationInterval = "15s";
          retention = "6h";
          nodeSelector."kubernetes.io/hostname" = "server";
        };
      };
      convert = pkgs.writeText "convert.py" ''
        import json
        import re
        import sys

        import yaml

        step, *args = sys.argv[1:]


        def read(path):
            with open(path) as file:
                return file.read()


        def write(path, text):
            with open(path, "w") as file:
                file.write(text)


        def panels(given):
            for panel in given or []:
                yield panel
                yield from panels(panel.get("panels"))


        if step == "documented":
            text, out = args
            section = read(text).split("\n### kube-prometheus-stack\n")[1].split("\n## ")[0]
            documented, role = re.findall(r"^```yaml\n(.*?)^```$", section, re.S | re.M)
            write(f"{out}/proxy-values.yaml", documented)
            direct = yaml.load(documented, Loader=yaml.CSafeLoader)
            del direct["kubelet"]
            del direct["prometheus"]["prometheusSpec"]["additionalScrapeConfigs"]
            write(f"{out}/direct-values.json", json.dumps(direct))
            for placeholder, name in (
                ("<service account>", "${account}"),
                ("<namespace>", "${namespace}"),
            ):
                if role.count(placeholder) != 1:
                    sys.exit(f"the role names {placeholder} {role.count(placeholder)} times")
                role = role.replace(placeholder, name)
            write(f"{out}/role.yaml", role)
        else:
            rendered, out = args
            queries = []
            for item in yaml.load_all(read(rendered), Loader=yaml.CSafeLoader):
                if not item or "grafana_dashboard" not in item["metadata"].get("labels", {}):
                    continue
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
            write(out, json.dumps(queries))
      '';
    in
    pkgs.runCommand "prometheus-stack"
      {
        nativeBuildInputs = [
          pkgs.kubernetes-helm
          (pkgs.python3.withPackages (python: [ python.pyyaml ]))
        ];
      }
      ''
        export HOME=$TMPDIR
        mkdir $out chart
        tar -xzf ${chart} -C chart
        cat chart/kube-prometheus-stack/charts/crds/crds/*.yaml >$out/crds.yaml
        python3 ${convert} documented ${../../docs/operations.md} $out
        for way in proxy direct; do
          helm template ${release} ${chart} --namespace ${namespace} --kube-version 1.38.0 \
            --values $out/$way-values.* --values ${values} >$out/$way.yaml
          python3 ${convert} queries $out/$way.yaml $out/$way-queries.json
        done
        grep -qx '  name: ${account}' $out/proxy.yaml
        printf '%s\n' ${toString images} >$out/images
      '';
}
