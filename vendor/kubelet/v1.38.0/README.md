# Kubelet plugin APIs for Kubernetes v1.38.0

`pluginregistration.proto` is the unmodified file
`staging/src/k8s.io/kubelet/pkg/apis/pluginregistration/v1/api.proto` from
<https://github.com/kubernetes/kubernetes> at tag `v1.38.0` (commit
`bc998a1c03da86cbfa27d4904077a94ac827033f`), licensed under the Apache License 2.0.
The directories `dra/` and `dra-health/` hold the unmodified `api.proto` files of
`staging/src/k8s.io/kubelet/pkg/apis/dra/{v1,v1beta1}` and
`staging/src/k8s.io/kubelet/pkg/apis/dra-health/{v1,v1alpha1}` at the same tag.
`deviceplugin/v1beta1/api.proto`, `podresources/v1/api.proto` and
`pods/v1alpha1/api.proto` are the unmodified `api.proto` files of
`staging/src/k8s.io/kubelet/pkg/apis/deviceplugin/v1beta1`,
`staging/src/k8s.io/kubelet/pkg/apis/podresources/v1` and
`staging/src/k8s.io/kubelet/pkg/apis/pods/v1alpha1` at the same tag.
The bindings of `v8s-node` are generated from these files at build time.
