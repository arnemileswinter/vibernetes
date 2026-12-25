# Kubernetes v1.38.0 API description

Files from <https://github.com/kubernetes/kubernetes> at tag
`v1.38.0` (commit `bc998a1c03da86cbfa27d4904077a94ac827033f`), licensed under
the Apache License 2.0. They are the input the schema tables of `krusty-api`
are generated from, and its test fixtures.

| Directory | Upstream path | Content |
|---|---|---|
| `openapi-v3/` | `api/openapi-spec/v3/` | OpenAPI v3 document per group version |
| `discovery/` | `api/discovery/` | Discovery documents: resources, verbs, short names, categories |
| `proto/` | `staging/src/` | `generated.proto` of `k8s.io/api`, `k8s.io/apimachinery`, `k8s.io/apiextensions-api`, `k8s.io/kube-aggregator`, under their import paths |
| `proto-optional.txt` | derived from `staging/src/**/generated.pb.go` with [`../proto-optional.awk`](../proto-optional.awk) | Per protobuf message, the numbers of the fields the Go marshaller writes only when set |
| `openapi-enums.json` | derived from `zz_generated.openapi.go` of `pkg/generated/openapi/` and `staging/src/k8s.io/apiextensions-apiserver/pkg/generated/openapi/` with [`../openapi-enums.awk`](../openapi-enums.awk) | The enumerations an API server publishes and the documents in `openapi-v3/` leave out |
| `testdata/` | `staging/src/k8s.io/api/testdata/HEAD/`, `staging/src/k8s.io/apiextensions-apiserver/pkg/apis/testdata/HEAD/` | One serialised object per kind and version, as JSON and protobuf, for the kinds the OpenAPI documents describe |

The OpenAPI v2 document (`api/openapi-spec/swagger.json`) is not vendored: the
v3 documents carry everything it does, and field defaults in addition.
