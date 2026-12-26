# Third-party material

What this repository contains of other projects. The crates it is built with are not in
it; `Cargo.lock` names them. Paths of Kubernetes without a repository are those of
<https://github.com/kubernetes/kubernetes> at tag `v1.38.0`, commit
`bc998a1c03da86cbfa27d4904077a94ac827033f`; `staging/src/k8s.io/` is left out of them.

Everything but the JSON Patch cases and the examples of the RFC is licensed under the
Apache License 2.0, the text of which is in [LICENSE](LICENSE). Tests were translated from
Go to Rust, tables to JSON, some cases left out and others added.

## Vendored files

Each directory has a README with the paths upstream.

| Path | Project | Version |
| --- | --- | --- |
| `vendor/kubernetes/v1.38.0/` | Kubernetes, The Kubernetes Authors | v1.38.0 |
| `vendor/cri/v1.38.0/` | Kubernetes, CRI API, The Kubernetes Authors | v1.38.0 |
| `vendor/kubelet/v1.38.0/` | Kubernetes, kubelet plugin APIs, The Kubernetes Authors | v1.38.0 |
| `vendor/csi/v1.14.0/` | [Container Storage Interface](https://github.com/container-storage-interface/spec) | v1.14.0, `fd2dbb3af215c4faeba7df1cfc9400d16be5d98e` |

## Kubernetes, The Kubernetes Authors, v1.38.0

| Path | From |
| --- | --- |
| `crates/v8s-apiserver/src/authz/bootstrap_policy/{cluster,controller,namespace}-role*.json` | `plugin/pkg/auth/authorizer/rbac/bootstrappolicy/` |
| `crates/v8s-apiserver/src/admission/pod_security/fixtures.json` | `pod-security-admission/test/` |
| `crates/v8s-apiserver/src/admission/expression_check.rs`, tests | `apiserver/pkg/admission/plugin/cel/{compile,composition}_test.go` |
| `crates/v8s-apiserver/src/registry/strategy/podspec/tests.rs` | `pkg/apis/core/validation/validation_test.go` |
| `crates/v8s-apiserver/src/crd/`, tests and `testdata/`; `crates/v8s-api/tests/crd.rs` | tests of `apiextensions-apiserver/`, `apiserver/pkg/cel/`, `client-go/util/jsonpath/`, `test/e2e/apimachinery/` and `test/integration/apiserver/` |
| `crates/v8s-cel/tests/tables/` and `tests/{static_cost,lib_authz,lib_lists,lib_urls_regex_optional}.rs`; `src/reserved.rs`, tests | `apiserver/pkg/cel/`, `apiextensions-apiserver/pkg/apiserver/schema/cel/` |
| `crates/v8s-api/src/patch/testdata/strategic_*.json` | `apimachinery/pkg/util/strategicpatch/patch_test.go` |
| `crates/v8s-api/src/apply/testdata/managed.json` | `apimachinery/pkg/util/managedfields/` |
| `crates/v8s-api/src/quantity/testdata/vectors.tsv` | results of `apimachinery/pkg/api/resource/` |
| `crates/v8s-controllers/src/hpa/fixtures/` | `pkg/controller/podautoscaler/{replica_calculator,horizontal}_test.go` |
| `crates/v8s-scheduler/tests/fixtures/dra_allocator.jsonl` | `dynamic-resource-allocation/structured/internal/allocatortesting/allocator_testing.go` |
| `crates/v8s-scheduler/tests/suite/{volume_binding,volume_restrictions,volume_zone,node_volume_limits}.rs` | tests of the plugins of those names in `pkg/scheduler/framework/plugins/` |

`crates/v8s-apiserver/src/crd/testdata/rule_schemas.json` also holds schemas of other
projects that the Kubernetes repository carries: the
[Gateway API](https://github.com/kubernetes-sigs/gateway-api) (v1.0.0-rc1, The Kubernetes
Authors), the [volume snapshots](https://github.com/kubernetes-csi/external-snapshotter)
and the API exports of [kcp](https://github.com/kcp-dev/kcp).

## cel-go, v0.33.4

<https://github.com/google/cel-go>, module `cel.dev/cel-go`, the version Kubernetes
v1.38.0 builds against.

- `crates/v8s-cel/src/typecheck/tests.rs`, and the tests in `src/literals.rs` and `src/unify.rs`
- `crates/v8s-cel/tests/{static_cost,lib_lists,lib_strings,lib_urls_regex_optional}.rs`

## structured-merge-diff, v7.0.1

<https://github.com/kubernetes-sigs/structured-merge-diff>, the version Kubernetes v1.38.0
builds against.

- `crates/v8s-api/src/apply/testdata/{smd,sets}.json`

## json-patch, v4.13.0

<https://github.com/evanphx/json-patch>, module `gopkg.in/evanphx/json-patch.v4`, the
version Kubernetes v1.38.0 builds against.

- `crates/v8s-api/src/patch/testdata/{json_patch,merge_patch}.json`

```text
Copyright (c) 2014, Evan Phoenix
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this
  list of conditions and the following disclaimer.
* Redistributions in binary form must reproduce the above copyright notice,
  this list of conditions and the following disclaimer in the documentation
  and/or other materials provided with the distribution.
* Neither the name of the Evan Phoenix nor the names of its contributors
  may be used to endorse or promote products derived from this software
  without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

`merge_patch.json` also holds the examples of RFC 7396, Appendix A, Copyright (c) 2014 IETF
Trust and the persons identified as the document authors.
