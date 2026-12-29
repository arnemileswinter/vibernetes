# Changelog

## [1.0.0-rc.7](https://github.com/arnemileswinter/vibernetes/compare/v1.0.0-rc.6...v1.0.0-rc.7) (2026-12-29)


### Features

* **apiserver:** name the bearer of an expired service account token and count it ([#56](https://github.com/arnemileswinter/vibernetes/issues/56)) ([0e41c07](https://github.com/arnemileswinter/vibernetes/commit/0e41c0786c96587e1478ff18e50cd0c5285d4d3c))
* **bin:** put a server's external addresses in the API's serving certificate ([#51](https://github.com/arnemileswinter/vibernetes/issues/51)) ([cb326c6](https://github.com/arnemileswinter/vibernetes/commit/cb326c61d133619c0dfbba7fdc75a60cf838ffcd))


### Bug Fixes

* **apiserver:** ask clients to retry when the server finds no store leader ([#55](https://github.com/arnemileswinter/vibernetes/issues/55)) ([2ee3928](https://github.com/arnemileswinter/vibernetes/commit/2ee3928c9fec24440925dadca90b3451a955db9c))
* **apiserver:** charge a quota in the transaction that stores the object ([#52](https://github.com/arnemileswinter/vibernetes/issues/52)) ([bcfd3ae](https://github.com/arnemileswinter/vibernetes/commit/bcfd3ae97bb50ec03de968c155b18a34fec6bb83))
* **apiserver:** expose apiserver_resource_objects once for a resource ([#57](https://github.com/arnemileswinter/vibernetes/issues/57)) ([db92dcc](https://github.com/arnemileswinter/vibernetes/commit/db92dcc05c4dbe5d7cc90ab610947b666f351a58))

## [1.0.0-rc.6](https://github.com/arnemileswinter/vibernetes/compare/v1.0.0-rc.5...v1.0.0-rc.6) (2026-12-29)


### Bug Fixes

* **consensus:** give up a connection whose peer acknowledges nothing ([#48](https://github.com/arnemileswinter/vibernetes/issues/48)) ([51b0d5b](https://github.com/arnemileswinter/vibernetes/commit/51b0d5bbed085feb66fffa1e16f64d99a17d1cfb))

## [1.0.0-rc.5](https://github.com/arnemileswinter/vibernetes/compare/v1.0.0-rc.4...v1.0.0-rc.5) (2026-12-29)


### Features

* **nix:** open single node ports to every source with publicNodePorts ([#41](https://github.com/arnemileswinter/vibernetes/issues/41)) ([74b0be4](https://github.com/arnemileswinter/vibernetes/commit/74b0be4ff0f42e7f9a654878269bb6c7f840c51e))


### Bug Fixes

* **apiserver:** serve built-in objects with a status before anything reports one ([#47](https://github.com/arnemileswinter/vibernetes/issues/47)) ([551efa6](https://github.com/arnemileswinter/vibernetes/commit/551efa64a5fa0c383826509f92c9a5a7a2329205))
* **apiserver:** trust a callee's own certificate listed in its bundle ([#42](https://github.com/arnemileswinter/vibernetes/issues/42)) ([8ba9a2b](https://github.com/arnemileswinter/vibernetes/commit/8ba9a2beddfd18d0c590a8f901b1d0996cb12621))
* **node:** refuse an external address that is given twice ([#43](https://github.com/arnemileswinter/vibernetes/issues/43)) ([858bd18](https://github.com/arnemileswinter/vibernetes/commit/858bd1874f1d1797cf75f4b48af22ea80ac88027))

## [1.0.0-rc.4](https://github.com/arnemileswinter/vibernetes/compare/v1.0.0-rc.3...v1.0.0-rc.4) (2026-12-27)


### Bug Fixes

* **consensus:** send the state again to a server that stopped while it installed it ([#29](https://github.com/arnemileswinter/vibernetes/issues/29)) ([4663127](https://github.com/arnemileswinter/vibernetes/commit/4663127c6e5e901b6241757ac81781d58a6dcb03))
* **node:** keep a node ready whose API server stopped answering ([#32](https://github.com/arnemileswinter/vibernetes/issues/32)) ([4ddb07b](https://github.com/arnemileswinter/vibernetes/commit/4ddb07be1efdb7f72f8b4e91bf6f9398130a63cf))
* **store:** count what is left of a list only where the answer shows it ([#26](https://github.com/arnemileswinter/vibernetes/issues/26)) ([7ef463e](https://github.com/arnemileswinter/vibernetes/commit/7ef463e9c94cc45b3585b496652da8d74779e79f))
* **store:** keep who holds a Lease over a restart of a single server ([#23](https://github.com/arnemileswinter/vibernetes/issues/23)) ([9d1f0f7](https://github.com/arnemileswinter/vibernetes/commit/9d1f0f75ecb27df7b67ca4d6a85d51325d935bc5))

## [1.0.0-rc.3](https://github.com/arnemileswinter/vibernetes/compare/v1.0.0-rc.2...v1.0.0-rc.3) (2026-12-27)


### Bug Fixes

* **deps:** bump peak_alloc from 0.2.1 to 0.3.0 ([#5](https://github.com/arnemileswinter/vibernetes/issues/5)) ([4b78304](https://github.com/arnemileswinter/vibernetes/commit/4b78304f431aa1455c7e9291fd2e75758ac42775))
* **node:** a container waits for the service of the API server ([#17](https://github.com/arnemileswinter/vibernetes/issues/17)) ([da0d989](https://github.com/arnemileswinter/vibernetes/commit/da0d98936961e2858945b2aab65ac5051440cb4c))
* **node:** state files do not take the names of the kubelet's ([#18](https://github.com/arnemileswinter/vibernetes/issues/18)) ([d038f32](https://github.com/arnemileswinter/vibernetes/commit/d038f328c694346e7c4074b0d374c4b686d5b304))

## [1.0.0-rc.2](https://github.com/arnemileswinter/vibernetes/compare/v1.0.0-rc.1...v1.0.0-rc.2) (2026-12-26)


### Features

* **apiserver:** count the connections ended for a slow or silent client ([5702e44](https://github.com/arnemileswinter/vibernetes/commit/5702e44e82c1a03976560e12d75a354354a4c894))
* **apiserver:** publish the version 2 OpenAPI document in protobuf ([8bf2686](https://github.com/arnemileswinter/vibernetes/commit/8bf268627d21dd5a557e2fafc6226ca1c21830e1))
* **nix:** give the settings of a production server options of their own ([9109020](https://github.com/arnemileswinter/vibernetes/commit/91090203ca36864cae6771af9661463481550195))
* **nix:** import a preloaded image once and let nothing wait for it ([f9df445](https://github.com/arnemileswinter/vibernetes/commit/f9df445460650ef0ed21cfa55e7af0d3916f7264))
* **nix:** limit the ports of openFirewall to source ranges ([4e37e8d](https://github.com/arnemileswinter/vibernetes/commit/4e37e8de760e527233526fb6949d93fc4e2ae17b))
* **nix:** offer the aarch64 package cross-compiled on x86-64 ([20c6601](https://github.com/arnemileswinter/vibernetes/commit/20c66016899d381fb3a2950dd6636ef9d914858b))
* **nix:** pin preloaded images ([bfe497b](https://github.com/arnemileswinter/vibernetes/commit/bfe497bb1e31e85c4a32508a8e53c51c2dbae537))


### Bug Fixes

* **apiserver:** keep the APIServices of custom resources while a server starts ([e9e2537](https://github.com/arnemileswinter/vibernetes/commit/e9e25379b4b46984dc8838522a0a1e6b29dfb752))
* **apiserver:** leave defaults out of version 2 of the built-in schemas ([240dc3c](https://github.com/arnemileswinter/vibernetes/commit/240dc3c6afa39e31643805070b305ec49583ec5a))
* **apiserver:** show every resource in the columns of upstream ([9fbaad8](https://github.com/arnemileswinter/vibernetes/commit/9fbaad81f8fc1ec6278451f2495935350f9ccaf1))
* **nix:** refuse an audit webhook's kubeconfig in the Nix store ([1bc79b5](https://github.com/arnemileswinter/vibernetes/commit/1bc79b54f58fb5b1d1297e118b6a094937728170))
* **nix:** start containerd after the file system of the state directory ([910c330](https://github.com/arnemileswinter/vibernetes/commit/910c330dc1a92ed07e1a145749b172af02b5e07e))
* **node:** begin ten sandboxes at once, and none for a pod deleted before its turn ([8f77b8b](https://github.com/arnemileswinter/vibernetes/commit/8f77b8bdb33854122ebe967e968b5fc65981f087))
* **node:** let everybody read the drop-ins of the pods' slices ([844cf38](https://github.com/arnemileswinter/vibernetes/commit/844cf381845e9d0eb900c9468ec0839cc521b13f))


### Miscellaneous Chores

* release 1.0.0-rc.2 ([67df7f3](https://github.com/arnemileswinter/vibernetes/commit/67df7f3a3ed6bcde695c7061a7f1e6af9bc872ad))

## 1.0.0-rc.1 (2026-12-26)


### Features

* **api:** estimate the cost of CRD rules as upstream where a type is unknown ([53bc127](https://github.com/arnemileswinter/vibernetes/commit/53bc127f68aa5b9b38af04fb30e7a9e063f7dfbe))
* **apiserver:** send audit events to a webhook ([3d228e7](https://github.com/arnemileswinter/vibernetes/commit/3d228e780a74a79d62026d8998f45d722cd6c40a))
* **bin:** write logs as JSON with --logging-format=json ([591292c](https://github.com/arnemileswinter/vibernetes/commit/591292c41623231f68b4e9e75d745eb8b8ae1c07))
* **crypto:** read RSA and EC private keys in their older PEM forms ([c705054](https://github.com/arnemileswinter/vibernetes/commit/c70505406cc90d171a97ae3d2c4333096987ae0c))
* Kubernetes v1.38 in one binary ([0403b44](https://github.com/arnemileswinter/vibernetes/commit/0403b4424135d5fbb53d5947ee1c2b54f1a2b518))
* **node:** leave pod network, policies or service proxy to others ([e8a2440](https://github.com/arnemileswinter/vibernetes/commit/e8a24408fc49628182492018fb3c41c4c502de73))
* **node:** refuse to start on other kernel settings when told to ([001a9f4](https://github.com/arnemileswinter/vibernetes/commit/001a9f4be6803aff59846aed72e5f8b5b85c0baf))
* **node:** tell when a volume has directories the agent may not read ([bf3f867](https://github.com/arnemileswinter/vibernetes/commit/bf3f8670e7571392b2a497617cb945e51f813161))


### Bug Fixes

* **apiserver:** let the roles of a namespace read its resource metrics ([5fc7733](https://github.com/arnemileswinter/vibernetes/commit/5fc773365626282b5b414e67742f0ac143c4de1c))
* **node:** do not give up a write to a server that has it ([0c63a6e](https://github.com/arnemileswinter/vibernetes/commit/0c63a6e619904786c0bb4b9ab13f0765cc5fc2b9))
* **node:** do not hold up a node over sandboxes in doubt ([c21538b](https://github.com/arnemileswinter/vibernetes/commit/c21538ba3ffded58f09ea4445c2e3742935f340b))
* **node:** go on giving out pod addresses after a boot where it stopped ([fc41859](https://github.com/arnemileswinter/vibernetes/commit/fc41859380879ba2550160855b1180a8af26a390))
* **node:** keep a pod network until its pods and the cluster have left it ([ed36c07](https://github.com/arnemileswinter/vibernetes/commit/ed36c07726880f145adb6831814f18ee87c1673a))
* **node:** keep a server that is slow to answer ([5a280b4](https://github.com/arnemileswinter/vibernetes/commit/5a280b4e8e5ef9da01bdd233b7fbdcc24f9bbd52))
* **node:** keep dead sandboxes under policies and refuse pods without an address ([56647ec](https://github.com/arnemileswinter/vibernetes/commit/56647ecd054c7e58c883daf565b4014fe420a175))
* **node:** leave no container without a sandbox, and never stop one ([8f91035](https://github.com/arnemileswinter/vibernetes/commit/8f91035356b8e637876d5cdeda798cf90bbcbba7))
* **node:** let a call that changes something at the runtime go on to its answer ([5207e3c](https://github.com/arnemileswinter/vibernetes/commit/5207e3ca9d3e20db6c46bed1893ce43bfa31676d))
* **node:** report a pod before its network is taken down at a shutdown ([a6ce28e](https://github.com/arnemileswinter/vibernetes/commit/a6ce28e52a7d4335902ae98adfc03c2a7601a2eb))
* **node:** report a pod's addresses as soon as they change ([905f1ab](https://github.com/arnemileswinter/vibernetes/commit/905f1ab50354f6e7ee2c3553a30e17ed737b81f1))
* **store:** end a past revision's readability with the ttl, however often it is read ([cfb6ef7](https://github.com/arnemileswinter/vibernetes/commit/cfb6ef7eff8d806e3d8810cc507ce35d51dd300c))
