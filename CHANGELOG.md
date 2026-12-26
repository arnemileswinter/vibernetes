# Changelog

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
