# KubeHound's test cluster, as the Kubernetes collector reads it

`cluster.json` is the test cluster of [KubeHound](https://github.com/DataDog/KubeHound)
(`test/setup/test-cluster/attacks`, at commit `2a0de2661bd3db5e1dc6117efec47fe3995f6752`)
applied to a `kind` cluster (`kindest/node:v1.36.1`) and dumped the way an operator feeds
this collector:

    kubectl get ingress,service,pod,serviceaccount,role,clusterrole,rolebinding,clusterrolebinding,node -A -o json

then compacted by `scripts/compact-k8s-dump.py` to the fields the collector reads. Besides
KubeHound's 24 attacks it holds what `kind` creates on its own - its control plane, its
default roles - as any real dump would.

`internal/ingestion/k8s/kubehound_test.go` grades it in CI: each of KubeHound's attacks is a
case, with KubeHound's answer (the attack works, or it is built to fail) and the step the
engine has to draw for it. `make kubehound-lab` regenerates this file from a fresh cluster,
runs the grading and writes the record the dashboard's Accuracy page shows
(`internal/labrecord/records/kubehound-lab.json`). The node is cordoned before anything is
applied, so the attack pods never run.

## Licence

The attack manifests are KubeHound's, under the Apache License 2.0; the rest of the dump is
what Kubernetes and `kind` create by default, under the same licence. KubeHound's notice:

    KubeHound
    Copyright 2023-Present Datadog, Inc.

    This product includes software developed at Datadog (https://www.datadoghq.com/).
