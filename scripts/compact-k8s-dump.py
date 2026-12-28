#!/usr/bin/env python3
"""compact-k8s-dump.py - shrink a `kubectl get ... -o json` dump to what the k8s collector reads.

A live dump carries server state the collector never looks at - managedFields, most of status,
resource versions, the last-applied annotation that repeats every manifest - which makes a
fixture large and its diff unreadable. This keeps, per object, its kind and name, its
namespace, labels and owners, and the fields internal/ingestion/k8s reads: a pod's security-relevant
spec, a Service's type and selector, an Ingress's rules, a node's provider ID, RBAC rules,
subjects and role references, and the IRSA annotation on a ServiceAccount. Objects come out
sorted, so a regenerated fixture differs only where the cluster did.

    compact-k8s-dump.py dump.json > cluster.json
"""
import json
import sys

POD_KEYS = ("hostPID", "hostNetwork", "hostIPC", "shareProcessNamespace", "serviceAccountName",
            "serviceAccount", "nodeName", "securityContext")
CONTAINER_KEYS = ("name", "image", "securityContext", "ports")
IRSA = "eks.amazonaws.com/role-arn"


def pick(obj, keys):
    return {k: obj[k] for k in keys if k in obj and obj[k] not in (None, {}, [])}


def ran(container):
    """What the cluster says of one container that is read: the digest it runs, and whether it has ended."""
    out = pick(container, ("name", "imageID"))
    if "terminated" in (container.get("state") or {}):
        out["state"] = {"terminated": {}}
    return out


def compact(item):
    meta = item.get("metadata", {})
    out = {"kind": item["kind"], "metadata": pick(meta, ("name", "namespace", "labels"))}
    owners = [pick(o, ("kind", "name", "controller")) for o in meta.get("ownerReferences") or []]
    if owners:
        out["metadata"]["ownerReferences"] = owners
    if IRSA in (meta.get("annotations") or {}):
        out["metadata"]["annotations"] = {IRSA: meta["annotations"][IRSA]}
    kind, spec = item["kind"], item.get("spec") or {}
    if kind == "Pod":
        s = pick(spec, POD_KEYS)
        s["containers"] = [pick(c, CONTAINER_KEYS) for c in spec.get("containers", [])]
        host = [v for v in spec.get("volumes", []) if "hostPath" in v]
        if host:
            s["volumes"] = host
        for group in ("initContainers", "ephemeralContainers"):
            if spec.get(group):
                s[group] = [pick(c, ("name", "image", "restartPolicy")) for c in spec[group]]
        out["spec"] = s
        status = item.get("status") or {}
        said = {k: [ran(c) for c in status[k]] for k in
                ("containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses") if status.get(k)}
        if said:
            out["status"] = said
    elif kind == "Service":
        out["spec"] = pick(spec, ("type", "selector", "ports"))
    elif kind == "Ingress":
        out["spec"] = pick(spec, ("rules", "defaultBackend"))
    elif kind == "Node":
        out["spec"] = pick(spec, ("providerID",))
    elif kind in ("Role", "ClusterRole"):
        out.update(pick(item, ("rules", "aggregationRule")))
    elif kind in ("RoleBinding", "ClusterRoleBinding"):
        out.update(pick(item, ("roleRef", "subjects")))
    elif kind == "ConfigMap" and meta.get("name") == "aws-auth":
        out["data"] = item.get("data", {})
    return out


def main():
    dump = json.load(open(sys.argv[1]))
    items = [compact(i) for i in dump.get("items", [])]
    items.sort(key=lambda i: (i["kind"], i["metadata"].get("namespace", ""), i["metadata"]["name"]))
    json.dump({"apiVersion": "v1", "kind": "List", "items": items}, sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
