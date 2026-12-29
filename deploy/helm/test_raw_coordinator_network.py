#!/usr/bin/env python3
"""deploy/kubernetes: the plaintext port of every workload is open to the monitoring namespace only."""

import re
import unittest

from chart_render import RAW_DIR, flag_values, load_yaml, one, select

DOCS = [doc for path in sorted(RAW_DIR.glob("*.yaml")) for doc in load_yaml(path)]
NAMESPACE = "trajectdb"
RULE_FIELDS = {"ingress": {"from", "ports"}, "egress": {"to", "ports"}}


def matches(selector, labels):
    if "matchExpressions" in selector:
        raise AssertionError("the policy check knows matchLabels only")
    return all(labels.get(k) == v for k, v in selector.get("matchLabels", {}).items())


def peer_matches(peer, namespace, labels):
    if set(peer) - {"namespaceSelector", "podSelector"}:
        raise AssertionError(f"the policy check does not know {peer}")
    if "namespaceSelector" in peer:
        if not matches(peer["namespaceSelector"], {"kubernetes.io/metadata.name": namespace}):
            return False
    elif namespace != NAMESPACE:
        return False
    return matches(peer.get("podSelector", {}), labels)


def allowed(direction, pod_labels, peer_namespace, peer_labels, port, protocol="TCP"):
    """Whether NetworkPolicy lets the selected pod talk to the peer in this direction."""
    policies = [
        p["spec"] for p in select(DOCS, "NetworkPolicy")
        if direction.capitalize() in p["spec"]["policyTypes"] and matches(p["spec"]["podSelector"], pod_labels)
    ]
    side = "from" if direction == "ingress" else "to"
    return not policies or any(
        (side not in rule or any(peer_matches(peer, peer_namespace, peer_labels) for peer in rule[side]))
        and ("ports" not in rule or any(
            p.get("protocol", "TCP") == protocol and p.get("port", port) == port for p in rule["ports"]
        ))
        for spec in policies for rule in spec.get(direction, [])
    )


def workloads():
    for kind in ("Deployment", "StatefulSet"):
        for doc in select(DOCS, kind):
            yield doc["metadata"]["name"], doc["spec"]["template"]


class TestRawCoordinatorNetwork(unittest.TestCase):
    def test_health_port_is_reachable_only_from_monitoring(self):
        checked = set()
        for name, template in workloads():
            args = [a for c in template["spec"]["containers"] for a in c.get("args", [])]
            if not any(bind.endswith(":8081") for bind in flag_values(args, "--health-bind")):
                continue
            checked.add(name)
            labels = template["metadata"]["labels"]
            with self.subTest(workload=name):
                ports = [p["containerPort"] for c in template["spec"]["containers"] for p in c.get("ports", [])]
                self.assertIn(8081, ports)
                self.assertTrue(allowed("ingress", labels, "monitoring", {}, 8081))
                self.assertFalse(allowed("ingress", labels, "default", {}, 8081))
                self.assertFalse(allowed("ingress", labels, NAMESPACE, {}, 8081))
        self.assertIn("trajectdb-coordinator", checked)
        self.assertGreaterEqual(len(checked), 3)
        coordinator = one(DOCS, "Deployment", "trajectdb-coordinator")["spec"]["template"]["metadata"]["labels"]
        self.assertTrue(allowed("ingress", coordinator, "default", {}, 4318))
        # The API server refuses unknown fields, or drops them and opens the rule.
        for policy in select(DOCS, "NetworkPolicy"):
            for direction, fields in RULE_FIELDS.items():
                for rule in policy["spec"].get(direction, []):
                    with self.subTest(policy=policy["metadata"]["name"], rule=rule):
                        self.assertLessEqual(set(rule), fields)
                        for port in rule.get("ports", []):
                            self.assertLessEqual(set(port), {"protocol", "port", "endPort"})

    def test_client_service_does_not_publish_the_health_port(self):
        client = one(DOCS, "Service", "trajectdb")["spec"]
        self.assertEqual([(p["port"], p["targetPort"]) for p in client["ports"]], [(4318, 4318)])
        (monitor,) = select(DOCS, "ServiceMonitor")
        (rule,) = monitor["spec"]["selector"]["matchExpressions"]
        self.assertEqual((rule["key"], rule["operator"]), ("app", "In"))
        scraped = monitor["spec"]["endpoints"][0]["port"]
        # One Service with that port for each scraped workload, or its pods are scraped twice.
        for app in rule["values"]:
            with self.subTest(app=app):
                services = [
                    s for s in select(DOCS, "Service")
                    if s["metadata"].get("labels", {}).get("app") == app
                    and scraped in [p["name"] for p in s["spec"]["ports"]]
                ]
                self.assertEqual(len(services), 1)
                self.assertEqual(services[0]["spec"].get("type", "ClusterIP"), "ClusterIP")
                self.assertEqual(services[0]["spec"]["selector"], {"app": app})
        self.assertEqual(one(DOCS, "Service", "trajectdb-health")["spec"]["ports"][0]["targetPort"], 8081)

    def test_coordinator_can_still_reach_shards_and_raft(self):
        template = one(DOCS, "Deployment", "trajectdb-coordinator")["spec"]["template"]
        labels = template["metadata"]["labels"]
        self.assertTrue(any(
            matches(p["spec"]["podSelector"], labels) and "Egress" in p["spec"]["policyTypes"]
            for p in select(DOCS, "NetworkPolicy")
        ))
        config = one(DOCS, "ConfigMap", "trajectdb-config")["data"]
        (raft,) = flag_values(template["spec"]["containers"][0]["args"], "--raft-endpoints")
        endpoints = re.findall(r"https://([a-z-]+)-\d+\.[^:,]+:(\d+)", f"{config['TRAJECTDB_SHARDS']},{raft}")
        self.assertEqual(len(endpoints), 6)
        targets = {name: t["metadata"]["labels"] for name, t in workloads()}
        for workload, port in endpoints:
            with self.subTest(workload=workload, port=port):
                self.assertTrue(allowed("egress", labels, NAMESPACE, targets[workload], int(port)))
                self.assertTrue(allowed("ingress", targets[workload], NAMESPACE, labels, int(port)))
        self.assertFalse(allowed("egress", labels, NAMESPACE, targets["trajectdb-shard"], 9999))
        for port, protocol in ((53, "UDP"), (53, "TCP"), (443, "TCP")):
            self.assertTrue(allowed("egress", labels, "kube-system", {}, port, protocol))


if __name__ == "__main__":
    unittest.main()
